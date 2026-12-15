package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The DKIM records a domain has in Cloudflare that no key uses any more: found, and removed one by one, never the
 * active, pending or previous key's, nor an orphan within its grace period.
 *
 * <p>Split out of {@link DkimManager} (CLASS-SPLIT.md, stage 4e). Made with it, which it holds in dkim; it holds this
 * in recordCleanup.
 */
public final class DkimRecordCleanup {

    private final DkimManager dkim;

    DkimRecordCleanup(DkimManager dkim) {
        this.dkim = dkim;
    }

    // ============== ORPHAN DKIM RECORD CLEANUP ==============

    /**
     * Finds all TXT records named <selector>._domainkey.<domain> in Cloudflare,
     * marking which ones are "active" (current or pending selector) and which are "orphans".
     *
     * Useful for cleaning up old records left in DNS after rotations completed before
     * the panel had auto-cleanup via find-by-name.
     */
    public DkimManager.OrphanScanResult scanDkimRecords(int domainId) {
        DkimManager.OrphanScanResult result = new DkimManager.OrphanScanResult();
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) { result.success = false; result.message = I18n.tr("server.dkimm.domainNotFound"); return result; }
            result.domain = d.domain;
            result.currentSelector = d.dkimSelector;
            result.pendingSelector = d.dkimPendingSelector;
            result.previousSelector = d.dkimPreviousSelector;

            if (dkim.cloudflare == null) { result.success = false; result.message = I18n.tr("server.dkimm.noCfManager"); return result; }
            MailDatabase.CloudflareAccount acct = dkim.cloudflare.getAccountForDomain(domainId);
            if (acct == null) { result.success = false; result.message = I18n.tr("server.dkimm.noAccount"); return result; }
            result.cloudflareAccountLabel = acct.label;

            // Find the zone_id
            String zoneId = d.dkimDnsZoneId;
            if (zoneId == null) {
                CloudflareManager.ZoneLookup zl = dkim.cloudflare.findZone(acct.apiToken, d.domain);
                if (!zl.found) { result.success = false; result.message = I18n.tr("server.dkimm.zoneNotFound", java.util.Map.of("e", String.valueOf(zl.error))); return result; }
                zoneId = zl.zoneId;
            }
            result.zoneId = zoneId;

            // List all _domainkey records in the zone (case-insensitive, without depending on the domain's case).
            // We use only "_domainkey" as a substring: records in a Cloudflare zone all have
            // the zone name as suffix, so filtering by "_domainkey" is enough.
            java.util.List<CloudflareManager.TxtRecordInfo> all = dkim.cloudflare.listTxtRecordsContaining(acct.apiToken, zoneId, "_domainkey");

            String domainLower = d.domain.toLowerCase();
            for (CloudflareManager.TxtRecordInfo r : all) {
                String name = r.name;
                String nameLower = name.toLowerCase();
                // Extract the selector: <selector>._domainkey.<domain>
                int idx = nameLower.indexOf("._domainkey.");
                if (idx <= 0) continue;
                // Check that the record actually belongs to the requested domain
                // (in parent zones like "example.com" records of subdomains could show up)
                String afterDomainkey = nameLower.substring(idx + "._domainkey.".length());
                if (!afterDomainkey.equalsIgnoreCase(domainLower)) continue;
                String selector = name.substring(0, idx);

                DkimManager.DkimRecordEntry entry = new DkimManager.DkimRecordEntry();
                entry.recordId = r.id;
                entry.name = r.name;
                entry.selector = selector;
                entry.contentPreview = r.content.length() > 80 ? r.content.substring(0, 80) + "..." : r.content;
                entry.comment = r.comment;
                entry.isCurrent  = d.dkimSelector != null && selector.equalsIgnoreCase(d.dkimSelector);
                entry.isPending  = d.dkimPendingSelector != null && selector.equalsIgnoreCase(d.dkimPendingSelector);
                entry.isPrevious = d.dkimPreviousSelector != null && selector.equalsIgnoreCase(d.dkimPreviousSelector);
                entry.isOrphan = !entry.isCurrent && !entry.isPending && !entry.isPrevious;

                // For orphans: check whether they are still in the "extended grace period".
                // If the selector was deactivated (i.e. replaced by a rotation) less than
                // GRACE_PERIOD_DAYS days ago, it must NOT be removable -- mail in transit
                // signed with this key might still need the TXT record.
                if (entry.isOrphan) {
                    try {
                        java.sql.Timestamp deactivatedAt = dkim.database.dkimStore.findSelectorDeactivationTime(d.id, selector);
                        if (deactivatedAt != null) {
                            entry.deactivatedAt = deactivatedAt;
                            long elapsedMs = System.currentTimeMillis() - deactivatedAt.getTime();
                            long graceMs = DkimRotationScheduler.GRACE_PERIOD_DAYS * 24L * 60L * 60L * 1000L;
                            if (elapsedMs < graceMs) {
                                entry.inGracePeriod = true;
                                entry.gracePeriodEndsAt = new java.sql.Timestamp(deactivatedAt.getTime() + graceMs);
                            }
                        }
                    } catch (Exception ignore) {}
                }

                result.records.add(entry);
            }

            result.success = true;
            return result;
        } catch (Exception e) {
            result.success = false;
            result.message = I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRecordCleanup", e)));
            return result;
        }
    }

    /**
     * Deletes one of the domain's DKIM records from Cloudflare by its id: one of the orphans {@link #scanDkimRecords}
     * lists. Only a record that the scan has just read as a DKIM record of this domain, in its zone, and that no key
     * uses: the active, pending and previous keys stay, and so does an orphan within its grace period. Until
     * 14/12/2026 an id the scan did not find (another record of the zone: its MX, its A, a subdomain's key) was
     * deleted all the same, and so was any id when the zone could not be read, the active key's too.
     */
    public DkimManager.RotationActionResult deleteDkimRecordById(int domainId, String recordId) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.domainNotFound"));
            if (dkim.cloudflare == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.noCfManager"));
            MailDatabase.CloudflareAccount acct = dkim.cloudflare.getAccountForDomain(domainId);
            if (acct == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.noAccountShort"));

            DkimManager.OrphanScanResult scan = scanDkimRecords(domainId);
            if (!scan.success) return new DkimManager.RotationActionResult(false, scan.message);
            DkimManager.DkimRecordEntry entry = null;
            for (DkimManager.DkimRecordEntry e : scan.records) if (e.recordId != null && e.recordId.equals(recordId)) entry = e;
            if (entry == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.notDkimRecord"));
            // The keys in use: deleting their record makes the mail they sign fail DKIM
            if (entry.isCurrent || entry.isPending || entry.isPrevious) {
                return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.blockedActive", java.util.Map.of("s", String.valueOf(entry.selector), "state", String.valueOf(entry.isCurrent ? I18n.tr("server.dkimm.stateActive") : entry.isPending ? "PENDING" : "PREVIOUS"))));
            }
            // An orphan still in its grace period: mail in transit signed with it may still need it
            if (entry.inGracePeriod && entry.gracePeriodEndsAt != null) {
                long remainingMs = entry.gracePeriodEndsAt.getTime() - System.currentTimeMillis();
                long remainingDays = (remainingMs + 24L * 60L * 60L * 1000L - 1) / (24L * 60L * 60L * 1000L);
                return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.blockedGrace", java.util.Map.of("s", String.valueOf(entry.selector), "g", String.valueOf(DkimRotationScheduler.GRACE_PERIOD_DAYS), "n", String.valueOf(remainingDays))));
            }

            CloudflareManager.RecordOp op = dkim.cloudflare.deleteRecord(acct.apiToken, scan.zoneId, entry.recordId);
            if (!op.success) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.cfError", java.util.Map.of("e", String.valueOf(op.error))));
            dkim.logEvent(d, "orphan_record_deleted", entry.selector, null, true,
                "Orphan DKIM record deleted from Cloudflare (id " + entry.recordId + ", account '" + acct.label + "')");
            return new DkimManager.RotationActionResult(true, I18n.tr("server.dkimm.recordDeleted"));
        } catch (Exception e) {
            return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRecordCleanup", e))));
        }
    }
}
