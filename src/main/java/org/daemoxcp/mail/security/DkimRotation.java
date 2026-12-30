package org.daemoxcp.mail.security;

import java.nio.file.*;
import java.security.*;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

/**
 * A domain's key rotation: the new key started with its DNS record, the record's propagation checked, the new key
 * made active, the old one retired, or the rotation cancelled; and the rotation's schedule.
 *
 * <p>Split out of {@link DkimManager} (CLASS-SPLIT.md, stage 4e). Made with it, which it holds in dkim; it holds this
 * in rotation.
 */
public final class DkimRotation {

    private final DkimManager dkim;

    DkimRotation(DkimManager dkim) {
        this.dkim = dkim;
    }

    /**
     * The id of the TXT record on that name that holds this public key, or null. Cancelling and completing a rotation
     * delete the record of the key they drop; until 15/12/2026 they took the first TXT record on the name, whatever
     * it held: a record someone else put there went with it.
     */
    private static String recordWithKey(CloudflareManager cf, String token, String zoneId, String name, String publicKey) {
        if (publicKey == null || publicKey.isBlank()) return null;
        String key = "p=" + publicKey.replaceAll("\\s", "");
        for (CloudflareManager.TxtRecordInfo t : cf.listTxtRecordsContaining(token, zoneId, name)) {
            if (t.name == null || !t.name.equalsIgnoreCase(name)) continue;
            for (String tag : DnsRules.cloudflareContent(t.content).replaceAll("\\s", "").split(";"))
                if (tag.equals(key)) return t.id;
        }
        return null;
    }

    // ============== ROTATION SCHEDULE ==============

    /** Sets the automatic rotation interval (days). 0 = disables it. */
    public DkimManager.ScheduleResult setRotationSchedule(int domainId, int intervalDays) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.ScheduleResult(false, I18n.tr("server.dkimm.domainNotFound"), 0, null, null);
            int v = Math.max(0, intervalDays);
            dkim.database.dkimStore.setDkimRotationInterval(domainId, v);
            dkim.logEvent(d, "schedule_changed", d.dkimSelector, null, true,
                v == 0 ? "Scheduled rotation DISABLED"
                       : "Scheduled rotation set every " + v + " days");
            return getRotationSchedule(domainId);
        } catch (Exception e) {
            return new DkimManager.ScheduleResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))), 0, null, null);
        }
    }

    /** Returns the current state of the schedule + computes when it is due. */
    public DkimManager.ScheduleResult getRotationSchedule(int domainId) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.ScheduleResult(false, I18n.tr("server.dkimm.domainNotFound"), 0, null, null);
            DkimManager.ScheduleResult r = new DkimManager.ScheduleResult(true, "OK", d.dkimRotationIntervalDays, d.dkimLastRotationAt, null);
            if (d.dkimRotationIntervalDays > 0 && d.dkimLastRotationAt != null) {
                long nextMs = d.dkimLastRotationAt.getTime() + (long) d.dkimRotationIntervalDays * 24L * 60L * 60L * 1000L;
                r.nextRotationAt = new java.sql.Timestamp(nextMs);
            } else if (d.dkimRotationIntervalDays > 0 && d.dkimLastRotationAt == null) {
                // Never rotated but schedule active: due immediately at the next tick
                r.nextRotationAt = new java.sql.Timestamp(System.currentTimeMillis());
            }
            return r;
        } catch (Exception e) {
            return new DkimManager.ScheduleResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))), 0, null, null);
        }
    }

    // ============== DKIM KEY ROTATION ==============

    /**
     * Starts a DKIM rotation (PHASE 1: generate + save pending + write key to disk).
     * Does NOT change the Rspamd config: the current key keeps signing.
     * The user must manually add to DNS:
     *     <pendingSelector>._domainkey.<domain>  TXT  "v=DKIM1; k=rsa; p=<pub>"
     *
     * @return RotationStartResult with the new selector and the DNS record to publish
     */
    public DkimManager.RotationStartResult startRotation(int domainId) {
        return startRotation(domainId, false);
    }

    /**
     * Variant with flag {@code automatic}: if true and Cloudflare is configured,
     * creates the TXT record directly via API and sets the state to "propagated"
     * (skips waiting for the user to publish the DNS manually).
     * If Cloudflare is not configured or the zone is not found, it runs
     * the manual workflow anyway (state "pending_dns").
     */
    public DkimManager.RotationStartResult startRotation(int domainId, boolean automatic) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) {
                return new DkimManager.RotationStartResult(false, null, null, null, I18n.tr("server.dkimm.domainNotFound"));
            }
            if (!d.hasDkim) {
                return new DkimManager.RotationStartResult(false, null, null, null,
                    I18n.tr("server.dkimm.noDkimYet"));
            }
            if (d.dkimRotationState != null) {
                return new DkimManager.RotationStartResult(false, null, null, null,
                    I18n.tr("server.dkimm.inProgress", java.util.Map.of("s", String.valueOf(d.dkimRotationState))));
            }

            // New selector with the "rYYYYMMDD" suffix (unique, readable, sortable)
            String dateSuffix = new java.text.SimpleDateFormat("yyyyMMdd").format(new java.util.Date());
            String baseSelector = "r" + dateSuffix;
            String newSelector = baseSelector;

            // A selector the domain has had is never taken again (rYYYYMMDD-2, -3, ...): the current one, the
            // previous one, and every one its history names. A rotation cancelled today left rYYYYMMDD behind, and
            // its record may still be in DNS (published by hand, or not deleted from Cloudflare): the same name with
            // the new key made two DKIM records under one selector, and the signature fails once it is activated.
            java.util.Set<String> used = dkim.database.dkimStore.selectorsUsed(domainId);
            int counter = 1;
            while (newSelector.equalsIgnoreCase(d.dkimSelector)
                || newSelector.equalsIgnoreCase(d.dkimPreviousSelector)
                || used.contains(newSelector.toLowerCase(java.util.Locale.ROOT))) {
                counter++;
                newSelector = baseSelector + "-" + counter;
            }

            // Generate the new key pair
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(DkimManager.RSA_KEY_SIZE, new SecureRandom());
            KeyPair keyPair = keyGen.generateKeyPair();

            String privateKeyPem = dkim.formatPrivateKeyPem(keyPair.getPrivate());
            String publicKeyDns = dkim.formatPublicKeyDns(keyPair.getPublic());
            String dnsRecordValue = dkim.buildDkimDnsRecord(publicKeyDns);

            // Save as pending in DB (initial state: pending_dns).
            // Also store the rotation "mode", so all subsequent events
            // (dns_propagated, key_activated, rotation_completed) inherit it automatically.
            // The UPDATE takes the rotation only if none is in progress (the check above is a read, and the schedule
            // and a click can pass it together): the one that comes second stops here, before touching the key file.
            String rotationMode = automatic ? "automatic" : "manual";
            if (!dkim.database.dkimStore.setDkimPending(domainId, newSelector, privateKeyPem, publicKeyDns, "pending_dns", rotationMode)) {
                MailDatabase.Domain now = dkim.database.domainStore.getDomain(domainId);
                return new DkimManager.RotationStartResult(false, null, null, null, I18n.tr("server.dkimm.inProgress",
                    java.util.Map.of("s", String.valueOf(now == null ? null : now.dkimRotationState))));
            }

            // Write the key to disk (Rspamd will use it ONLY after activatePending). If it cannot be written the
            // rotation is given back: a pending key without its file, once activated, signs nothing.
            try {
                dkim.writePrivateKeyFile(d.domain, newSelector, privateKeyPem);
            } catch (Exception e) {
                dkim.database.dkimStore.clearDkimPending(domainId);
                throw e;
            }

            String dnsRecordName = newSelector + "._domainkey." + d.domain;

            // Log: rotation started
            dkim.logEvent(d, "rotation_started", newSelector, automatic ? "automatic" : "manual", true,
                "New RSA " + DkimManager.RSA_KEY_SIZE + " key generated. Pending selector: " + newSelector
                + ". Old active selector: " + d.dkimSelector);

            // PHASE B: if requested and the domain has a CF account assigned, publish the record right away
            if (automatic && dkim.cloudflare != null) {
                try {
                    MailDatabase.CloudflareAccount acct = dkim.cloudflare.getAccountForDomain(domainId);
                    if (acct == null) {
                        return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue,
                            I18n.tr("server.dkimm.genNoAccount"));
                    }
                    CloudflareManager.ZoneLookup zl = dkim.cloudflare.findZone(acct.apiToken, d.domain);
                    if (!zl.found) {
                        return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue,
                            I18n.tr("server.dkimm.genNoZone", java.util.Map.of("a", String.valueOf(acct.label), "e", String.valueOf(zl.error))));
                    }
                    // A name that already holds a record is left alone: a second one under the same selector makes
                    // the signature fail. The rotation stays to be published by hand (an unreadable zone: the same).
                    if (!DkimManager.dkimContents(dkim.cloudflare, acct.apiToken, zl.zoneId, dnsRecordName).isEmpty()) {
                        return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue,
                            I18n.tr("server.dkimm.genNameTaken", java.util.Map.of("n", dnsRecordName)));
                    }
                    CloudflareManager.RecordOp op = dkim.cloudflare.createTxtRecord(acct.apiToken, zl.zoneId, dnsRecordName, dnsRecordValue, 300);
                    if (!op.success) {
                        return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue,
                            I18n.tr("server.dkimm.genCfError", java.util.Map.of("a", String.valueOf(acct.label), "e", String.valueOf(op.error))));
                    }
                    // Record created: save zoneId + recordId and move to the "propagated" state
                    dkim.database.dkimStore.setDkimPendingCloudflareIds(domainId, zl.zoneId, op.recordId);
                    dkim.database.dkimStore.setDkimRotationState(domainId, "propagated");
                    dkim.logEvent(d, "dns_published", newSelector, "automatic", true,
                        "TXT record created in Cloudflare (zone " + zl.zoneName + ", record id " + op.recordId + "). State → propagated.");
                } catch (Exception cfErr) {
                    return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue,
                        I18n.tr("server.dkimm.genCfException", java.util.Map.of("e", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", cfErr))));
                }
            }

            return new DkimManager.RotationStartResult(true, newSelector, dnsRecordName, dnsRecordValue, null);

        } catch (Exception e) {
            return new DkimManager.RotationStartResult(false, null, null, null, org.daemoxcp.mail.util.ErrorText.forPage("DkimRotation", e));
        }
    }

    /**
     * Checks whether the DNS record of the PENDING key has propagated.
     * Queries with dig +short TXT <pendingSelector>._domainkey.<domain>
     * and checks that the public string matches the expected one.
     *
     * If propagated and the state is still "pending_dns", updates it to "propagated".
     */
    public DkimManager.PropagationCheckResult checkPropagation(int domainId) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) {
                return new DkimManager.PropagationCheckResult(false, false, I18n.tr("server.dkimm.domainNotFound"), null);
            }
            if (d.dkimPendingSelector == null || d.dkimPendingPublicKey == null) {
                return new DkimManager.PropagationCheckResult(false, false, I18n.tr("server.dkimm.noRotation"), null);
            }

            String recordName = d.dkimPendingSelector + "._domainkey." + d.domain;

            // 1.1.1.1 first, then 8.8.8.8: if one of them answers the pending key, the record has propagated.
            // Until 15/12/2026 the key had only to be CONTAINED in the answer (a longer key passed too), and dig ran
            // with no time limit; a resolver that could not be asked read as "not found yet".
            String expected = d.dkimPendingPublicKey.replaceAll("\\s", "");
            String lastRaw = "";
            boolean found = false, asked = false, anyKey = false;
            for (String resolver : DkimManager.PUBLIC_RESOLVERS) {
                java.util.List<String> values = dkim.publicTxt(resolver, recordName);
                if (values == null) continue;
                asked = true;
                if (!values.isEmpty()) lastRaw = String.join("\n", values);
                for (String v : values) {
                    String k = DkimManager.dkimKey(v);
                    if (k == null) continue;
                    anyKey = true;
                    if (k.equals(expected)) found = true;
                }
                if (found) break;
            }
            if (!asked) {
                return new DkimManager.PropagationCheckResult(false, false, I18n.tr("server.dkimm.dnsUnreachable"), null);
            }

            if (found) {
                // Update the state if still pending_dns
                if ("pending_dns".equals(d.dkimRotationState)) {
                    dkim.database.dkimStore.setDkimRotationState(domainId, "propagated");
                    dkim.logEvent(d, "dns_propagated", d.dkimPendingSelector, null, true,
                        "Pending TXT record verified in public DNS (1.1.1.1/8.8.8.8). State → propagated.");
                }
                return new DkimManager.PropagationCheckResult(true, true,
                    I18n.tr("server.dkimm.propagated"), lastRaw);
            } else {
                return new DkimManager.PropagationCheckResult(true, false,
                    anyKey ? I18n.tr("server.dkimm.foundMismatch") : I18n.tr("server.dkimm.notYetFound"), lastRaw);
            }
        } catch (Exception e) {
            return new DkimManager.PropagationCheckResult(false, false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))), null);
        }
    }

    /**
     * Activates the pending key as current:
     *  - the pending key becomes active (db.promotePendingToActive)
     *  - the current key becomes "previous" (stays in DNS during the grace period)
     *  - Rspamd is reloaded so new mail is signed with the new key
     *
     * Prerequisite: state == "propagated" (or "pending_dns" if the user forces it).
     */
    public DkimManager.RotationActionResult activatePending(int domainId, boolean force) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.domainNotFound"));
            if (d.dkimPendingSelector == null) {
                return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.noRotation"));
            }
            if (!force && !"propagated".equals(d.dkimRotationState)) {
                return new DkimManager.RotationActionResult(false,
                    I18n.tr("server.dkimm.notPropagated"));
            }

            String oldSelector = d.dkimSelector;
            String newSelector = d.dkimPendingSelector;

            dkim.readyFor(d.domain, newSelector);
            // 1) Promote in DB (atomic)
            dkim.database.dkimStore.promotePendingToActive(domainId);

            // 2) Update the timestamp of the last rotation (for the scheduler)
            dkim.database.dkimStore.markDkimRotationActivated(domainId);

            // 3) Regenerate Rspamd config (it will now sign with the new selector). A reload that fails is said: until
            //    rspamd reloads it signs with the old key, which stays in DNS for the grace period anyway.
            boolean reloaded = dkim.updateRspamdConfig();

            dkim.logEventWithPrevious(d, "key_activated", newSelector, oldSelector, force ? "forced" : null, true,
                "Key promoted: " + oldSelector + " → " + newSelector + (reloaded ? ". Rspamd reloaded."
                    : ". Rspamd could not be reloaded: it signs with the new key once it reloads.") + " Old key kept for the grace period.");

            java.util.Map<String, String> names = java.util.Map.of("newer", String.valueOf(newSelector), "old", String.valueOf(oldSelector));
            return new DkimManager.RotationActionResult(true,
                I18n.tr(reloaded ? "server.dkimm.activated" : "server.dkimm.activatedNoReload", names));
        } catch (Exception e) {
            return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))));
        }
    }

    /**
     * Completes the rotation: deletes the "previous" key from the DB and resets the state.
     * After this call the user can remove the old _domainkey TXT record from DNS.
     * Also deletes the previous key's file from disk.
     */
    public DkimManager.RotationActionResult completeRotation(int domainId) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.domainNotFound"));
            if (d.dkimPreviousSelector == null) {
                return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.noPrevious"));
            }

            // GRACE PERIOD ENFORCEMENT (server-side, not bypassable from the UI).
            // The rotation can be completed ONLY if GRACE_PERIOD_DAYS have passed since activation.
            // This prevents premature removals that would cause DKIM-fail on mail already in transit.
            if (d.dkimRotationActivatedAt != null) {
                long activatedMs = d.dkimRotationActivatedAt.getTime();
                long elapsedMs = System.currentTimeMillis() - activatedMs;
                long graceMs = DkimRotationScheduler.GRACE_PERIOD_DAYS * 24L * 60L * 60L * 1000L;
                if (elapsedMs < graceMs) {
                    long remainingMs = graceMs - elapsedMs;
                    long remainingDays = (remainingMs + 24L * 60L * 60L * 1000L - 1) / (24L * 60L * 60L * 1000L);
                    long remainingHours = (remainingMs + 60L * 60L * 1000L - 1) / (60L * 60L * 1000L);
                    String remainingText = remainingDays >= 1
                        ? (remainingDays == 1 ? I18n.tr("server.dkimm.days.one") : I18n.tr("server.dkimm.days.other", java.util.Map.of("n", String.valueOf(remainingDays))))
                        : (remainingHours == 1 ? I18n.tr("server.dkimm.hours.one") : I18n.tr("server.dkimm.hours.other", java.util.Map.of("n", String.valueOf(remainingHours))));
                    return new DkimManager.RotationActionResult(false,
                        I18n.tr("server.dkimm.graceNotOver", java.util.Map.of("t", String.valueOf(remainingText))));
                }
            }

            String prevSelector = d.dkimPreviousSelector;
            java.util.function.Supplier<String> cfNote = () -> "";

            // Delete the previous key's file on disk
            try {
                Path prevKey = dkim.keyFile(d.domain, prevSelector);
                Files.deleteIfExists(prevKey);
            } catch (Exception ignore) {}

            // Try to delete the old key's DNS record via Cloudflare.
            // 3-fallback strategy, to be robust even if we have not stored the ID:
            //   1) If dkim_previous_dns_record_id is stored -> direct deletion
            //   2) Otherwise, if we have a CF account assigned -> find the record by name
            //   3) If the zone_id is unknown too -> look up the zone via API first
            String prevRecordName = prevSelector + "._domainkey." + d.domain;
            if (dkim.cloudflare != null) {
                MailDatabase.CloudflareAccount acct = dkim.cloudflare.getAccountForDomain(domainId);
                if (acct != null) {
                    // Find the zone_id (stored or via lookup)
                    String zoneId = d.dkimDnsZoneId;
                    if (zoneId == null) {
                        try {
                            CloudflareManager.ZoneLookup zl = dkim.cloudflare.findZone(acct.apiToken, d.domain);
                            if (zl.found) zoneId = zl.zoneId;
                        } catch (Exception ignore) {}
                    }
                    if (zoneId != null) {
                        // The record to delete: the one the panel made (its id), or the one on the name with this key
                        String recordId = d.dkimPreviousDnsRecordId;
                        if (recordId == null) {
                            try {
                                recordId = recordWithKey(dkim.cloudflare, acct.apiToken, zoneId, prevRecordName, d.dkimPreviousPublicKey);
                            } catch (Exception ignore) {}
                        }
                        if (recordId != null) {
                            CloudflareManager.RecordOp op = dkim.cloudflare.deleteRecord(acct.apiToken, zoneId, recordId);
                            cfNote = () -> op.success
                                ? " " + I18n.tr("server.dkimm.cfRemoved", java.util.Map.of("n", String.valueOf(prevRecordName), "a", String.valueOf(acct.label)))
                                : " " + I18n.tr("server.dkimm.cfRemoveFailed", java.util.Map.of("e", String.valueOf(op.error)));
                        } else {
                            cfNote = () -> " " + I18n.tr("server.dkimm.cfNotFound", java.util.Map.of("n", String.valueOf(prevRecordName)));
                        }
                    }
                }
            }

            // Clear the previous_* fields in the DB
            dkim.database.dkimStore.clearDkimPrevious(domainId);

            dkim.logEvent(d, "rotation_completed", d.dkimSelector, null, true,
                "Old key (" + prevSelector + ") removed from the panel." + I18n.inLanguage("en", cfNote));

            return new DkimManager.RotationActionResult(true,
                I18n.tr("server.dkimm.completed") + (cfNote.get().isEmpty()
                    ? " " + I18n.tr("server.dkimm.removeOld", java.util.Map.of("n", String.valueOf(prevRecordName)))
                    : cfNote.get()));
        } catch (Exception e) {
            return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))));
        }
    }

    /**
     * Cancels a rotation in progress (pre-activation PHASE).
     * Works ONLY if the state is pending_dns / propagated (i.e. not activated yet).
     * Deletes the pending key from the DB and from disk.
     */
    public DkimManager.RotationActionResult cancelRotation(int domainId) {
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.domainNotFound"));
            if (d.dkimPendingSelector == null) {
                return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.nothingToCancel"));
            }
            if ("active_grace".equals(d.dkimRotationState)) {
                return new DkimManager.RotationActionResult(false,
                    I18n.tr("server.dkimm.alreadyActivated"));
            }

            String pendingSelector = d.dkimPendingSelector;
            java.util.function.Supplier<String> cfNote = () -> "";

            // Delete the pending key's file
            try {
                Path pendingKey = dkim.keyFile(d.domain, pendingSelector);
                Files.deleteIfExists(pendingKey);
            } catch (Exception ignore) {}

            // Try to delete the pending key's DNS record via Cloudflare.
            // Same 3-fallback pattern as completeRotation: stored ID, lookup by name, zone lookup.
            String pendingRecordName = pendingSelector + "._domainkey." + d.domain;
            if (dkim.cloudflare != null) {
                MailDatabase.CloudflareAccount acct = dkim.cloudflare.getAccountForDomain(domainId);
                if (acct != null) {
                    String zoneId = d.dkimDnsZoneId;
                    if (zoneId == null) {
                        try {
                            CloudflareManager.ZoneLookup zl = dkim.cloudflare.findZone(acct.apiToken, d.domain);
                            if (zl.found) zoneId = zl.zoneId;
                        } catch (Exception ignore) {}
                    }
                    if (zoneId != null) {
                        // The record the panel made (its id), or the one on the name with the pending key
                        String recordId = d.dkimPendingDnsRecordId;
                        if (recordId == null) {
                            try {
                                recordId = recordWithKey(dkim.cloudflare, acct.apiToken, zoneId, pendingRecordName, d.dkimPendingPublicKey);
                            } catch (Exception ignore) {}
                        }
                        if (recordId != null) {
                            CloudflareManager.RecordOp op = dkim.cloudflare.deleteRecord(acct.apiToken, zoneId, recordId);
                            cfNote = () -> op.success
                                ? " " + I18n.tr("server.dkimm.cfRemoved", java.util.Map.of("n", String.valueOf(pendingRecordName), "a", String.valueOf(acct.label)))
                                : " " + I18n.tr("server.dkimm.cfRemoveFailed", java.util.Map.of("e", String.valueOf(op.error)));
                        }
                    }
                }
            }

            dkim.database.dkimStore.clearDkimPending(domainId);

            dkim.logEvent(d, "rotation_cancelled", pendingSelector, null, true,
                "Pending key deleted before activation." + I18n.inLanguage("en", cfNote));

            return new DkimManager.RotationActionResult(true,
                I18n.tr("server.dkimm.cancelled") + (cfNote.get().isEmpty()
                    ? " " + I18n.tr("server.dkimm.removePending", java.util.Map.of("n", String.valueOf(pendingRecordName)))
                    : cfNote.get()));
        } catch (Exception e) {
            return new DkimManager.RotationActionResult(false, I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimRotation", e))));
        }
    }

    /**
     * Returns detailed info about the rotation (for the UI).
     */
    public DkimManager.RotationInfo getRotationInfo(int domainId) throws Exception {
        MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
        if (d == null) return null;

        DkimManager.RotationInfo info = new DkimManager.RotationInfo();
        info.domain = d.domain;
        info.currentSelector = d.dkimSelector;
        info.hasDkim = d.hasDkim;

        info.rotationState = d.dkimRotationState;
        info.startedAt = d.dkimRotationStartedAt;
        info.activatedAt = d.dkimRotationActivatedAt;

        if (d.dkimPendingSelector != null) {
            info.pendingSelector = d.dkimPendingSelector;
            info.pendingDnsName = d.dkimPendingSelector + "._domainkey." + d.domain;
            info.pendingDnsValue = dkim.buildDkimDnsRecord(d.dkimPendingPublicKey);
            info.pendingPublished = d.dkimPendingDnsRecordId != null && !d.dkimPendingDnsRecordId.isBlank();
        }
        if (d.dkimPreviousSelector != null) {
            info.previousSelector = d.dkimPreviousSelector;
            info.previousDnsName = d.dkimPreviousSelector + "._domainkey." + d.domain;
            info.previousPublicKey = d.dkimPreviousPublicKey;
        }
        return info;
    }
}
