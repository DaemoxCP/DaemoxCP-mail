package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

/**
 * Whether the public DNS has each domain's active key, and the summary of every domain's keys.
 *
 * <p>Split out of {@link DkimManager} (CLASS-SPLIT.md, stage 4e). Made with it, which it holds in dkim; it holds this
 * in dnsCheck.
 */
public final class DkimDnsCheck {

    private final DkimManager dkim;

    DkimDnsCheck(DkimManager dkim) {
        this.dkim = dkim;
    }

    /**
     * STRICT check that the currently active DKIM key is actually
     * published in DNS. Compares the public key saved in the DB with the one
     * in the TXT record <selector>._domainkey.<domain>.
     *
     * Queries 1.1.1.1 and 8.8.8.8 (external public resolvers) to avoid local caches.
     *
     * Logs a "key_verified" event in the history.
     */
    public DkimManager.ActiveKeyVerifyResult verifyActiveKeyInDns(int domainId) {
        DkimManager.ActiveKeyVerifyResult r = new DkimManager.ActiveKeyVerifyResult();
        try {
            MailDatabase.Domain d = dkim.database.domainStore.getDomain(domainId);
            if (d == null) {
                r.success = false; r.message = I18n.tr("server.dkimm.domainNotFound"); return r;
            }
            r.domain = d.domain;
            r.selector = d.dkimSelector;
            r.dnsRecordName = (d.dkimSelector == null ? "mail" : d.dkimSelector) + "._domainkey." + d.domain;

            if (!d.hasDkim || d.dkimPublicKey == null) {
                r.success = false; r.message = I18n.tr("server.dkimm.noKey");
                dkim.logEvent(d, "key_verified", d.dkimSelector, null, false, "No active key in the panel");
                return r;
            }
            r.expectedPublicKey = d.dkimPublicKey;

            // The public resolvers, one after the other: the key is published if one of them answers it (the other
            // may still hold an old answer in its cache). Until 15/12/2026 the first p= in the first answer decided,
            // also when the name held two records (the old key first: "does not match"), and a resolver that could
            // not be asked read as "no record".
            String expected = d.dkimPublicKey.replaceAll("\\s", "");
            boolean asked = false;
            String other = null, resolverUsed = null, lastRaw = "";
            for (String resolver : DkimManager.PUBLIC_RESOLVERS) {
                java.util.List<String> values = dkim.publicTxt(resolver, r.dnsRecordName);
                if (values == null) continue;
                asked = true;
                if (!values.isEmpty()) lastRaw = String.join("\n", values);
                for (String v : values) {
                    String k = DkimManager.dkimKey(v);
                    if (k == null) continue;
                    if (k.equals(expected)) resolverUsed = resolver;
                    else if (other == null) other = k;
                }
                if (resolverUsed != null) break;
            }
            r.rawDigOutput = lastRaw;

            if (!asked) {
                // Not knowing is not "missing": nothing goes in the history, the summary counts it as uncertain
                r.success = false;
                r.message = I18n.tr("server.dkimm.dnsUnreachable");
                return r;
            }
            r.success = true;
            r.match = resolverUsed != null;
            if (r.match) {
                r.actualPublicKey = expected;
                r.message = I18n.tr("server.dkimm.keyMatches", java.util.Map.of("r", resolverUsed));
            } else if (other == null) {
                r.message = I18n.tr("server.dkimm.txtNotFound", java.util.Map.of("n", String.valueOf(r.dnsRecordName)));
            } else {
                r.actualPublicKey = other;
                r.message = I18n.tr("server.dkimm.keyMismatch");
            }
            // The history's texts are English, as every other event's: until 15/12/2026 this one kept the page's text,
            // in the language of whoever clicked
            dkim.logEvent(d, "key_verified", d.dkimSelector, null, r.match, r.match ? "Active key found in public DNS (" + resolverUsed + ")"
                    : other == null ? "No DKIM record at " + r.dnsRecordName : "The record at " + r.dnsRecordName + " holds another key");
            return r;

        } catch (Exception e) {
            r.success = false;
            r.message = I18n.tr("server.dkimm.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimDnsCheck", e)));
            return r;
        }
    }

    /**
     * How ALL the domains stand, in one go.
     *
     * Why it exists: the panel could answer "how does THIS domain stand", and to
     * know how they all stood you had to select them one by one and remember the numbers.
     * That way the thing that matters cannot be seen -- that one of the domains has had its key
     * expired for months, or has none at all -- because that is only seen by comparing.
     *
     * There is no new logic in here: it calls the same functions that feed
     * the card of a single domain. A second implementation of the same check
     * would diverge, and the two answers would end up contradicting each other.
     */
    public org.json.JSONObject allDomainsSummary() {
        org.json.JSONObject r = new org.json.JSONObject().put("success", true);
        org.json.JSONArray lines = new org.json.JSONArray();
        int withoutKey = 0, unverifiable = 0, withoutRotation = 0;
        try {
            for (MailDatabase.Domain d : dkim.database.domainStore.getDomains()) {
                org.json.JSONObject j = new org.json.JSONObject().put("domain", d.domain);
                try {
                    DkimManager.DkimInfo info = dkim.getDkimInfo(d.id);
                    boolean hasKey = info != null && info.configured;
                    j.put("hasKey", hasKey);
                    j.put("selector", info == null || info.selector == null ? "" : info.selector);
                    if (!hasKey) {
                        withoutKey++;
                        // No key means no signature: it is the most serious case and must not
                        // hide among lines that talk about rotations.
                        j.put("state", "absent");
                        j.put("note", I18n.tr("server.dkimm.noPanelKey"));
                        lines.put(j);
                        continue;
                    }

                    // The real check: does the published key match the panel's key?
                    DkimManager.ActiveKeyVerifyResult v = verifyActiveKeyInDns(d.id);
                    j.put("checkSucceeded", v != null && v.success);
                    j.put("matches", v != null && v.match);
                    j.put("messageText", v == null ? "" : (v.message == null ? "" : v.message));
                    if (v == null || !v.success) {
                        unverifiable++;
                        j.put("state", "uncertain");
                    } else if (!v.match) {
                        j.put("state", "not_matching");
                    } else {
                        j.put("state", "ok");
                    }

                    // Age of the key and scheduled rotation.
                    DkimManager.ScheduleResult sc = dkim.rotation.getRotationSchedule(d.id);
                    if (sc != null) {
                        j.put("intervalDays", sc.intervalDays);
                        if (sc.lastRotationAt != null) {
                            j.put("lastRotation", sc.lastRotationAt.toString());
                            long days = (System.currentTimeMillis() - sc.lastRotationAt.getTime())
                                        / 86400000L;
                            j.put("daysSinceLast", days);
                        }
                        if (sc.nextRotationAt != null)
                            j.put("nextRotation", sc.nextRotationAt.toString());
                        if (sc.intervalDays <= 0) withoutRotation++;
                    }

                    DkimManager.RotationInfo ri = dkim.rotation.getRotationInfo(d.id);
                    if (ri != null && ri.rotationState != null && !ri.rotationState.isBlank()) {
                        j.put("rotationInProgress", ri.rotationState);
                        j.put("previousSelector",
                                ri.previousSelector == null ? "" : ri.previousSelector);
                    }
                } catch (Exception e) {
                    unverifiable++;
                    j.put("state", "uncertain").put("messageText", I18n.tr("server.dkimm.errorLower", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimDnsCheck", e))));
                }
                lines.put(j);
            }
        } catch (Exception e) {
            return new org.json.JSONObject().put("success", false)
                    .put("error", I18n.tr("server.dkimm.domainsUnreadable", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("DkimDnsCheck", e))));
        }
        r.put("domains", lines);
        r.put("withoutKey", withoutKey).put("unverifiable", unverifiable)
         .put("withoutRotation", withoutRotation);
        return r;
    }
}
