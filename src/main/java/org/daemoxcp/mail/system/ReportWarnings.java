package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the report warns about: the watched services, OpenSSL, the certificates, a new release, Cloudflare's list,
 * in the order of their urgency.
 *
 * <p>Split out of {@link PeriodicReport} (CLASS-SPLIT.md, stage 4c).
 */
final class ReportWarnings {

    private ReportWarnings() {}

    /** The things to do, most urgent first. When they are equal, the order in which they arrived stays. */
    static JSONArray sortedByUrgency(JSONArray a) {
        java.util.List<JSONObject> l = new java.util.ArrayList<>();
        for (int i = 0; i < a.length(); i++) l.add(a.getJSONObject(i));
        l.sort(java.util.Comparator.comparingInt(x -> x.optInt("urgency", 9)));
        JSONArray sorted = new JSONArray();
        for (JSONObject x : l) sorted.put(x);
        return sorted;
    }

    // ===================== the items the report adds =====================

    /**
     * The items that come from the monitoring: specifications replaced or updated, and versions
     * of OpenSSL going out of support.
     *
     * If the check fails (no network, source unreachable) it does NOT stay silent: an item is added
     * that says the check could not be done. A report that is silent because the check failed
     * is indistinguishable from a report that is silent because everything is fine, and they
     * are two opposite things.
     */
    static java.util.List<JSONObject> watchWarnings() {
        java.util.List<JSONObject> outside = new java.util.ArrayList<>();
        try {
            JSONObject c = StandardsWatch.check();
            JSONArray st = c.optJSONArray("standard");
            if (st != null) for (int i = 0; i < st.length(); i++) {
                JSONObject o = st.getJSONObject(i);
                int g = o.optInt("severity", 0);
                if (g == 2)
                    outside.add(new JSONObject().put("urgency", 1)
                            .put("title", I18n.tr("mail.report.title.standardChanged"))
                            .put("what", o.optString("comment"))
                            .put("where", I18n.tr("server.rp.whereSurveillance")));
                else if (g == 1)
                    outside.add(new JSONObject().put("urgency", 3)
                            .put("title", I18n.tr("mail.report.title.standardChanged"))
                            .put("what", o.optString("comment"))
                            .put("where", I18n.tr("server.rp.whereSurveillance")));
            }
            if (c.optInt("unread", 0) > 0)
                outside.add(new JSONObject().put("urgency", 3)
                        .put("title", I18n.tr("mail.report.title.watchIncomplete"))
                        .put("what", I18n.trn("server.rp.rfcUnread", c.optInt("unread"), java.util.Map.of()))
                        .put("where", I18n.tr("server.rp.whereSurveillance")));
        } catch (Exception e) {
            outside.add(new JSONObject().put("urgency", 3)
                    .put("title", I18n.tr("mail.report.title.watchIncomplete"))
                    .put("what", I18n.tr("server.rp.survFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("ReportWarnings", e))))
                    .put("where", I18n.tr("server.rp.whereSurveillance")));
        }
        outside.addAll(opensslWarnings());
        return outside;
    }

    /** The OpenSSL versions going out of support: local, so the preview has them too. */
    static java.util.List<JSONObject> opensslWarnings() {
        java.util.List<JSONObject> outside = new java.util.ArrayList<>();
        try {
            JSONObject o = OpensslExpiry.state();
            JSONArray inst = o.optJSONArray("installs");
            if (inst != null) for (int i = 0; i < inst.length(); i++) {
                JSONObject x = inst.getJSONObject(i);
                if (!x.optBoolean("present", false)) continue;
                int u = x.optInt("urgency", 0);
                if (u == 1 || u == 2)
                    outside.add(new JSONObject().put("urgency", u == 2 ? 1 : 2)
                            .put("title", I18n.tr("mail.report.title.openssl", java.util.Map.of("version", x.optString("version"))))
                            .put("what", "OpenSSL " + x.optString("version") + " ("
                                    + x.optString("type") + "): " + x.optString("comment"))
                            .put("where", I18n.tr("server.rp.whereSurveillance")));
            }
        } catch (Exception ignore) {}

        return outside;
    }

    /**
     * The state of the certificate for the report's section: name, issuer, expiry; or,
     * in "problem", the sentence that says why it is not known.
     */
    static JSONObject certificateState() {
        JSONObject r = new JSONObject();
        if (PeriodicReport.acme == null) return r.put("problem", I18n.tr("server.rp.c.acmeMissing"));
        try {
            org.daemoxcp.mail.security.AcmeManager.CertificateInfo i = PeriodicReport.acme.inPlace.getCertificateInfo();
            if (i == null || !i.installed) return r.put("problem", I18n.tr("server.rp.c.noCert"));
            String lang = I18n.current();
            return r.put("name", i.commonName == null ? "-" : i.commonName)
                    .put("issuer", (i.issuer == null ? "-" : i.issuer) + (i.letsEncrypt ? " (Let's Encrypt)" : ""))
                    .put("expired", i.expired)
                    .put("days", i.daysUntilExpiry)
                    .put("expiresOn", i.expiresAt == null ? "?"
                            : PanelMail.longDate(lang, i.expiresAt.atZone(java.time.ZoneId.systemDefault())));
        } catch (Exception e) {
            return r.put("problem", I18n.tr("server.rp.c.certReadFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("ReportWarnings", e))));
        }
    }

    /**
     * A new version of the panel among the GitHub releases (ReleaseCheck), from the last saved outcome:
     * whoever never opens the panel reads it here. Low urgency: there is nothing wrong with the running panel.
     */
    static JSONObject releaseWarning() {
        try {
            JSONObject n = ReleaseCheck.available();
            if (n == null) return null;
            return new JSONObject().put("urgency", 3)
                    .put("title", I18n.tr("mail.report.title.newRelease", java.util.Map.of("version", n.optString("version"))))
                    .put("what", I18n.tr("server.rp.c.newRelease", java.util.Map.of("version", n.optString("version"),
                            "current", n.optString("current"), "url", n.optString("url"))))
                    .put("where", I18n.tr("mail.report.where.updates"));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Cloudflare's address lists not taken on the last check, or not read for three days (CloudflareRanges.problem):
     * the panel keeps the list it had, and a person looks. From the saved state, without the network.
     */
    static JSONObject cloudflareWarning() {
        try {
            JSONObject cf = org.daemoxcp.mail.security.CloudflareRanges.problem();
            if (cf == null) return null;
            if (cf.has("refused"))
                return new JSONObject().put("urgency", 2)
                        .put("title", I18n.tr("mail.report.title.cloudflareRefused"))
                        .put("what", I18n.tr("server.rp.c.cloudflareRefused", java.util.Map.of("reason", cloudflareReason(cf.optString("refused")))))
                        .put("where", I18n.tr("mail.report.where.cloudflare"));
            return new JSONObject().put("urgency", 2)
                    .put("title", I18n.tr("mail.report.title.cloudflareUnread"))
                    .put("what", I18n.tr("server.rp.c.cloudflareUnread", java.util.Map.of("error", cloudflareError(cf),
                            "since", PanelMail.longDate(I18n.current(), java.time.Instant.parse(cf.optString("failingSince"))
                                    .atZone(java.time.ZoneId.systemDefault())))))
                    .put("where", I18n.tr("mail.report.where.cloudflare"));
        } catch (Exception e) {
            return null;
        }
    }

    /** Why the lists could not be read, in words: the same texts as the Diagnostics page. */
    static String cloudflareError(JSONObject last) {
        java.util.Map<String, String> v = java.util.Map.of("url", last.optString("url"), "status", String.valueOf(last.optInt("status")),
                "valid", String.valueOf(last.optInt("valid")), "detail", last.optString("detail"));
        return switch (last.optString("error")) {
            case "status" -> I18n.tr("cfi.error.status", v);
            case "few" -> I18n.tr("cfi.error.few", v);
            case "network" -> I18n.tr("cfi.error.network", v);
            default -> last.optString("error");
        };
    }

    /** Why a list was not taken, in words: the same texts as the Diagnostics page. Every key written in full (I18nTest). */
    static String cloudflareReason(String code) {
        String family = code != null && code.endsWith("v6") ? "IPv6" : "IPv4";
        String base = code == null ? "" : code.replaceAll("_v[46]$", "");
        java.util.Map<String, String> v = java.util.Map.of("family", family);
        return switch (base) {
            case "too_few" -> I18n.tr("cfi.refused.tooFew", v);
            case "invalid" -> I18n.tr("cfi.refused.invalid", v);
            case "too_wide" -> I18n.tr("cfi.refused.tooWide", v);
            case "half_gone" -> I18n.tr("cfi.refused.halfGone", v);
            default -> String.valueOf(code);
        };
    }

    /**
     * The certificate also goes among the things to do, if it is missing, about to expire (15 days or less) or
     * expired, or could not be read.
     */
    static JSONObject certificateWarning() {
        if (PeriodicReport.acme == null) return null;
        try {
            org.daemoxcp.mail.security.AcmeManager.CertificateInfo i = PeriodicReport.acme.inPlace.getCertificateInfo();
            if (i == null || !i.installed)
                return new JSONObject().put("urgency", 2)
                        .put("title", I18n.tr("mail.report.title.certMissing"))
                        .put("what", I18n.tr("server.rp.c.noTlsCert"))
                        .put("where", I18n.tr("mail.report.where.ssl"));
            if (i.expired)
                return new JSONObject().put("urgency", 0)
                        .put("title", I18n.tr("mail.report.title.certExpired"))
                        .put("what", I18n.tr("server.rp.c.tlsExpired"))
                        .put("where", I18n.tr("mail.report.where.ssl"));
            if (i.daysUntilExpiry <= 0)
                return new JSONObject().put("urgency", 0)
                        .put("title", I18n.tr("mail.report.title.certExpiringToday"))
                        .put("what", I18n.tr("server.rp.c.tlsExpiresToday"))
                        .put("where", I18n.tr("mail.report.where.ssl"));
            if (i.daysUntilExpiry <= 15)
                return new JSONObject().put("urgency", i.daysUntilExpiry <= 5 ? 0 : 1)
                        .put("title", I18n.trn("mail.report.title.certExpiring", i.daysUntilExpiry, java.util.Map.of()))
                        .put("what", I18n.trn("server.rp.c.tlsExpiresIn", i.daysUntilExpiry, java.util.Map.of()))
                        .put("where", I18n.tr("mail.report.where.ssl"));
        } catch (Exception e) {
            // A check that failed is said, not silent: a silent report reads as "all is well".
            return new JSONObject().put("urgency", 3)
                    .put("title", I18n.tr("mail.report.title.certUnchecked"))
                    .put("what", I18n.tr("server.rp.c.certReadFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("ReportWarnings", e))))
                    .put("where", I18n.tr("mail.report.where.ssl"));
        }
        return null;
    }
}
