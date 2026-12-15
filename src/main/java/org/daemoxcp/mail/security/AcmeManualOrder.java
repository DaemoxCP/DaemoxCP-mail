package org.daemoxcp.mail.security;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The order whose TXT records the administrator writes by hand: the records asked for and kept, then, when the
 * administrator says they are there, every name server asked before Let's Encrypt is, and the certificate.
 *
 * <p>Split out of {@link AcmeManager} (CLASS-SPLIT.md, stage 4k). Made with it, which it holds in acme; it holds this
 * in manual.
 */
public final class AcmeManualOrder {

    private final AcmeManager acme;

    AcmeManualOrder(AcmeManager acme) {
        this.acme = acme;
    }

    // ===================== manual DNS =====================

    /** Step 1 of an order with records written by hand. */
    public AcmeManager.DnsChallengeResult generateDnsChallenge(String hostname) {
        return generateDnsChallenge(hostname, false);
    }

    /**
     * Step 1 of an order with records written by hand: the records the administrator must write. "CERT_EXISTS" when a
     * certificate is already waiting to be installed for the host (its install was refused): the page offers to
     * install it, or {@code forceRegenerate} starts a new order.
     */
    public AcmeManager.DnsChallengeResult generateDnsChallenge(String hostname, boolean forceRegenerate) {
        if (!AcmeSh.name(hostname)) return new AcmeManager.DnsChallengeResult(false, I18n.tr("server.acme.badHostname"), List.of());
        if (!forceRegenerate && acme.pending(hostname)) return new AcmeManager.DnsChallengeResult(false, "CERT_EXISTS", List.of());
        AcmeManager.CertificateResult r = acme.order(acme.namesFor(hostname), AcmeManager.Method.MANUAL, "issue-dns-manual");
        // With no records, every name was still validated: the certificate was issued and installed at once.
        return new AcmeManager.DnsChallengeResult(r.success, r.message, r.records);
    }

    /**
     * Step 2: every name server of each record's zone (found through the system's resolver) answers with its value,
     * then the order is finished and the certificate installed.
     */
    public AcmeManager.CertificateResult verifyDnsAndIssue(String hostname) {
        if (!AcmeSh.name(hostname)) return new AcmeManager.CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        if (!AcmeManager.ORDERS.tryLock()) return new AcmeManager.CertificateResult(false, I18n.tr("server.acme.busy"), null);
        StringBuilder out = new StringBuilder(), raw = new StringBuilder();
        try {
            String not = acme.notReady();
            if (not != null) return new AcmeManager.CertificateResult(false, not, null);
            String host = hostname.toLowerCase(Locale.ROOT);
            List<AcmeOrder.Txt> records = manualPending(host);
            if (records.isEmpty() || AcmeKeys.readKey(host) == null) return new AcmeManager.CertificateResult(false, I18n.tr("server.acme.noChallenge"), null);
            List<AcmeDns.Placed> looked = new ArrayList<>();
            for (AcmeOrder.Txt t : records) {
                String name = t.name().substring(AcmeOrder.PREFIX.length());
                looked.add(new AcmeDns.Placed(0, name, name, t.name(), t.value(), ""));
            }
            AcmeDns.Step<Map<String, List<String>>> servers = AcmeDns.resolvedServers(looked);
            if (!servers.ok()) return new AcmeManager.CertificateResult(false, servers.problem(), null);
            Duration keep = AcmeDns.waitFor;
            String unseen;
            try {
                AcmeDns.waitFor = AcmeManager.manualWait;
                unseen = AcmeDns.visible(looked, servers.value());
            } finally {
                AcmeDns.waitFor = keep;
            }
            if (unseen != null) return new AcmeManager.CertificateResult(false, I18n.tr("server.acme.txtWrongNs", Map.of("why", unseen)), null);
            out.append("every name server shows the records\n");
            AcmeSh.Run fin = AcmeSh.finish(host);
            raw.append(fin.output());
            if (!fin.ok()) {
                out.append("acme.sh did not finish the order: ").append(fin.why()).append('\n');
                return new AcmeManager.CertificateResult(false, I18n.tr("server.acme.issueFailedWhy", Map.of("why", AcmeManager.acmeError(fin.output()))), out.toString());
            }
            clearManual();
            List<String> names = new ArrayList<>();
            for (AcmeOrder.Txt t : records) names.add(t.name().substring(AcmeOrder.PREFIX.length()));
            if (!names.contains(host)) names.add(0, host);
            return acme.installIssued(host, names, AcmeManager.Method.MANUAL, out);
        } finally {
            AcmeManager.log("verify-dns-manual", raw.toString());
            AcmeManager.ORDERS.unlock();
        }
    }

    /**
     * The manual order's records, each checked: the host must be the one asked, each name {@code _acme-challenge.} and
     * a name, each value a challenge's (the settings are written by the web part too). Anything else: none.
     */
    List<AcmeOrder.Txt> manualPending(String host) {
        List<AcmeOrder.Txt> out = new ArrayList<>();
        if (!host.equals(acme.settingOrEmpty(AcmeManager.SETTING_MANUAL_HOST, false))) return out;
        try {
            JSONArray a = new JSONArray(acme.settingOrEmpty(AcmeManager.SETTING_MANUAL_RECORDS, false));
            if (a.length() > 50) return List.of();
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.optJSONObject(i);
                if (o == null) return List.of();
                String name = o.optString("name").toLowerCase(Locale.ROOT), value = o.optString("value");
                if (!name.startsWith(AcmeOrder.PREFIX) || !AcmeSh.name(name.substring(AcmeOrder.PREFIX.length()))
                        || !AcmeOrder.challengeValue(value)) return List.of();
                out.add(new AcmeOrder.Txt(name, value));
            }
        } catch (RuntimeException e) {
            return List.of();
        }
        return out;
    }

    private void clearManual() {
        for (String k : List.of(AcmeManager.SETTING_MANUAL_HOST, AcmeManager.SETTING_MANUAL_RECORDS, AcmeManager.SETTING_MANUAL_TIME)) acme.settings.set(k, "");
    }
}
