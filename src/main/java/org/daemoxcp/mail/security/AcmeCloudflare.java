package org.daemoxcp.mail.security;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.daemoxcp.mail.database.MailDatabase;

/**
 * The Cloudflare accounts an order by DNS uses: the one of a domain, the one chosen for the mail server's name, all
 * of them in order, and the records an order stopped half-way left in their zones.
 *
 * <p>Split out of {@link AcmeManager} (CLASS-SPLIT.md, stage 4k). Made with it, which it holds in acme; it holds this
 * in cloudflare.
 */
public final class AcmeCloudflare {

    private final AcmeManager acme;

    AcmeCloudflare(AcmeManager acme) {
        this.acme = acme;
    }

    // Cloudflare account chosen for the certificate of the MAIL SERVER (Mail Hostname),
    // whose base domain may not be among the managed mail domains.
    public static final String SETTING_CF_ACCOUNT_ID            = "acme_cf_account_id";

    /** The Cloudflare account linked to a domain, to know whether it shares the one of the certificate. */
    public MailDatabase.CloudflareAccount accountOf(int domainId) {
        try {
            return acme.database.cloudflareStore.getCloudflareAccountForDomain(domainId);
        } catch (Exception e) {
            return null;
        }
    }

    /** The account used for the hostname's certificate. */
    public MailDatabase.CloudflareAccount certificateAccount(String mailHostname) {
        return cloudflareAccountForHostname(mailHostname);
    }

    /**
     * Works out the Cloudflare account preferred for the mail server's certificate: the one chosen on the Cloudflare
     * page ({@link #SETTING_CF_ACCOUNT_ID}), or the one of the mail domain the hostname is under.
     */
    private MailDatabase.CloudflareAccount cloudflareAccountForHostname(String hostname) {
        if (acme.database == null || hostname == null) return null;
        try {
            String idStr = acme.database.getSetting(SETTING_CF_ACCOUNT_ID, "");
            if (idStr != null && !idStr.isBlank()) {
                int id = Integer.parseInt(idStr.trim());
                if (id > 0) {
                    MailDatabase.CloudflareAccount a = acme.database.cloudflareStore.getCloudflareAccount(id);
                    if (a != null) return a;
                }
            }
            String domain = hostname.replaceFirst("^[^.]+\\.", "");
            MailDatabase.Domain d = acme.database.domainStore.getDomainByName(domain);
            if (d == null) d = acme.database.domainStore.getDomainByName(hostname);
            if (d == null) return null;
            return acme.database.cloudflareStore.getCloudflareAccountForDomain(d.id);
        } catch (Exception e) {
            AcmeManager.LOGGER.warning("[ACME] Cloudflare account lookup failed: " + e.getMessage());
            return null;
        }
    }

    /** Every account with a token, the one preferred for the certificate first. */
    List<MailDatabase.CloudflareAccount> accountsInOrder() {
        List<MailDatabase.CloudflareAccount> out = new ArrayList<>();
        if (acme.database == null) return out;
        try {
            String host = acme.database.getSetting("ssl_hostname", "");
            MailDatabase.CloudflareAccount preferred = cloudflareAccountForHostname(AcmeSh.name(host) ? host : "");
            if (preferred != null && preferred.apiToken != null && !preferred.apiToken.isBlank()) out.add(preferred);
            for (MailDatabase.CloudflareAccount a : acme.database.cloudflareStore.listCloudflareAccounts())
                if (a.apiToken != null && !a.apiToken.isBlank() && (preferred == null || a.id != preferred.id)) out.add(a);
        } catch (Exception e) {
            AcmeManager.LOGGER.warning("[ACME] the Cloudflare accounts not read: " + e.getMessage());
        }
        return out;
    }

    static Map<Integer, String> tokens(List<MailDatabase.CloudflareAccount> all) {
        Map<Integer, String> m = new LinkedHashMap<>();
        for (MailDatabase.CloudflareAccount a : all) if (a.apiToken != null && !a.apiToken.isBlank()) m.put(a.id, a.apiToken);
        return m;
    }

    /** What an order stopped half-way left at Cloudflare: removed. At every start. */
    void removeLeftovers() {
        if (acme.settings == null) return;
        try {
            AcmeDns.removeLeftovers(acme.cf, acme.settings, tokens(acme.accounts.get()));
        } catch (RuntimeException e) {
            AcmeManager.LOGGER.warning("[ACME] the records left by an earlier order not removed: " + e.getMessage());
        }
    }

    /** Id of the Cloudflare account chosen for the mail server's certificate (0 = none). */
    public int getMailCertCloudflareAccountId() {
        try {
            String v = acme.database.getSetting(SETTING_CF_ACCOUNT_ID, "");
            return (v == null || v.isBlank()) ? 0 : Integer.parseInt(v.trim());
        } catch (Exception e) { return 0; }
    }

    /** Sets (or clears with 0) the Cloudflare account used for the mail server's certificate. */
    public void setMailCertCloudflareAccountId(int accountId) {
        acme.database.setSetting(SETTING_CF_ACCOUNT_ID, accountId > 0 ? String.valueOf(accountId) : "");
    }
}
