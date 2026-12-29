package org.daemoxcp.mail.security;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * The automatic renewal: its settings and its last check, the check at start and every day (due within the
 * threshold, not while a restart is scheduled, not again too soon after a failure) and what it says.
 *
 * <p>Split out of {@link AcmeManager} (CLASS-SPLIT.md, stage 4k). Made with it, which it holds in acme; it holds this
 * in renewal.
 */
public final class AcmeRenewal {

    private final AcmeManager acme;

    AcmeRenewal(AcmeManager acme) {
        this.acme = acme;
    }

    public static final String SETTING_AUTO_RENEW_THRESHOLD = "acme_renewal_threshold_days";
    public static final String SETTING_AUTO_RENEW_LAST_CHECK    = "acme_auto_renewal_last_check";
    public static final String SETTING_AUTO_RENEW_LAST_RESULT   = "acme_auto_renewal_last_result";
    public static final String SETTING_AUTO_RENEW_LAST_RENEWAL  = "acme_auto_renewal_last_renewal";
    /**
     * After an automatic renewal that failed, the next automatic one waits this long: a panel restarted many times
     * would otherwise ask Let's Encrypt again at every start, and its limits (failed validations per hour) would refuse
     * the next real order too. A check from the page tries at once.
     */
    static final Duration AFTER_FAILURE = Duration.ofHours(20);

    public boolean isAutoRenewalEnabled() {
        String v = setting(AcmeManager.SETTING_AUTO_RENEW_ENABLED, "1");
        return "1".equals(v) || "true".equalsIgnoreCase(v);
    }

    public int getRenewalThresholdDays() {
        try { return Integer.parseInt(setting(SETTING_AUTO_RENEW_THRESHOLD, String.valueOf(AcmeManager.RENEWAL_THRESHOLD_DAYS_DEFAULT))); }
        catch (Exception e) { return AcmeManager.RENEWAL_THRESHOLD_DAYS_DEFAULT; }
    }

    /** The days before its expiry at which this certificate is renewed: {@link #thresholdFor(int, LocalDateTime, LocalDateTime)}. */
    int thresholdFor(AcmeManager.CertificateInfo info) {
        return thresholdFor(getRenewalThresholdDays(), info.issuedAt, info.expiresAt);
    }

    /**
     * The days an administrator chose, never more than two thirds of the certificate's own life. The choice goes up to
     * 89 days and is from when every certificate of Let's Encrypt lasted 90: from February 2027 they last 64 days, and
     * 45 a year later, so a choice of 60 would find the new certificate about to expire too, renew it at every check and
     * meet Let's Encrypt's limit of five a week for the same names. Pure.
     */
    static int thresholdFor(int chosen, LocalDateTime from, LocalDateTime to) {
        if (from == null || to == null || !to.isAfter(from)) return chosen;
        long life = Math.round(Duration.between(from, to).toSeconds() / 86400.0);
        return (int) Math.min(chosen, Math.max(1, life * 2 / 3));
    }

    public void setAutoRenewalEnabled(boolean enabled) {
        acme.settings.set(AcmeManager.SETTING_AUTO_RENEW_ENABLED, enabled ? "1" : "0");
    }

    public void setRenewalThresholdDays(int days) {
        acme.settings.set(SETTING_AUTO_RENEW_THRESHOLD, String.valueOf(Math.max(1, Math.min(89, days))));
    }

    public String getLastCheckTime()    { return setting(SETTING_AUTO_RENEW_LAST_CHECK, ""); }

    public String getLastCheckResult()  { return read(setting(SETTING_AUTO_RENEW_LAST_RESULT, "")); }

    public String getLastRenewalTime()  { return setting(SETTING_AUTO_RENEW_LAST_RENEWAL, ""); }

    /** A setting (the database on the server, a map in the tests), {@code def} when it is missing or empty. */
    private String setting(String key, String def) {
        String v = acme.settings == null ? null : acme.settings.get(key);
        return v == null || v.isEmpty() ? def : v;
    }

    /**
     * The daily round: acme.sh's log rotation as acme.sh is now (removed or put back by hand), not while a restart is
     * scheduled or whether one is cannot be read; then the renewal check, which waits for the restart by itself.
     */
    AcmeManager.CertificateResult daily() {
        org.daemoxcp.mail.system.RestartLock.State r = acme.restart.get();
        if (r.known() && !r.scheduled()) BanPlaces.tendAcmeLog();
        return checkAndRenewCertificates(false);
    }

    /**
     * Check and renew certificates that are about to expire.
     * Always saves last_check, last_result and (if renewed) last_renewal.
     * If forceRun = false, it is skipped when auto-renewal is disabled.
     */
    public AcmeManager.CertificateResult checkAndRenewCertificates(boolean forceRun) {
        String now = LocalDateTime.now().toString();
        try {
            if (!forceRun && !isAutoRenewalEnabled()) {
                Supplier<String> msg = () -> I18n.tr("server.acme.autoOff");
                AcmeManager.LOGGER.info("[ACME] Auto-renewal disabled: check skipped");
                return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(true, msg.get(), null));
            }
            // A restart scheduled, or whether one is not known: the panel changes nothing until it has happened.
            org.daemoxcp.mail.system.RestartLock.State r = acme.restart.get();
            if (!r.known() || r.scheduled()) {
                Supplier<String> msg = () -> I18n.tr("server.acme.restartAhead");
                AcmeManager.LOGGER.info("[ACME] the renewal waits: a restart is scheduled, or whether one is is not known");
                return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(false, msg.get(), null));
            }

            AcmeManager.CertificateInfo info = acme.inPlace.getCertificateInfo();
            if (info == null || info.expiresAt == null) {
                Supplier<String> msg = () -> I18n.tr("server.acme.noCertInfo");
                AcmeManager.LOGGER.info("[ACME] No certificate installed or expiry date not readable");
                return checked(now, "INFO", msg, new AcmeManager.CertificateResult(false, msg.get(), null));
            }

            long daysUntilExpiry = info.daysUntilExpiry;
            int threshold = thresholdFor(info);
            if (isOwn(setting("ssl_type", ""), info)) {
                AcmeManager.CertificateResult own = own(info);
                AcmeManager.LOGGER.info("[ACME] The certificate in use was pasted by an administrator and is not of Let's Encrypt: never replaced by itself ("
                        + (info.expired ? "expired" : daysUntilExpiry + " days left") + ")");
                return checked(now, own.success ? "INFO" : "FAIL", () -> own(info).message, own);
            }
            String host = renewalHost(info);

            if (host != null && daysUntilExpiry <= threshold) {
                Instant next = forceRun ? null : nextAutomaticTry();
                if (next != null) {
                    Supplier<String> msg = () -> I18n.tr("server.acme.retryLater", Map.of("at",
                            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").format(next.atOffset(ZoneOffset.UTC))));
                    AcmeManager.LOGGER.info("[ACME] the automatic renewal failed less than " + AFTER_FAILURE.toHours() + " hours ago: the next try after " + next);
                    return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(false, msg.get(), null));
                }
                boolean expired = info.expired;
                AcmeManager.LOGGER.info("[ACME] Certificate expires in " + daysUntilExpiry + " days (threshold: " + threshold + "), renewing...");
                AcmeManager.CertificateResult result = acme.renewCertificate(host);
                if (result.success) {
                    acme.settings.set(SETTING_AUTO_RENEW_LAST_RENEWAL, now);
                    acme.settings.set(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE, "");
                } else if (!forceRun) {
                    acme.settings.set(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE, acme.clock.get().toString());
                }
                return checked(now, result.success ? "OK" : "FAIL", () -> renewalSummary(result, daysUntilExpiry, expired), result);
            }
            Supplier<String> msg = () -> I18n.tr("server.acme.certOk", Map.of("n", String.valueOf(daysUntilExpiry), "cn", String.valueOf(info.commonName)));
            AcmeManager.LOGGER.info("[ACME] Certificate: expires in " + daysUntilExpiry + " days (" + info.commonName + ")");
            return checked(now, "OK", msg, new AcmeManager.CertificateResult(true, msg.get(), null));
        } catch (Exception e) {
            AcmeManager.LOGGER.warning("[ACME] Certificate check failed: " + e.getMessage());
            String detail = org.daemoxcp.mail.util.ErrorText.detail("AcmeRenewal", e);
            Supplier<String> msg = () -> I18n.tr("server.acme.error", Map.of("m", detail));
            return checked(now, "FAIL", msg, new AcmeManager.CertificateResult(false, msg.get(), null));
        }
    }

    /** What is said of a certificate of the administrator's own: the days it has left, or that it has expired. */
    static AcmeManager.CertificateResult own(AcmeManager.CertificateInfo info) {
        String name = String.valueOf(info.commonName);
        return info.expired ? new AcmeManager.CertificateResult(false, I18n.tr("server.acme.ownCertExpired", Map.of("cn", name)), null)
                : new AcmeManager.CertificateResult(true, I18n.tr("server.acme.ownCert", Map.of("n", String.valueOf(info.daysUntilExpiry), "cn", name)), null);
    }

    /**
     * A certificate of the administrator's own: pasted on the page, and not one of Let's Encrypt. The automatic renewal
     * leaves it where it is: until 27/12/2026, near its end, it ordered one of Let's Encrypt and put it in its place
     * without a word, with another key (whoever trusts only their own CA, or published the key in DNS, was cut off). Pure.
     */
    static boolean isOwn(String type, AcmeManager.CertificateInfo info) {
        return "manual".equals(type) && !info.letsEncrypt;
    }

    /**
     * The check's time and outcome kept for the page, then the result given back. The sentence is kept in every language of the panel:
     * the check has the server's, whoever reads it on the page has their own.
     */
    private AcmeManager.CertificateResult checked(String now, String kind, Supplier<String> message, AcmeManager.CertificateResult result) {
        JSONObject said = new JSONObject();
        for (String lang : I18n.LANGUAGES) said.put(lang, I18n.inLanguage(lang, message));
        acme.settings.set(SETTING_AUTO_RENEW_LAST_CHECK, now);
        acme.settings.set(SETTING_AUTO_RENEW_LAST_RESULT, kind + "|" + said);
        return result;
    }

    /** The outcome kept, "OK|the sentence", with the sentence in the reader's language; as it is, when a version up to 1.0.9 wrote it. Pure. */
    static String read(String kept) {
        int bar = kept.indexOf('|');
        if (bar < 0 || !kept.startsWith("{", bar + 1)) return kept;
        try {
            JSONObject said = new JSONObject(kept.substring(bar + 1));
            return kept.substring(0, bar + 1) + said.optString(I18n.current(), said.optString(I18n.FALLBACK_LANGUAGE));
        } catch (JSONException e) {
            return kept;
        }
    }

    /** When the next automatic renewal may run, after one that failed; null when it may run now. */
    Instant nextAutomaticTry() {
        try {
            String last = setting(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE, "");
            if (last.isEmpty()) return null;
            Instant next = Instant.parse(last).plus(AFTER_FAILURE);
            return next.isAfter(acme.clock.get()) ? next : null;
        } catch (RuntimeException e) {
            return null;   // not a time of the panel's: no wait
        }
    }

    /** The name to renew: the panel's saved host when the certificate covers it, else its subject's name. */
    private String renewalHost(AcmeManager.CertificateInfo info) {
        String saved = setting("ssl_hostname", "");
        if (AcmeSh.name(saved) && info.subjectAltNames != null && PemTls.covers(info.subjectAltNames, saved)) return saved.toLowerCase(Locale.ROOT);
        return AcmeSh.name(info.commonName) ? info.commonName.toLowerCase(Locale.ROOT) : null;
    }

    /**
     * Builds the message with the outcome of the renewal: on success the NEW expiry, on failure how many days were left.
     */
    private String renewalSummary(AcmeManager.CertificateResult result, long daysBefore, boolean wasExpired) {
        if (result.success) {
            AcmeManager.CertificateInfo fresh = acme.inPlace.getCertificateInfo();
            long newDays = fresh != null && fresh.expiresAt != null ? fresh.daysUntilExpiry : -1;
            return result.message + (newDays >= 0 ? " - " + I18n.tr("server.acme.newExpiry", Map.of("n", String.valueOf(newDays))) : "");
        }
        return (wasExpired ? I18n.tr("server.acme.expiredRenew") : I18n.tr("server.acme.renewDaysLeft", Map.of("n", String.valueOf(daysBefore)))) + " " + result.message;
    }

    /** Backward-compatible -- calls checkAndRenewCertificates(false) */
    public void checkAndRenewCertificates() {
        checkAndRenewCertificates(false);
    }
}
