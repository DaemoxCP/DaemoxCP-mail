package org.daemoxcp.mail.security;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;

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

    public void setAutoRenewalEnabled(boolean enabled) {
        acme.settings.set(AcmeManager.SETTING_AUTO_RENEW_ENABLED, enabled ? "1" : "0");
    }

    public void setRenewalThresholdDays(int days) {
        acme.settings.set(SETTING_AUTO_RENEW_THRESHOLD, String.valueOf(Math.max(1, Math.min(89, days))));
    }

    public String getLastCheckTime()    { return setting(SETTING_AUTO_RENEW_LAST_CHECK, ""); }

    public String getLastCheckResult()  { return setting(SETTING_AUTO_RENEW_LAST_RESULT, ""); }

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
        if (r.known() && !r.scheduled()) AcmeLog.ensureQuietly();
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
                String msg = I18n.tr("server.acme.autoOff");
                AcmeManager.LOGGER.info("[ACME] Auto-renewal disabled: check skipped");
                return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(true, msg, null));
            }
            // A restart scheduled, or whether one is not known: the panel changes nothing until it has happened.
            org.daemoxcp.mail.system.RestartLock.State r = acme.restart.get();
            if (!r.known() || r.scheduled()) {
                String msg = I18n.tr("server.acme.restartAhead");
                AcmeManager.LOGGER.info("[ACME] the renewal waits: a restart is scheduled, or whether one is is not known");
                return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(false, msg, null));
            }

            AcmeManager.CertificateInfo info = acme.inPlace.getCertificateInfo();
            if (info == null || info.expiresAt == null) {
                String msg = I18n.tr("server.acme.noCertInfo");
                AcmeManager.LOGGER.info("[ACME] No certificate installed or expiry date not readable");
                return checked(now, "INFO", msg, new AcmeManager.CertificateResult(false, msg, null));
            }

            long daysUntilExpiry = info.daysUntilExpiry;
            int threshold = getRenewalThresholdDays();
            String host = renewalHost(info);

            if (host != null && daysUntilExpiry <= threshold) {
                Instant next = forceRun ? null : nextAutomaticTry();
                if (next != null) {
                    String msg = I18n.tr("server.acme.retryLater", Map.of("at",
                            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").format(next.atOffset(ZoneOffset.UTC))));
                    AcmeManager.LOGGER.info("[ACME] the automatic renewal failed less than " + AFTER_FAILURE.toHours() + " hours ago: the next try after " + next);
                    return checked(now, "SKIP", msg, new AcmeManager.CertificateResult(false, msg, null));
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
                return checked(now, result.success ? "OK" : "FAIL", renewalSummary(result, daysUntilExpiry, expired), result);
            }
            String msg = I18n.tr("server.acme.certOk", Map.of("n", String.valueOf(daysUntilExpiry), "cn", String.valueOf(info.commonName)));
            AcmeManager.LOGGER.info("[ACME] Certificate: expires in " + daysUntilExpiry + " days (" + info.commonName + ")");
            return checked(now, "OK", msg, new AcmeManager.CertificateResult(true, msg, null));
        } catch (Exception e) {
            AcmeManager.LOGGER.warning("[ACME] Certificate check failed: " + e.getMessage());
            String msg = I18n.tr("server.acme.error", Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("AcmeManager", e)));
            return checked(now, "FAIL", msg, new AcmeManager.CertificateResult(false, msg, null));
        }
    }

    /** The check's time and outcome kept for the page, then the result given back. */
    private AcmeManager.CertificateResult checked(String now, String kind, String message, AcmeManager.CertificateResult result) {
        acme.settings.set(SETTING_AUTO_RENEW_LAST_CHECK, now);
        acme.settings.set(SETTING_AUTO_RENEW_LAST_RESULT, kind + "|" + message);
        return result;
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
