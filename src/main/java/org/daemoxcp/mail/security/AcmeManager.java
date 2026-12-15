package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.logging.Logger;

/**
 * The mail server's certificate from Let's Encrypt: Postfix, Dovecot and nginx (the webmail, MTA-STS and the clients'
 * automatic configuration) all present it, from /usr/local/etc/ssl/mail.
 *
 * <p>An order, whatever its challenge ({@link #order}):
 * <ol>
 * <li>root makes a new key and its request (AcmeKeys): acme.sh never sees the key;</li>
 * <li>acme.sh, as its own user without a shell (AcmeSh), registers the account and asks Let's Encrypt to sign the
 *     request ({@code --signcsr}), with the server named on every command;</li>
 * <li>the challenge: port 80 opened by the panel and answered without a file (AcmeUser.Challenge), or TXT records the
 *     panel writes at Cloudflare and removes after (AcmeDns: acme.sh never gets the token), or records the
 *     administrator writes by hand; for both kinds of record every name server is asked before Let's Encrypt is;</li>
 * <li>the chain read as acme, checked (names, dates, the key, a root the system trusts) and installed atomically, the
 *     services checked, reloaded and looked at live; any refusal puts the previous certificate back (MailCertificate).</li>
 * </ol>
 * acme.sh's whole output goes to the panel's ACME log (root's alone); the page gets the panel's own lines.
 */
public class AcmeManager {

    private static final Logger LOGGER = Logger.getLogger(AcmeManager.class.getName());

    // Renewal threshold (days before expiry to renew): default; can be overridden by a DB setting
    private static final int RENEWAL_THRESHOLD_DAYS_DEFAULT = 30;

    // DB settings keys
    public static final String SETTING_AUTO_RENEW_ENABLED   = "acme_auto_renewal_enabled";
    public static final String SETTING_AUTO_RENEW_THRESHOLD = "acme_renewal_threshold_days";
    public static final String SETTING_AUTO_RENEW_LAST_CHECK    = "acme_auto_renewal_last_check";
    public static final String SETTING_AUTO_RENEW_LAST_RESULT   = "acme_auto_renewal_last_result";
    public static final String SETTING_AUTO_RENEW_LAST_RENEWAL  = "acme_auto_renewal_last_renewal";
    /** When the last automatic renewal failed (ISO 8601, UTC): the next automatic try waits {@link #AFTER_FAILURE}. */
    static final String SETTING_AUTO_RENEW_LAST_FAILURE  = "acme_auto_renewal_last_failure";
    /**
     * After an automatic renewal that failed, the next automatic one waits this long: a panel restarted many times
     * would otherwise ask Let's Encrypt again at every start, and its limits (failed validations per hour) would refuse
     * the next real order too. A check from the page tries at once.
     */
    static final Duration AFTER_FAILURE = Duration.ofHours(20);
    // Cloudflare account chosen for the certificate of the MAIL SERVER (Mail Hostname),
    // whose base domain may not be among the managed mail domains.
    public static final String SETTING_CF_ACCOUNT_ID            = "acme_cf_account_id";
    /** How the certificate was last validated: "http", "dns-manual" or "cloudflare". What a renewal does again. */
    public static final String SETTING_CHALLENGE = "acme_challenge";
    static final String SETTING_EMAIL = "acme_email";
    /** The manual DNS order waiting for the administrator's records: its host, its records, when. */
    static final String SETTING_MANUAL_HOST = "dns_challenge_hostname";
    static final String SETTING_MANUAL_RECORDS = "dns_challenge_records";
    static final String SETTING_MANUAL_TIME = "dns_challenge_time";

    /** The panel's ACME log: acme.sh's whole output of each order, root's alone, the last {@link #KEPT_LOGS} kept. */
    static Path logs = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG + "/acme-logs");
    static final int KEPT_LOGS = 30;
    /** How long the records written by hand are looked for when the administrator says they are there. */
    static Duration manualWait = Duration.ofSeconds(20);

    /** One order at a time: the automatic renewal and a button never run together. */
    private static final ReentrantLock ORDERS = new ReentrantLock();

    public boolean isAutoRenewalEnabled() {
        String v = setting(SETTING_AUTO_RENEW_ENABLED, "1");
        return "1".equals(v) || "true".equalsIgnoreCase(v);
    }

    public int getRenewalThresholdDays() {
        try { return Integer.parseInt(setting(SETTING_AUTO_RENEW_THRESHOLD, String.valueOf(RENEWAL_THRESHOLD_DAYS_DEFAULT))); }
        catch (Exception e) { return RENEWAL_THRESHOLD_DAYS_DEFAULT; }
    }

    public void setAutoRenewalEnabled(boolean enabled) {
        settings.set(SETTING_AUTO_RENEW_ENABLED, enabled ? "1" : "0");
    }

    public void setRenewalThresholdDays(int days) {
        settings.set(SETTING_AUTO_RENEW_THRESHOLD, String.valueOf(Math.max(1, Math.min(89, days))));
    }

    public String getLastCheckTime()    { return setting(SETTING_AUTO_RENEW_LAST_CHECK, ""); }
    public String getLastCheckResult()  { return setting(SETTING_AUTO_RENEW_LAST_RESULT, ""); }
    public String getLastRenewalTime()  { return setting(SETTING_AUTO_RENEW_LAST_RENEWAL, ""); }

    /** A setting (the database on the server, a map in the tests), {@code def} when it is missing or empty. */
    private String setting(String key, String def) {
        String v = settings == null ? null : settings.get(key);
        return v == null || v.isEmpty() ? def : v;
    }

    private final MailDatabase database;
    private final ScheduledExecutorService scheduler;
    private final CloudflareManager cf;
    private final AcmeDns.Settings settings;
    /** The services' checks, reloads and live look; the tests put their own. */
    Function<StringBuilder, List<String>> reload = this::reloadAndVerify;
    /** The Cloudflare accounts, the preferred first; the tests give their own. */
    java.util.function.Supplier<List<MailDatabase.CloudflareAccount>> accounts = this::accountsInOrder;
    /** Whether a restart of the server is scheduled; the tests give their own. */
    java.util.function.Supplier<org.daemoxcp.mail.system.RestartLock.State> restart = org.daemoxcp.mail.system.RestartLock::current;
    /** Now, for the wait after a failed automatic renewal; the tests give their own. */
    java.util.function.Supplier<Instant> clock = Instant::now;

    public AcmeManager(MailDatabase database) {
        this(database, new CloudflareManager(database), database == null ? null : AcmeDns.settings(database));
    }

    /** For the tests: a Cloudflare of their own and settings in a map. */
    AcmeManager(MailDatabase database, CloudflareManager cf, AcmeDns.Settings settings) {
        this.database = database;
        this.cf = cf;
        this.settings = settings;
        // Use daemon thread so JVM can exit even if scheduler is running
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ACME-Renewal-Scheduler");
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Start automatic renewal checker (runs daily)
     */
    public void startAutoRenewal() {
        scheduler.execute(() -> {
            // First, on servers installed earlier: away from /root/.acme.sh (AcmeUser). Here and not in the rest of
            // startup, because it may install the package (minutes, if the network is slow), and before the check.
            AcmeUser.ensureAtBoot();
            // acme.sh's own log rotated, while acme.sh is installed (AcmeLog)
            AcmeLog.ensureQuietly();
            // The plaintext copies of the Cloudflare token that acme.sh had saved: removed (AcmeCloudflareCopy)
            AcmeCloudflareCopy.ensureAtBoot();
            // Which user each service runs as, and the warnings in the log: after the move of acme.sh.
            org.daemoxcp.mail.system.ServiceUsers.logAtBoot();
            // The settings of the manual order of earlier versions, whose record name a shell command once read.
            for (String k : List.of("dns_challenge_domain", "dns_challenge_value")) settingOrEmpty(k, true);
            // The records an order stopped half-way left at Cloudflare.
            removeLeftovers();
            try {
                LOGGER.info("[ACME] Checking certificate status at startup...");
                checkAndRenewCertificates();
            } catch (Exception e) {
                LOGGER.warning("[ACME] Startup check failed: " + e.getMessage());
            }
        });
        scheduler.scheduleAtFixedRate(() -> {
            try {
                LOGGER.info("[ACME] Daily certificate check...");
                daily();
            } catch (Throwable e) {
                // What leaves a periodic task stops all its later runs, without a word (ScheduledExecutorService): an Error too
                LOGGER.warning("[ACME] Auto-renewal check failed: " + e);
            }
        }, 24, 24, TimeUnit.HOURS);
        LOGGER.info("[ACME] Auto-renewal scheduler started (checks at startup + daily)");
    }

    /**
     * The daily round: acme.sh's log rotation as acme.sh is now (removed or put back by hand), not while a restart is
     * scheduled or whether one is cannot be read; then the renewal check, which waits for the restart by itself.
     */
    CertificateResult daily() {
        org.daemoxcp.mail.system.RestartLock.State r = restart.get();
        if (r.known() && !r.scheduled()) AcmeLog.ensureQuietly();
        return checkAndRenewCertificates(false);
    }

    /**
     * Stop the auto-renewal scheduler
     */
    public void stopAutoRenewal() {
        scheduler.shutdownNow();
        try {
            if (!scheduler.awaitTermination(2, TimeUnit.SECONDS)) LOGGER.warning("ACME scheduler did not terminate in time");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** acme.sh is there, from the package, and moved away from /root. */
    public boolean isAcmeInstalled() {
        return AcmeSh.installed();
    }

    /** The Let's Encrypt account of acme.sh exists (the file acme.sh writes when the registration succeeds). */
    public boolean hasAccount() {
        return AcmeSh.installed() && Files.isRegularFile(AcmeSh.accountFile(), LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * The error line of acme.sh, short, to tell whoever pressed the button: a path in it is not shown (r19), and only
     * printable characters are.
     */
    static String acmeError(String output) {
        String best = "";
        for (String line : String.valueOf(output).split("\n")) {
            String l = line.replaceAll("^\\[[^]]*\\]\\s*", "").trim();
            if (l.isEmpty()) continue;
            String low = l.toLowerCase(Locale.ROOT);
            if (low.contains("error") || low.contains("invalid") || low.contains("failed")) best = l;
        }
        if (best.isEmpty()) best = "no answer";
        best = best.replaceAll("(?<![A-Za-z0-9.])/(?:[A-Za-z0-9._@-]+/)*[A-Za-z0-9._@-]+", "[path]")
                .replaceAll("[^\\x20-\\x7E]", "?");
        return best.length() > 200 ? best.substring(0, 200) + "..." : best;
    }

    /**
     * Install acme.sh: the security/acme.sh package, which creates the acme user and installs the program in
     * /usr/local/sbin; then an installation still in /root moves away from it, and the account is registered, as acme.
     */
    public InstallResult installAcme(String email) {
        if (!InputValidator.isValidEmail(email))
            return new InstallResult(false, I18n.tr("server.acme.badEmail"), null);
        StringBuilder out = new StringBuilder();
        try {
            org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(Duration.ofMinutes(10),
                    "pkg", "install", "-y", AcmeUser.PACKAGE);
            out.append(r.success() ? "the package is installed\n" : "pkg install did not succeed: " + lastLine(r.outputTrim()) + "\n");
            AcmeUser.ensureAtBoot();
            if (!isAcmeInstalled()) return new InstallResult(false, I18n.tr("server.acme.installFailed"), out.toString());
            AcmeLog.ensureQuietly();
            if (settings != null) settings.set(SETTING_EMAIL, email);
            AcmeSh.Run reg = AcmeSh.register(email);
            log("install", reg.output());
            out.append(reg.ok() ? "acme.sh registered the account\n" : "acme.sh did not register the account: " + reg.why() + "\n");
            // The account is checked, not inferred (finding 247): with an address that Let's Encrypt rejects the
            // package is there but the account is not, and without an account there is no certificate.
            if (hasAccount()) return new InstallResult(true, I18n.tr("server.acme.installed"), out.toString());
            return new InstallResult(false, I18n.tr("server.acme.noAccount", Map.of("why", acmeError(reg.output()))), out.toString());
        } catch (Exception e) {
            return new InstallResult(false, I18n.tr("server.acme.error", Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("AcmeManager", e))), out.toString());
        }
    }

    // ===================== the names =====================

    /**
     * The names of a new certificate for the host: the host, autoconfig. and mta-sts. of its domain (the clients'
     * automatic configuration and the MTA-STS policy are served under the certificate: without their names, a client
     * or a sending server stops at the TLS error), plus every other name the installed certificate covers, so that an
     * order never takes a name away (with MTA-STS published, a name lost is mail refused).
     */
    List<String> namesFor(String host) {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        String h = host.toLowerCase(Locale.ROOT);
        names.add(h);
        int dot = h.indexOf('.');
        String domain = dot > 0 ? h.substring(dot + 1) : "";
        if (domain.indexOf('.') > 0) {
            names.add("autoconfig." + domain);
            names.add("mta-sts." + domain);
        }
        List<String> installed = installedCertificateNames();
        if (PemTls.covers(installed, h)) for (String n : installed) if (AcmeSh.name(n)) names.add(n.toLowerCase(Locale.ROOT));
        return new ArrayList<>(names);
    }

    /** The names to renew: the installed certificate's (the host first), or the host alone. */
    List<String> renewalNames(String host) {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        names.add(host.toLowerCase(Locale.ROOT));
        List<String> installed = installedCertificateNames();
        if (PemTls.covers(installed, host)) for (String n : installed) if (AcmeSh.name(n)) names.add(n.toLowerCase(Locale.ROOT));
        return new ArrayList<>(names);
    }

    // ===================== orders =====================

    /** How a certificate is validated. */
    enum Method { HTTP, CLOUDFLARE, MANUAL }

    /** The HTTP challenge for the host's names: port 80 opened by the panel for the duration of the order. */
    public CertificateResult issueHttp(String hostname) {
        if (!AcmeSh.name(hostname)) return new CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        return order(namesFor(hostname), Method.HTTP, "issue-http");
    }

    /**
     * An order with its challenge, then the install. Returns the outcome with the panel's own lines; acme.sh's output
     * goes to the ACME log. Manual DNS stops after the first step (the records to write): see {@link #generateDnsChallenge}.
     */
    CertificateResult order(List<String> names, Method method, String what) {
        if (!ORDERS.tryLock()) return new CertificateResult(false, I18n.tr("server.acme.busy"), null);
        StringBuilder out = new StringBuilder();
        StringBuilder raw = new StringBuilder();
        try {
            String not = notReady();
            if (not != null) return new CertificateResult(false, not, null);
            String host = names.get(0);
            Map<String, AcmeDns.Zone> zones = null;
            Map<Integer, String> tokens = Map.of();
            if (method == Method.CLOUDFLARE) {
                List<MailDatabase.CloudflareAccount> all = accounts.get();
                tokens = tokens(all);
                AcmeDns.Step<Map<String, AcmeDns.Zone>> z = AcmeDns.zones(cf, all, names);
                if (!z.ok()) return new CertificateResult(false, z.problem(), null);
                zones = z.value();
                AcmeDns.removeLeftovers(cf, settings, tokens);
            }
            String made = AcmeKeys.newKeyAndRequest(names);
            if (made != null) {
                LOGGER.warning("[ACME] the key and its request for " + host + " not made: " + made);
                return new CertificateResult(false, I18n.tr("server.acme.keyNotMade"), null);
            }
            out.append("a new key and its request made for ").append(String.join(", ", names)).append('\n');
            AcmeSh.Run reg = AcmeSh.register(email());
            raw.append(reg.output());
            if (!reg.ok()) {
                out.append("acme.sh did not register the account: ").append(reg.why()).append('\n');
                return failed(host, I18n.tr("server.acme.notRegistered", Map.of("why", acmeError(reg.output()))), out);
            }
            if (method == Method.HTTP) {
                String thumbprint = AcmeSh.thumbprint(reg);
                if (thumbprint == null) return failed(host, I18n.tr("server.acme.notRegistered", Map.of("why", "no account thumbprint")), out);
                AcmeSh.Run run;
                try (AcmeUser.Challenge c = AcmeUser.Challenge.open(thumbprint)) {
                    out.append("port 80 opened for the order\n");
                    run = AcmeSh.orderHttp(AcmeKeys.request(host));
                } catch (java.net.BindException e) {
                    out.append("port 80 is in use by another program\n");
                    return failed(host, I18n.tr("server.acme.port80Busy"), out);
                }
                out.append("port 80 closed\n");
                raw.append(run.output());
                if (!run.ok()) {
                    out.append("acme.sh did not get the certificate: ").append(run.why()).append('\n');
                    return failed(host, I18n.tr("server.acme.issueFailedWhy", Map.of("why", acmeError(run.output()))), out);
                }
            } else {
                AcmeSh.Run run = AcmeSh.orderDns(AcmeKeys.request(host));
                raw.append(run.output());
                if (run.exit() == 3 && !run.timedOut() && !run.tooLong()) {
                    List<AcmeOrder.Txt> records;
                    try {
                        records = AcmeOrder.records(run.output(), names);
                    } catch (IllegalArgumentException e) {
                        LOGGER.warning("[ACME] acme.sh's records refused: " + e.getMessage());
                        return failed(host, I18n.tr("server.acme.recordsRefused"), out);
                    }
                    if (records.isEmpty()) return failed(host, I18n.tr("server.acme.issueFailedWhy", Map.of("why", acmeError(run.output()))), out);
                    out.append("the order asks for ").append(records.size()).append(" TXT record(s)\n");
                    if (method == Method.MANUAL) return manualRecords(host, records, out);
                    CertificateResult done = withRecords(host, records, zones, tokens, out, raw);
                    if (done != null) return done;
                } else if (run.ok()) {
                    out.append("every name is still validated from an earlier order: no record needed\n");
                } else {
                    out.append("acme.sh did not start the order: ").append(run.why()).append('\n');
                    return failed(host, I18n.tr("server.acme.issueFailedWhy", Map.of("why", acmeError(run.output()))), out);
                }
            }
            return installIssued(host, names, method, out);
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[ACME] " + what + ": " + e);
            return new CertificateResult(false, I18n.tr("server.acme.error", Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("AcmeManager", e))), out.toString());
        } finally {
            log(what, raw.toString());
            ORDERS.unlock();
        }
    }

    /**
     * The records written at Cloudflare, seen by every name server, the order finished, the records removed whatever
     * happened. Null when the certificate is in acme's folder; otherwise the failure.
     */
    private CertificateResult withRecords(String host, List<AcmeOrder.Txt> records, Map<String, AcmeDns.Zone> zones,
                                          Map<Integer, String> tokens, StringBuilder out, StringBuilder raw) {
        List<AcmeDns.Placed> placed = new ArrayList<>();
        try {
            AcmeDns.Step<List<AcmeDns.Placed>> p = AcmeDns.place(cf, settings, tokens, zones, records, placed);
            if (!p.ok()) return failed(host, p.problem(), out);
            for (AcmeDns.Placed x : placed) out.append("record ").append(x.name()).append(" written at Cloudflare\n");
            AcmeDns.Step<Map<String, List<String>>> servers = AcmeDns.cloudflareServers(cf, tokens, placed);
            if (!servers.ok()) return failed(host, servers.problem(), out);
            String unseen = AcmeDns.visible(placed, servers.value());
            if (unseen != null) return failed(host, unseen, out);
            out.append("every name server of the zone shows the records\n");
            AcmeSh.Run fin = AcmeSh.finish(host);
            raw.append(fin.output());
            if (!fin.ok()) {
                out.append("acme.sh did not finish the order: ").append(fin.why()).append('\n');
                return failed(host, I18n.tr("server.acme.issueFailedWhy", Map.of("why", acmeError(fin.output()))), out);
            }
            return null;
        } finally {
            boolean all = AcmeDns.remove(cf, settings, tokens, placed);
            if (!placed.isEmpty()) out.append(all ? "the records removed\n" : "some records not removed yet: the next start removes them\n");
        }
    }

    /** The manual order's records kept for the second step, and given to the page. */
    private CertificateResult manualRecords(String host, List<AcmeOrder.Txt> records, StringBuilder out) {
        JSONArray a = new JSONArray();
        for (AcmeOrder.Txt t : records) a.put(new JSONObject().put("name", t.name()).put("value", t.value()));
        settings.set(SETTING_MANUAL_HOST, host);
        settings.set(SETTING_MANUAL_RECORDS, a.toString());
        settings.set(SETTING_MANUAL_TIME, Instant.now().toString());
        CertificateResult r = new CertificateResult(true, I18n.tr("server.acme.txtGenerated"), out.toString());
        r.records = records;
        return r;
    }

    /**
     * The certificate acme.sh got, read as acme, checked against root's key and the names, installed. The key and its
     * request go once it is installed; a refused install keeps them, for {@link #deployCertificate} after a fix.
     */
    private CertificateResult installIssued(String host, List<String> names, Method method, StringBuilder out) {
        String chain = AcmeSh.chain(host);
        String key = AcmeKeys.readKey(host);
        if (chain == null || key == null) {
            out.append("the certificate is not in acme's folder\n");
            AcmeKeys.forget(host);
            return new CertificateResult(false, I18n.tr("server.acme.verifiedNotIssued"), out.toString());
        }
        String problems = MailCertificate.problems(names, chain, key, Instant.now(), true);
        if (problems != null) {
            out.append("the certificate acme.sh gave is refused\n");
            AcmeKeys.forget(host);
            return new CertificateResult(false, I18n.tr("server.acme.refused", Map.of("why", problems)), out.toString());
        }
        out.append("the certificate checked: its names, its dates, root's key, a root the system trusts\n");
        MailCertificate.Outcome o = MailCertificate.install(chain, key, reload);
        out.append(o.output());
        if (!o.ok()) return new CertificateResult(false, o.problem(), out.toString());
        AcmeKeys.forget(host);
        AcmeSh.removeOwnKey(host);
        saveCertificateInfo(host, method);
        return new CertificateResult(true, I18n.tr("server.acme.issuedWithNames", Map.of("n", String.valueOf(names.size()))), out.toString());
    }

    /** A failed order: the key and request are of no use. */
    private CertificateResult failed(String host, String why, StringBuilder out) {
        AcmeKeys.forget(host);
        return new CertificateResult(false, why, out.toString());
    }

    /** Null when an order can start; otherwise why not. */
    private String notReady() {
        if (AcmeSh.notMovedYet()) return I18n.tr("server.acme.notMovedYet");
        if (!AcmeSh.installed()) return I18n.tr("server.acme.notInstalled");
        return null;
    }

    private String email() {
        String e = settingOrEmpty(SETTING_EMAIL, false);
        return InputValidator.isValidEmail(e) ? e : null;
    }

    // ===================== deploy, renew, Cloudflare =====================

    /**
     * The certificate of an order whose install was refused, installed again (after the administrator fixed what the
     * services refused): the chain in acme's folder, with root's key still waiting for it.
     */
    public DeployResult deployCertificate(String hostname) {
        if (!AcmeSh.name(hostname)) return new DeployResult(false, I18n.tr("server.acme.badHostname"), null);
        if (!ORDERS.tryLock()) return new DeployResult(false, I18n.tr("server.acme.busy"), null);
        try {
            String chain = AcmeSh.installed() ? AcmeSh.chain(hostname) : null;
            String key = AcmeKeys.readKey(hostname);
            if (chain == null || key == null) return new DeployResult(false, I18n.tr("server.acme.nothingPending"), null);
            String problems = MailCertificate.problems(List.of(hostname.toLowerCase(Locale.ROOT)), chain, key, Instant.now(), true);
            if (problems != null) return new DeployResult(false, I18n.tr("server.acme.refused", Map.of("why", problems)), null);
            MailCertificate.Outcome o = MailCertificate.install(chain, key, reload);
            if (!o.ok()) return new DeployResult(false, o.problem(), o.output());
            AcmeKeys.forget(hostname);
            AcmeSh.removeOwnKey(hostname);
            saveCertificateInfo(hostname, null);
            return new DeployResult(true, I18n.tr("server.acme.deployed"), o.output());
        } finally {
            ORDERS.unlock();
        }
    }

    /** A certificate is waiting to be installed for the host: root's key and the chain acme.sh got for it. */
    boolean pending(String hostname) {
        String key = AcmeKeys.readKey(hostname);
        if (key == null || !AcmeSh.installed()) return false;
        String chain = AcmeSh.chain(hostname);
        return chain != null
                && MailCertificate.problems(List.of(hostname.toLowerCase(Locale.ROOT)), chain, key, Instant.now(), true) == null;
    }

    /**
     * The certificate renewed with its names: through Cloudflare when every name's zone is at one of the panel's
     * accounts, otherwise with the challenge it was validated with (port 80, or records by hand: those cannot be
     * renewed automatically, and that is said).
     */
    public CertificateResult renewCertificate(String mailHostname) {
        if (!AcmeSh.name(mailHostname)) return new CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        List<String> names = renewalNames(mailHostname);
        List<MailDatabase.CloudflareAccount> all = accounts.get();
        AcmeDns.Step<Map<String, AcmeDns.Zone>> z = all.isEmpty() ? null : AcmeDns.zones(cf, all, names);
        if (z != null && z.ok()) {
            CertificateResult r = order(names, Method.CLOUDFLARE, "renew-cloudflare");
            return r.success ? new CertificateResult(true, I18n.tr("server.acme.renewedCf"), r.output) : r;
        }
        String how = savedChallenge(mailHostname);
        if ("dns-manual".equals(how)) return new CertificateResult(false, I18n.tr("server.acme.manualDns"), null);
        if ("cloudflare".equals(how))
            return new CertificateResult(false, I18n.tr("server.acme.renewCfFailed") + (z == null ? "" : " " + z.problem()), null);
        CertificateResult r = order(names, Method.HTTP, "renew-http");
        return r.success ? new CertificateResult(true, I18n.tr("server.acme.renewed"), r.output) : r;
    }

    /**
     * How the installed certificate was validated: the panel's setting (checked against the three values: the web part
     * writes the settings too), or, for a certificate of an earlier version, what acme.sh saved for it, read as acme.
     */
    String savedChallenge(String host) {
        String s = settingOrEmpty(SETTING_CHALLENGE, false);
        if (s.equals("http") || s.equals("dns-manual") || s.equals("cloudflare")) return s;
        String saved = AcmeSh.installed() ? AcmeSh.savedWebroot(host) : null;
        if (saved == null) return "http";
        if (saved.equals("dns")) return "dns-manual";
        if (saved.startsWith("dns_")) return "cloudflare";
        return "http";
    }

    /**
     * Issues the certificate for the hostname PLUS the given names, through Cloudflare: MTA-STS and the clients'
     * automatic configuration live on their own names (mta-sts.&lt;domain&gt;, autoconfig.&lt;domain&gt;) and the
     * certificate must cover them. Each name is validated in the zone of whichever of the panel's accounts has it.
     */
    public CertificateResult emitWithNames(String mailHostname, List<String> extraNames) {
        if (!AcmeSh.name(mailHostname))
            return new CertificateResult(false, I18n.tr("server.acme.badHostnameNamed", Map.of("h", String.valueOf(mailHostname))), null);
        if (accounts.get().isEmpty())
            return new CertificateResult(false, I18n.tr("server.acme.noCfForHost", Map.of("h", mailHostname)), null);
        LinkedHashSet<String> names = new LinkedHashSet<>();
        names.add(mailHostname.toLowerCase(Locale.ROOT));
        if (extraNames != null) for (String n : extraNames) {
            if (n == null) continue;
            String x = n.trim().toLowerCase(Locale.ROOT);
            if (AcmeSh.name(x)) names.add(x);
        }
        return order(new ArrayList<>(names), Method.CLOUDFLARE, "issue-cloudflare");
    }

    /** The Cloudflare account linked to a domain, to know whether it shares the one of the certificate. */
    public MailDatabase.CloudflareAccount accountOf(int domainId) {
        try {
            return database.cloudflareStore.getCloudflareAccountForDomain(domainId);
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
        if (database == null || hostname == null) return null;
        try {
            String idStr = database.getSetting(SETTING_CF_ACCOUNT_ID, "");
            if (idStr != null && !idStr.isBlank()) {
                int id = Integer.parseInt(idStr.trim());
                if (id > 0) {
                    MailDatabase.CloudflareAccount a = database.cloudflareStore.getCloudflareAccount(id);
                    if (a != null) return a;
                }
            }
            String domain = hostname.replaceFirst("^[^.]+\\.", "");
            MailDatabase.Domain d = database.domainStore.getDomainByName(domain);
            if (d == null) d = database.domainStore.getDomainByName(hostname);
            if (d == null) return null;
            return database.cloudflareStore.getCloudflareAccountForDomain(d.id);
        } catch (Exception e) {
            LOGGER.warning("[ACME] Cloudflare account lookup failed: " + e.getMessage());
            return null;
        }
    }

    /** Every account with a token, the one preferred for the certificate first. */
    private List<MailDatabase.CloudflareAccount> accountsInOrder() {
        List<MailDatabase.CloudflareAccount> out = new ArrayList<>();
        if (database == null) return out;
        try {
            String host = database.getSetting("ssl_hostname", "");
            MailDatabase.CloudflareAccount preferred = cloudflareAccountForHostname(AcmeSh.name(host) ? host : "");
            if (preferred != null && preferred.apiToken != null && !preferred.apiToken.isBlank()) out.add(preferred);
            for (MailDatabase.CloudflareAccount a : database.cloudflareStore.listCloudflareAccounts())
                if (a.apiToken != null && !a.apiToken.isBlank() && (preferred == null || a.id != preferred.id)) out.add(a);
        } catch (Exception e) {
            LOGGER.warning("[ACME] the Cloudflare accounts not read: " + e.getMessage());
        }
        return out;
    }

    private static Map<Integer, String> tokens(List<MailDatabase.CloudflareAccount> all) {
        Map<Integer, String> m = new LinkedHashMap<>();
        for (MailDatabase.CloudflareAccount a : all) if (a.apiToken != null && !a.apiToken.isBlank()) m.put(a.id, a.apiToken);
        return m;
    }

    /** What an order stopped half-way left at Cloudflare: removed. At every start. */
    void removeLeftovers() {
        if (settings == null) return;
        try {
            AcmeDns.removeLeftovers(cf, settings, tokens(accounts.get()));
        } catch (RuntimeException e) {
            LOGGER.warning("[ACME] the records left by an earlier order not removed: " + e.getMessage());
        }
    }

    /** Id of the Cloudflare account chosen for the mail server's certificate (0 = none). */
    public int getMailCertCloudflareAccountId() {
        try {
            String v = database.getSetting(SETTING_CF_ACCOUNT_ID, "");
            return (v == null || v.isBlank()) ? 0 : Integer.parseInt(v.trim());
        } catch (Exception e) { return 0; }
    }

    /** Sets (or clears with 0) the Cloudflare account used for the mail server's certificate. */
    public void setMailCertCloudflareAccountId(int accountId) {
        database.setSetting(SETTING_CF_ACCOUNT_ID, accountId > 0 ? String.valueOf(accountId) : "");
    }

    // ===================== manual DNS =====================

    /** Step 1 of an order with records written by hand. */
    public DnsChallengeResult generateDnsChallenge(String hostname) {
        return generateDnsChallenge(hostname, false);
    }

    /**
     * Step 1 of an order with records written by hand: the records the administrator must write. "CERT_EXISTS" when a
     * certificate is already waiting to be installed for the host (its install was refused): the page offers to
     * install it, or {@code forceRegenerate} starts a new order.
     */
    public DnsChallengeResult generateDnsChallenge(String hostname, boolean forceRegenerate) {
        if (!AcmeSh.name(hostname)) return new DnsChallengeResult(false, I18n.tr("server.acme.badHostname"), List.of());
        if (!forceRegenerate && pending(hostname)) return new DnsChallengeResult(false, "CERT_EXISTS", List.of());
        CertificateResult r = order(namesFor(hostname), Method.MANUAL, "issue-dns-manual");
        // With no records, every name was still validated: the certificate was issued and installed at once.
        return new DnsChallengeResult(r.success, r.message, r.records);
    }

    /**
     * Step 2: every name server of each record's zone (found through the system's resolver) answers with its value,
     * then the order is finished and the certificate installed.
     */
    public CertificateResult verifyDnsAndIssue(String hostname) {
        if (!AcmeSh.name(hostname)) return new CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        if (!ORDERS.tryLock()) return new CertificateResult(false, I18n.tr("server.acme.busy"), null);
        StringBuilder out = new StringBuilder(), raw = new StringBuilder();
        try {
            String not = notReady();
            if (not != null) return new CertificateResult(false, not, null);
            String host = hostname.toLowerCase(Locale.ROOT);
            List<AcmeOrder.Txt> records = manualPending(host);
            if (records.isEmpty() || AcmeKeys.readKey(host) == null) return new CertificateResult(false, I18n.tr("server.acme.noChallenge"), null);
            List<AcmeDns.Placed> looked = new ArrayList<>();
            for (AcmeOrder.Txt t : records) {
                String name = t.name().substring(AcmeOrder.PREFIX.length());
                looked.add(new AcmeDns.Placed(0, name, name, t.name(), t.value(), ""));
            }
            AcmeDns.Step<Map<String, List<String>>> servers = AcmeDns.resolvedServers(looked);
            if (!servers.ok()) return new CertificateResult(false, servers.problem(), null);
            Duration keep = AcmeDns.waitFor;
            String unseen;
            try {
                AcmeDns.waitFor = manualWait;
                unseen = AcmeDns.visible(looked, servers.value());
            } finally {
                AcmeDns.waitFor = keep;
            }
            if (unseen != null) return new CertificateResult(false, I18n.tr("server.acme.txtWrongNs", Map.of("why", unseen)), null);
            out.append("every name server shows the records\n");
            AcmeSh.Run fin = AcmeSh.finish(host);
            raw.append(fin.output());
            if (!fin.ok()) {
                out.append("acme.sh did not finish the order: ").append(fin.why()).append('\n');
                return new CertificateResult(false, I18n.tr("server.acme.issueFailedWhy", Map.of("why", acmeError(fin.output()))), out.toString());
            }
            clearManual();
            List<String> names = new ArrayList<>();
            for (AcmeOrder.Txt t : records) names.add(t.name().substring(AcmeOrder.PREFIX.length()));
            if (!names.contains(host)) names.add(0, host);
            return installIssued(host, names, Method.MANUAL, out);
        } finally {
            log("verify-dns-manual", raw.toString());
            ORDERS.unlock();
        }
    }

    /**
     * The manual order's records, each checked: the host must be the one asked, each name {@code _acme-challenge.} and
     * a name, each value a challenge's (the settings are written by the web part too). Anything else: none.
     */
    List<AcmeOrder.Txt> manualPending(String host) {
        List<AcmeOrder.Txt> out = new ArrayList<>();
        if (!host.equals(settingOrEmpty(SETTING_MANUAL_HOST, false))) return out;
        try {
            JSONArray a = new JSONArray(settingOrEmpty(SETTING_MANUAL_RECORDS, false));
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
        for (String k : List.of(SETTING_MANUAL_HOST, SETTING_MANUAL_RECORDS, SETTING_MANUAL_TIME)) settings.set(k, "");
    }

    /** A setting, "" when missing; {@code remove}: deleted after being read. */
    private String settingOrEmpty(String key, boolean remove) {
        if (settings == null) return "";
        String v = settings.get(key);
        if (remove && v != null && !v.isEmpty()) settings.set(key, "");
        return v == null ? "" : v;
    }

    // ===================== manual certificate =====================

    /**
     * A certificate and key pasted by the administrator, checked (they are a pair, the certificate is valid now and,
     * with a host name given, covers it) and installed like every other: atomically, the previous one put back on any
     * refusal. Before, they were written straight over the services' files, compared with the RSA modulus (which an EC
     * key does not have, so every EC pair was refused) and the files deleted on a mismatch: the mail server was left
     * with no certificate at all.
     */
    public CertificateResult installManualCertificate(String certContent, String keyContent, String hostname) {
        if (certContent == null || certContent.trim().isEmpty()) return new CertificateResult(false, I18n.tr("server.acme.emptyCert"), null);
        if (keyContent == null || keyContent.trim().isEmpty()) return new CertificateResult(false, I18n.tr("server.acme.emptyKey"), null);
        if (hostname != null && !hostname.isEmpty() && !AcmeSh.name(hostname)) return new CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        if (!certContent.contains("-----BEGIN CERTIFICATE-----") || certContent.length() > MailCertificate.MAX_PEM)
            return new CertificateResult(false, I18n.tr("server.acme.badCertFormat"), null);
        if (!keyContent.contains("-----BEGIN") || !keyContent.contains("PRIVATE KEY") || keyContent.length() > AcmeKeys.MAX_FILE)
            return new CertificateResult(false, I18n.tr("server.acme.badKeyFormat"), null);
        if (!ORDERS.tryLock()) return new CertificateResult(false, I18n.tr("server.acme.busy"), null);
        try {
            List<String> names = hostname == null || hostname.isEmpty() ? List.of() : List.of(hostname.toLowerCase(Locale.ROOT));
            String cert = certContent.trim() + "\n", key = keyContent.trim() + "\n";
            String problems = MailCertificate.problems(names, cert, key, Instant.now(), false);
            if (problems != null) return new CertificateResult(false, I18n.tr("server.acme.refused", Map.of("why", problems)), null);
            MailCertificate.Outcome o = MailCertificate.install(cert, key, reload);
            if (!o.ok()) return new CertificateResult(false, o.problem(), o.output());
            // Pasted by hand: nothing to renew it with.
            if (settings != null) settings.set(SETTING_CHALLENGE, "");
            if (database != null) {
                database.setSetting("ssl_type", "manual");
                database.setSetting("ssl_hostname", hostname != null && !hostname.isEmpty() ? hostname : "manual");
                database.setSetting("ssl_issued_at", LocalDateTime.now().toString());
            }
            return new CertificateResult(true, I18n.tr("server.acme.manualInstalled"), o.output());
        } finally {
            ORDERS.unlock();
        }
    }

    // ===================== the installed certificate =====================

    /** The certificate the services present, read from their file; null when there is none or it does not read. */
    static X509Certificate installedLeaf() {
        String pem = MailCertificate.readOwn(MailCertificate.fullchain());
        if (pem == null) return null;
        try {
            return PemTls.certificates(pem).get(0);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The names covered by the certificate CURRENTLY in use. They are needed for renewal: an order redefines the set of
     * names, so renewing without rereading them would make the mta-sts.* and autoconfig.* disappear.
     */
    public List<String> installedCertificateNames() {
        X509Certificate c = installedLeaf();
        return c == null ? new ArrayList<>() : PemTls.names(c);
    }

    private static boolean nameCharacter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '.' || c == '-';
    }

    /** Only letters, digits, dots and hyphens: what a DNS name can contain. */
    static boolean allowedName(String n) {
        if (n == null || n.isBlank() || n.length() > 253) return false;
        for (int i = 0; i < n.length(); i++) if (!nameCharacter(n.charAt(i))) return false;
        return n.indexOf('.') > 0 && !n.startsWith("-") && !n.startsWith(".") && !n.endsWith(".");
    }

    /**
     * The DNS names of an openssl subjectAltName text ({@code -ext} or {@code -text}): every "DNS:" followed by the
     * characters of a name and closed by a comma or the end of the line.
     */
    public static List<String> namesFromSubjectAltName(String opensslOutput) {
        List<String> names = new ArrayList<>();
        if (opensslOutput == null) return names;
        final int end = opensslOutput.length();
        int i = 0;
        while ((i = opensslOutput.indexOf("DNS:", i)) >= 0) {
            i += 4;
            int j = i;
            while (j < end && nameCharacter(opensslOutput.charAt(j))) j++;
            char after = j < end ? opensslOutput.charAt(j) : '\n';
            boolean closed = (after == ',' || after == '\n' || after == '\r');
            String name = opensslOutput.substring(i, j);
            if (closed && allowedName(name) && !names.contains(name)) names.add(name);
            i = j;
        }
        return names;
    }

    /**
     * Check and renew certificates that are about to expire.
     * Always saves last_check, last_result and (if renewed) last_renewal.
     * If forceRun = false, it is skipped when auto-renewal is disabled.
     */
    public CertificateResult checkAndRenewCertificates(boolean forceRun) {
        String now = LocalDateTime.now().toString();
        try {
            if (!forceRun && !isAutoRenewalEnabled()) {
                String msg = I18n.tr("server.acme.autoOff");
                LOGGER.info("[ACME] Auto-renewal disabled: check skipped");
                return checked(now, "SKIP", msg, new CertificateResult(true, msg, null));
            }
            // A restart scheduled, or whether one is not known: the panel changes nothing until it has happened.
            org.daemoxcp.mail.system.RestartLock.State r = restart.get();
            if (!r.known() || r.scheduled()) {
                String msg = I18n.tr("server.acme.restartAhead");
                LOGGER.info("[ACME] the renewal waits: a restart is scheduled, or whether one is is not known");
                return checked(now, "SKIP", msg, new CertificateResult(false, msg, null));
            }

            CertificateInfo info = getCertificateInfo();
            if (info == null || info.expiresAt == null) {
                String msg = I18n.tr("server.acme.noCertInfo");
                LOGGER.info("[ACME] No certificate installed or expiry date not readable");
                return checked(now, "INFO", msg, new CertificateResult(false, msg, null));
            }

            long daysUntilExpiry = info.daysUntilExpiry;
            int threshold = getRenewalThresholdDays();
            String host = renewalHost(info);

            if (host != null && daysUntilExpiry <= threshold) {
                Instant next = forceRun ? null : nextAutomaticTry();
                if (next != null) {
                    String msg = I18n.tr("server.acme.retryLater", Map.of("at",
                            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").format(next.atOffset(ZoneOffset.UTC))));
                    LOGGER.info("[ACME] the automatic renewal failed less than " + AFTER_FAILURE.toHours() + " hours ago: the next try after " + next);
                    return checked(now, "SKIP", msg, new CertificateResult(false, msg, null));
                }
                boolean expired = info.expired;
                LOGGER.info("[ACME] Certificate expires in " + daysUntilExpiry + " days (threshold: " + threshold + "), renewing...");
                CertificateResult result = renewCertificate(host);
                if (result.success) {
                    settings.set(SETTING_AUTO_RENEW_LAST_RENEWAL, now);
                    settings.set(SETTING_AUTO_RENEW_LAST_FAILURE, "");
                } else if (!forceRun) {
                    settings.set(SETTING_AUTO_RENEW_LAST_FAILURE, clock.get().toString());
                }
                return checked(now, result.success ? "OK" : "FAIL", renewalSummary(result, daysUntilExpiry, expired), result);
            }
            String msg = I18n.tr("server.acme.certOk", Map.of("n", String.valueOf(daysUntilExpiry), "cn", String.valueOf(info.commonName)));
            LOGGER.info("[ACME] Certificate: expires in " + daysUntilExpiry + " days (" + info.commonName + ")");
            return checked(now, "OK", msg, new CertificateResult(true, msg, null));
        } catch (Exception e) {
            LOGGER.warning("[ACME] Certificate check failed: " + e.getMessage());
            String msg = I18n.tr("server.acme.error", Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("AcmeManager", e)));
            return checked(now, "FAIL", msg, new CertificateResult(false, msg, null));
        }
    }

    /** The check's time and outcome kept for the page, then the result given back. */
    private CertificateResult checked(String now, String kind, String message, CertificateResult result) {
        settings.set(SETTING_AUTO_RENEW_LAST_CHECK, now);
        settings.set(SETTING_AUTO_RENEW_LAST_RESULT, kind + "|" + message);
        return result;
    }

    /** When the next automatic renewal may run, after one that failed; null when it may run now. */
    Instant nextAutomaticTry() {
        try {
            String last = setting(SETTING_AUTO_RENEW_LAST_FAILURE, "");
            if (last.isEmpty()) return null;
            Instant next = Instant.parse(last).plus(AFTER_FAILURE);
            return next.isAfter(clock.get()) ? next : null;
        } catch (RuntimeException e) {
            return null;   // not a time of the panel's: no wait
        }
    }

    /** The name to renew: the panel's saved host when the certificate covers it, else its subject's name. */
    private String renewalHost(CertificateInfo info) {
        String saved = setting("ssl_hostname", "");
        if (AcmeSh.name(saved) && info.subjectAltNames != null && PemTls.covers(info.subjectAltNames, saved)) return saved.toLowerCase(Locale.ROOT);
        return AcmeSh.name(info.commonName) ? info.commonName.toLowerCase(Locale.ROOT) : null;
    }

    /**
     * Builds the message with the outcome of the renewal: on success the NEW expiry, on failure how many days were left.
     */
    private String renewalSummary(CertificateResult result, long daysBefore, boolean wasExpired) {
        if (result.success) {
            CertificateInfo fresh = getCertificateInfo();
            long newDays = fresh != null && fresh.expiresAt != null ? fresh.daysUntilExpiry : -1;
            return result.message + (newDays >= 0 ? " - " + I18n.tr("server.acme.newExpiry", Map.of("n", String.valueOf(newDays))) : "");
        }
        return (wasExpired ? I18n.tr("server.acme.expiredRenew") : I18n.tr("server.acme.renewDaysLeft", Map.of("n", String.valueOf(daysBefore)))) + " " + result.message;
    }

    /** Backward-compatible -- calls checkAndRenewCertificates(false) */
    public void checkAndRenewCertificates() {
        checkAndRenewCertificates(false);
    }

    /** The installed certificate, read in Java (before: four openssl commands through a shell). Dates in UTC. */
    public CertificateInfo getCertificateInfo() {
        X509Certificate c = installedLeaf();
        if (c == null) return null;
        CertificateInfo info = new CertificateInfo();
        info.installed = true;
        info.certPath = MailCertificate.fullchain().toString();
        info.keyPath = MailCertificate.key().toString();
        info.commonName = rdn(c.getSubjectX500Principal().getName(), "CN");
        String issuer = c.getIssuerX500Principal().getName();
        String issuerOrg = rdn(issuer, "O"), issuerCn = rdn(issuer, "CN");
        if (issuerOrg != null && issuerCn != null) info.issuer = issuerOrg + " (" + issuerCn + ")";
        else info.issuer = issuerOrg != null ? issuerOrg : issuerCn;
        String org = issuerOrg == null ? "" : issuerOrg.toLowerCase(Locale.ROOT);
        info.letsEncrypt = org.contains("let's encrypt") || org.contains("lets encrypt");
        info.issuedAt = LocalDateTime.ofInstant(c.getNotBefore().toInstant(), ZoneOffset.UTC);
        info.expiresAt = LocalDateTime.ofInstant(c.getNotAfter().toInstant(), ZoneOffset.UTC);
        Instant now = Instant.now();
        info.daysUntilExpiry = (int) Math.floorDiv(Duration.between(now, c.getNotAfter().toInstant()).toSeconds(), 86400L);
        info.expired = now.isAfter(c.getNotAfter().toInstant());
        info.expiringSoon = !info.expired && info.daysUntilExpiry <= (database == null ? RENEWAL_THRESHOLD_DAYS_DEFAULT : getRenewalThresholdDays());
        List<String> names = PemTls.names(c);
        if (!names.isEmpty()) info.subjectAltNames = names;
        info.serial = c.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
        info.algorithm = c.getSigAlgName();
        return info;
    }

    /** The value of one attribute of an RFC 2253 name (CN, O), or null. Pure. */
    static String rdn(String name, String attribute) {
        try {
            for (javax.naming.ldap.Rdn r : new javax.naming.ldap.LdapName(name).getRdns())
                if (r.getType().equalsIgnoreCase(attribute)) return String.valueOf(r.getValue());
        } catch (Exception ignored) {
            // not a name that reads: no value
        }
        return null;
    }

    /** The installed certificate is its own issuer. */
    public boolean isSelfSigned() {
        X509Certificate c = installedLeaf();
        return c != null && c.getIssuerX500Principal().equals(c.getSubjectX500Principal());
    }

    /** What the page shows of the certificate's origin. {@code method} null: unchanged. */
    private void saveCertificateInfo(String mailHostname, Method method) {
        // How it was validated, for the renewal: in the settings the orders use (the database on the server).
        if (method != null && settings != null)
            settings.set(SETTING_CHALLENGE, switch (method) { case HTTP -> "http"; case CLOUDFLARE -> "cloudflare"; case MANUAL -> "dns-manual"; });
        if (database == null) return;
        try {
            int dot = mailHostname.indexOf('.');
            database.setSetting("ssl_domain", dot > 0 ? mailHostname.substring(dot + 1) : mailHostname);
            database.setSetting("ssl_hostname", mailHostname);
            database.setSetting("ssl_issued_at", LocalDateTime.now().toString());
            database.setSetting("ssl_type", "letsencrypt");
        } catch (Exception e) {
            LOGGER.warning("[ACME] certificate info not saved: " + e.getMessage());
        }
    }

    // ===================== the ACME log =====================

    /**
     * acme.sh's output of an order, in the panel's ACME log (root:wheel 0700, files 0600), the last {@link #KEPT_LOGS}
     * kept. Nothing secret is in it: acme.sh never gets a key or a token.
     */
    static void log(String what, String output) {
        if (output == null || output.isBlank()) return;
        try {
            if (!Files.exists(logs, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(logs);
            if (Files.isSymbolicLink(logs) || !Files.isDirectory(logs, LinkOption.NOFOLLOW_LINKS)) return;
            Files.setPosixFilePermissions(logs, PosixFilePermissions.fromString("rwx------"));
            String name = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").format(LocalDateTime.now(ZoneOffset.UTC)) + "-" + what + ".log";
            MailCertificate.atomic(logs.resolve(name), output.replaceAll("[^\\x09\\x0A\\x20-\\x7E]", "?"), "rw-------");
            List<Path> all;
            try (var s = Files.list(logs)) {
                all = s.filter(p -> p.getFileName().toString().endsWith(".log")).sorted().toList();
            }
            for (int i = 0; i < all.size() - KEPT_LOGS; i++) Files.deleteIfExists(all.get(i));
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[ACME] acme.sh's output not kept: " + e.getMessage());
        }
    }

    // ===================== the services =====================

    /**
     * The services that present the mail certificate, after the files have changed: each one checked and
     * reloaded on its own, then looked at live. Returns the problems (empty if everything is fine); in out, what
     * happened.
     *
     * Before, the deploy rewrote conf.d/10-ssl.conf with Dovecot 2.3 syntax and reloaded everything with
     * "service X reload 2>/dev/null || echo". On 2026-11-17, at the first real renewal on the server with Dovecot
     * 2.4, the Dovecot configuration became invalid (ssl_cert: Unknown setting), the reload was refused without
     * anyone knowing, 993 kept presenting the old certificate, and at the first restart Dovecot would not have come
     * back up. The configurations are written by the installation, and already point to these files: they are not
     * touched here.
     */
    List<String> reloadAndVerify(StringBuilder out) {
        List<String> problems = new ArrayList<>();
        Duration t = Duration.ofSeconds(60);
        List<int[]> ports = new ArrayList<>();
        List<String> portNames = new ArrayList<>();
        String certFile = MailCertificate.fullchain().toString();

        // First the configuration check and the reload; only with a good configuration does it make sense to ask which
        // file it uses (when it is broken, doveconf does not answer and it would look like "does not use the
        // certificate").
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "dovecot", "status").success()) {
            if (reloadChecked("Dovecot", "doveconf -n", "service dovecot reload", problems, out)) {
                String file = org.daemoxcp.mail.util.Shell.runShell(t,
                        "doveconf -h ssl_server_cert_file 2>/dev/null || doveconf -h ssl_cert 2>/dev/null").outputTrim();
                if (!certFile.equals(file.replaceFirst("^<", "").trim()))
                    problems.add(I18n.tr("server.acme.notUsing", Map.of("s", "Dovecot", "f", certFile)));
            }
            ports.add(new int[]{993});
            portNames.add("Dovecot");
        }
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "postfix", "status").success()) {
            if (reloadChecked("Postfix", "postfix check", "service postfix reload", problems, out)) {
                String files = org.daemoxcp.mail.util.Shell.runShell(t,
                        "postconf -h smtpd_tls_chain_files smtpd_tls_cert_file 2>/dev/null").output();
                if (files == null || !files.contains(certFile))
                    problems.add(I18n.tr("server.acme.notUsing", Map.of("s", "Postfix", "f", certFile)));
            }
            ports.add(new int[]{465});
            portNames.add("Postfix");
        }
        String sni443 = null;
        if (org.daemoxcp.mail.util.Shell.run(t, "service", "nginx", "status").success()) {
            reloadChecked("nginx", "nginx -t", "service nginx reload", problems, out);
            sni443 = sniFor443(installedCertificateNames());
            if (sni443 != null) {
                ports.add(new int[]{443});
                portNames.add("nginx");
            }
        }
        if (!problems.isEmpty()) return problems;

        // The look that counts: what whoever connects is really presented with. Dovecot reloads at a moment of its own,
        // so it retries for a few seconds before saying that it still has the previous certificate.
        String expected = serialOf(MailCertificate.fullchain());
        if (expected == null) {
            problems.add(I18n.tr("server.acme.unreadable", Map.of("f", certFile)));
            return problems;
        }
        for (int i = 0; i < ports.size(); i++) {
            int port = ports.get(i)[0];
            String sni = port == 443 ? sni443 : null;
            String seen = null;
            for (int attempt = 0; attempt < 15; attempt++) {
                seen = servedSerial("127.0.0.1", port, sni, 5000);
                if (expected.equals(seen)) break;
                try { Thread.sleep(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
            }
            out.append(portNames.get(i)).append(" on ").append(port).append(": ")
                    .append(expected.equals(seen) ? "the new certificate" : "certificate " + seen).append('\n');
            if (!expected.equals(seen))
                problems.add(I18n.tr("server.acme.stillOld", Map.of("s", portNames.get(i), "p", String.valueOf(port))));
        }
        return problems;
    }

    /**
     * The configuration check, then the reload; a refusal becomes a stated problem, never a "reloaded".
     * True if the service was reloaded. Of the check, the error (stderr) is kept, not what it prints when it goes
     * well (doveconf -n prints the whole configuration).
     */
    private static boolean reloadChecked(String name, String check, String reload, List<String> problems, StringBuilder out) {
        Duration t = Duration.ofSeconds(60);
        org.daemoxcp.mail.util.Shell.Result c = org.daemoxcp.mail.util.Shell.runShell(t, check + " 2>&1 >/dev/null");
        if (!c.success()) {
            String why = lastLine(c.outputTrim());
            out.append(name).append(": configuration refused, not reloaded: ").append(why).append('\n');
            problems.add(I18n.tr("server.acme.serviceRefused", Map.of("s", name, "e", why)));
            return false;
        }
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.runShell(t, reload + " 2>&1");
        out.append(name).append(": ").append(r.success() ? "reloaded" : "reload failed: " + lastLine(r.outputTrim())).append('\n');
        if (!r.success())
            problems.add(I18n.tr("server.acme.reloadFailed", Map.of("s", name, "e", lastLine(r.outputTrim()))));
        return r.success();
    }

    private static String lastLine(String text) {
        if (text == null || text.isBlank()) return "?";
        String[] lines = text.trim().split("\n");
        String l = lines[lines.length - 1].trim();
        return l.length() > 300 ? l.substring(0, 300) : l;
    }

    /** The name with which to ask nginx on 443 for the mail certificate: an mta-sts.* that the certificate covers. */
    static String sniFor443(List<String> names) {
        if (names == null) return null;
        for (String n : names) if (n != null && n.toLowerCase(Locale.ROOT).startsWith("mta-sts.")) return n;
        return null;
    }

    /** The serial number (hexadecimal, uppercase) of the first certificate in the file, or null. */
    static String serialOf(Path pem) {
        try (java.io.InputStream in = Files.newInputStream(pem, LinkOption.NOFOLLOW_LINKS)) {
            X509Certificate c = (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
            return c.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The serial number of the certificate presented by whoever listens on host:port (TLS straight away, like 993,
     * 465 and 443), or null. It is only read: no trust is needed to look at a certificate, and nothing is sent.
     */
    static String servedSerial(String host, int port, String sni, int timeoutMs) {
        try {
            javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            try (java.net.Socket raw = new java.net.Socket()) {
                raw.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
                raw.setSoTimeout(timeoutMs);
                try (javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, false)) {
                    if (sni != null) {
                        javax.net.ssl.SSLParameters p = s.getSSLParameters();
                        p.setServerNames(List.of(new javax.net.ssl.SNIHostName(sni)));
                        s.setSSLParameters(p);
                    }
                    s.startHandshake();
                    java.security.cert.Certificate[] chain = s.getSession().getPeerCertificates();
                    return ((X509Certificate) chain[0]).getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
                }
            }
        } catch (Exception e) {
            return null;
        }
    }

    // ============== Result Classes ==============

    public static class InstallResult {
        public final boolean success;
        public final String message;
        public final String output;

        public InstallResult(boolean success, String message, String output) {
            this.success = success;
            this.message = message;
            this.output = output;
        }
    }

    public static class CertificateResult {
        public final boolean success;
        public final String message;
        public final String output;
        /** The records of a manual order's first step; null otherwise. */
        List<AcmeOrder.Txt> records;

        public CertificateResult(boolean success, String message, String output) {
            this.success = success;
            this.message = message;
            this.output = output;
        }
    }

    public static class DeployResult {
        public final boolean success;
        public final String message;
        public final String output;

        public DeployResult(boolean success, String message, String output) {
            this.success = success;
            this.message = message;
            this.output = output;
        }
    }

    public static class CertificateInfo {
        public boolean installed;
        public String certPath;
        public String keyPath;
        public String commonName;
        public String issuer;
        public boolean letsEncrypt;
        public LocalDateTime issuedAt;
        public LocalDateTime expiresAt;
        public int daysUntilExpiry;
        public boolean expired;
        public boolean expiringSoon;
        public List<String> subjectAltNames;
        public String algorithm;
        public String serial;
    }

    public static class DnsChallengeResult {
        public final boolean success;
        public final String message;
        /** The records to write by hand: name and value. */
        public final List<AcmeOrder.Txt> records;

        public DnsChallengeResult(boolean success, String message, List<AcmeOrder.Txt> records) {
            this.success = success;
            this.message = message;
            this.records = records == null ? List.of() : List.copyOf(records);
        }
    }
}
