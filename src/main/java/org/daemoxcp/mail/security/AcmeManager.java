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
 *
 * <p>Here the orders themselves (the package, the account, the challenges, the install) and what they share; made
 * with this class and held by it (CLASS-SPLIT.md, stage 4k): the certificate in place ({@link AcmeInstalled}, in
 * {@code inPlace}), the automatic renewal ({@link AcmeRenewal}, in {@code renewal}), the Cloudflare accounts an order
 * uses ({@link AcmeCloudflare}, in {@code cloudflare}) and the order with records written by hand
 * ({@link AcmeManualOrder}, in {@code manual}).
 */
public class AcmeManager {

    static final Logger LOGGER = Logger.getLogger(AcmeManager.class.getName());

    // Renewal threshold (days before expiry to renew): default; can be overridden by a DB setting
    static final int RENEWAL_THRESHOLD_DAYS_DEFAULT = 30;

    // DB settings keys
    public static final String SETTING_AUTO_RENEW_ENABLED   = "acme_auto_renewal_enabled";
    /** When the last automatic renewal failed (ISO 8601, UTC): the next automatic try waits {@link AcmeRenewal#AFTER_FAILURE}. */
    static final String SETTING_AUTO_RENEW_LAST_FAILURE  = "acme_auto_renewal_last_failure";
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
    static final ReentrantLock ORDERS = new ReentrantLock();
    // The groups split out of this class (CLASS-SPLIT.md, stage 4k), each made with it
    public final AcmeInstalled inPlace = new AcmeInstalled(this);
    public final AcmeRenewal renewal = new AcmeRenewal(this);
    public final AcmeCloudflare cloudflare = new AcmeCloudflare(this);
    public final AcmeManualOrder manual = new AcmeManualOrder(this);

    final MailDatabase database;
    private final ScheduledExecutorService scheduler;
    final CloudflareManager cf;
    final AcmeDns.Settings settings;
    /** The services' checks, reloads and live look; the tests put their own. */
    Function<StringBuilder, List<String>> reload = inPlace::reloadAndVerify;
    /** The Cloudflare accounts, the preferred first; the tests give their own. */
    java.util.function.Supplier<List<MailDatabase.CloudflareAccount>> accounts = cloudflare::accountsInOrder;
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
            cloudflare.removeLeftovers();
            try {
                LOGGER.info("[ACME] Checking certificate status at startup...");
                renewal.checkAndRenewCertificates();
            } catch (Exception e) {
                LOGGER.warning("[ACME] Startup check failed: " + e.getMessage());
            }
        });
        scheduler.scheduleAtFixedRate(() -> {
            try {
                LOGGER.info("[ACME] Daily certificate check...");
                renewal.daily();
            } catch (Throwable e) {
                // What leaves a periodic task stops all its later runs, without a word (ScheduledExecutorService): an Error too
                LOGGER.warning("[ACME] Auto-renewal check failed: " + e);
            }
        }, 24, 24, TimeUnit.HOURS);
        LOGGER.info("[ACME] Auto-renewal scheduler started (checks at startup + daily)");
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
            out.append(r.success() ? "the package is installed\n" : "pkg install did not succeed: " + AcmeInstalled.lastLine(r.outputTrim()) + "\n");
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
        List<String> installed = inPlace.installedCertificateNames();
        if (PemTls.covers(installed, h)) for (String n : installed) if (AcmeSh.name(n)) names.add(n.toLowerCase(Locale.ROOT));
        return new ArrayList<>(names);
    }

    /** Where the DNS leads a name; replaced by the tests. */
    static volatile java.util.function.Function<String, List<String>> leadsTo = org.daemoxcp.mail.system.OutsideCheck::leadsTo;

    /**
     * The names for an order over port 80. There Let's Encrypt visits every name, and one it cannot reach fails the
     * whole order: autoconfig. and mta-sts., which the panel adds by itself, are asked for only when the DNS leads them
     * where it leads the host (25/12/2026: until then a domain without them could not have a certificate this way).
     * Those the installed certificate has are never taken away.
     */
    List<String> namesForHttp(String host) {
        List<String> names = namesFor(host), installed = inPlace.installedCertificateNames();
        List<String> here = names.size() > 1 ? leadsTo.apply(names.get(0)) : List.of();
        List<String> asked = new ArrayList<>(names.subList(0, 1));
        for (String n : names.subList(1, names.size()))
            if (installed.stream().anyMatch(n::equalsIgnoreCase) || leadsTo.apply(n).stream().anyMatch(here::contains)) asked.add(n);
        return asked;
    }

    /** The names to renew: the installed certificate's (the host first), or the host alone. */
    List<String> renewalNames(String host) {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        names.add(host.toLowerCase(Locale.ROOT));
        List<String> installed = inPlace.installedCertificateNames();
        if (PemTls.covers(installed, host)) for (String n : installed) if (AcmeSh.name(n)) names.add(n.toLowerCase(Locale.ROOT));
        return new ArrayList<>(names);
    }

    // ===================== orders =====================

    /** How a certificate is validated. */
    enum Method { HTTP, CLOUDFLARE, MANUAL }

    /** The HTTP challenge for the host's names: port 80 opened by the panel for the duration of the order. */
    public CertificateResult issueHttp(String hostname) {
        if (!AcmeSh.name(hostname)) return new CertificateResult(false, I18n.tr("server.acme.badHostname"), null);
        List<String> names = namesForHttp(hostname), left = namesFor(hostname);
        left.removeAll(names);
        CertificateResult r = order(names, Method.HTTP, "issue-http");
        return !r.success || left.isEmpty() ? r
                : new CertificateResult(true, r.message + " " + I18n.tr("server.acme.leftOut", Map.of("names", String.join(", ", left))), r.output);
    }

    /**
     * An order with its challenge, then the install. Returns the outcome with the panel's own lines; acme.sh's output
     * goes to the ACME log. Manual DNS stops after the first step (the records to write): see {@link AcmeManualOrder#generateDnsChallenge}.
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
                tokens = AcmeCloudflare.tokens(all);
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
    CertificateResult installIssued(String host, List<String> names, Method method, StringBuilder out) {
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
        inPlace.saveCertificateInfo(host, method);
        return new CertificateResult(true, I18n.tr("server.acme.issuedWithNames", Map.of("n", String.valueOf(names.size()))), out.toString());
    }

    /** A failed order: the key and request are of no use. */
    private CertificateResult failed(String host, String why, StringBuilder out) {
        AcmeKeys.forget(host);
        return new CertificateResult(false, why, out.toString());
    }

    /** Null when an order can start; otherwise why not. */
    String notReady() {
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
            inPlace.saveCertificateInfo(hostname, null);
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

    /** A setting, "" when missing; {@code remove}: deleted after being read. */
    String settingOrEmpty(String key, boolean remove) {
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

    /** The name with which to ask nginx on 443 for the mail certificate: an mta-sts.* that the certificate covers. */
    static String sniFor443(List<String> names) {
        if (names == null) return null;
        for (String n : names) if (n != null && n.toLowerCase(Locale.ROOT).startsWith("mta-sts.")) return n;
        return null;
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
