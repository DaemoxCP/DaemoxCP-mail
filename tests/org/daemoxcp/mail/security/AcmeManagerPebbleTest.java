package org.daemoxcp.mail.security;

import com.sun.net.httpserver.HttpServer;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The mail certificate's orders end to end (AcmeManager), with the real acme.sh as acme against Pebble (Let's Encrypt's
 * test server), its DNS server pebble-challtestsrv, and a Cloudflare of the test's that writes the records into it:
 * <ol>
 * <li>port 80: an order with the HTTP challenge answered by the panel (acme.sh's stateless mode), installed, its key made
 *     by root and gone after; the port in use: said, nothing left; a root the system does not trust: refused;</li>
 * <li>the services refuse the new certificate: the previous one back, the new one waiting; the page offers it instead
 *     of a new order, and it is installed after the fix;</li>
 * <li>Cloudflare: the records written by the panel, seen by the zone's name server, the order finished, the records
 *     removed; acme.sh never gets the token; a record that never shows: the order stopped, the record removed;</li>
 * <li>the renewal: through Cloudflare when the zones are found, otherwise with how it was validated (HTTP again, records
 *     by hand said), acme.sh's own file read when the panel's setting is not one of its values;</li>
 * <li>records by hand in two steps: the records given, the check before they show refused, the certificate after;</li>
 * <li>one order at a time; nothing runs while acme.sh is still in /root; a certificate pasted by hand; records left by a
 *     stopped run removed at the start; the ACME log, root's alone, the last 30 kept;</li>
 * <li>the automatic renewal: nothing while a restart is scheduled (or whether one is is not known); after one that
 *     failed, the next automatic one waits 20 hours, a check from the page does not.</li>
 * </ol>
 * As root on the FreeBSD VM, with acme.sh installed (pkg install security/acme.sh, moved to acme by the panel's start)
 * and the bench of /root/acme-bench (Pebble and pebble-challtestsrv built there), ports 14000, 15000, 5002, 8053-8056
 * free. It changes no file of the services: the certificate goes to a folder of the test's, the services' reload is the
 * test's. acme's home gets back to what it was (the bench's account and CA bundle removed).
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeManagerPebbleTest
 */
public class AcmeManagerPebbleTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Path BENCH = Path.of("/root/acme-bench");
    static final String HOST = "mail.bench.test", ZONE_ID = "0123456789abcdef0123456789abcdef", NS = "ns1.bench.test";
    static final String TOKEN = "bench-token-0123456789abcdefABCDEF";
    static final List<String> THREE = List.of(HOST, "autoconfig.bench.test", "mta-sts.bench.test");
    static final Duration T = Duration.ofSeconds(30);

    static Path base;
    static long pebblePid = -1, dnsPid = -1, leDnsPid = -1;
    static final MapSettings SETTINGS = new MapSettings();
    static final List<MailDatabase.CloudflareAccount> ACCOUNTS = new ArrayList<>();
    static final List<String> RELOADS = new ArrayList<>();
    static final List<String> ANSWER = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        if (!"root".equals(System.getProperty("user.name")) || !Files.isDirectory(BENCH) || !AcmeSh.installed()) {
            System.out.println("This test needs root, /root/acme-bench and acme.sh installed and moved to acme, on the FreeBSD VM.");
            System.exit(2);
        }
        for (int port : new int[]{14000, 15000, 5002, 8053, 8054, 8055, 8056})
            if (inUse(port)) {
                System.out.println("Port " + port + " is in use: another bench or test is running. Nothing done.");
                System.exit(2);
            }
        base = Files.createTempDirectory(Path.of("/var/tmp"), "mail-acme-pebble.");
        Files.setPosixFilePermissions(base, PosixFilePermissions.fromString("rwx--x--x"));   // acme reaches the requests and the CA bundle
        String keepServer = AcmeSh.server, keepBundle = AcmeSh.caBundle;
        Path keepOld = AcmeSh.oldProgram, keepKeys = AcmeKeys.keys, keepReq = AcmeKeys.requests, keepLogs = AcmeManager.logs;
        Path keepDir = MailCertificate.dir, keepPrev = MailCertificate.previous;
        List<Path> keepRoots = MailCertificate.systemRoots;
        Duration keepWait = AcmeDns.waitFor, keepEvery = AcmeDns.every, keepManual = AcmeManager.manualWait;
        int keepPort = AcmeDns.port, keepChallenge = AcmeUser.Challenge.port;
        AcmeDns.TxtQuestion keepTxt = AcmeDns.txt;
        AcmeDns.NsQuestion keepNs = AcmeDns.ns;
        Path keepLogConf = AcmeLog.conf, keepLogPackage = AcmeLog.packageConf;
        FakeCloudflare cf = null;
        try {
            photographAcmeHome();
            cleanAcmeHome("before");
            startBench();
            cf = new FakeCloudflare();
            AcmeSh.server = "https://localhost:14000/dir";
            AcmeSh.caBundle = base.resolve("pebble-ca.pem").toString();
            AcmeKeys.keys = base.resolve("keys");
            AcmeKeys.requests = base.resolve("requests");
            AcmeManager.logs = base.resolve("acme-logs");
            MailCertificate.dir = base.resolve("ssl");
            MailCertificate.previous = base.resolve("ssl-previous");
            AcmeUser.Challenge.port = 5002;
            AcmeDns.port = 8053;
            // The zone's name server as Cloudflare names it, answered by the bench's own on 127.0.0.1 through the
            // panel's real DNS client.
            AcmeDns.txt = (server, port, name) -> server.equals(NS) ? AcmeDns.jndi("dns://127.0.0.1:" + port, name, "TXT") : null;
            AcmeDns.ns = name -> name.endsWith("bench.test") ? List.of(NS) : List.of();
            AcmeDns.waitFor = Duration.ofSeconds(30);
            AcmeDns.every = Duration.ofSeconds(1);

            AcmeManager m = new AcmeManager(null, new CloudflareManager(null, "http://127.0.0.1:" + cf.port() + "/client/v4"), SETTINGS);
            m.reload = out -> {
                RELOADS.add(String.valueOf(installedSerial()));
                out.append("services reloaded by the test\n");
                return new ArrayList<>(ANSWER);
            };
            m.accounts = () -> new ArrayList<>(ACCOUNTS);
            // acme.sh's log rotation written in a folder of the test's, never the server's newsyslog folder
            AcmeLog.conf = base.resolve("daemoxcp-mail-acme.conf");
            AcmeLog.packageConf = base.resolve("acme.sh.conf");
            Files.copy(Path.of("/usr/local/etc/newsyslog.conf.d/acme.sh.conf.sample"), AcmeLog.packageConf);

            install(m);
            http(m);
            refusedByServices(m);
            cloudflare(m, cf);
            renewal(m, cf);
            manual(m);
            oneAtATime(m);
            rest(m, cf);
            automatic(m);
        } finally {
            if (cf != null) cf.stop();
            stopBench();
            acme("/bin/rm", "-rf", AcmeSh.certHome().resolve(HOST + "_ecc").toString());
            AcmeSh.server = keepServer; AcmeSh.caBundle = keepBundle; AcmeSh.oldProgram = keepOld;
            AcmeKeys.keys = keepKeys; AcmeKeys.requests = keepReq; AcmeManager.logs = keepLogs;
            MailCertificate.dir = keepDir; MailCertificate.previous = keepPrev; MailCertificate.systemRoots = keepRoots;
            AcmeDns.waitFor = keepWait; AcmeDns.every = keepEvery; AcmeManager.manualWait = keepManual;
            AcmeDns.port = keepPort; AcmeUser.Challenge.port = keepChallenge; AcmeDns.txt = keepTxt; AcmeDns.ns = keepNs;
            AcmeLog.conf = keepLogConf; AcmeLog.packageConf = keepLogPackage;
            cleanAcmeHome("afterwards");
            putBackAcmeHome();
            Shell.run(Duration.ofSeconds(60), "rm", "-rf", base.toString());
        }
        check("acme runs nothing any more", Shell.run(T, "pgrep", "-U", AcmeSh.USER).outputTrim().isEmpty());
        check("port 80 of the test closed", !inUse(5002));
        System.out.println(failed == 0 ? "\nALL OK" : "\nFAILED: " + failed);
        if (failed > 0) System.exit(1);
    }

    // ===================== 0. installing acme.sh =====================

    static void install(AcmeManager m) throws Exception {
        System.out.println("== 0. Installing acme.sh from the page");
        int logs = logCount();
        AcmeManager.InstallResult bad = m.installAcme("not an address");
        check("a wrong address: refused, nothing run (" + bad.message + ")", !bad.success && bad.message.equals(I18n.tr("server.acme.badEmail"))
                && logCount() == logs && SETTINGS.get(AcmeManager.SETTING_EMAIL).isEmpty());
        newAccount();
        check("  no account at the server the panel uses yet", !m.hasAccount());
        AcmeManager.InstallResult r = m.installAcme("admin@bench.test");
        System.out.println("  (" + r.message + ")");
        check("the package there, the account registered at the server the panel uses, said", r.success
                && r.message.equals(I18n.tr("server.acme.installed")) && m.hasAccount() && r.output.contains("acme.sh registered the account"));
        check("  the address kept for the orders", "admin@bench.test".equals(SETTINGS.get(AcmeManager.SETTING_EMAIL)));
        check("  acme.sh's log rotated from now on (the panel's newsyslog file)", AcmeLog.text().equals(Files.readString(AcmeLog.conf)));
        check("  acme.sh's output in the ACME log", logCount() == logs + 1);
        check("  acme.sh still in acme's hands, nothing in root's home", !Files.exists(Path.of("/root/.acme.sh"))
                && AcmeUser.layout() != null && AcmeUser.layout().asAcme());
    }

    // ===================== 1. port 80 =====================

    static void http(AcmeManager m) throws Exception {
        System.out.println("== 1. Port 80");
        java.util.function.Function<String, List<String>> dns = AcmeManager.leadsTo;
        AcmeManager.leadsTo = n -> n.equals(HOST) ? List.of("198.51.100.7", "2001:db8::7") : n.startsWith("autoconfig.") ? List.of("203.0.113.9") : List.of();
        check("autoconfig. that leads elsewhere, mta-sts. not in the DNS: the host alone asked for", m.namesForHttp(HOST).equals(List.of(HOST))
                && m.namesFor(HOST).equals(THREE));
        AcmeManager.CertificateResult alone = m.issueHttp(HOST);
        System.out.println("  (" + alone.message + ")");
        check("  issued and installed for it, and the two left out are said", alone.success
                && alone.message.equals(I18n.tr("server.acme.issuedWithNames", Map.of("n", "1")) + " "
                        + I18n.tr("server.acme.leftOut", Map.of("names", THREE.get(1) + ", " + THREE.get(2))))
                && MailCertificate.problems(List.of(HOST), Files.readString(MailCertificate.fullchain()), Files.readString(MailCertificate.key()), java.time.Instant.now(), true) == null
                && !threeNames());
        AcmeManager.leadsTo = n -> List.of("198.51.100.7");
        check("  the DNS leads them here now: all three asked for", m.namesForHttp(HOST).equals(THREE));
        RELOADS.clear();
        int logs = logCount();
        AcmeManager.CertificateResult r = m.issueHttp(HOST);
        System.out.println("  (" + r.message + ")");
        check("issued and installed, with the host's three names", r.success && r.message.equals(I18n.tr("server.acme.issuedWithNames", Map.of("n", "3"))));
        check("  the installed certificate covers " + THREE, threeNames());
        check("  its key is the installed key, a root the system trusts (Pebble's) at the end of its chain",
                MailCertificate.problems(THREE, Files.readString(MailCertificate.fullchain()), Files.readString(MailCertificate.key()),
                        java.time.Instant.now(), true) == null);
        check("  the key root:wheel 600, the chain 644", attrs(MailCertificate.key()).equals("root:wheel 600") && attrs(MailCertificate.fullchain()).equals("root:wheel 644"));
        check("  root's key and request of the order gone", !Files.exists(AcmeKeys.key(HOST)) && !Files.exists(AcmeKeys.request(HOST)));
        check("  acme never had the key: none in its folder", !acme("/bin/test", "-e", AcmeSh.folder(HOST).resolve(HOST + ".key").toString()).ok());
        check("  the panel's lines: port 80 opened, then closed", r.output.contains("port 80 opened for the order") && r.output.contains("port 80 closed"));
        check("  port 80 closed after the order", !inUse(5002));
        check("  the services reloaded once", RELOADS.size() == 1);
        check("  how it was validated kept: http", "http".equals(SETTINGS.get(AcmeManager.SETTING_CHALLENGE)));
        check("  acme.sh's output in the ACME log, root's alone, no key in it", logCount() == logs + 1
                && attrs(AcmeManager.logs).equals("root:wheel 700") && attrs(newestLog()).equals("root:wheel 600")
                && !Files.readString(newestLog()).contains("PRIVATE KEY") && Files.readString(newestLog()).contains("BEGIN CERTIFICATE"));
        check("  acme.sh's own file says it: not records, read back as http", noSetting(m, "http"));

        AcmeManager.leadsTo = n -> n.equals(HOST) ? List.of("198.51.100.7") : List.of();
        check("  out of the DNS again: still asked for, the installed certificate has them", m.namesForHttp(HOST).equals(THREE));
        AcmeManager.leadsTo = dns;

        System.out.println("\n-- port 80 in use by another program");
        BigInteger before = installedSerial();
        RELOADS.clear();
        try (ServerSocket busy = new ServerSocket()) {
            busy.bind(new InetSocketAddress(5002));
            r = m.issueHttp(HOST);
        }
        check("said (" + r.message + "), nothing installed, nothing reloaded, no key left", !r.success && r.message.equals(I18n.tr("server.acme.port80Busy"))
                && before.equals(installedSerial()) && RELOADS.isEmpty() && !Files.exists(AcmeKeys.key(HOST)));

        System.out.println("\n-- a root the system does not trust");
        List<Path> roots = MailCertificate.systemRoots;
        MailCertificate.systemRoots = List.of(base.resolve("pebble-ca.pem"));   // the bench's TLS root, not the one Pebble signs with
        r = m.issueHttp(HOST);
        MailCertificate.systemRoots = roots;
        check("refused, said (" + r.message + "), nothing installed, no key left", !r.success
                && r.message.contains("does not lead to a root the system trusts") && before.equals(installedSerial())
                && RELOADS.isEmpty() && !Files.exists(AcmeKeys.key(HOST)));
    }

    /** The panel's setting removed for a moment: what acme.sh's own file says is read back as {@code expected}. */
    static boolean noSetting(AcmeManager m, String expected) {
        String keep = SETTINGS.get(AcmeManager.SETTING_CHALLENGE);
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "x; planted");
        String saved = m.savedChallenge(HOST);
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, keep);
        return expected.equals(saved);
    }

    // ===================== 2. the services refuse it =====================

    static void refusedByServices(AcmeManager m) throws Exception {
        System.out.println("\n== 2. The services refuse the new certificate");
        BigInteger before = installedSerial();
        RELOADS.clear();
        ANSWER.add("Dovecot refused the planted certificate");
        AcmeManager.CertificateResult r = m.issueHttp(HOST);
        ANSWER.clear();
        check("not done, said with the services' words (" + r.message + ")", !r.success && r.message.contains("Dovecot refused the planted certificate"));
        check("  the previous certificate back in the file, reloaded again", before.equals(installedSerial()) && RELOADS.size() == 2
                && RELOADS.get(1).equals(before.toString()));
        check("  the new one waiting: root's key kept, acme.sh's chain for it", AcmeKeys.readKey(HOST) != null && m.pending(HOST));
        int logs = logCount();
        AcmeManager.DnsChallengeResult d = m.manual.generateDnsChallenge(HOST);
        check("  the page offers it instead of a new order (CERT_EXISTS), nothing run", !d.success && "CERT_EXISTS".equals(d.message) && logCount() == logs);
        BigInteger waiting = PemTls.certificates(AcmeSh.chain(HOST)).get(0).getSerialNumber();
        AcmeManager.DeployResult dep = m.deployCertificate(HOST);
        check("installed after the fix (" + dep.message + ")", dep.success && dep.message.equals(I18n.tr("server.acme.deployed"))
                && waiting.equals(installedSerial()));
        check("  the key gone, nothing waiting any more", AcmeKeys.readKey(HOST) == null && !m.pending(HOST)
                && m.deployCertificate(HOST).message.equals(I18n.tr("server.acme.nothingPending")));
    }

    // ===================== 3. Cloudflare =====================

    static void cloudflare(AcmeManager m, FakeCloudflare cf) throws Exception {
        System.out.println("\n== 3. Cloudflare");
        ACCOUNTS.clear();
        ACCOUNTS.add(account());
        newAccount();
        cf.posts.set(0);
        cf.deletes.set(0);
        AcmeManager.CertificateResult r = m.emitWithNames(HOST, List.of("autoconfig.bench.test", "MTA-STS.bench.test", "-bad;name"));
        System.out.println("  (" + r.message + ")");
        check("issued and installed, the names of another shape dropped", r.success && threeNames());
        check("  a record written for each name, each removed after", cf.posts.get() == 3 && cf.deletes.get() == 3 && cf.records.isEmpty());
        check("  nothing remembered", SETTINGS.get(AcmeDns.PENDING).isEmpty());
        check("  the zone's name server no longer has them", txtAt(8053, "_acme-challenge." + HOST).isEmpty());
        check("  Cloudflare asked with the account's token only", cf.tokens.equals(java.util.Set.of(TOKEN)));
        String conf = AcmeSh.acmeHome().resolve("account.conf").toString(), certs = AcmeSh.certHome().toString();
        check("  acme.sh never got the token: none in its files", !acme("/usr/bin/grep", "-rq", "CF_", conf, certs).ok()
                && !acme("/usr/bin/grep", "-rq", TOKEN, conf, certs).ok());
        check("  how it was validated kept: cloudflare", "cloudflare".equals(SETTINGS.get(AcmeManager.SETTING_CHALLENGE)));
        check("  the panel's lines: written, seen, removed", r.output.contains("written at Cloudflare") && r.output.contains("shows the records")
                && r.output.contains("the records removed"));

        System.out.println("\n-- a record that never shows on the zone's name server");
        BigInteger before = installedSerial();
        newAccount();
        cf.toDns = false;
        AcmeDns.waitFor = Duration.ofSeconds(3);
        r = m.emitWithNames(HOST, List.of());
        AcmeDns.waitFor = Duration.ofSeconds(30);
        cf.toDns = true;
        check("stopped before Let's Encrypt is asked, said naming the server (" + r.message + ")", !r.success && r.message.contains(NS));
        check("  the record removed, nothing remembered, no key left, nothing installed", cf.records.isEmpty() && SETTINGS.get(AcmeDns.PENDING).isEmpty()
                && !Files.exists(AcmeKeys.key(HOST)) && before.equals(installedSerial()));

        System.out.println("\n-- Cloudflare refuses the second record");
        newAccount();
        cf.refuseAfter = 1;
        r = m.emitWithNames(HOST, List.of("mta-sts.bench.test"));
        cf.refuseAfter = -1;
        check("said with Cloudflare's words (" + r.message + "), the first record removed", !r.success && r.message.contains("planted refusal")
                && cf.records.isEmpty() && SETTINGS.get(AcmeDns.PENDING).isEmpty() && before.equals(installedSerial()));
        ACCOUNTS.clear();
        r = m.emitWithNames(HOST, List.of());
        check("no account: said, nothing run", !r.success && r.message.equals(I18n.tr("server.acme.noCfForHost", Map.of("h", HOST))));
    }

    // ===================== 4. renewal =====================

    static void renewal(AcmeManager m, FakeCloudflare cf) throws Exception {
        System.out.println("\n== 4. The renewal");
        ACCOUNTS.add(account());
        newAccount();
        BigInteger before = installedSerial();
        AcmeManager.CertificateResult r = m.renewCertificate(HOST);
        check("the zones found: through Cloudflare (" + r.message + "), the three names kept", r.success && r.message.equals(I18n.tr("server.acme.renewedCf"))
                && !before.equals(installedSerial()) && threeNames());
        ACCOUNTS.clear();
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "http");
        before = installedSerial();
        r = m.renewCertificate(HOST);
        check("no account, validated by port 80: port 80 again (" + r.message + ")", r.success && r.message.equals(I18n.tr("server.acme.renewed"))
                && !before.equals(installedSerial()) && threeNames());
        int logs = logCount();
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "dns-manual");
        r = m.renewCertificate(HOST);
        check("records by hand: said, nothing run", !r.success && r.message.equals(I18n.tr("server.acme.manualDns")) && logCount() == logs);
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "cloudflare");
        r = m.renewCertificate(HOST);
        check("validated through Cloudflare, no account now: said, nothing run", !r.success && r.message.startsWith(I18n.tr("server.acme.renewCfFailed"))
                && logCount() == logs);
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "http");
        check("a host name of another shape: refused", !m.renewCertificate("x;rm -rf /").success && logCount() == logs);
    }

    // ===================== 5. records by hand =====================

    static void manual(AcmeManager m) throws Exception {
        System.out.println("\n== 5. Records by hand, in two steps");
        newAccount();
        AcmeManager.DnsChallengeResult d = m.manual.generateDnsChallenge(HOST, true);
        System.out.println("  (" + d.message + ")");
        check("step 1: a record for each name given", d.success && d.message.equals(I18n.tr("server.acme.txtGenerated")) && d.records.size() == 3);
        check("  kept for step 2", HOST.equals(SETTINGS.get(AcmeManager.SETTING_MANUAL_HOST)) && new JSONArray(SETTINGS.get(AcmeManager.SETTING_MANUAL_RECORDS)).length() == 3);
        BigInteger before = installedSerial();
        AcmeManager.manualWait = Duration.ofSeconds(2);
        AcmeManager.CertificateResult r = m.manual.verifyDnsAndIssue(HOST);
        check("step 2 before the records show: refused, said (" + r.message + ")", !r.success && r.message.contains(NS) && before.equals(installedSerial()));
        check("  the order still waiting: its records and key kept", !m.manual.manualPending(HOST).isEmpty() && AcmeKeys.readKey(HOST) != null);
        for (AcmeOrder.Txt t : d.records) FakeCloudflare.dns("set-txt", new JSONObject().put("host", t.name() + ".").put("value", t.value()));
        AcmeManager.manualWait = Duration.ofSeconds(20);
        r = m.manual.verifyDnsAndIssue(HOST);
        System.out.println("  (" + r.message + ")");
        check("step 2 with the records written: issued and installed", r.success && !before.equals(installedSerial()) && threeNames());
        check("  nothing kept for step 2, no key left, how it was validated kept", SETTINGS.get(AcmeManager.SETTING_MANUAL_HOST).isEmpty()
                && SETTINGS.get(AcmeManager.SETTING_MANUAL_RECORDS).isEmpty() && AcmeKeys.readKey(HOST) == null
                && "dns-manual".equals(SETTINGS.get(AcmeManager.SETTING_CHALLENGE)));
        check("  acme.sh's own file says it: dns, read back as records by hand", noSetting(m, "dns-manual"));
        for (AcmeOrder.Txt t : d.records) FakeCloudflare.dns("clear-txt", new JSONObject().put("host", t.name() + "."));
        check("step 2 again: nothing waiting", !m.manual.verifyDnsAndIssue(HOST).success);
        SETTINGS.set(AcmeManager.SETTING_MANUAL_HOST, HOST);
        SETTINGS.set(AcmeManager.SETTING_MANUAL_RECORDS, "[{\"name\":\"_acme-challenge.x; touch /tmp/planted #\",\"value\":\"" + "A".repeat(43) + "\"}]");
        r = m.manual.verifyDnsAndIssue(HOST);
        check("planted records: not an order's, refused, nothing run", !r.success && r.message.equals(I18n.tr("server.acme.noChallenge"))
                && !Files.exists(Path.of("/tmp/planted")));
        SETTINGS.set(AcmeManager.SETTING_MANUAL_HOST, "");
        SETTINGS.set(AcmeManager.SETTING_MANUAL_RECORDS, "");
    }

    // ===================== 6. one order at a time =====================

    static void oneAtATime(AcmeManager m) throws Exception {
        System.out.println("\n== 6. One order at a time");
        AcmeManager.CertificateResult[] first = new AcmeManager.CertificateResult[1];
        Thread t = new Thread(() -> first[0] = m.issueHttp(HOST));
        t.start();
        for (int i = 0; i < 500 && !Files.exists(AcmeKeys.key(HOST)) && t.isAlive(); i++) Thread.sleep(20);
        AcmeManager.CertificateResult second = m.manual.verifyDnsAndIssue(HOST);
        AcmeManager.DeployResult third = m.deployCertificate(HOST);
        AcmeManager.CertificateResult fourth = new AcmeManager(null).installManualCertificate("-----BEGIN CERTIFICATE-----\nx\n", "-----BEGIN PRIVATE KEY-----\nx\n", HOST);
        t.join();
        String busy = I18n.tr("server.acme.busy");
        check("while an order runs, every other one is told to wait", busy.equals(second.message) && busy.equals(third.message) && busy.equals(fourth.message));
        check("  and the running order ends well", first[0] != null && first[0].success);

        System.out.println("\n-- acme.sh still in /root (an earlier version, the start has not moved it yet)");
        Path old = Files.writeString(base.resolve("old-acme.sh"), "#!/bin/sh\n");
        AcmeSh.oldProgram = old;
        int logs = logCount();
        AcmeManager.CertificateResult r = m.issueHttp(HOST);
        AcmeSh.oldProgram = Path.of(AcmeUser.OLD_HOME, "acme.sh");
        check("nothing runs, said (" + r.message + ")", !r.success && r.message.equals(I18n.tr("server.acme.notMovedYet")) && logCount() == logs
                && !Files.exists(AcmeKeys.key(HOST)));
    }

    // ===================== 7. the rest =====================

    static void rest(AcmeManager m, FakeCloudflare cf) throws Exception {
        System.out.println("\n== 7. A certificate pasted by hand");
        Path w = Files.createDirectories(base.resolve("pasted"));
        Shell.Result made = Shell.runShell(T, "cd '" + w + "' && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem"
                + " -days 3 -subj /CN=" + HOST + " -addext subjectAltName=DNS:" + HOST + " 2>&1");
        check("made", made.success());
        String cert = Files.readString(w.resolve("c.pem")), key = Files.readString(w.resolve("k.pem"));
        AcmeManager.CertificateResult r = m.installManualCertificate(cert, key, HOST);
        check("an EC pair installed (" + r.message + ")", r.success && installedSerial().equals(PemTls.certificates(cert).get(0).getSerialNumber()));
        check("  nothing to renew it with any more", SETTINGS.get(AcmeManager.SETTING_CHALLENGE).isEmpty());
        r = m.installManualCertificate(cert, key, "other.bench.test");
        check("a certificate that does not cover the name: refused, said", !r.success && r.message.contains("other.bench.test"));

        System.out.println("\n== 8. Records left by a stopped run, removed at the start");
        String value = "Q8wZ0yA4ycP4mJ1oWb0h1gX6tqzY1d9V6m9GQkNrVhA";
        String id = cf.put("_acme-challenge." + HOST, value);
        String spf = cf.put("bench.test", "v=spf1 -all");
        ACCOUNTS.add(account());
        SETTINGS.set(AcmeDns.PENDING, new JSONArray()
                .put(new JSONObject().put("account", 1).put("zone", ZONE_ID).put("zoneName", "bench.test").put("name", "_acme-challenge." + HOST).put("value", value).put("record", id))
                .put(new JSONObject().put("account", 1).put("zone", ZONE_ID).put("zoneName", "bench.test").put("name", "bench.test").put("value", value).put("record", spf))
                .toString());
        m.cloudflare.removeLeftovers();
        check("the order's record removed, forgotten", !cf.records.containsKey(id) && SETTINGS.get(AcmeDns.PENDING).isEmpty());
        check("  an entry naming another record: dropped, that record untouched", cf.records.containsKey(spf));
        cf.records.clear();

        System.out.println("\n== 9. The ACME log keeps the last " + AcmeManager.KEPT_LOGS);
        for (int i = 0; i < 35; i++) Files.writeString(AcmeManager.logs.resolve(String.format("20000101-0000%02d-000-old.log", i)), "old\n");
        AcmeManager.log("test", "the newest\n");
        List<Path> all;
        try (var s = Files.list(AcmeManager.logs)) { all = s.sorted().toList(); }
        check("30 kept, the newest among them", all.size() == AcmeManager.KEPT_LOGS && Files.readString(all.get(all.size() - 1)).equals("the newest\n"));
    }

    // ===================== 10. the automatic renewal =====================

    static void automatic(AcmeManager m) throws Exception {
        System.out.println("\n== 10. The automatic renewal");
        // The certificate pasted in 7 ends in 3 days: due.
        ACCOUNTS.clear();
        SETTINGS.set(AcmeManager.SETTING_CHALLENGE, "http");
        int logs = logCount();
        BigInteger before = installedSerial();
        m.restart = () -> new org.daemoxcp.mail.system.RestartLock.State(true, System.currentTimeMillis() + 60_000, true);
        AcmeManager.CertificateResult r = m.renewal.checkAndRenewCertificates(false);
        check("a restart scheduled: nothing run, said (" + r.message + ")", !r.success && r.message.equals(I18n.tr("server.acme.restartAhead"))
                && logCount() == logs && before.equals(installedSerial()) && m.renewal.getLastCheckResult().startsWith("SKIP|"));
        check("  a check from the page neither", m.renewal.checkAndRenewCertificates(true).message.equals(I18n.tr("server.acme.restartAhead")) && logCount() == logs);
        m.restart = () -> org.daemoxcp.mail.system.RestartLock.State.UNKNOWN;
        check("whether one is scheduled not known: nothing run", m.renewal.checkAndRenewCertificates(false).message.equals(I18n.tr("server.acme.restartAhead"))
                && logCount() == logs);
        m.restart = () -> org.daemoxcp.mail.system.RestartLock.State.NONE;

        SETTINGS.set("ssl_type", "manual");   // as installManualCertificate leaves it in the panel's settings
        String own = I18n.tr("server.acme.ownCert", Map.of("n", "@", "cn", HOST)).split("@")[0];
        r = m.renewal.checkAndRenewCertificates(false);
        check("the administrator's own certificate, due: never replaced by itself, said (" + r.message + ")", r.message.startsWith(own)
                && logCount() == logs && before.equals(installedSerial()) && m.renewal.getLastCheckResult().startsWith("INFO|"));
        check("  nor by a check from the page", m.renewal.checkAndRenewCertificates(true).message.startsWith(own) && before.equals(installedSerial()));
        SETTINGS.set("ssl_type", "");

        r = null;
        try (ServerSocket busy = new ServerSocket()) {
            busy.bind(new InetSocketAddress(5002));
            r = m.renewal.checkAndRenewCertificates(false);
        }
        String failure = SETTINGS.get(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE);
        check("an automatic renewal that fails: said, its time kept (" + failure + ")", !r.success && r.message.equals(I18n.tr("server.acme.port80Busy"))
                && !failure.isEmpty() && m.renewal.getLastCheckResult().startsWith("FAIL|"));
        logs = logCount();
        r = m.renewal.checkAndRenewCertificates(false);
        check("the next automatic one within 20 hours: nothing run, said with when (" + r.message + ")", !r.success
                && r.message.startsWith(I18n.tr("server.acme.retryLater", Map.of("at", "")).substring(0, 30)) && logCount() == logs);
        // no failure time kept (the check above is red then): the waits below are measured from now, and stay red
        java.time.Instant keep = failure.isEmpty() ? java.time.Instant.now() : java.time.Instant.parse(failure);
        m.clock = () -> keep.plus(Duration.ofHours(19));
        check("  after 19 hours still waiting", m.renewal.nextAutomaticTry() != null);
        m.clock = () -> keep.plus(Duration.ofHours(21));
        check("  after 21 hours it may run", m.renewal.nextAutomaticTry() == null);
        m.clock = java.time.Instant::now;
        SETTINGS.set(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE, "not a time");
        check("  a failure time of another shape: no wait", m.renewal.nextAutomaticTry() == null);
        SETTINGS.set(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE, failure);
        r = m.renewal.checkAndRenewCertificates(true);
        check("a check from the page tries at once, and renews (" + r.message + ")", r.success && !before.equals(installedSerial()));
        check("  the failure's time forgotten, the renewal's kept", SETTINGS.get(AcmeManager.SETTING_AUTO_RENEW_LAST_FAILURE).isEmpty()
                && !m.renewal.getLastRenewalTime().isEmpty());
        r = m.renewal.checkAndRenewCertificates(false);
        check("a certificate far from its end (Pebble gives years): nothing run, said", r.success && m.renewal.getLastCheckResult().startsWith("OK|") && r.output == null);
        SETTINGS.set(AcmeManager.SETTING_AUTO_RENEW_ENABLED, "0");
        check("the automatic renewal turned off: skipped", m.renewal.checkAndRenewCertificates(false).message.equals(I18n.tr("server.acme.autoOff")));
        SETTINGS.set(AcmeManager.SETTING_AUTO_RENEW_ENABLED, "");
    }

    // ===================== the bench =====================

    static void startBench() throws Exception {
        Files.copy(BENCH.resolve("pebble.minica.pem"), base.resolve("pebble-ca.pem"), StandardCopyOption.REPLACE_EXISTING);
        Files.setPosixFilePermissions(base.resolve("pebble-ca.pem"), PosixFilePermissions.fromString("rw-r--r--"));
        Path dnsPidFile = base.resolve("dns.pid"), leDnsPidFile = base.resolve("le-dns.pid"), pebblePidFile = base.resolve("pebble.pid");
        // The zone's name server (8053), and the one Pebble asks (8054): the same records, written into both.
        Shell.run(T, "/usr/sbin/daemon", "-f", "-p", dnsPidFile.toString(), "-o", base.resolve("dns.log").toString(),
                BENCH.resolve("bin/pebble-challtestsrv").toString(), "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", "127.0.0.1:8053",
                "-management", "127.0.0.1:8055", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "");
        Shell.run(T, "/usr/sbin/daemon", "-f", "-p", leDnsPidFile.toString(), "-o", base.resolve("le-dns.log").toString(),
                BENCH.resolve("bin/pebble-challtestsrv").toString(), "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", "127.0.0.1:8054",
                "-management", "127.0.0.1:8056", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "");
        Shell.run(T, "/usr/sbin/daemon", "-f", "-p", pebblePidFile.toString(), "-o", base.resolve("pebble.log").toString(),
                "/usr/bin/env", "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0",
                BENCH.resolve("bin/pebble").toString(), "-config", BENCH.resolve("pebble-config.json").toString(), "-dnsserver", "127.0.0.1:8054");
        dnsPid = pid(dnsPidFile);
        leDnsPid = pid(leDnsPidFile);
        pebblePid = pid(pebblePidFile);
        String root = "";
        for (int i = 0; i < 50 && !root.contains("BEGIN CERTIFICATE"); i++) {
            Thread.sleep(200);
            root = Shell.run(Duration.ofSeconds(10), "/usr/local/bin/curl", "-s", "--cacert", base.resolve("pebble-ca.pem").toString(),
                    "https://localhost:15000/roots/0").output();
        }
        MailCertificate.systemRoots = List.of(Files.writeString(base.resolve("roots.pem"), root));
        check("the bench: Pebble (pid " + pebblePid + "), the zone's name server (pid " + dnsPid + "), the one Pebble asks (pid " + leDnsPid
                + "), Pebble's root read", root.contains("BEGIN CERTIFICATE") && pebblePid > 0 && dnsPid > 0 && leDnsPid > 0);
    }

    static long pid(Path file) throws Exception {
        for (int i = 0; i < 50; i++) {
            String t = Files.isRegularFile(file) ? Files.readString(file).trim() : "";
            if (t.matches("[0-9]{1,9}")) return Long.parseLong(t);
            Thread.sleep(100);
        }
        return -1;
    }

    /** The bench's three programs stopped by the PIDs daemon wrote, and nothing else. */
    static void stopBench() {
        for (long pid : new long[]{pebblePid, dnsPid, leDnsPid}) {
            if (pid <= 0) continue;
            ProcessHandle.of(pid).ifPresent(p -> {
                p.destroy();
                try { p.onExit().get(10, java.util.concurrent.TimeUnit.SECONDS); } catch (Exception e) { System.out.println("  (" + pid + " still running)"); }
            });
        }
    }

    /** acme's home without what the bench leaves: the CA bundle acme.sh saves in account.conf, the account at Pebble. */
    static void cleanAcmeHome(String when) {
        Path conf = AcmeSh.acmeHome().resolve("account.conf");
        acme("/usr/bin/sed", "-i", "", "/^CA_BUNDLE=/d", conf.toString());
        newAccount();
        String text = acme("/bin/cat", conf.toString()).output();
        check("acme's home without the bench's CA bundle and account " + when, !text.contains("CA_BUNDLE")
                && !acme("/bin/test", "-e", AcmeSh.acmeHome().resolve("ca/localhost").toString()).ok());
    }

    /**
     * acme.sh's account at Pebble removed (as acme): the next order registers a new one, with no validation to reuse, so
     * it asks for a record for every name. Pebble reuses a valid one 1 time in 100 even with PEBBLE_AUTHZREUSE=0.
     */
    // acme's home as it was before the test: its entries, account.conf byte for byte (acme.sh adds lines to it at its
    // first run), and acme.sh's own log cut back to its length (acme.sh only appends to it).
    static final String KEEP_CONF = "account.conf.test-keep";
    static final List<String> ACME_HOME_BEFORE = new ArrayList<>();
    static String acmeConfBefore, acmeLogSize;

    static void photographAcmeHome() {
        Path home = AcmeSh.acmeHome(), conf = home.resolve("account.conf"), keep = home.resolve(KEEP_CONF);
        // A copy left by a run that was stopped: it is the original, back first.
        if (acme("/bin/test", "-f", keep.toString()).ok()) acme("/bin/mv", "-f", keep.toString(), conf.toString());
        ACME_HOME_BEFORE.clear();
        for (String n : acme("/bin/ls", "-A", home.toString()).output().split("\n")) if (!n.isBlank()) ACME_HOME_BEFORE.add(n.strip());
        acmeConfBefore = acme("/sbin/sha256", "-q", conf.toString()).output().strip();
        acmeLogSize = acme("/usr/bin/stat", "-f", "%z", AcmeLog.LOG).output().strip();
        check("acme's home photographed (" + ACME_HOME_BEFORE.size() + " entries)", !ACME_HOME_BEFORE.isEmpty()
                && acme("/bin/cp", "-p", conf.toString(), keep.toString()).ok());
    }

    static void putBackAcmeHome() {
        Path home = AcmeSh.acmeHome(), conf = home.resolve("account.conf"), keep = home.resolve(KEEP_CONF);
        acme("/bin/mv", "-f", keep.toString(), conf.toString());
        for (String n : acme("/bin/ls", "-A", home.toString()).output().split("\n"))
            if (!n.isBlank() && !ACME_HOME_BEFORE.contains(n.strip())) acme("/bin/rm", "-rf", home.resolve(n.strip()).toString());
        if (acmeLogSize != null && acmeLogSize.matches("[0-9]+")) acme("/usr/bin/truncate", "-s", acmeLogSize, AcmeLog.LOG);
        List<String> now = new ArrayList<>();
        for (String n : acme("/bin/ls", "-A", home.toString()).output().split("\n")) if (!n.isBlank()) now.add(n.strip());
        check("acme's home as it was: the same entries, account.conf byte for byte, acme.sh's log its length again",
                now.equals(ACME_HOME_BEFORE) && acme("/sbin/sha256", "-q", conf.toString()).output().strip().equals(acmeConfBefore)
                        && acme("/usr/bin/stat", "-f", "%z", AcmeLog.LOG).output().strip().equals(acmeLogSize));
    }

    static void newAccount() {
        acme("/bin/rm", "-rf", AcmeSh.acmeHome().resolve("ca/localhost").toString());
    }

    static AcmeSh.Run acme(String... cmd) {
        return AcmeSh.asAcme(T, cmd);
    }

    // ===================== small pieces =====================

    static MailDatabase.CloudflareAccount account() {
        MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
        a.id = 1;
        a.apiToken = TOKEN;
        return a;
    }

    static boolean inUse(int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 300);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static BigInteger installedSerial() {
        java.security.cert.X509Certificate c = AcmeManager.installedLeaf();
        return c == null ? BigInteger.ZERO : c.getSerialNumber();
    }

    /** The installed certificate covers the host's three names, and only them (Pebble puts them in its own order). */
    static boolean threeNames() {
        List<String> n = installedNames();
        return n.size() == 3 && new java.util.HashSet<>(n).equals(new java.util.HashSet<>(THREE));
    }

    static List<String> installedNames() {
        java.security.cert.X509Certificate c = AcmeManager.installedLeaf();
        return c == null ? List.of() : PemTls.names(c);
    }

    static List<String> txtAt(int port, String name) {
        List<String> v = AcmeDns.jndi("dns://127.0.0.1:" + port, name, "TXT");
        return v == null ? List.of("(no answer)") : v;
    }

    static int logCount() throws Exception {
        if (!Files.isDirectory(AcmeManager.logs)) return 0;
        try (var s = Files.list(AcmeManager.logs)) { return (int) s.count(); }
    }

    static Path newestLog() throws Exception {
        try (var s = Files.list(AcmeManager.logs)) { return s.sorted().reduce((a, b) -> b).orElseThrow(); }
    }

    static String attrs(Path p) {
        return Shell.run(Duration.ofSeconds(10), "stat", "-f", "%Su:%Sg %Lp", p.toString()).outputTrim();
    }

    static final class MapSettings implements AcmeDns.Settings {
        final Map<String, String> m = new ConcurrentHashMap<>();
        @Override public String get(String key) { return m.getOrDefault(key, ""); }
        @Override public void set(String key, String value) { if (value == null || value.isEmpty()) m.remove(key); else m.put(key, value); }
    }

    /**
     * Cloudflare's API as the panel uses it for an order, on 127.0.0.1: the zones, the zone's name servers, the TXT
     * records of a name, a record made (and written into both name servers of the bench) or removed.
     */
    static final class FakeCloudflare {
        final HttpServer server;
        final Map<String, JSONObject> records = new ConcurrentHashMap<>();
        final java.util.Set<String> tokens = ConcurrentHashMap.newKeySet();
        final AtomicInteger posts = new AtomicInteger(), deletes = new AtomicInteger(), ids = new AtomicInteger();
        volatile int refuseAfter = -1;
        volatile boolean toDns = true;

        FakeCloudflare() throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/client/v4/", ex -> {
                String auth = ex.getRequestHeaders().getFirst("Authorization");
                String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7) : "";
                tokens.add(token);
                String path = ex.getRequestURI().getPath().substring("/client/v4".length()), q = ex.getRequestURI().getRawQuery();
                JSONObject out;
                try {
                    out = answer(token, ex.getRequestMethod(), path, q == null ? "" : java.net.URLDecoder.decode(q, StandardCharsets.UTF_8),
                            new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                } catch (Exception e) {
                    out = error(String.valueOf(e));
                }
                byte[] b = out.toString().getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
                ex.close();
            });
            server.start();
        }

        int port() { return server.getAddress().getPort(); }

        void stop() { server.stop(0); }

        static JSONObject ok(Object result) {
            return new JSONObject().put("success", true).put("result", result).put("result_info", new JSONObject().put("total_pages", 1));
        }

        static JSONObject error(String m) {
            return new JSONObject().put("success", false).put("errors", new JSONArray().put(new JSONObject().put("code", 1004).put("message", m)));
        }

        static String param(String q, String name) {
            for (String p : q.split("&")) if (p.startsWith(name + "=")) return p.substring(name.length() + 1);
            return null;
        }

        /** A record put there by hand (as by an earlier run): its id. */
        String put(String name, String value) {
            String id = String.format("%032x", ids.incrementAndGet() + 0xdef000L);
            records.put(id, new JSONObject().put("id", id).put("type", "TXT").put("name", name).put("content", "\"" + value + "\""));
            return id;
        }

        JSONObject answer(String token, String method, String path, String q, String body) throws Exception {
            if (!token.equals(TOKEN)) return error("Invalid API token");
            if (method.equals("GET") && path.equals("/zones")) {
                String name = param(q, "name");
                JSONArray a = new JSONArray();
                if ("bench.test".equals(name)) a.put(new JSONObject().put("id", ZONE_ID).put("name", "bench.test"));
                return ok(a);
            }
            if (method.equals("GET") && path.equals("/zones/" + ZONE_ID))
                return ok(new JSONObject().put("id", ZONE_ID).put("name", "bench.test").put("name_servers", new JSONArray(List.of(NS))));
            String recs = "/zones/" + ZONE_ID + "/dns_records";
            if (method.equals("GET") && path.equals(recs)) {
                String name = param(q, "name");
                JSONArray a = new JSONArray();
                for (JSONObject r : records.values()) if (name == null || r.getString("name").equals(name)) a.put(r);
                return ok(a);
            }
            if (method.equals("POST") && path.equals(recs)) {
                JSONObject r = new JSONObject(body);
                if (refuseAfter >= 0 && records.size() >= refuseAfter) return error("planted refusal");
                if (!r.optString("type").equals("TXT")) return error("only TXT in the bench");
                for (JSONObject o : records.values())   // as Cloudflare: code 81058
                    if (o.getString("name").equals(r.getString("name")) && o.getString("content").equals(r.getString("content")))
                        return error("An identical record already exists.");
                posts.incrementAndGet();
                String id = String.format("%032x", ids.incrementAndGet() + 0xabc000L);
                r.put("id", id).put("proxied", false);
                records.put(id, r);
                if (toDns) dns("set-txt", new JSONObject().put("host", r.getString("name") + ".").put("value", unquoted(r.getString("content"))));
                return ok(r);
            }
            if (method.equals("DELETE") && path.startsWith(recs + "/")) {
                deletes.incrementAndGet();
                JSONObject r = records.remove(path.substring(recs.length() + 1));
                if (r == null) return error("no such record");
                dns("clear-txt", new JSONObject().put("host", r.getString("name") + "."));
                return ok(new JSONObject().put("id", r.getString("id")));
            }
            return error("not in the bench: " + method + " " + path);
        }

        static String unquoted(String v) {
            return v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"") ? v.substring(1, v.length() - 1) : v;
        }

        /** A record put in (or taken out of) both name servers of the bench: the zone's (8055) and the one Pebble asks (8056). */
        static void dns(String what, JSONObject body) {
            for (int mgmt : new int[]{8055, 8056})
                Shell.run(Duration.ofSeconds(10), "/usr/local/bin/curl", "-s", "-X", "POST", "-d", body.toString(), "http://127.0.0.1:" + mgmt + "/" + what);
        }
    }
}
