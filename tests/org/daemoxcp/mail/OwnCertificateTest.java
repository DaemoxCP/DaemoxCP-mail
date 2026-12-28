package org.daemoxcp.mail;

import org.daemoxcp.mail.security.PanelCertificate;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.security.TestHooks;
import org.daemoxcp.mail.security.WebmailCertificate;
import org.daemoxcp.mail.sqli.dataBaseManager;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The panel and the webmail without a certificate (26/12/2026). The menu said "the panel makes itself one", and the
 * installation gave it the mail server's, with another name and no alternative names; a panel with none did not start.
 *  1. the one made here: for its own name, valid for ten years, the key is its own, nothing left behind;
 *  2. the start: made and saved when there is none, or half of the pair; never in the place of one that is there;
 *  3. the webmail: the panel's only if it covers the webmail's name too, otherwise its own; the one made here before
 *     counts as none, so a real one of the panel's takes its place at the next installation.
 * As root, with openssl, from a folder that links src/, with a database/ folder of its own:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.OwnCertificateTest
 */
public class OwnCertificateTest {

    static int failed = 0;
    static final String NAME = "mail1.example.net", WEBMAIL = "webmail.example.org";

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static X509Certificate read(String pem) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem.getBytes()));
    }

    static Set<String> names(String pem) throws Exception {
        return read(pem).getSubjectAlternativeNames().stream().map(n -> String.valueOf(n.get(1))).collect(Collectors.toCollection(TreeSet::new));
    }

    static List<String> temporary() throws Exception {
        try (var l = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
            return l.map(p -> p.getFileName().toString()).filter(n -> n.startsWith("panel-tls-")).sorted().toList();
        }
    }

    static void openssl(Path in, String... args) throws Exception {
        String[] cmd = new String[args.length + 1];
        cmd[0] = "openssl";
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).directory(in.toFile()).redirectErrorStream(true).start();
        String said = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException(said);
    }

    /** Self-signed for that name alone, as somebody makes it with openssl. */
    static PanelCertificate.Pair selfSigned(String name) throws Exception {
        Path d = Files.createTempDirectory(Path.of("").toAbsolutePath(), "own");
        Process p = new ProcessBuilder("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=" + name,
                "-addext", "subjectAltName=DNS:" + name, "-keyout", "k.pem", "-out", "c.pem").directory(d.toFile()).redirectErrorStream(true).start();
        String said = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException(said);
        return new PanelCertificate.Pair(Files.readString(d.resolve("c.pem")), Files.readString(d.resolve("k.pem")));
    }

    /** A certificate signed by an authority, for these names, and its key. */
    static PanelCertificate.Pair signed(String names) throws Exception {
        Path d = Files.createTempDirectory(Path.of("").toAbsolutePath(), "signed");
        openssl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=Test Origin CA", "-keyout", "ca.key", "-out", "ca.crt");
        openssl(d, "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=site", "-keyout", "k.pem", "-out", "site.csr");
        Files.writeString(d.resolve("san"), "subjectAltName=" + names + "\n");
        openssl(d, "x509", "-req", "-in", "site.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30", "-extfile", "san", "-out", "c.pem");
        return new PanelCertificate.Pair(Files.readString(d.resolve("c.pem")), Files.readString(d.resolve("k.pem")));
    }

    static String saved(String column) throws Exception {
        try (var r = Main.dbManager.get_data_config()) { r.next(); return String.valueOf(r.getString(column)); }
    }

    static String read(Path f) {
        try { return Files.readString(f); } catch (java.io.IOException e) { throw new java.io.UncheckedIOException(e); }
    }

    static boolean start(String host, String certificate, String key) {
        Main.dbManager.update_panel_config(host, "2087", certificate, key, "", "kept-");
        return RootPartStart.certificateReady();
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("daemoxcp.mail.secrets.dir", Path.of("secrets").toAbsolutePath().toString());
        org.daemoxcp.mail.i18n.I18n.setProcessLanguage("en");
        Path folder = TestHooks.webmailCertificateIn(Path.of("roundcube-ssl").toAbsolutePath());
        Main.dbManager = new dataBaseManager();
        Main.dbManager.prepareAtStartup();

        System.out.println("== 1. The one made here");
        List<String> before = temporary();
        PanelCertificate.Pair own = PanelCertificate.generate(NAME);
        check("made", own != null);
        check("for its own name, and the machine itself: " + names(own.certificate()), names(own.certificate()).equals(new TreeSet<>(List.of(NAME, "localhost", "127.0.0.1", "0:0:0:0:0:0:0:1"))));
        check("nothing wrong with it for that name, the key is its own", PemTls.check("panel", NAME, own.certificate(), own.key(), Instant.now()).errors().isEmpty());
        check("  and it does not cover another", !PemTls.check("panel", "other.example.net", own.certificate(), own.key(), Instant.now()).errors().isEmpty());
        check("self-signed, and the check says so", PemTls.issuer(own.certificate()) == PemTls.Issuer.ITSELF);
        long days = ChronoUnit.DAYS.between(Instant.now(), read(own.certificate()).getNotAfter().toInstant());
        check("valid for ten years (" + days + " days)", days >= PanelCertificate.DAYS - 1 && days <= PanelCertificate.DAYS);
        check("not a certificate that can sign others", read(own.certificate()).getBasicConstraints() == -1);
        check("a new key every time", !own.key().equals(PanelCertificate.generate(NAME).key()));
        for (String none : new String[]{"0.0.0.0", "", "localhost", "evil.example/CN=x", "a.example,DNS:b.example", null})
            check("\"" + none + "\" is not a name: made for the machine itself", names(PanelCertificate.generate(none).certificate()).equals(new TreeSet<>(List.of("localhost", "127.0.0.1", "0:0:0:0:0:0:0:1"))));
        check("nothing left in the temporary folder", temporary().equals(before));

        System.out.println("\n== 2. The start of a panel without one");
        check("none: made, and the start goes on", start(NAME, "", ""));
        check("  saved, for the panel's name", names(saved("panel_ssl_cert")).contains(NAME)
                && PemTls.check("panel", NAME, saved("panel_ssl_cert"), Main.dbManager.panelTlsKey(), Instant.now()).errors().isEmpty());
        check("  the rest as it was", saved("panel_host").equals(NAME) && saved("panel_port").equals("2087") && saved("panel_sessions_prefix").equals("kept-"));
        String first = saved("panel_ssl_cert");
        check("the next start keeps it", RootPartStart.certificateReady() && saved("panel_ssl_cert").equals(first));
        check("a certificate without its key: a new pair", start(NAME, own.certificate(), "") && !saved("panel_ssl_cert").equals(own.certificate())
                && PemTls.check("panel", NAME, saved("panel_ssl_cert"), Main.dbManager.panelTlsKey(), Instant.now()).errors().isEmpty());
        PanelCertificate.Pair real = signed("DNS:" + NAME);
        check("one that is there stays", start(NAME, real.certificate(), real.key()) && saved("panel_ssl_cert").equals(real.certificate()) && Main.dbManager.panelTlsKey().equals(real.key()));

        System.out.println("\n== 3. The webmail");
        String full = folder + "/fullchain.pem", key = folder + "/privkey.pem";
        check("no paths: none", WebmailCertificate.none("", "") && WebmailCertificate.none(null, null) && WebmailCertificate.none(full, ""));
        check("paths of a file that is not there: none", WebmailCertificate.none(full, key));
        PanelCertificate.Pair both = signed("DNS:" + NAME + ",DNS:*.example.org");
        if (!"root".equals(System.getProperty("user.name"))) {
            check("this test must be run as root", false);
        } else {
            check("the panel's covers only the panel: one of its own", WebmailCertificate.first(WEBMAIL, real.certificate(), real.key(), "") == WebmailCertificate.First.MADE
                    && names(Files.readString(Path.of(full))).contains(WEBMAIL));
            check("  its key readable by root only", PosixFilePermissions.toString(Files.getPosixFilePermissions(Path.of(key))).equals("rw-------"));
            check("  and it counts as none", WebmailCertificate.none(full, key));
            check("the panel has none: one of its own", WebmailCertificate.first(WEBMAIL, "", null, null) == WebmailCertificate.First.MADE);
            check("the panel's made by itself: one of its own", WebmailCertificate.first(NAME, own.certificate(), own.key(), "") == WebmailCertificate.First.MADE);
            check("the panel's covers it too: the panel's", WebmailCertificate.first(WEBMAIL, both.certificate(), both.key(), real.certificate()) == WebmailCertificate.First.PANELS
                    && Files.readString(Path.of(full)).startsWith(both.certificate().strip()) && Files.readString(Path.of(key)).strip().equals(both.key().strip()));
            check("  with its chain after it", Files.readString(Path.of(full)).strip().endsWith(real.certificate().strip()));
            check("  which is one it was given", !WebmailCertificate.none(full, key));
            PanelCertificate.Pair given = selfSigned(WEBMAIL);
            WebmailCertificate.save(given.certificate(), given.key(), "");
            check("a self-signed one that was given is one it was given: it is not made again", !WebmailCertificate.none(full, key));
            check("the panel's with another's key: one of its own", WebmailCertificate.first(WEBMAIL, both.certificate(), own.key(), "") == WebmailCertificate.First.MADE);
        }

        System.out.println("\n== 4. The installation");
        String s = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/ServerInstallation.java"));
        check("the panel's certificate is no longer the mail server's", !s.contains("ssl/mail/fullchain.pem") && s.contains("PanelCertificate.generate(keptHost)"));
        check("the webmail's paths are kept in the configuration", s.indexOf("WebmailCertificate.first(") > 0
                && s.indexOf("updateRoundcubeConfig(roundcubeDomain", s.indexOf("WebmailCertificate.first(")) > 0);

        System.out.println("\n== 5. The tests that run it write the certificate in a folder of their own");
        // Until 26/12/2026 two of them wrote it over the test server's: the webmail there stayed with another name's.
        List<Path> running;
        try (var all = Files.walk(Path.of("tests/org"))) {
            running = all.filter(f -> f.toString().endsWith(".java") && read(f).contains("getDeclaredMethod(\"" + "installOnTurn\"")).sorted().toList();
        }
        check("the tests that run the installation's body are found (" + running.size() + ")", running.size() >= 2);
        for (Path f : running) check("  " + f.getFileName(), read(f).contains("TestHooks.webmailCertificateIn("));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
