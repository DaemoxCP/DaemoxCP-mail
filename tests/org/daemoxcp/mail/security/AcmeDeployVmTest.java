package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;

/**
 * A certificate's install, for real, on the test machine with Dovecot 2.4 (the real server's case of 17/11/2026): a
 * new certificate installed through AcmeManager (the same install every order ends with: MailCertificate, then the
 * services' checks, reloads and live look), then what the machine says.
 *
 *   1. The install reports success.
 *   2. Dovecot's conf.d/10-ssl.conf is byte for byte as before (the old deploy rewrote it with Dovecot 2.3's syntax).
 *   3. doveconf accepts the configuration.
 *   4. Dovecot (993) and Postfix (465) present the new certificate.
 *   5. With a Dovecot configuration that does not pass its check, the install is refused, said, and the previous
 *      certificate is back on 993 at once (before, the new files stayed with a service that had not reloaded).
 *   At the end everything goes back: the certificate files, the panel's copies of the previous ones, 10-ssl.conf, the
 *   services reloaded on them, and 993 presents the original certificate again.
 *
 * ONLY on a test machine, -De2e.vm=yes, as root, from the panel's folder:
 *   java -De2e.vm=yes -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeDeployVmTest
 */
public class AcmeDeployVmTest {

    static int failed = 0;
    static final Duration T = Duration.ofSeconds(60);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("SKIPPED: it needs -De2e.vm=yes (a test machine, as root): it replaces the mail certificate for a moment.");
            return;
        }
        I18n.setCurrent("en");
        Path ssl = Path.of("/usr/local/etc/ssl/mail"), conf = Path.of("/usr/local/etc/dovecot/conf.d/10-ssl.conf");
        // The certificates of now set aside in a folder made for this run (0700, a name nobody knows): until 14/12/2026
        // the fixed /var/tmp/acme-deploy-test, which anyone could make first and read the private key in.
        Path work = Files.createTempDirectory("acme-deploy-test."), saved = work.resolve("saved"), acme = work.resolve("acme");
        String host = Shell.run(T, "postconf", "-h", "myhostname").outputTrim();
        Files.createDirectories(saved);
        Files.createDirectories(acme);
        for (String f : new String[]{"fullchain.pem", "privkey.pem", "ca.pem"})
            if (Files.exists(ssl.resolve(f))) Files.copy(ssl.resolve(f), saved.resolve(f), StandardCopyOption.COPY_ATTRIBUTES);
        Files.copy(conf, saved.resolve("10-ssl.conf"), StandardCopyOption.COPY_ATTRIBUTES);
        // The panel's copies of the previous files, which every install rewrites: as they were at the end.
        Path previous = MailCertificate.previous, savedPrevious = work.resolve("previous");
        boolean hadPrevious = Files.isDirectory(previous);
        if (hadPrevious) Shell.run(T, "cp", "-Rp", previous.toString(), savedPrevious.toString());
        String before = serialOf(ssl.resolve("fullchain.pem"));
        String beforeSeen = servedSerial("127.0.0.1", 993, null, 5000);
        check("before: 993 presents the installed certificate (" + beforeSeen + ")", before != null && before.equals(beforeSeen));

        try {
            // A new certificate for the host (self-signed: pasted by hand, no trusted root is asked).
            Shell.Result made = Shell.runShell(T, "cd " + acme + " && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
                    + " -days 2 -subj /CN=" + host + " -addext subjectAltName=DNS:" + host
                    + " -keyout " + host + ".key -out " + host + ".cer 2>&1");
            check("a new certificate", made.success());
            String fresh = serialOf(acme.resolve(host + ".cer"));
            String cert = Files.readString(acme.resolve(host + ".cer")), key = Files.readString(acme.resolve(host + ".key"));

            System.out.println("\n== The install, as every order ends ==");
            AcmeManager.CertificateResult r = new AcmeManager(null).installManualCertificate(cert, key, host);
            System.out.println("  (" + r.message + ")");
            if (r.output != null) for (String l : r.output.split("\n")) if (!l.isBlank()) System.out.println("    " + l);
            check("the install reports success", r.success);
            check("Dovecot's 10-ssl.conf is byte for byte as before",
                    java.util.Arrays.equals(Files.readAllBytes(conf), Files.readAllBytes(saved.resolve("10-ssl.conf"))));
            check("doveconf accepts the configuration", Shell.runShell(T, "doveconf -n >/dev/null").success());
            check("Dovecot (993) presents the new certificate", fresh != null && fresh.equals(servedSerial("127.0.0.1", 993, null, 5000)));
            check("Postfix (465) presents the new certificate", fresh != null && fresh.equals(servedSerial("127.0.0.1", 465, null, 5000)));

            System.out.println("\n== A Dovecot configuration that does not pass its check: said, not \"deployed\" ==");
            // What the old deploy wrote: Dovecot 2.3's name, which 2.4 refuses.
            Files.writeString(conf, Files.readString(saved.resolve("10-ssl.conf")) + "ssl_cert = </usr/local/etc/ssl/mail/fullchain.pem\n");
            String fresh2 = null;
            made = Shell.runShell(T, "cd " + acme + " && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
                    + " -days 2 -subj /CN=" + host + " -addext subjectAltName=DNS:" + host + " -keyout second.key -out second.cer 2>&1");
            if (made.success()) fresh2 = serialOf(acme.resolve("second.cer"));
            AcmeManager.CertificateResult broken = new AcmeManager(null).installManualCertificate(
                    Files.readString(acme.resolve("second.cer")), Files.readString(acme.resolve("second.key")), host);
            System.out.println("  (" + broken.message + ")");
            check("the install does not report success", !broken.success);
            check("and says it is Dovecot's configuration", broken.message != null && broken.message.contains("Dovecot")
                    && broken.message.contains("its own check"));
            check("and that the new certificate was not installed, the previous one back (not \"in place\")", broken.message != null
                    && broken.message.startsWith("The new certificate was not installed") && !broken.message.contains("is in place"));
            check("the certificate installed before is back in the file", fresh != null && fresh.equals(serialOf(ssl.resolve("fullchain.pem")))
                    && fresh2 != null && !fresh2.equals(fresh));
            check("and Postfix (465) still presents it", fresh.equals(servedSerial("127.0.0.1", 465, null, 5000)));
        } finally {
            System.out.println("\n== Everything back ==");
            for (String f : new String[]{"fullchain.pem", "privkey.pem", "ca.pem"})
                if (Files.exists(saved.resolve(f))) Files.copy(saved.resolve(f), ssl.resolve(f), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
            Files.copy(saved.resolve("10-ssl.conf"), conf, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
            Shell.runShell(T, "service dovecot reload; service postfix reload; service nginx reload");
            String seen = null;
            for (int i = 0; i < 15 && !(before != null && before.equals(seen)); i++) {
                seen = servedSerial("127.0.0.1", 993, null, 5000);
                Thread.sleep(1000);
            }
            check("993 presents the original certificate again", before != null && before.equals(seen));
            check("doveconf accepts the configuration", Shell.runShell(T, "doveconf -n >/dev/null").success());
            Shell.run(T, "rm", "-rf", previous.toString());
            if (hadPrevious) Shell.run(T, "cp", "-Rp", savedPrevious.toString(), previous.toString());
            check("the panel's copies of the previous certificate as they were (" + (hadPrevious ? "kept" : "none") + ")",
                    hadPrevious == Files.isDirectory(previous));
            Shell.run(T, "rm", "-rf", work.toString());
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }

    // Copies of the deploy's own readers, so that this test also runs against the code from before the fix (whose
    // AcmeManager does not have them) and shows it red.
    static String serialOf(Path pem) {
        try (java.io.InputStream in = Files.newInputStream(pem)) {
            return ((java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(in)).getSerialNumber().toString(16).toUpperCase(java.util.Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    static String servedSerial(String host, int port, String sni, int timeoutMs) {
        try {
            javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509TrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            }}, null);
            try (javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket(host, port)) {
                s.setSoTimeout(timeoutMs);
                s.startHandshake();
                return ((java.security.cert.X509Certificate) s.getSession().getPeerCertificates()[0])
                        .getSerialNumber().toString(16).toUpperCase(java.util.Locale.ROOT);
            }
        } catch (Exception e) {
            return null;
        }
    }
}
