package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * The panel's certificate checked before the terminal menu saves it, and read the way the TLS server reads it (PemTls).
 * Certificates and keys are made here with openssl (FreeBSD base):
 *  1. a certificate signed by a small CA and its key, for the panel's name: saved, with what it covers, the issuer,
 *     the expiry and the CA chain (one made a second ago is valid: ten minutes of clock skew are tolerated);
 *  2. a wildcard covers one label only; another name, expired, not valid yet, a key that is not the certificate's, an
 *     unreadable chain: refused; an IP address or 0.0.0.0 as the panel's name and a self-signed certificate: warnings;
 *  3. the key formats: PKCS#8 RSA, PKCS#1 RSA (1024, 2048 and 4096 bits: every DER length form), PKCS#8 EC and SEC1 EC
 *     (BEGIN EC PRIVATE KEY, never read before); each one also loads into a TLS key store like the server's;
 *  4. paths: a path is told from a pasted PEM, a PEM file is read, a link and a file without PEM are refused.
 * Needs openssl: on the VM.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PemTlsTest
 */
public class PemTlsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path dir;

    static void openssl(String... args) throws Exception {
        String[] cmd = new String[args.length + 1];
        cmd[0] = "openssl";
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) throw new IllegalStateException("openssl " + String.join(" ", args) + ": " + out);
    }

    static String read(String f) throws Exception { return Files.readString(dir.resolve(f)); }

    /** The key loads into a key store with its certificate and makes a TLS context, as SSLMailServer does. */
    static boolean loadsLikeTheServer(String cert, String key) {
        try {
            var chain = PemTls.certificates(cert);
            var pk = PemTls.privateKey(PemTls.normalize(key));
            java.security.KeyStore ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setKeyEntry("server-key", pk, new char[0], chain.toArray(new java.security.cert.Certificate[0]));
            javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, new char[0]);
            javax.net.ssl.SSLContext.getInstance("TLS").init(kmf.getKeyManagers(), null, null);
            return true;
        } catch (Exception e) {
            System.out.println("         " + e);
            return false;
        }
    }

    public static void main(String[] args) throws Exception {
        // The console's texts are read in English here
        org.daemoxcp.mail.i18n.I18n.setProcessLanguage("en");
        dir = Files.createTempDirectory("panel-pem-test");
        try {
            run();
        } finally {
            try (var w = Files.walk(dir)) { w.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete()); }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void run() throws Exception {
        // A small CA and a certificate signed by it, like an Origin Certificate (issuer != subject).
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=Test Origin CA",
                "-keyout", "ca.key", "-out", "ca.crt");
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=example.com", "-keyout", "site.key", "-out", "site.csr");
        Files.writeString(dir.resolve("san.ext"), "subjectAltName=DNS:*.example.com,DNS:example.com\n");
        openssl("x509", "-req", "-in", "site.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30",
                "-extfile", "san.ext", "-out", "site.crt");
        Instant now = Instant.now();

        System.out.println("== 1. A certificate, its key and its chain for the panel's name");
        PemTls.Check c = PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), read("ca.crt"), now);
        String info = String.join("|", c.info());
        check("saved: no error, no warning (" + c.errors() + c.warnings() + ")", c.ok() && c.warnings().isEmpty());
        check("  it says what it covers, the issuer, the expiry, the chain, the key", info.contains("*.example.com")
                && info.contains("Test Origin CA") && info.contains("Valid until") && info.contains("CA chain: 1")
                && info.contains("belongs to the certificate"));
        check("without a chain: saved, no chain line", PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), "", now).ok()
                && PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), null, now).info().stream().noneMatch(l -> l.contains("CA chain")));
        check("a PEM pasted with CRLF and spaces at the line ends: saved",
                PemTls.check("panel", "panel.example.com", read("site.crt").replace("\n", "  \r\n"), read("site.key").replace("\n", "\r\n"), "", now).ok());

        System.out.println("\n== 2. What is refused, what is warned");
        check("the bare domain is covered (listed)", PemTls.check("panel", "example.com", read("site.crt"), read("site.key"), "", now).ok());
        check("a wildcard covers one label only: a.b.example.com refused",
                !PemTls.check("panel", "a.b.example.com", read("site.crt"), read("site.key"), "", now).ok());
        check("another domain refused, naming what it covers",
                PemTls.check("panel", "panel.example.net", read("site.crt"), read("site.key"), "", now).errors().stream()
                        .anyMatch(e -> e.contains("does not cover the panel name panel.example.net") && e.contains("*.example.com")));
        check("expired refused", PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), "", now.plus(60, ChronoUnit.DAYS))
                .errors().stream().anyMatch(e -> e.contains("expired")));
        check("not valid yet refused", PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), "", now.minus(2, ChronoUnit.DAYS))
                .errors().stream().anyMatch(e -> e.contains("not valid yet")));
        check("a server clock five minutes behind: still saved",
                PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"), "", now.minus(5, ChronoUnit.MINUTES)).ok());
        check("a key that is not the certificate's refused", PemTls.check("panel", "panel.example.com", read("site.crt"), read("ca.key"), "", now)
                .errors().stream().anyMatch(e -> e.contains("not the certificate's")));
        check("garbage instead of a certificate refused", !PemTls.check("panel", "panel.example.com", "hello", read("site.key"), "", now).ok());
        check("garbage instead of a key refused", PemTls.check("panel", "panel.example.com", read("site.crt"), "hello", "", now)
                .errors().stream().anyMatch(e -> e.contains("cannot be read")));
        check("an unreadable chain refused", PemTls.check("panel", "panel.example.com", read("site.crt"), read("site.key"),
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", now).errors().stream().anyMatch(e -> e.contains("CA chain cannot be read")));
        c = PemTls.check("panel", "0.0.0.0", read("site.crt"), read("site.key"), "", now);
        check("0.0.0.0 as the panel's name: saved with one warning", c.ok() && c.warnings().size() == 1
                && c.warnings().get(0).contains("not a domain name"));
        // The panel's own self-signed certificate (PanelCertificate) for an address: IP SANs listed, two warnings
        // Who issued it (25/12/2026): as Cloudflare names its Origin Server's authority, whose certificates only its proxy trusts.
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/C=US/O=CloudFlare, Inc./OU=CloudFlare Origin SSL Certificate Authority",
                "-keyout", "origin.key", "-out", "origin.crt");
        openssl("x509", "-req", "-in", "site.csr", "-CA", "origin.crt", "-CAkey", "origin.key", "-CAcreateserial", "-days", "30", "-out", "for-the-proxy.crt");
        check("issued by Cloudflare's Origin Server, by itself, by anybody else, unreadable", PemTls.issuer(read("for-the-proxy.crt")) == PemTls.Issuer.CLOUDFLARE_PROXY
                && PemTls.issuer(read("ca.crt")) == PemTls.Issuer.ITSELF && PemTls.issuer(read("site.crt")) == PemTls.Issuer.OTHER
                && PemTls.issuer("-----BEGIN CERTIFICATE-----") == PemTls.Issuer.OTHER);

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=192.0.2.10",
                "-addext", "subjectAltName=IP:192.0.2.10,DNS:localhost,IP:127.0.0.1", "-keyout", "self.key", "-out", "self.crt");
        c = PemTls.check("panel", "192.0.2.10", read("self.crt"), read("self.key"), "", now);
        check("self-signed for an IP address: saved, warnings for the name and for self-signed, the addresses listed",
                c.ok() && c.warnings().size() == 2 && c.warnings().stream().anyMatch(w -> w.contains("self-signed"))
                        && String.join("|", c.info()).contains("192.0.2.10"));

        System.out.println("\n== 3. Key formats, read as the server reads them");
        for (String bits : new String[]{"1024", "2048", "4096"}) {
            openssl("genrsa", "-traditional", "-out", "pkcs1-" + bits + ".key", bits);
            openssl("req", "-x509", "-key", "pkcs1-" + bits + ".key", "-days", "30", "-subj", "/CN=panel.example.com",
                    "-addext", "subjectAltName=DNS:panel.example.com", "-out", "pkcs1-" + bits + ".crt");
            check("PKCS#1 RSA " + bits + " (BEGIN RSA PRIVATE KEY): matched and loaded", read("pkcs1-" + bits + ".key").contains("BEGIN RSA PRIVATE KEY")
                    && PemTls.check("panel", "panel.example.com", read("pkcs1-" + bits + ".crt"), read("pkcs1-" + bits + ".key"), "", now).ok()
                    && loadsLikeTheServer(read("pkcs1-" + bits + ".crt"), read("pkcs1-" + bits + ".key")));
        }
        check("PKCS#8 RSA: loaded", read("site.key").contains("BEGIN PRIVATE KEY") && loadsLikeTheServer(read("site.crt"), read("site.key")));
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
                "-subj", "/CN=panel.example.com", "-addext", "subjectAltName=DNS:panel.example.com", "-keyout", "ec.key", "-out", "ec.crt");
        check("PKCS#8 EC: matched and loaded", read("ec.key").contains("BEGIN PRIVATE KEY")
                && PemTls.check("panel", "panel.example.com", read("ec.crt"), read("ec.key"), "", now).ok() && loadsLikeTheServer(read("ec.crt"), read("ec.key")));
        for (String curve : new String[]{"prime256v1", "secp384r1"}) {
            openssl("ecparam", "-name", curve, "-genkey", "-noout", "-out", "sec1-" + curve + ".key");
            openssl("req", "-x509", "-key", "sec1-" + curve + ".key", "-days", "30", "-subj", "/CN=panel.example.com",
                    "-addext", "subjectAltName=DNS:panel.example.com", "-out", "sec1-" + curve + ".crt");
            check("SEC1 EC " + curve + " (BEGIN EC PRIVATE KEY): matched and loaded", read("sec1-" + curve + ".key").contains("BEGIN EC PRIVATE KEY")
                    && PemTls.check("panel", "panel.example.com", read("sec1-" + curve + ".crt"), read("sec1-" + curve + ".key"), "", now).ok()
                    && loadsLikeTheServer(read("sec1-" + curve + ".crt"), read("sec1-" + curve + ".key")));
        }
        check("an RSA key for an EC certificate refused", !PemTls.check("panel", "panel.example.com", read("ec.crt"), read("site.key"), "", now).ok());
        check("a key file with something before the PEM block: read", loadsLikeTheServer(read("ec.crt"), "Bag Attributes\n  localKeyID: 01\n" + read("ec.key")));

        System.out.println("\n== 4. Paths");
        check("a path is a path, a pasted PEM is not", PemTls.isPath("/root/panel.pem") && !PemTls.isPath(read("site.crt"))
                && !PemTls.isPath("relative.pem"));
        check("a PEM file is read", PemTls.readFile(dir.resolve("site.crt")).contains("BEGIN CERTIFICATE"));
        Files.createSymbolicLink(dir.resolve("link.crt"), dir.resolve("site.crt"));
        String why = "";
        try { PemTls.readFile(dir.resolve("link.crt")); } catch (java.io.IOException e) { why = e.getMessage(); }
        check("a link is refused, saying so", why.contains("is not a file (or it is a link)"));
        Files.writeString(dir.resolve("notpem.txt"), "hello\n");
        why = "";
        try { PemTls.readFile(dir.resolve("notpem.txt")); } catch (java.io.IOException e) { why = e.getMessage(); }
        check("a file without a PEM block is refused, saying so", why.contains("does not contain a PEM block"));
        why = "";
        try { PemTls.readFile(dir.resolve("missing.pem")); } catch (java.io.IOException e) { why = e.getMessage(); }
        check("a missing file is refused", why.contains("is not a file"));
    }
}
