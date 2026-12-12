package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * The certificate's key made by root (AcmeKeys): a new EC P-256 key at every order in root's folder (root:wheel 700, the
 * key 600), its request in the folder acme reads (root:acme 750, the request 640) with every name; acme can read the
 * request and not the key; the key read only when it is a file of root's alone; a link in place of a folder refused.
 *
 * <p>As root on the FreeBSD VM, with the acme user (pkg install security/acme.sh):
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeKeysTest
 */
public class AcmeKeysTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String attrs(Path p) {
        return Shell.run(Duration.ofSeconds(10), "stat", "-f", "%Su:%Sg %Lp", p.toString()).outputTrim();
    }

    static boolean acmeReads(Path p) {
        return Shell.run(Duration.ofSeconds(10), "/usr/sbin/chroot", "-u", "acme", "-g", "acme", "-G", "acme", "/", "/usr/bin/head", "-c", "1", p.toString()).success();
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !AcmeUser.userExists()) {
            OUT.println("This test needs root and the acme user (pkg install " + AcmeUser.PACKAGE + "), on the FreeBSD VM.");
            System.exit(2);
        }
        Path keepKeys = AcmeKeys.keys, keepRequests = AcmeKeys.requests;
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "acmekeys-test-");
        try {
            Shell.run("chmod", "755", base.toString());
            AcmeKeys.keys = base.resolve("keys");
            AcmeKeys.requests = base.resolve("requests");
            List<String> names = List.of("mail.example.test", "autoconfig.example.test", "mta-sts.example.test");

            OUT.println("== A new key and its request");
            check("made", AcmeKeys.newKeyAndRequest(names) == null);
            Path key = AcmeKeys.key("mail.example.test"), req = AcmeKeys.request("mail.example.test");
            check("the keys' folder root:wheel 700, the key root:wheel 600", attrs(AcmeKeys.keys).equals("root:wheel 700") && attrs(key).equals("root:wheel 600"));
            check("the requests' folder root:acme 750, the request root:acme 640", attrs(AcmeKeys.requests).equals("root:acme 750")
                    && attrs(req).equals("root:acme 640"));
            check("acme reads the request, not the key", acmeReads(req) && !acmeReads(key));
            String text = Shell.run(Duration.ofSeconds(20), "openssl", "req", "-in", req.toString(), "-noout", "-text").output();
            check("the request: an EC P-256 key, every name, the host as subject", text.contains("prime256v1") || text.contains("P-256"));
            check("  " + names, text.contains("DNS:mail.example.test, DNS:autoconfig.example.test, DNS:mta-sts.example.test")
                    && text.contains("CN=mail.example.test"));
            String k1 = AcmeKeys.readKey("mail.example.test");
            check("the key read back, a private key", k1 != null && k1.contains("PRIVATE KEY"));
            String pub = Shell.runShell(Duration.ofSeconds(20), "openssl req -in '" + req + "' -noout -pubkey").output();
            String fromKey = Shell.runShell(Duration.ofSeconds(20), "openssl pkey -in '" + key + "' -pubout").output();
            check("the request is the key's", pub.equals(fromKey) && pub.contains("PUBLIC KEY"));
            check("no temporary folder or file left", Files.list(AcmeKeys.keys).count() == 1 && Files.list(AcmeKeys.requests).count() == 1);
            check("another order: another key", AcmeKeys.newKeyAndRequest(names) == null && !AcmeKeys.readKey("mail.example.test").equals(k1));

            String longName = "a".repeat(55) + ".example.test";
            check("a first name past 64 characters: made, with an empty subject", AcmeKeys.newKeyAndRequest(List.of(longName)) == null
                    && Shell.run(Duration.ofSeconds(20), "openssl", "req", "-in", AcmeKeys.request(longName).toString(), "-noout", "-subject").outputTrim()
                    .matches("subject=\\s*"));
            check("a name that is not a host's: refused, nothing made", AcmeKeys.newKeyAndRequest(List.of("mail.example.test", "-x.example;rm")) != null);
            check("no names: refused", AcmeKeys.newKeyAndRequest(List.of()) != null);

            OUT.println("\n== The key read only when it is root's alone");
            Path secret = Files.writeString(base.resolve("secret"), "-----BEGIN PRIVATE KEY-----\nother\n");
            Files.delete(key);
            Files.createSymbolicLink(key, secret);
            check("a link: not read", AcmeKeys.readKey("mail.example.test") == null);
            Files.delete(key);
            Files.createLink(key, secret);
            check("a second name: not read", AcmeKeys.readKey("mail.example.test") == null);
            Files.delete(key);
            Files.writeString(key, "-----BEGIN PRIVATE KEY-----\nx\n");
            Shell.run("chown", "nobody", key.toString());
            check("another owner: not read", AcmeKeys.readKey("mail.example.test") == null);
            Files.writeString(key, "A".repeat(AcmeKeys.MAX_FILE + 1));
            Shell.run("chown", "root", key.toString());
            check("past its size: not read", AcmeKeys.readKey("mail.example.test") == null);
            AcmeKeys.forget("mail.example.test");
            check("forgotten: the key and the request gone", !Files.exists(key) && !Files.exists(req));

            OUT.println("\n== The folders put right, or refused");
            Shell.run("chmod", "777", AcmeKeys.keys.toString());
            Shell.run("chown", "nobody", AcmeKeys.requests.toString());
            check("made again", AcmeKeys.newKeyAndRequest(names) == null);
            check("modes and owners put right", attrs(AcmeKeys.keys).equals("root:wheel 700") && attrs(AcmeKeys.requests).equals("root:acme 750"));
            AcmeKeys.forget("mail.example.test");
            Path elsewhere = Files.createDirectories(base.resolve("elsewhere"));
            Shell.run("rm", "-rf", AcmeKeys.keys.toString());
            Files.createSymbolicLink(AcmeKeys.keys, elsewhere);
            boolean refused;
            try { AcmeKeys.newKeyAndRequest(names); refused = false; } catch (java.io.IOException e) { refused = true; }
            check("a link in place of the keys' folder: refused, nothing written where it points", refused && Files.list(elsewhere).count() == 0);
        } finally {
            AcmeKeys.keys = keepKeys;
            AcmeKeys.requests = keepRequests;
            Shell.run(Duration.ofSeconds(60), "rm", "-rf", base.toString());
        }
        OUT.println();
        OUT.println(failed == 0 ? "ALL OK" : "FAILED: " + failed);
        if (failed > 0) System.exit(1);
    }
}
