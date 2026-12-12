package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The mail certificate checked and installed (MailCertificate), with certificates made by openssl on the spot: a bench
 * root, a certificate it signs for two names, one of another root, a self-signed one, an RSA pair.
 *
 * <p>The checks: names, dates, the key (EC and RSA), a root the system trusts (the chain with or without the root at its
 * end), each refused with its reason. The install, in a folder of the test's: modes and owner, the previous files kept,
 * the old ca.pem removed; a refusal of the services puts the previous files back byte for byte and reloads again; a
 * file there that is not root's own (a link, a second name, another owner) and a folder that cannot be written leave
 * everything as it was.
 *
 * <p>As root on the FreeBSD VM:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.MailCertificateTest
 */
public class MailCertificateTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path work;

    static void sh(String cmd) {
        Shell.Result r = Shell.runShell(Duration.ofSeconds(60), "cd '" + work + "' && " + cmd);
        if (!r.success()) throw new IllegalStateException(cmd + ": " + r.outputTrim());
    }

    static String read(String name) throws Exception { return Files.readString(work.resolve(name)); }

    /** A root of the bench. */
    static void root(String name) {
        sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout " + name + ".key -out " + name + ".pem -days 30"
                + " -subj '/O=Bench/CN=" + name + "' -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>&1");
    }

    /** A server certificate for the names, signed by the root, with its own key ({@code alg}: ec or rsa). */
    static void leaf(String name, String root, String alg, String... names) {
        StringBuilder san = new StringBuilder();
        for (String n : names) san.append(san.length() == 0 ? "" : ",").append("DNS:").append(n);
        sh("printf 'subjectAltName=%s\\nbasicConstraints=CA:FALSE\\nextendedKeyUsage=serverAuth\\n' '" + san + "' > " + name + ".ext");
        sh(("ec".equals(alg) ? "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256" : "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048")
                + " -out " + name + ".key 2>&1 && openssl req -new -key " + name + ".key -subj '/CN=" + names[0] + "' -out " + name + ".csr 2>&1"
                + " && openssl x509 -req -in " + name + ".csr -CA " + root + ".pem -CAkey " + root + ".key -CAcreateserial -days 10"
                + " -extfile " + name + ".ext -out " + name + ".pem 2>&1");
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
            OUT.println("This test sets owners and uses chflags: it must be run as root on the FreeBSD VM.");
            System.exit(2);
        }
        I18n.setCurrent("en");
        Path keepDir = MailCertificate.dir, keepPrevious = MailCertificate.previous;
        List<Path> keepRoots = MailCertificate.systemRoots;
        work = Files.createTempDirectory(Path.of("/var/tmp"), "mailcert-test-");
        try {
            root("root1");
            root("root2");
            leaf("good", "root1", "ec", "mail.example.test", "mta-sts.example.test");
            leaf("stranger", "root2", "ec", "mail.example.test");
            leaf("rsa", "root1", "rsa", "mail.example.test");
            leaf("second", "root1", "ec", "mail.example.test", "mta-sts.example.test");
            sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout self.key -out self.pem -days 5"
                    + " -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test 2>&1");
            sh("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out other.key 2>&1");
            Files.writeString(work.resolve("roots.pem"), read("root1.pem"));
            MailCertificate.systemRoots = List.of(work.resolve("missing.pem"), work.resolve("roots.pem"));

            String good = read("good.pem"), goodKey = read("good.key"), withRoot = good + read("root1.pem");
            List<String> both = List.of("mail.example.test", "mta-sts.example.test");
            Instant now = Instant.now();

            OUT.println("== The checks");
            check("a good chain, its key, its names, a trusted root at its end: no problem",
                    MailCertificate.problems(both, withRoot, goodKey, now, true) == null);
            check("the same without the root in the chain: no problem", MailCertificate.problems(both, good, goodKey, now, true) == null);
            check("names in capitals are the same names", MailCertificate.problems(List.of("MAIL.example.test"), good, goodKey, now, true) == null);
            String p = MailCertificate.problems(List.of("mail.example.test", "autoconfig.example.test"), good, goodKey, now, true);
            check("a name not covered: said, with the names it covers (" + p + ")", p != null && p.contains("autoconfig.example.test")
                    && p.contains("mta-sts.example.test"));
            p = MailCertificate.problems(both, good, read("other.key"), now, true);
            check("another key: said (" + p + ")", p != null && p.contains("the key is not the certificate's"));
            p = MailCertificate.problems(both, good, goodKey, now.plus(Duration.ofDays(11)), true);
            check("past its end: expired (" + p + ")", p != null && p.contains("expired"));
            p = MailCertificate.problems(both, good, goodKey, now.minus(Duration.ofDays(1)), true);
            check("before its start: not valid yet (" + p + ")", p != null && p.contains("not valid yet"));
            p = MailCertificate.problems(List.of("mail.example.test"), read("stranger.pem") + read("root2.pem"), read("stranger.key"), now, true);
            check("a root the system does not trust: said (" + p + ")", p != null && p.contains("does not lead to a root the system trusts")
                    && !p.contains("/"));
            check("  and the same pasted by hand (no root asked): no problem",
                    MailCertificate.problems(List.of("mail.example.test"), read("stranger.pem"), read("stranger.key"), now, false) == null);
            check("a self-signed certificate: refused when a trusted root is asked, accepted by hand",
                    MailCertificate.problems(List.of("mail.example.test"), read("self.pem"), read("self.key"), now, true) != null
                            && MailCertificate.problems(List.of("mail.example.test"), read("self.pem"), read("self.key"), now, false) == null);
            check("an RSA pair: no problem", MailCertificate.problems(List.of("mail.example.test"), read("rsa.pem"), read("rsa.key"), now, true) == null);
            check("an RSA certificate with an EC key: another key",
                    String.valueOf(MailCertificate.problems(List.of("mail.example.test"), read("rsa.pem"), goodKey, now, false)).contains("the key is not"));
            check("a text that is not a certificate: unreadable", String.valueOf(MailCertificate.problems(both, "nothing", goodKey, now, true))
                    .contains("cannot be read"));
            MailCertificate.systemRoots = List.of(work.resolve("missing.pem"));
            check("no root of the system's readable: said", String.valueOf(MailCertificate.problems(both, good, goodKey, now, true))
                    .contains("trusted roots cannot be read"));
            MailCertificate.systemRoots = List.of(work.resolve("roots.pem"));

            OUT.println("\n== The install");
            Path ssl = work.resolve("ssl"), previous = work.resolve("previous");
            MailCertificate.dir = ssl;
            MailCertificate.previous = previous;
            Files.createDirectories(ssl);
            Files.writeString(ssl.resolve("ca.pem"), "-----BEGIN CERTIFICATE-----\nold\n");
            List<String> calls = new ArrayList<>();
            List<String> answer = new ArrayList<>();
            List<String> lockAfter = new ArrayList<>();
            java.util.function.Function<StringBuilder, List<String>> reload = out -> {
                calls.add(serial(ssl.resolve("fullchain.pem")));
                // A folder that turns unwritable after the new files are in: they cannot be put back.
                if (!lockAfter.isEmpty()) Shell.run("chflags", "schg", ssl.toString());
                out.append("reloaded\n");
                return new ArrayList<>(answer);
            };
            MailCertificate.Outcome o = MailCertificate.install(withRoot, goodKey, reload);
            check("the first install: done, the services reloaded once (" + o.problem() + ")", o.ok() && calls.size() == 1 && o.output().contains("reloaded"));
            check("the chain and the key written as given", Files.readString(ssl.resolve("fullchain.pem")).equals(withRoot)
                    && Files.readString(ssl.resolve("privkey.pem")).equals(goodKey));
            check("the key root:wheel 600, the chain root:wheel 644", attrs(ssl.resolve("privkey.pem")).equals("root:wheel 600")
                    && attrs(ssl.resolve("fullchain.pem")).equals("root:wheel 644"));
            check("the old ca.pem removed", !Files.exists(ssl.resolve("ca.pem")));
            check("no temporary file left", Files.list(ssl).count() == 2);

            String second = read("second.pem") + read("root1.pem"), secondKey = read("second.key");
            o = MailCertificate.install(second, secondKey, reload);
            check("a second install: done", o.ok() && Files.readString(ssl.resolve("fullchain.pem")).equals(second));
            check("the previous files kept, root's alone (folder 700, files 600)", Files.readString(previous.resolve("fullchain.pem")).equals(withRoot)
                    && Files.readString(previous.resolve("privkey.pem")).equals(goodKey) && attrs(previous).equals("root:wheel 700")
                    && attrs(previous.resolve("privkey.pem")).equals("root:wheel 600") && attrs(previous.resolve("fullchain.pem")).equals("root:wheel 600"));

            OUT.println("\n-- the services refuse the new certificate");
            calls.clear();
            answer.add("Dovecot refused");
            o = MailCertificate.install(withRoot, goodKey, reload);
            answer.clear();
            check("not done, said with the services' words (" + o.problem() + ")", !o.ok() && o.problem().contains("Dovecot refused"));
            check("  and said as it is: not installed, the previous one back", o.problem().startsWith("The new certificate was not installed")
                    && !o.problem().contains("is in place"));
            check("the previous files back byte for byte", Files.readString(ssl.resolve("fullchain.pem")).equals(second)
                    && Files.readString(ssl.resolve("privkey.pem")).equals(secondKey) && o.putBack());
            check("the services reloaded twice: on the new, then on the previous", calls.size() == 2
                    && calls.get(0).equals(serial(work.resolve("good.pem"))) && calls.get(1).equals(serial(work.resolve("second.pem"))));
            check("the modes as before", attrs(ssl.resolve("privkey.pem")).equals("root:wheel 600") && attrs(ssl.resolve("fullchain.pem")).equals("root:wheel 644"));

            OUT.println("\n-- the services refuse it and the previous files cannot be put back");
            calls.clear();
            answer.add("Dovecot refused");
            lockAfter.add("yes");
            o = MailCertificate.install(withRoot, goodKey, reload);
            Shell.run("chflags", "noschg", ssl.toString());
            lockAfter.clear();
            answer.clear();
            check("not done, and said as it is: the new one in place, not everywhere (" + o.problem() + ")", !o.ok() && !o.putBack()
                    && o.problem().startsWith("The new certificate is in place, but not everywhere") && o.problem().contains("Dovecot refused"));
            check("  the new files there, reloaded once (nothing to reload on)", Files.readString(ssl.resolve("fullchain.pem")).equals(withRoot)
                    && calls.size() == 1 && o.output().contains("NOT put back"));
            calls.clear();
            o = MailCertificate.install(second, secondKey, reload);
            check("  the second certificate installed again for what follows", o.ok() && Files.readString(ssl.resolve("fullchain.pem")).equals(second));
            calls.clear();

            OUT.println("\n-- files that are not root's own: nothing written over them");
            String photo = photo(ssl);
            Path elsewhere = Files.writeString(work.resolve("elsewhere.pem"), "-----BEGIN CERTIFICATE-----\nnot the services'\n");
            Files.move(ssl.resolve("fullchain.pem"), work.resolve("kept.pem"));
            Files.createSymbolicLink(ssl.resolve("fullchain.pem"), elsewhere);
            calls.clear();
            o = MailCertificate.install(withRoot, goodKey, reload);
            check("the chain a link: refused, said, the link's target untouched, nothing reloaded (" + o.problem() + ")", !o.ok()
                    && o.problem().contains("not root's own") && Files.readString(elsewhere).contains("not the services'") && calls.isEmpty()
                    && Files.isSymbolicLink(ssl.resolve("fullchain.pem")) && Files.readString(ssl.resolve("privkey.pem")).equals(secondKey));
            Files.delete(ssl.resolve("fullchain.pem"));
            Files.move(work.resolve("kept.pem"), ssl.resolve("fullchain.pem"));
            Files.createLink(work.resolve("second-name.pem"), ssl.resolve("privkey.pem"));
            o = MailCertificate.install(withRoot, goodKey, reload);
            check("the key with a second name: refused, nothing changed", !o.ok() && calls.isEmpty() && photo.equals(photo(ssl)));
            Files.delete(work.resolve("second-name.pem"));
            Shell.run("chown", "nobody", ssl.resolve("fullchain.pem").toString());
            o = MailCertificate.install(withRoot, goodKey, reload);
            check("the chain of another owner: refused, nothing changed", !o.ok() && calls.isEmpty()
                    && Files.readString(ssl.resolve("fullchain.pem")).equals(second));
            Shell.run("chown", "root", ssl.resolve("fullchain.pem").toString());

            OUT.println("\n-- a folder that cannot be written (chflags schg)");
            check("schg planted", Shell.run("chflags", "schg", ssl.toString()).success());
            o = MailCertificate.install(withRoot, goodKey, reload);
            Shell.run("chflags", "noschg", ssl.toString());
            check("not written, said, nothing changed, nothing reloaded (" + o.problem() + ")", !o.ok() && o.problem().contains("could not be written")
                    && photo.equals(photo(ssl)) && calls.isEmpty());
            o = MailCertificate.install("not a certificate", goodKey, reload);
            check("a chain that is not one: not written, nothing changed", !o.ok() && photo.equals(photo(ssl)) && calls.isEmpty());

            OUT.println("\n-- the services' folder a link: refused");
            Path realSsl = work.resolve("real-ssl");
            Files.move(ssl, realSsl);
            Files.createSymbolicLink(ssl, realSsl);
            o = MailCertificate.install(withRoot, goodKey, reload);
            check("refused, the folder it points to untouched", !o.ok() && photo.equals(photo(realSsl)) && calls.isEmpty());
        } finally {
            MailCertificate.dir = keepDir;
            MailCertificate.previous = keepPrevious;
            MailCertificate.systemRoots = keepRoots;
            Shell.run("chflags", "-R", "noschg", work.toString());
            Shell.run(Duration.ofSeconds(60), "rm", "-rf", work.toString());
        }
        OUT.println();
        OUT.println(failed == 0 ? "ALL OK" : "FAILED: " + failed);
        if (failed > 0) System.exit(1);
    }

    static String attrs(Path p) {
        return Shell.run(Duration.ofSeconds(10), "stat", "-f", "%Su:%Sg %Lp", p.toString()).outputTrim();
    }

    static String serial(Path pem) {
        return String.valueOf(AcmeManager.serialOf(pem));
    }

    /** Every file of the folder with its content and attributes. */
    static String photo(Path dir) throws Exception {
        StringBuilder s = new StringBuilder();
        try (var st = Files.list(dir)) {
            for (Path p : st.sorted().toList())
                s.append(p.getFileName()).append(' ').append(Files.isSymbolicLink(p) ? "link" : Files.readString(p).hashCode() + " " + attrs(p)).append('\n');
        }
        return s.toString();
    }
}
