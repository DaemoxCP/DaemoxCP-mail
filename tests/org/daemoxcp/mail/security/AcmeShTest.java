package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * acme.sh as acme, for real (AcmeSh): the command's shape, what the program gets (its user, its groups, its home, an
 * empty environment), and the bounds: an output past a megabyte and a run past its time stop it and everything it
 * started. Then what is read as acme: the chain (a link planted to a file of root's is not read), acme.sh's saved
 * challenge, the old key removed (a link planted is removed, not followed), the thumbprint, and the refusal while acme.sh
 * is still in /root.
 *
 * <p>A fake acme.sh (a shell script) stands in for the program; at the end the real one answers with its version. It
 * needs the acme user, that is the security/acme.sh package; as root on the FreeBSD VM:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeShTest
 */
public class AcmeShTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String FAKE = """
            #!/bin/sh
            echo $$ > "$HOME/pid"
            for last in "$@"; do :; done
            case "$last" in
            --whoami)
                echo "user=$(id -un) groups=$(id -Gn) home=$HOME pwd=$(pwd)"
                echo "vars=$(env | sed 's/=.*//' | sort | tr '\\n' ' ')"
                echo "args=$*" ;;
            --exit3)
                echo "Domain: '_acme-challenge.a.example'"; exit 3 ;;
            --too-long)
                while :; do echo "0123456789012345678901234567890123456789012345678901234567890123456789"; done ;;
            --sleepy)
                sleep 300 & echo $! > "$HOME/child"; sleep 300 ;;
            esac
            """;

    static boolean alive(Path pidFile) throws Exception {
        if (!Files.exists(pidFile)) return false;
        long pid = Long.parseLong(Files.readString(pidFile).trim());
        for (int i = 0; i < 20; i++) {
            if (ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false)) Thread.sleep(250); else return false;
        }
        return true;
    }

    static void sh(String cmd) {
        Shell.Result r = Shell.runShell(Duration.ofSeconds(30), cmd);
        if (!r.success()) throw new IllegalStateException(cmd + ": " + r.outputTrim());
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
            OUT.println("This test runs programs as acme: it must be run as root on the FreeBSD VM.");
            System.exit(2);
        }
        if (!AcmeUser.userExists() || !Files.isRegularFile(Path.of(AcmeUser.SCRIPT))) {
            OUT.println("The acme user or " + AcmeUser.SCRIPT + " is missing: pkg install " + AcmeUser.PACKAGE);
            System.exit(2);
        }
        Path keepHome = AcmeSh.home, keepProgram = AcmeSh.program, keepOld = AcmeSh.oldProgram;
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "acmesh-test-");
        Path home = base.resolve("home"), bin = base.resolve("bin"), rootOnly = base.resolve("root-only");
        try {
            Files.setPosixFilePermissions(base, PosixFilePermissions.fromString("rwxr-xr-x"));
            Files.createDirectories(home.resolve("certs"));
            sh("chown -R acme:acme '" + home + "' && chmod 750 '" + home + "'");
            Files.createDirectories(bin);
            Files.setPosixFilePermissions(bin, PosixFilePermissions.fromString("rwxr-xr-x"));
            Path fake = bin.resolve("acme.sh");
            Files.writeString(fake, FAKE);
            Files.setPosixFilePermissions(fake, PosixFilePermissions.fromString("rwxr-xr-x"));
            Files.createDirectories(rootOnly);
            Files.setPosixFilePermissions(rootOnly, PosixFilePermissions.fromString("rwx------"));
            Path secret = Files.writeString(rootOnly.resolve("secret.pem"), "-----BEGIN CERTIFICATE-----\nroot's own\n-----END CERTIFICATE-----\n");
            Files.setPosixFilePermissions(secret, PosixFilePermissions.fromString("rw-------"));
            AcmeSh.home = home;
            AcmeSh.program = fake;
            AcmeSh.oldProgram = base.resolve("no-old-acme.sh");

            OUT.println("== The command");
            List<String> c = AcmeSh.command(List.of("--list"));
            check("chroot to acme with acme's group alone, then env -i in acme's home with PATH and HOME, then acme.sh with its folders and the server",
                    c.equals(List.of("/usr/sbin/chroot", "-u", "acme", "-g", "acme", "-G", "acme", "/",
                            "/usr/bin/env", "-i", "-C", home.toString(), "HOME=" + home, "PATH=" + RunAs.PATH,
                            fake.toString(), "--home", home + "/.acme.sh", "--cert-home", home + "/certs",
                            "--server", "https://acme-v02.api.letsencrypt.org/directory", "--list")));
            AcmeSh.caBundle = "/var/tmp/x/ca.pem";
            check("a CA bundle, when given, after the server", AcmeSh.command(List.of("--list")).subList(c.size() - 1, c.size() + 2)
                    .equals(List.of("--ca-bundle", "/var/tmp/x/ca.pem", "--list")));
            AcmeSh.caBundle = null;
            check("the account file of the server", AcmeSh.accountFile().equals(home.resolve(".acme.sh/ca/acme-v02.api.letsencrypt.org/directory/account.json")));
            String keepServer = AcmeSh.server;
            AcmeSh.server = "https://localhost:14000//dir/";
            check("  of a server with a port, as acme.sh keeps it (no port)", AcmeSh.accountFile().equals(home.resolve(".acme.sh/ca/localhost/dir/account.json")));
            AcmeSh.server = keepServer;
            check("installed: the program there, the home acme's", AcmeSh.installed());

            OUT.println("\n== What chroot itself gets: RunAs's environment, nothing of the JVM's");
            AcmeSh.Run env = AcmeSh.bounded(Duration.ofSeconds(10), List.of("/usr/bin/env"));
            check("exactly LANG and PATH (" + env.output().trim().replace('\n', ' ') + ")",
                    env.ok() && new TreeSet<>(List.of(env.output().split("\n"))).equals(new TreeSet<>(List.of("LANG=C.UTF-8", "PATH=" + RunAs.PATH))));

            OUT.println("\n== As acme, for real");
            AcmeSh.Run who = AcmeSh.run(Duration.ofSeconds(20), "--whoami");
            OUT.println("     " + who.output().trim().replace("\n", " | "));
            check("it ends well", who.ok());
            check("user acme, group acme alone (no wheel, no operator), home and folder acme's",
                    who.output().contains("user=acme groups=acme home=" + home + " pwd=" + home));
            Set<String> vars = new TreeSet<>();
            for (String line : who.output().split("\n")) if (line.startsWith("vars=")) for (String v : line.substring(5).trim().split(" ")) vars.add(v);
            check("only HOME and PATH, plus what the shell sets itself (" + vars + ")",
                    vars.contains("HOME") && vars.contains("PATH") && Set.of("HOME", "PATH", "PWD", "OLDPWD", "SHLVL", "_").containsAll(vars));
            check("the arguments as given, one by one", who.output().contains("args=--home " + home + "/.acme.sh --cert-home " + home
                    + "/certs --server https://acme-v02.api.letsencrypt.org/directory --whoami"));
            AcmeSh.Run three = AcmeSh.run(Duration.ofSeconds(20), "--exit3");
            check("its exit code passes (3: records to write), not ok", three.exit() == 3 && !three.ok() && three.output().contains("_acme-challenge"));

            OUT.println("\n== The bounds");
            long t0 = System.nanoTime();
            AcmeSh.Run longRun = AcmeSh.run(Duration.ofSeconds(60), "--too-long");
            check("more than a megabyte: stopped, said (" + longRun.why() + ")", longRun.tooLong() && !longRun.ok());
            check("  the output kept at a megabyte", longRun.output().length() == AcmeSh.MAX_OUTPUT);
            check("  the program no longer runs", !alive(home.resolve("pid")));
            check("  well before its time", System.nanoTime() - t0 < Duration.ofSeconds(50).toNanos());
            Files.deleteIfExists(home.resolve("pid"));
            AcmeSh.Run slow = AcmeSh.run(Duration.ofSeconds(3), "--sleepy");
            check("past its time: stopped, said (" + slow.why() + ")", slow.timedOut() && !slow.ok());
            check("  the program no longer runs", !alive(home.resolve("pid")));
            check("  nor the process it started", Files.exists(home.resolve("child")) && !alive(home.resolve("child")));

            OUT.println("\n== What is read as acme");
            String host = "mail.example.test";
            Path folder = home.resolve("certs/" + host + "_ecc");
            Files.createDirectories(folder);
            String pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
            Files.writeString(folder.resolve("fullchain.cer"), pem);
            Files.writeString(folder.resolve(host + ".conf"), "Le_Domain='" + host + "'\nLe_Webroot='dns_cf'\n");
            sh("chown -R acme:acme '" + folder + "'");
            check("the chain, read as acme", pem.equals(AcmeSh.chain(host)));
            check("the name in capitals reads the same folder", pem.equals(AcmeSh.chain("MAIL.example.test")));
            check("acme.sh's saved challenge: dns_cf", "dns_cf".equals(AcmeSh.savedWebroot(host)));
            Files.writeString(folder.resolve(host + ".conf"), "Le_Webroot='x'; touch /tmp/planted'\n");
            check("a saved value of another shape: none", AcmeSh.savedWebroot(host) == null);
            check("no file: none", AcmeSh.savedWebroot("other.example.test") == null);
            Files.delete(folder.resolve("fullchain.cer"));
            Files.createSymbolicLink(folder.resolve("fullchain.cer"), secret);
            check("a link planted to a file of root's: not read (acme cannot), null", AcmeSh.chain(host) == null);
            Files.delete(folder.resolve("fullchain.cer"));
            Files.writeString(folder.resolve("fullchain.cer"), "-----BEGIN CERTIFICATE-----\n" + "A".repeat(AcmeSh.MAX_OUTPUT) + "\n");
            sh("chown acme:acme '" + folder.resolve("fullchain.cer") + "'");
            check("a chain past a megabyte: null", AcmeSh.chain(host) == null);
            Files.writeString(folder.resolve("fullchain.cer"), "not a certificate\n");
            check("a file without a certificate: null", AcmeSh.chain(host) == null);
            check("a name that is not a host: refused", refused(() -> AcmeSh.chain("../../etc")));

            Files.createSymbolicLink(folder.resolve(host + ".key"), secret);
            AcmeSh.removeOwnKey(host);
            check("the old key, a link planted: the link removed, root's file untouched",
                    !Files.exists(folder.resolve(host + ".key"), java.nio.file.LinkOption.NOFOLLOW_LINKS) && Files.readString(secret).contains("root's own"));
            Files.writeString(folder.resolve(host + ".key"), "-----BEGIN EC PRIVATE KEY-----\n");
            sh("chown acme:acme '" + folder.resolve(host + ".key") + "'");
            AcmeSh.removeOwnKey(host);
            check("the old key acme.sh made: removed", !Files.exists(folder.resolve(host + ".key")));

            OUT.println("\n== The thumbprint --register-account prints");
            String t = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
            check("found", t.equals(AcmeSh.thumbprint(new AcmeSh.Run(0, "[x] Registered\n[x] ACCOUNT_THUMBPRINT='" + t + "'\n", false, false))));
            check("twice the same: found", t.equals(AcmeSh.thumbprint(new AcmeSh.Run(0, "ACCOUNT_THUMBPRINT='" + t + "'\nACCOUNT_THUMBPRINT='" + t + "'\n", false, false))));
            check("two different: none", AcmeSh.thumbprint(new AcmeSh.Run(0, "ACCOUNT_THUMBPRINT='" + t + "'\nACCOUNT_THUMBPRINT='" + t.replace('A', 'B') + "'\n", false, false)) == null);
            check("of another length: none", AcmeSh.thumbprint(new AcmeSh.Run(0, "ACCOUNT_THUMBPRINT='" + t + "x'\n", false, false)) == null);
            check("a registration that failed: none", AcmeSh.thumbprint(new AcmeSh.Run(1, "ACCOUNT_THUMBPRINT='" + t + "'\n", false, false)) == null);

            OUT.println("\n== While acme.sh is still in /root: nothing runs");
            Path old = Files.writeString(base.resolve("old-acme.sh"), "#!/bin/sh\n");
            AcmeSh.oldProgram = old;
            Files.deleteIfExists(home.resolve("pid"));
            AcmeSh.Run refused = AcmeSh.run(Duration.ofSeconds(10), "--whoami");
            check("refused, said, the program not started", refused.exit() == -4 && !refused.ok() && !Files.exists(home.resolve("pid")));
            check("and not installed", !AcmeSh.installed());
            AcmeSh.oldProgram = base.resolve("no-old-acme.sh");
            sh("chown root:wheel '" + home + "'");
            check("a home that is not acme's: not installed", !AcmeSh.installed());
            sh("chown acme:acme '" + home + "'");

            OUT.println("\n== The real acme.sh, as acme");
            AcmeSh.program = Path.of(AcmeUser.SCRIPT);
            AcmeSh.Run v = AcmeSh.run(Duration.ofSeconds(60), "--version");
            OUT.println("     " + v.output().trim().replace("\n", " | "));
            check("it answers with its version", v.ok() && v.output().contains("v3."));
        } finally {
            AcmeSh.home = keepHome;
            AcmeSh.program = keepProgram;
            AcmeSh.oldProgram = keepOld;
            AcmeSh.caBundle = null;
            Shell.run(Duration.ofSeconds(60), "rm", "-rf", base.toString());
        }
        OUT.println();
        OUT.println(failed == 0 ? "ALL OK" : "FAILED: " + failed);
        if (failed > 0) System.exit(1);
    }

    static boolean refused(Runnable r) {
        try {
            r.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }
}
