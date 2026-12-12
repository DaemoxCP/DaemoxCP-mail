package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.io.PrintStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * acme.sh away from root (AcmeUser): the migration from /root/.acme.sh in temporary folders with a fake pkg and cron
 * and a fault planted for every step, and the HTTP challenge's port, answered without a file.
 *
 * <p>The migration installs the package, takes acme.sh's line out of root's cron and renames /root/.acme.sh: nothing is
 * copied into acme's home (root never writes there; the account registers again at the first order). Each failed step
 * puts everything back.
 *
 * <p>As root on the FreeBSD VM (chflags):
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeUserTest
 */
public class AcmeUserTest {

    static int failed = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Root's cron with the line acme.sh installed in {@code home} used to write. */
    static String crontab(String home) {
        return "SHELL=/bin/sh\n# root's cron\n15 3 * * * /usr/local/sbin/backup.sh\n"
            + "25 0 * * * \"" + home + "\"/acme.sh --cron --home \"" + home + "\" > /dev/null\n";
    }

    /** A /root/.acme.sh as an installation from before the package leaves it, with a certificate. */
    static final class Bench {
        final Path root, oldHome, moved, backup;
        final AcmeUser.Places at;
        Bench() throws Exception {
            root = Files.createTempDirectory(Path.of("/var/tmp"), "acmeuser-");
            oldHome = root.resolve("root/.acme.sh");
            moved = root.resolve("root/.acme.sh.moved-to-var-db-acme");
            backup = root.resolve("backup");
            at = new AcmeUser.Places(oldHome, moved, backup);
            Files.createDirectories(oldHome.resolve("dnsapi"));
            Files.writeString(oldHome.resolve("acme.sh"), "#!/bin/sh\necho old\n");
            Files.writeString(oldHome.resolve("account.conf"), "ACCOUNT_EMAIL='postmaster@test.local'\nSAVED_CF_Token='planted-token'\n");
            Path d = Files.createDirectories(oldHome.resolve("mail.test.local_ecc"));
            Files.writeString(d.resolve("mail.test.local.key"), "-----BEGIN EC PRIVATE KEY-----\nplanted\n");
            Files.setPosixFilePermissions(d.resolve("mail.test.local.key"), PosixFilePermissions.fromString("rw-------"));
        }
        void clean() throws Exception {
            Shell.run("chflags", "-R", "noschg", root.toString());
            try (Stream<Path> s = Files.walk(root)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
    }

    static Map<String, String> photo(Path root) throws Exception {
        Map<String, String> m = new TreeMap<>();
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        try (Stream<Path> s = Files.walk(root)) {
            for (Path p : s.toList()) {
                if (p.startsWith(root.resolve("backup"))) continue;
                m.put(root.relativize(p).toString(), Files.isSymbolicLink(p) ? "link" : Files.isDirectory(p) ? "dir"
                        : HexFormat.of().formatHex(sha.digest(Files.readAllBytes(p))) + " " + PosixFilePermissions.toString(Files.getPosixFilePermissions(p)));
            }
        }
        return m;
    }

    /** Fake pkg and cron. */
    static final class Fake implements AcmeUser.Services {
        boolean installed = true, installWorks = true, crontabUnreadable, crontabWriteFails, crontabWriteIgnored;
        String crontab;
        int installs, crontabWrites;
        Fake(Bench b) { crontab = crontab(b.oldHome.toString()); }
        @Override public boolean packageInstalled() { return installed; }
        @Override public Shell.Result installPackage() {
            installs++;
            if (installWorks) installed = true;
            return new Shell.Result(installWorks ? 0 : 1, installWorks ? "" : "pkg: No packages available to install matching 'security/acme.sh'", false, List.of());
        }
        @Override public String rootCrontab() { return crontabUnreadable ? null : crontab; }
        @Override public boolean writeRootCrontab(String c) {
            crontabWrites++;
            if (crontabWriteFails && crontabWrites == 1) return false;
            // A write that says yes and changes nothing: the panel reads the cron back.
            if (crontabWriteIgnored && crontabWrites == 1) return true;
            crontab = c;
            return true;
        }
    }

    static void plantedFault(String what, java.util.function.Consumer<Fake> plant, AcmeUser.Outcome expected) throws Exception {
        OUT.println("\n-- planted fault: " + what);
        Bench b = new Bench();
        try {
            Map<String, String> before = photo(b.root);
            Fake f = new Fake(b);
            plant.accept(f);
            AcmeUser.Report r = AcmeUser.migrate(b.at, f);
            OUT.println("     " + r.outcome() + ": " + r.detail());
            check("outcome " + expected, r.outcome() == expected);
            check("it does not say EXCEPT", !r.detail().contains("EXCEPT"));
            check("every file as it was, /root/.acme.sh included", before.equals(photo(b.root)));
            check("root's cron as it was", crontab(b.oldHome.toString()).equals(f.crontab));
        } finally { b.clean(); }
    }

    static String get(int port, String path, String method) throws Exception {
        HttpURLConnection c = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + path).toURL().openConnection();
        c.setRequestMethod(method);
        int code = c.getResponseCode();
        String body = code == 200 && !"HEAD".equals(method) ? new String(c.getInputStream().readAllBytes(), StandardCharsets.UTF_8) : "";
        return code + " " + body;
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
            OUT.println("This test uses chflags: it must be run as root on the FreeBSD VM.");
            System.exit(2);
        }

        OUT.println("== Root's cron without acme.sh's line");
        String cron = AcmeUser.withoutAcmeCron(crontab("/root/.acme.sh"), "/root/.acme.sh");
        check("the cron without the acme.sh line, the rest untouched", !cron.contains("acme.sh") && cron.contains("backup.sh") && cron.endsWith("\n")
                && cron.startsWith("SHELL=/bin/sh\n# root's cron\n"));
        check("a cron with only the acme.sh line stays empty", AcmeUser.withoutAcmeCron(
                "25 0 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null\n", "/root/.acme.sh").isEmpty());
        check("a comment quoting acme.sh stays", AcmeUser.withoutAcmeCron("# /root/.acme.sh --cron\n", "/root/.acme.sh").equals("# /root/.acme.sh --cron\n"));
        check("a cron without acme.sh does not change", AcmeUser.withoutAcmeCron("1 1 * * * x\n", "/root/.acme.sh").equals("1 1 * * * x\n"));
        check("a line of another program's --cron stays", AcmeUser.withoutAcmeCron("1 1 * * * /usr/local/bin/other --cron\n", "/root/.acme.sh")
                .equals("1 1 * * * /usr/local/bin/other --cron\n"));

        OUT.println("\n== The migration that succeeds");
        Bench b = new Bench();
        try {
            Map<String, String> inside = photo(b.oldHome);
            Fake f = new Fake(b);
            f.installed = false;
            AcmeUser.Report r = AcmeUser.migrate(b.at, f);
            OUT.println("     " + r.outcome() + ": " + r.detail());
            check("DONE", r.outcome() == AcmeUser.Outcome.DONE);
            check("the package installed once", f.installs == 1);
            check("root's cron no longer runs acme.sh, the rest is there", !f.crontab.contains("acme.sh") && f.crontab.contains("backup.sh"));
            check("/root/.acme.sh changed name, with everything inside byte for byte, the key still 600",
                    !Files.exists(b.oldHome) && inside.equals(photo(b.moved)));
            check("the copy of the old cron in the backup folder", Files.exists(b.backup));
            try (Stream<Path> s = Files.walk(b.root)) {
                check("nothing else written (no folder of acme's made by root)", s.filter(p -> !p.startsWith(b.moved) && !p.startsWith(b.backup))
                        .map(p -> b.root.relativize(p).toString()).sorted().toList().equals(List.of("", "root")));
            }
            r = AcmeUser.migrate(b.at, f);
            check("the second time: NOTHING (" + r.outcome() + ")", r.outcome() == AcmeUser.Outcome.NOTHING);
        } finally { b.clean(); }

        OUT.println("\n-- a root's cron without acme.sh: only the rename");
        Bench n = new Bench();
        try {
            Fake f = new Fake(n);
            f.crontab = "1 1 * * * x\n";
            AcmeUser.Report r = AcmeUser.migrate(n.at, f);
            check("DONE, the cron not written at all", r.outcome() == AcmeUser.Outcome.DONE && f.crontabWrites == 0 && f.crontab.equals("1 1 * * * x\n"));
        } finally { n.clean(); }

        OUT.println("\n== The planted faults: every failed step puts everything back, and nothing runs as root");
        plantedFault("the package does not install", f -> { f.installed = false; f.installWorks = false; }, AcmeUser.Outcome.NOT_YET);
        plantedFault("root's cron cannot be read", f -> f.crontabUnreadable = true, AcmeUser.Outcome.ROLLED_BACK);
        plantedFault("root's cron cannot be rewritten", f -> f.crontabWriteFails = true, AcmeUser.Outcome.ROLLED_BACK);
        plantedFault("root's cron says it was rewritten, and is not", f -> f.crontabWriteIgnored = true, AcmeUser.Outcome.ROLLED_BACK);

        OUT.println("\n-- planted fault: /root/.acme.sh does not move (chflags schg), with the cron already rewritten");
        Bench m = new Bench();
        try {
            Map<String, String> before = photo(m.root);
            check("chflags schg planted", Shell.run("chflags", "schg", m.oldHome.toString()).success());
            Fake f = new Fake(m);
            AcmeUser.Report r = AcmeUser.migrate(m.at, f);
            OUT.println("     " + r.outcome() + ": " + r.detail());
            Shell.run("chflags", "noschg", m.oldHome.toString());
            check("ROLLED_BACK, without EXCEPT", r.outcome() == AcmeUser.Outcome.ROLLED_BACK && !r.detail().contains("EXCEPT"));
            check("root's cron put back as it was (rewritten twice)", crontab(m.oldHome.toString()).equals(f.crontab) && f.crontabWrites == 2);
            check("every file as it was", before.equals(photo(m.root)));
        } finally { m.clean(); }

        OUT.println("\n-- refusal: the renamed folder is already there");
        Bench c = new Bench();
        try {
            Files.createDirectories(c.moved);
            Map<String, String> before = photo(c.root);
            Fake f = new Fake(c);
            AcmeUser.Report r = AcmeUser.migrate(c.at, f);
            OUT.println("     " + r.outcome() + ": " + r.detail());
            check("BOTH_PLACES, nothing changed", r.outcome() == AcmeUser.Outcome.BOTH_PLACES && before.equals(photo(c.root))
                    && crontab(c.oldHome.toString()).equals(f.crontab) && f.installs == 0);
        } finally { c.clean(); }

        OUT.println("\n-- a /root/.acme.sh that is a link: not a folder of root's, nothing done");
        Bench l = new Bench();
        try {
            Path real = l.root.resolve("elsewhere");
            Files.move(l.oldHome, real);
            Files.createSymbolicLink(l.oldHome, real);
            Fake f = new Fake(l);
            AcmeUser.Report r = AcmeUser.migrate(l.at, f);
            check("NOTHING, the link and its target where they were", r.outcome() == AcmeUser.Outcome.NOTHING
                    && Files.isSymbolicLink(l.oldHome) && Files.isDirectory(real) && f.crontabWrites == 0);
        } finally { l.clean(); }

        OUT.println("\n== The HTTP challenge's port: the answer computed, no file read");
        String thumb = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
        check("a thumbprint of 43 base64url characters (the bench's own)", thumb.length() == 43);
        int port = 18000 + (int) (ProcessHandle.current().pid() % 1000);
        try (AcmeUser.Challenge ch = AcmeUser.Challenge.open(port, thumb)) {
            check("the token's key authorization: TOKEN.THUMBPRINT",
                    get(port, "/.well-known/acme-challenge/tok3n_-A", "GET").equals("200 tok3n_-A." + thumb));
            check("HEAD answers 200", get(port, "/.well-known/acme-challenge/tok3n_-A", "HEAD").startsWith("200"));
            check("a token with a dot: 404", get(port, "/.well-known/acme-challenge/a.b", "GET").startsWith("404"));
            check("leaving the folder: 404", get(port, "/.well-known/acme-challenge/..%2Fetc%2Fpasswd", "GET").startsWith("404")
                    && get(port, "/.well-known/acme-challenge/../x", "GET").startsWith("404"));
            check("an empty token: 404", get(port, "/.well-known/acme-challenge/", "GET").startsWith("404"));
            check("a token past 256 characters: 404", get(port, "/.well-known/acme-challenge/" + "a".repeat(257), "GET").startsWith("404"));
            check("another path: 404", get(port, "/index.html", "GET").startsWith("404"));
            check("POST: 404", get(port, "/.well-known/acme-challenge/tok3n_-A", "POST").startsWith("404"));
        }
        boolean closed;
        try { get(port, "/.well-known/acme-challenge/tok3n_-A", "GET"); closed = false; } catch (java.io.IOException e) { closed = true; }
        check("at the end of the try the port is closed", closed);
        try (AcmeUser.Challenge one = AcmeUser.Challenge.open(port, thumb)) {
            boolean busy;
            try (AcmeUser.Challenge two = AcmeUser.Challenge.open(port, thumb)) { busy = false; } catch (java.net.BindException e) { busy = true; }
            check("port busy: BindException, which AcmeManager puts into words", busy);
        }
        boolean refused;
        try (AcmeUser.Challenge bad = AcmeUser.Challenge.open(port, "short")) { refused = false; } catch (IllegalArgumentException e) { refused = true; }
        check("a thumbprint of another shape: refused before the port opens", refused);

        OUT.println();
        OUT.println(failed == 0 ? "ALL OK" : "FAILED: " + failed);
        if (failed > 0) System.exit(1);
    }
}
