package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.RestartLock;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * acme.sh's own log rotated (AcmeLog), in a folder of the test's (the real newsyslog folder is never written):
 * the package's newsyslog file as installed rotates nothing; with acme.sh installed the panel's file is written, root's
 * 644, and newsyslog reads it (acme.sh's log, 14 kept, bzip2, no error); the second time nothing; the package's line
 * turned on by the owner removes the panel's file; a comment or another log's line rotates nothing; a link or a second
 * name in the file's place is replaced and what it named is untouched; acme.sh not installed removes the file (newsyslog
 * stops at an unknown owner). The daily round writes it again once acme.sh is back, and not while a restart is
 * scheduled or whether one is cannot be read.
 *
 * On the FreeBSD VM, as root, with acme.sh's package installed (its sample newsyslog file is read):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeLogTest
 */
public class AcmeLogTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final class MapSettings implements AcmeDns.Settings {
        final Map<String, String> m = new ConcurrentHashMap<>();
        @Override public String get(String key) { return m.getOrDefault(key, ""); }
        @Override public void set(String key, String value) { if (value == null || value.isEmpty()) m.remove(key); else m.put(key, value); }
    }

    public static void main(String[] args) throws Exception {
        Path sample = Path.of("/usr/local/etc/newsyslog.conf.d/acme.sh.conf.sample");   // the package's file as it installs it
        if (!"root".equals(System.getProperty("user.name")) || !Files.isRegularFile(sample) || !AcmeSh.installed()) {
            System.out.println("This test needs root and acme.sh's package installed, on the FreeBSD VM.");
            System.exit(2);
        }
        Path keepConf = AcmeLog.conf, keepPackage = AcmeLog.packageConf, keepProgram = AcmeSh.program;
        String realBefore = photo(keepConf);
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "acme-log-test.");
        Files.setPosixFilePermissions(base, PosixFilePermissions.fromString("rwx------"));
        try {
            AcmeLog.conf = base.resolve("daemoxcp-mail-acme.conf");
            AcmeLog.packageConf = base.resolve("acme.sh.conf");
            Files.copy(sample, AcmeLog.packageConf);

            System.out.println("== The panel's newsyslog file");
            check("the package's newsyslog file as installed rotates nothing (its line commented out)",
                    Files.readString(sample).contains("#/var/log/acme.sh.log") && !AcmeLog.rotates(Files.readString(AcmeLog.packageConf)));
            boolean wrote = AcmeLog.ensure();
            check("acme.sh installed: the panel's file written, root's rw-r--r-- (" + attrs(AcmeLog.conf) + ")", wrote
                    && Files.readString(AcmeLog.conf).equals(AcmeLog.text()) && attrs(AcmeLog.conf).equals("root:wheel rw-r--r--"));
            check("  the second time, nothing", !AcmeLog.ensure());
            check("  no temporary file left", Files.list(base).count() == 2);
            String n = Shell.run(Duration.ofSeconds(30), "/usr/sbin/newsyslog", "-nv", "-f", AcmeLog.conf.toString()).output();
            check("  newsyslog reads it: acme.sh's log, 14 kept, bzip2, no error (" + n.strip().replace("\n", " | ") + ")",
                    n.contains("/var/log/acme.sh.log <14J>") && !n.toLowerCase().contains("error"));
            check("  the owner it names is acme's, the mode 640", AcmeLog.text().contains("\tacme:acme\t640\t14\t*\t@T00\tJ\n"));

            Files.writeString(AcmeLog.packageConf, Files.readString(sample).replace("#/var/log/acme.sh.log", "/var/log/acme.sh.log"));
            check("the package's line turned on by the server's owner: the panel's file removed (the log rotated once)",
                    AcmeLog.rotates(Files.readString(AcmeLog.packageConf)) && AcmeLog.ensure()
                            && !Files.exists(AcmeLog.conf, LinkOption.NOFOLLOW_LINKS) && !AcmeLog.ensure());
            check("a line for another log or a comment rotates nothing; a line with blanks before it does",
                    !AcmeLog.rotates("/var/log/acme.sh.log.0 acme:acme 640 1 * @T00 J\n  # /var/log/acme.sh.log x\n") && !AcmeLog.rotates(null)
                            && !AcmeLog.rotates("#/var/log/acme.sh.log acme:acme 640 90 * @T00 BC\n")
                            && AcmeLog.rotates("\t /var/log/acme.sh.log\tacme:acme 640 90 * @T00 BC\n"));
            Files.copy(sample, AcmeLog.packageConf, StandardCopyOption.REPLACE_EXISTING);

            System.out.println("\n== What is in the file's place");
            Path elsewhere = Files.writeString(base.resolve("elsewhere"), "keep");
            Files.createSymbolicLink(AcmeLog.conf, elsewhere);
            check("a link in the file's place: the file put there, what the link named untouched", AcmeLog.ensure()
                    && Files.isRegularFile(AcmeLog.conf, LinkOption.NOFOLLOW_LINKS) && Files.readString(elsewhere).equals("keep"));
            Files.delete(AcmeLog.conf);
            Files.writeString(elsewhere, AcmeLog.text());
            Files.createLink(AcmeLog.conf, elsewhere);
            check("a second name of another file, with the same text: replaced by a file of its own, the other untouched",
                    AcmeLog.ensure() && linkCount(AcmeLog.conf) == 1 && linkCount(elsewhere) == 1
                            && Files.readString(elsewhere).equals(AcmeLog.text()) && Files.readString(AcmeLog.conf).equals(AcmeLog.text()));
            Files.writeString(AcmeLog.conf, "/var/log/acme.sh.log\troot:wheel\t666\t1\t*\t@T00\t\n");
            check("a file changed by hand: written back", AcmeLog.ensure() && Files.readString(AcmeLog.conf).equals(AcmeLog.text()));

            System.out.println("\n== acme.sh removed, then back");
            AcmeSh.program = base.resolve("no-acme.sh");
            check("acme.sh not installed: the file removed (newsyslog stops at an unknown owner, and with it every rotation)",
                    AcmeLog.ensure() && !Files.exists(AcmeLog.conf, LinkOption.NOFOLLOW_LINKS) && !AcmeLog.ensure());
            AcmeSh.program = keepProgram;
            AcmeManager m = new AcmeManager(null, null, new MapSettings());
            m.restart = () -> new RestartLock.State(true, System.currentTimeMillis() + 60_000, true);
            m.renewal.daily();
            boolean waitedScheduled = !Files.exists(AcmeLog.conf, LinkOption.NOFOLLOW_LINKS);
            m.restart = () -> RestartLock.State.UNKNOWN;
            m.renewal.daily();
            boolean waitedUnknown = !Files.exists(AcmeLog.conf, LinkOption.NOFOLLOW_LINKS);
            m.restart = () -> RestartLock.State.NONE;
            AcmeManager.CertificateResult r = m.renewal.daily();
            check("acme.sh back: the daily round writes the file again, and not while a restart is scheduled or unknown",
                    waitedScheduled && waitedUnknown && AcmeLog.text().equals(Files.readString(AcmeLog.conf)));
            check("  and the renewal check ran after it (" + (r == null ? null : r.message) + ")", r != null && r.message != null);
        } finally {
            AcmeLog.conf = keepConf;
            AcmeLog.packageConf = keepPackage;
            AcmeSh.program = keepProgram;
            Shell.run(Duration.ofSeconds(30), "rm", "-rf", base.toString());
        }
        check("the server's own file as it was (" + realBefore + ")", realBefore.equals(photo(keepConf)));
        System.out.println(failed == 0 ? "\nALL OK" : "\nFAILED: " + failed);
        if (failed > 0) System.exit(1);
    }

    static String attrs(Path p) throws Exception {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    /** A file as it is: absent, or its owner, mode and text's hash. */
    static String photo(Path p) throws Exception {
        if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) return "absent";
        return attrs(p) + " " + java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p))).substring(0, 16);
    }

    static int linkCount(Path p) throws Exception {
        return (Integer) Files.getAttribute(p, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
    }
}
