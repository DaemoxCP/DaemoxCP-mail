package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import org.daemoxcp.mail.util.Shell;

/**
 * fail2ban's own log rotated (Fail2banLog): on FreeBSD nothing rotated /var/log/fail2ban.log (15.7 MB and 125,000
 * lines on the production server, never rotated since May).
 * <ol>
 * <li>In a folder of the test's own (the real newsyslog folder is never written): with fail2ban installed the panel's
 *     file is written, root's 644, and newsyslog reads it (fail2ban's log, 7 kept, bzip2, no error); the second time
 *     nothing; the pid file is the one fail2ban's configuration names, in fail2ban's order (fail2ban.conf,
 *     fail2ban.d/*.conf, fail2ban.local, fail2ban.d/*.local), only from [Definition], a value that is no plain
 *     absolute path not taken; another newsyslog file that rotates the log (the system's, or a .conf of a folder it
 *     includes, not a .sample nor a comment) removes the panel's; fail2ban not installed removes it.</li>
 * <li>On the server, the VM's panel started with this jar: its file is there, the same text, and newsyslog reads the
 *     whole system's configuration with one line for fail2ban's log.</li>
 * <li>A rotation for real, forced with the panel's file alone: the new log is root's 600 and fail2ban writes in it
 *     (the signal made it open it: "rollover performed"), the newest copy is the old log, not compressed, and gets no
 *     more lines; fail2ban answers; the page's latest bans are the same as before, read from that copy.</li>
 * </ol>
 * On the FreeBSD VM, as root, with fail2ban running:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banLogTest
 */
public class Fail2banLogTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(30);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String attrs(Path p) throws Exception {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    /**
     * newsyslog said something is wrong: its warnings and errors are lines of its own name ("newsyslog: error in config
     * file; unknown user"). Not the word "error" anywhere: the system's configuration names php-errors.conf and
     * Roundcube's errors.log.
     */
    static boolean complains(String output) {
        return output.lines().anyMatch(l -> l.startsWith("newsyslog:"));
    }

    public static void main(String[] args) throws Exception {
        if (!System.getProperty("os.name").contains("FreeBSD") || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("Only on FreeBSD, as root");
            System.exit(2);
        }
        Path realConf = Fail2banLog.conf;
        Path realSystem = Fail2banLog.systemConf;
        List<Path> realDirs = Fail2banLog.confDirs;
        Path realF2b = Fail2banLog.fail2banDir;
        Path base = Files.createTempDirectory("f2blog-");
        try {
            inFolderOfItsOwn(base);
        } finally {
            Fail2banLog.conf = realConf;
            Fail2banLog.systemConf = realSystem;
            Fail2banLog.confDirs = realDirs;
            Fail2banLog.fail2banDir = realF2b;
            Shell.run(LIMIT, "rm", "-rf", base.toString());
        }
        onTheServer();
        aRotation();
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void inFolderOfItsOwn(Path base) throws Exception {
        System.out.println("== 1. The panel's newsyslog file, in a folder of the test's own");
        Path etcDir = Files.createDirectories(base.resolve("etc.newsyslog.conf.d"));
        Path localDir = Files.createDirectories(base.resolve("local.newsyslog.conf.d"));
        Fail2banLog.systemConf = base.resolve("newsyslog.conf");
        Fail2banLog.confDirs = List.of(etcDir, localDir);
        Fail2banLog.conf = localDir.resolve("daemoxcp-mail-fail2ban.conf");
        Path f2b = Files.createDirectories(base.resolve("fail2ban"));
        Fail2banLog.fail2banDir = f2b;
        Files.writeString(Fail2banLog.systemConf, "/var/log/messages\t\t\t644  5     1000 @0101T JC\n");
        Files.writeString(f2b.resolve("fail2ban.conf"), "[Definition]\nloglevel = INFO\n"
                + "logtarget = /var/log/fail2ban.log\npidfile = /var/run/fail2ban/fail2ban.pid\n");
        Path conf = Fail2banLog.conf;

        check("fail2ban installed: the panel's file written, root's rw-r--r--", Fail2banLog.ensure()
                && Files.readString(conf).equals(Fail2banLog.text(Fail2banLog.DEFAULT_PID_FILE))
                && attrs(conf).equals("root:wheel rw-r--r--"));
        check("  the second time, nothing", !Fail2banLog.ensure());
        check("  no temporary file left", Files.list(localDir).count() == 1);
        Shell.Result n = Shell.run(LIMIT, "/usr/sbin/newsyslog", "-nv", "-f", conf.toString());
        check("  newsyslog reads it: fail2ban's log, 7 kept, bzip2, no error ("
                + n.output().strip().replace("\n", " | ") + ")", n.success()
                && n.output().contains("/var/log/fail2ban.log <7J>") && !complains(n.output()));
        check("  the line: root:wheel 600, 7 kept, at 10 MB, nothing of newsyslog's written into it (B), bzip2 (J), the"
                + " newest copy left as it is (P), SIGUSR1 to the pid file", Fail2banLog.text("/p.pid").contains(
                "\n/var/log/fail2ban.log\troot:wheel\t600\t7\t10240\t*\tBJP\t/p.pid\tSIGUSR1\n"));
        Shell.Result f = Shell.run(LIMIT, "/usr/sbin/newsyslog", "-nvF", "-f", conf.toString());
        check("  forced, newsyslog would signal fail2ban's pid file with 30 (SIGUSR1)",
                f.output().contains("kill -30 ") && f.output().contains("# /var/run/fail2ban/fail2ban.pid"));

        System.out.println("\n== The pid file, from fail2ban's configuration");
        Path d = Files.createDirectories(f2b.resolve("fail2ban.d"));
        String[][] cases = {
            // file, its text, the pid file expected
            {"fail2ban.d/a.conf", "[Definition]\npidfile = /var/run/f2b/a.pid\n", "/var/run/f2b/a.pid"},
            {"fail2ban.local", "[Definition]\npidfile=/var/run/f2b/local.pid\n", "/var/run/f2b/local.pid"},
            {"fail2ban.d/b.local", "[Definition]\npidfile : /var/run/f2b/b.pid ; mine\n", "/var/run/f2b/b.pid"},
            {"fail2ban.d/c.local", "[Definition]\n# pidfile = /var/run/f2b/comment.pid\n", "/var/run/f2b/b.pid"},
            {"fail2ban.d/d.local", "[Init]\npidfile = /var/run/f2b/init.pid\n", "/var/run/f2b/b.pid"},
        };
        for (String[] c : cases) {
            Files.writeString(f2b.resolve(c[0]), c[1]);
            String pid = Fail2banLog.pidFile();
            Fail2banLog.ensure();
            check(c[0] + " " + c[1].replace("\n", " ").strip() + ": " + c[2] + " (" + pid + "), in the panel's file",
                    pid.equals(c[2]) && Files.readString(conf).contains("\t" + c[2] + "\t"));
        }
        for (String bad : new String[]{"relative.pid", "/var/run/../x.pid", "/var/run/a b.pid", "%(rundir)s/x.pid",
                "/var/run/x.pid\\"}) {
            Files.writeString(d.resolve("z.local"), "[Definition]\npidfile = " + bad + "\n");
            check("a value that is no plain absolute path, \"" + bad + "\": not taken",
                    Fail2banLog.pidFile().equals("/var/run/f2b/b.pid"));
        }
        Shell.run(LIMIT, "rm", "-rf", d.toString(), f2b.resolve("fail2ban.local").toString());
        check("only fail2ban.conf: its pid file", Fail2banLog.pidFile().equals(Fail2banLog.DEFAULT_PID_FILE)
                && Fail2banLog.ensure()
                && Files.readString(conf).equals(Fail2banLog.text(Fail2banLog.DEFAULT_PID_FILE)));
        Files.writeString(f2b.resolve("fail2ban.conf"), "[Definition]\nloglevel = INFO\n");
        check("no pidfile at all: fail2ban's default", Fail2banLog.pidFile().equals("/var/run/fail2ban/fail2ban.pid"));

        System.out.println("\n== Another newsyslog file that rotates the log");
        String line = "/var/log/fail2ban.log\t\t600  3     100  *     J\n";
        Path sample = localDir.resolve("fail2ban.conf.sample");
        Files.writeString(sample, line);
        Path commented = etcDir.resolve("commented.conf");
        Files.writeString(commented, "#" + line);
        Path hidden = etcDir.resolve(".hidden.conf");
        Files.writeString(hidden, line);
        check("a .sample, a hidden file and a comment rotate nothing: the panel's file stays",
                !Fail2banLog.ensure() && Files.exists(conf));
        Path other = etcDir.resolve("fail2ban.conf");
        Files.writeString(other, "  " + line);
        check("a .conf of a folder newsyslog includes, blanks before its line: the panel's file removed",
                Fail2banLog.ensure() && !Files.exists(conf, LinkOption.NOFOLLOW_LINKS) && !Fail2banLog.ensure());
        Files.delete(other);
        check("  gone again: the panel's file back", Fail2banLog.ensure() && Files.exists(conf));
        Files.writeString(Fail2banLog.systemConf, Files.readString(Fail2banLog.systemConf) + line);
        check("a line in the system's newsyslog.conf: the panel's file removed",
                Fail2banLog.ensure() && !Files.exists(conf, LinkOption.NOFOLLOW_LINKS));
        Files.writeString(Fail2banLog.systemConf, "/var/log/messages\t\t\t644  5     1000 @0101T JC\n");
        check("  gone again: the panel's file back", Fail2banLog.ensure() && Files.exists(conf));
        Shell.run(LIMIT, "rm", "-rf", f2b.toString());
        check("fail2ban not installed: the panel's file removed", Fail2banLog.ensure()
                && !Files.exists(conf, LinkOption.NOFOLLOW_LINKS) && !Fail2banLog.ensure());
    }

    static void onTheServer() throws Exception {
        System.out.println("\n== 2. On the server (the VM's panel started with this jar)");
        Path conf = Fail2banLog.conf;
        check("the panel's file there, the text for fail2ban's pid file, root's rw-r--r-- (" + conf + ")",
                Files.exists(conf, LinkOption.NOFOLLOW_LINKS)
                        && Files.readString(conf).equals(Fail2banLog.text(Fail2banLog.pidFile()))
                        && attrs(conf).equals("root:wheel rw-r--r--"));
        Shell.Result all = Shell.run(LIMIT, "/usr/sbin/newsyslog", "-nv");
        long lines = all.output().lines().filter(l -> l.startsWith("/var/log/fail2ban.log <")).count();
        check("newsyslog reads the whole system's configuration: one line for fail2ban's log, no error ("
                + lines + ")", all.success() && lines == 1 && !complains(all.output()));
        check("  and the panel's sign-in log: no signal (N), nothing written into it (B)",
                Files.readString(Path.of(Fail2banAutoSetup.NEWSYSLOG_CONF)).contains("    BCJN\n"));
    }

    static void aRotation() throws Exception {
        System.out.println("\n== 3. A rotation for real, forced with the panel's file alone");
        Path log = Path.of(Fail2banLog.LOG);
        Path copy = Path.of(Fail2banLog.LOG + ".0");
        Fail2banManager manager = new Fail2banManager();
        List<String> before = manager.bans.getRecentBans(20).stream()
                .map(e -> e.timestamp() + "/" + e.action() + "/" + e.jail() + "/" + e.ip()).toList();
        List<String> old = Files.readAllLines(log, java.nio.charset.StandardCharsets.ISO_8859_1);
        String last = old.isEmpty() ? "" : old.get(old.size() - 1);
        Shell.Result r = Shell.run(Duration.ofSeconds(60), "/usr/sbin/newsyslog", "-F", "-f",
                Fail2banLog.conf.toString());
        check("newsyslog -F with the panel's file: exit 0 (" + r.output().strip().replace("\n", " | ") + ")",
                r.success());
        boolean rolled = false;
        for (int i = 0; i < 40 && !rolled; i++) {
            rolled = Files.readString(log, java.nio.charset.StandardCharsets.ISO_8859_1)
                    .contains("rollover performed on /var/log/fail2ban.log");
            if (!rolled) Thread.sleep(250);
        }
        check("fail2ban writes in the new log: the signal made it open it (\"rollover performed\")", rolled);
        check("  the new log root's rw------- (" + attrs(log) + ")", attrs(log).equals("root:wheel rw-------"));
        List<String> kept = Files.isRegularFile(copy, LinkOption.NOFOLLOW_LINKS)
                ? Files.readAllLines(copy, java.nio.charset.StandardCharsets.ISO_8859_1) : List.of();
        check("the newest copy is the old log, not compressed (" + kept.size() + " lines, " + old.size() + " before)",
                kept.size() >= old.size() && kept.contains(last) && !Files.exists(Path.of(Fail2banLog.LOG + ".0.bz2")));
        long size = Files.size(copy);
        check("fail2ban answers", Shell.run(LIMIT, "/usr/local/bin/fail2ban-client", "ping").output().contains("pong"));
        Shell.run(LIMIT, "/usr/local/bin/fail2ban-client", "flushlogs");
        Thread.sleep(1000);
        long rollovers = Files.readString(log, java.nio.charset.StandardCharsets.ISO_8859_1).lines()
                .filter(l -> l.contains("rollover performed on /var/log/fail2ban.log")).count();
        check("  a line more of fail2ban's goes to the new log (" + rollovers + " rollovers there), none to the copy",
                rollovers >= 2 && Files.size(copy) == size);
        List<String> after = manager.bans.getRecentBans(20).stream()
                .map(e -> e.timestamp() + "/" + e.action() + "/" + e.jail() + "/" + e.ip()).toList();
        int since = 0;   // bans that came during the test, somebody else's
        while (!before.isEmpty() && since < after.size() && !after.get(since).equals(before.getFirst())) since++;
        check("the page's latest bans the same as before, read from the copy (" + since + " came meanwhile)",
                since < 20 && after.subList(since, after.size()).equals(before.subList(0, Math.min(before.size(), 20 - since))));
    }
}
