package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.PkgBranch;
import org.daemoxcp.mail.util.Shell;

import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

/**
 * nginx's logs rotated (NginxLogs), in a folder of the test's own: the panel's newsyslog file with the three logs, read
 * by newsyslog without a word against it, the second time nothing; a log the owner rotates in a file of theirs, or with a
 * pattern, left to them; no nginx, no file. Then for real: an nginx of the test's, with workers that are www, newsyslog
 * rotates its logs with the panel's file, and the visit after it is in the new log, www's and 640. And the folders of
 * pkg's repositories, as pkg makes them (rwxr-xr-x), also where the panel had left them closed.
 *
 * On the FreeBSD VM, as root, with nginx installed:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.NginxLogsTest
 */
public class NginxLogsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String sh(String... cmd) {
        Shell.Result r = Shell.run(Duration.ofSeconds(60), cmd);
        return r.exitCode() + " " + r.outputTrim();
    }

    static void visit(int port, String path) throws Exception {
        HttpURLConnection c = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + path).toURL().openConnection();
        c.setConnectTimeout(3000);
        c.setReadTimeout(3000);
        c.setRequestProperty("Connection", "close");
        c.getResponseCode();
        c.disconnect();
    }

    /** True when the log holds the visit, waited for at most two seconds. */
    static boolean holds(Path log, String what) throws Exception {
        for (int i = 0; i < 40; i++) {
            if (Files.isRegularFile(log) && Files.readString(log).contains(what)) return true;
            Thread.sleep(50);
        }
        return false;
    }

    static String rights(Path p) throws Exception {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !Files.isExecutable(Path.of("/usr/local/sbin/nginx"))) {
            System.out.println("This test needs root and nginx, on the FreeBSD VM.");
            System.exit(2);
        }
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "nginx-logs-test.");
        Files.setPosixFilePermissions(base, PosixFilePermissions.fromString("rwxr-xr-x"));
        Path keepConf = NginxLogs.conf, keepFolder = NginxLogs.folder, keepPid = NginxLogs.pid, keepSystem = Fail2banLog.systemConf;
        List<Path> keepDirs = Fail2banLog.confDirs;
        try {
            Path dir = Files.createDirectories(base.resolve("newsyslog.conf.d"));
            NginxLogs.conf = dir.resolve("daemoxcp-mail-nginx.conf");
            NginxLogs.folder = base.resolve("nginx");
            NginxLogs.pid = base.resolve("nginx.pid");
            Fail2banLog.systemConf = base.resolve("newsyslog.conf");
            Fail2banLog.confDirs = List.of(dir);

            System.out.println("== The panel's newsyslog file");
            check("no nginx: no file", !NginxLogs.ensure() && !Files.exists(NginxLogs.conf));
            Files.createDirectories(NginxLogs.folder);
            Files.setPosixFilePermissions(NginxLogs.folder, PosixFilePermissions.fromString("rwxr-xr-x"));
            check("written, root's 644", NginxLogs.ensure() && rights(NginxLogs.conf).equals("rw-r--r--"));
            String t = Files.readString(NginxLogs.conf);
            check("  the three logs: " + NginxLogs.NAMES, NginxLogs.NAMES.contains("daemoxcp-mail-public-access.log")
                    && NginxLogs.NAMES.stream().allMatch(n -> t.contains(NginxLogs.folder.resolve(n) + "\twww:www\t640\t14\t*\t@T00\tJ\t" + NginxLogs.pid + "\tSIGUSR1\n")));
            check("  the second time nothing", !NginxLogs.ensure());
            check("  newsyslog reads it without a word against it", sh("/usr/sbin/newsyslog", "-n", "-f", NginxLogs.conf.toString()).startsWith("0"));
            Path owner = dir.resolve("owner.conf");
            Files.writeString(owner, "# " + NginxLogs.folder.resolve("error.log") + " 640 5 * @T00 J\n" + NginxLogs.folder.resolve("access.log") + " 640 5 100 * J\n");
            check("a log the owner rotates is left to them; in a comment it is not", NginxLogs.ensure()
                    && !Files.readString(NginxLogs.conf).contains("/access.log\t") && Files.readString(NginxLogs.conf).contains("/error.log\t"));
            Files.writeString(owner, NginxLogs.folder + "/*.log 640 5 100 * GJ\n");
            check("  with a pattern that takes all three: the panel's file goes", NginxLogs.ensure() && !Files.exists(NginxLogs.conf, LinkOption.NOFOLLOW_LINKS));
            Files.move(owner, dir.resolve("owner.conf.sample"));
            check("  a file newsyslog does not read changes nothing: back", NginxLogs.ensure() && Files.readString(NginxLogs.conf).equals(t));

            System.out.println("== A rotation for real");
            int port;
            try (ServerSocket s = new ServerSocket(0)) { port = s.getLocalPort(); }
            Path conf = base.resolve("nginx.conf"), access = NginxLogs.folder.resolve("access.log"), pub = NginxLogs.folder.resolve("daemoxcp-mail-public-access.log");
            Files.writeString(conf, "user www;\nworker_processes 2;\npid " + NginxLogs.pid + ";\nerror_log " + NginxLogs.folder.resolve("error.log") + ";\n"
                    + "events { worker_connections 64; }\nhttp {\n  access_log " + access + ";\n  server { listen 127.0.0.1:" + port + "; location / { return 204; }\n"
                    + "    location /public/ { access_log " + pub + "; return 204; } }\n}\n");
            check("an nginx of the test's starts", sh("/usr/local/sbin/nginx", "-c", conf.toString()).startsWith("0"));
            for (int i = 0; i < 40 && !Files.exists(NginxLogs.pid); i++) Thread.sleep(50);
            visit(port, "/before");
            visit(port, "/public/before");
            check("the visits are written", holds(access, "/before") && holds(pub, "/public/before"));
            String out = sh("/usr/sbin/newsyslog", "-F", "-f", NginxLogs.conf.toString());
            Thread.sleep(500);
            visit(port, "/after");
            visit(port, "/public/after");
            check("rotated: " + out, out.startsWith("0") && Files.exists(NginxLogs.folder.resolve("access.log.0.bz2")) && Files.exists(NginxLogs.folder.resolve(pub.getFileName() + ".0.bz2")));
            check("  the visits after it are in the new logs", holds(access, "/after") && holds(pub, "/public/after"));
            check("  www's, 640", sh("/usr/bin/stat", "-f", "%Su %Lp", pub.toString()).equals("0 www 640"));

            System.out.println("== The folders of pkg's repositories");
            Path pkg = base.resolve("etc/pkg"), repos = pkg.resolve("repos");
            PkgBranch.real().write(repos.resolve("zz-panel-branch.conf"), "x\n");
            check("made as pkg makes them: rwxr-xr-x", rights(pkg).equals("rwxr-xr-x") && rights(repos).equals("rwxr-xr-x"));
            for (Path p : List.of(pkg, repos)) Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwx------"));
            check("left closed by a version of before: opened at the start", PkgBranch.openFolders(repos) == 2 && rights(pkg).equals("rwxr-xr-x") && rights(repos).equals("rwxr-xr-x"));
            check("  the second time nothing", PkgBranch.openFolders(repos) == 0);
            Files.setPosixFilePermissions(repos, PosixFilePermissions.fromString("rwxr-x---"));
            check("  rights the owner chose: left", PkgBranch.openFolders(repos) == 0 && rights(repos).equals("rwxr-x---"));
        } finally {
            if (Files.exists(NginxLogs.pid)) sh("/bin/kill", "-QUIT", Files.readString(NginxLogs.pid).strip());
            NginxLogs.conf = keepConf;
            NginxLogs.folder = keepFolder;
            NginxLogs.pid = keepPid;
            Fail2banLog.systemConf = keepSystem;
            Fail2banLog.confDirs = keepDirs;
            Thread.sleep(300);
            try (Stream<Path> w = Files.walk(base)) {
                for (Path p : w.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
