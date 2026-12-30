package org.daemoxcp.mail.scripts;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * {@link MysqlDataFolder}: MySQL's data folder whole or not there at all, and root never without its password. The same
 * test in both panels.
 *
 * <p>The script's own function is run with the server's mysqld on folders of the test, under /var/tmp: made from
 * nothing; cut after a half second, a second, two (everything killed at once, as when the power goes) and tried again;
 * cut while its files were moved; a folder that holds something else, refused and left as it was; one with a database,
 * left alone. After each, a MySQL of the test on that folder, without network, says whether root logs in without a
 * password (never) and with it.
 *
 * Run it on the VM as root (it needs MySQL's programs and its user):
 *   java -cp tests:daemoxcp-mail.jar org.daemoxcp.mail.scripts.MysqlDataFolderTest
 */
public class MysqlDataFolderTest {

    static final String MYSQLD = "/usr/local/libexec/mysqld";
    /** What the panel's alphabet allows and a shell must not touch: $ and %. */
    static final String PASSWORD = "Init-Pw-$x%1";

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        script();
        answers();
        if (Files.isExecutable(Path.of(MYSQLD))) onFolders();
        else System.out.println("  (no mysqld here: the function is run on the VM)");
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void script() {
        System.out.println("\n== 1. The installation's script ==");
        String script = new FullMailServerScript().getScriptContent();
        int call = script.indexOf("\nmake_mysql_data ||"), starts = script.indexOf("\nservice mysql-server start"), enabled = script.indexOf("\nsysrc mysql_enable=");
        check("it has the function, and calls it", script.contains(MysqlDataFolder.SHELL) && call > script.indexOf(MysqlDataFolder.SHELL));
        check("  a failure stops the script", script.substring(Math.max(call, 0) + 1).lines().findFirst().orElse("").endsWith("|| exit 1"));
        check("  MySQL is enabled at every start only after, and started after that", enabled > call && starts > enabled);
        check("no other line makes a data folder", script.split("--initialize", -1).length == 2);
    }

    /** mysql_answers, with a mysqladmin, a pgrep and a sleep of the test's own: MySQL answers at that look, its process is there until that other. */
    static void answers() throws Exception {
        System.out.println("\n== 1b. MySQL waited for as long as its process lives ==");
        Path d = Files.createTempDirectory("mysql-answers-");
        try {
            for (String[] f : new String[][] {
                    { "mysqladmin", "n=$(($(cat \"$D/looks\") + 1)); echo $n > \"$D/looks\"; [ $n -ge \"$ANSWERS\" ]" },
                    { "pgrep", "[ \"$*\" = \"-j none -x mysqld\" ] || exit 3; [ $(cat \"$D/looks\") -lt \"$LIVES\" ]" }, { "sleep", ":" } })
                Files.writeString(d.resolve(f[0]), "#!/bin/sh\n" + f[1] + "\n", StandardCharsets.UTF_8).toFile().setExecutable(true);
            Files.writeString(d.resolve("wait.sh"), MysqlDataFolder.SHELL.replace("/usr/local/bin/mysqladmin", "mysqladmin") + "\nmysql_answers\necho \"[$?] $(cat \"$D/looks\")\"\n");
            for (String[] c : new String[][] {
                    { "1", "999", "[0] 1", "it answers at once" }, { "4", "999", "[0] 4", "after some seconds" },
                    { "300", "999", "[0] 300", "a long repair after a sudden stop: waited for" }, { "9999", "9999", "[1] 600", "alive and never answering: ten minutes, then no" },
                    { "9999", "3", "[1] 7", "its process ends: no, five seconds later" }, { "3", "0", "[0] 3", "its process not there yet at the first looks: waited for" } }) {
                Files.writeString(d.resolve("looks"), "0\n");
                String out = sh("cd /; D='" + d + "' ANSWERS=" + c[0] + " LIVES=" + c[1] + " PATH='" + d + "':$PATH sh '" + d.resolve("wait.sh") + "'", null);
                check(c[3] + ": " + end(out), out.contains(c[2]) && out.contains("still starting") == c[2].matches("\\[.] [3-6]00"));
            }
        } finally {
            sh("rm -rf '" + d + "'", null);
        }
    }

    static Path dir;

    static void onFolders() throws Exception {
        dir = Files.createTempDirectory(Path.of("/var/tmp"), "mysql-data-test-");
        sh("chmod 755 '" + dir + "'", null);   // mysql goes through it, as through /var/db
        try {
            // MySQL's configuration is not read here (--no-defaults): its paths are the server's MySQL's.
            String function = MysqlDataFolder.SHELL.replace(MYSQLD + " --initialize", MYSQLD + " --no-defaults --initialize");
            check("(the test's copy reads no configuration)", function.contains("--no-defaults"));
            Files.writeString(dir.resolve("make.sh"), "MYSQL_DATA=$1\n" + function + "\nmake_mysql_data\n");

            System.out.println("\n== 2. From nothing ==");
            Path data = dir.resolve("a/db");
            Files.createDirectories(data.getParent());
            String out = make(data);
            check("made: " + end(out), out.endsWith("[exit 0]"));
            whole(data);
            String before = names(data);
            check("again, with a database there: nothing is done", make(data).equals("[exit 0]") && names(data).equals(before));

            System.out.println("\n== 3. Cut, and tried again ==");
            for (int millis : new int[]{500, 1000, 2000}) {
                Path cut = dir.resolve("cut" + millis + "/db");
                Files.createDirectories(cut.getParent());
                cutAfter(cut, millis);
                System.out.println("  after " + millis + " ms: " + names(cut) + " / " + names(cut.resolve(".being-made")));
                check("cut: a \"mysql\" folder is in its place only when everything else is",
                        Files.notExists(cut.resolve("mysql")) || Files.notExists(cut.resolve(".being-made/mysql")));
                String again = make(cut);
                check("  tried again: " + end(again), again.endsWith("[exit 0]"));
                whole(cut);
            }

            System.out.println("\n== 4. Cut while its files were moved ==");
            Path half = dir.resolve("half/db");
            Files.createDirectories(half.getParent());
            make(half);
            sh("cd '" + half + "' && mkdir .being-made && touch .being-made/.whole && mv mysql undo_002 ibdata1 .being-made/", null);
            String rest = make(half);
            check("the rest is moved, nothing is made again: " + end(rest), rest.equals("[exit 0]"));
            whole(half);

            System.out.println("\n== 5. Something else in the folder ==");
            Path other = dir.resolve("other/db");
            Files.createDirectories(other);
            Files.writeString(other.resolve("notes.txt"), "someone's");
            String refused = make(other);
            check("refused, and said: " + end(refused), refused.endsWith("[exit 1]") && refused.contains("notes.txt"));
            check("  left as it was", names(other).equals("{notes.txt=9}"));

            System.out.println("\n== 6. Why it does not start ==");
            Path broken = dir.resolve("broken/db");
            Files.createDirectories(broken.resolve("mysql"));
            Files.writeString(broken.resolve("h.err"), """
                    2026-12-27T16:49:57.199586Z 0 [System] [MY-1] [Server] mysqld (mysqld 8.4.13) starting as process 1
                    2026-12-27T16:49:58.199586Z 1 [ERROR] [MY-9] [Server] Yesterday's.
                    2026-12-28T16:49:57.199586Z 0 [System] [MY-1] [Server] mysqld (mysqld 8.4.13) starting as process 2
                    2026-12-28T16:49:58.199586Z 1 [ERROR] [MY-2] [InnoDB] It cannot.
                    """);
            Files.writeString(dir.resolve("words.sh"), "MYSQL_DATA=$1\n" + MysqlDataFolder.SHELL + "\nmysql_words\n");
            String words = sh("sh '" + dir.resolve("words.sh") + "' '" + broken + "'", null);
            check("the errors of its last start, and what to do with a folder without databases: " + words.replace('\n', ' '),
                    words.startsWith("[MY-2] [InnoDB] It cannot.\nThere is no database of yours in ") && words.contains("mv " + broken + " " + broken + ".old"));
            Files.createDirectories(broken.resolve("shop"));
            check("  with one of somebody's in it, only the errors", sh("sh '" + dir.resolve("words.sh") + "' '" + broken + "'", null).equals("[MY-2] [InnoDB] It cannot.\n[exit 0]"));
        } finally {
            sh("rm -rf '" + dir + "'", null);
        }
    }

    static String make(Path data) throws Exception {
        return sh("sh '" + dir.resolve("make.sh") + "' '" + data + "'", PASSWORD);
    }

    /** The function and every program it started killed at once, after so many milliseconds. */
    static void cutAfter(Path data, int millis) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", dir.resolve("make.sh").toString(), data.toString())
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.environment().put("MYSQL_ROOT_PASSWORD", PASSWORD);
        Process p = pb.start();
        Thread.sleep(millis);
        java.util.List<ProcessHandle> all = new java.util.ArrayList<>(p.descendants().toList());
        p.destroyForcibly();
        all.forEach(ProcessHandle::destroyForcibly);
        p.waitFor(10, TimeUnit.SECONDS);
        for (int i = 0; i < 100 && all.stream().anyMatch(ProcessHandle::isAlive); i++) Thread.sleep(50);
    }

    /** A MySQL of the test on it: root has its password and nothing else, and nothing of the making is left. */
    static void whole(Path data) throws Exception {
        check("  nothing of the making is left, the folder is mysql's and its group's",
                Files.notExists(data.resolve(".being-made")) && Files.notExists(data.resolveSibling(data.getFileName() + ".first")) && sh("stat -f '%Su %Sg %Lp' '" + data + "'", null).startsWith("mysql mysql 750"));
        Path run = data.resolveSibling("run");
        sh("mkdir -p '" + run + "' && chown mysql:mysql '" + run + "'", null);
        String sock = run + "/s.sock", pid = run + "/p.pid";
        Process mysqld = new ProcessBuilder(MYSQLD, "--no-defaults", "--user=mysql", "--basedir=/usr/local", "--datadir=" + data, "--skip-networking",
                "--mysqlx=OFF", "--socket=" + sock, "--pid-file=" + pid, "--log-error=" + run + "/err").redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try {
            for (int i = 0; i < 60 && !Files.exists(Path.of(sock)) && mysqld.isAlive(); i++) Thread.sleep(500);
            String none = "";
            for (int i = 0; i < 40 && !none.contains("ERROR 1045"); i++) {
                none = sh("/usr/local/bin/mysql --no-defaults --socket=" + sock + " -u root -e 'SELECT 1'", null);
                if (none.contains("ERROR 2002") && mysqld.isAlive()) Thread.sleep(250); else break;
            }
            check("  MySQL starts on it; root without a password: refused (" + end(none) + ")", none.contains("ERROR 1045"));
            Path options = run.resolve("opt.cnf");
            Files.writeString(options, "[client]\npassword=\"" + PASSWORD + "\"\n");
            String with = sh("/usr/local/bin/mysql --defaults-extra-file=" + options + " --socket=" + sock + " -u root -N -e "
                    + "\"SELECT CURRENT_USER(), plugin FROM mysql.user WHERE user = 'root'; SELECT COUNT(*) FROM mysql.user WHERE user = ''\"", null);
            check("  root with its password, caching_sha2_password, and no anonymous user", with.startsWith("root@localhost\tcaching_sha2_password\n0"));
        } finally {
            if (Files.exists(Path.of(pid))) sh("kill " + Files.readString(Path.of(pid)).trim(), null);
            if (!mysqld.waitFor(30, TimeUnit.SECONDS)) mysqld.destroyForcibly();
        }
    }

    /** What is in the folder, with its size where it is a file; the dot files are not said. */
    static String names(Path folder) throws IOException {
        TreeMap<String, Long> out = new TreeMap<>();
        if (!Files.isDirectory(folder)) return "none";
        try (Stream<Path> s = Files.list(folder)) {
            for (Path f : (Iterable<Path>) s::iterator)
                if (!f.getFileName().toString().startsWith(".")) out.put(f.getFileName().toString(), Files.isDirectory(f) ? -1 : Files.size(f));
        }
        return out.toString();
    }

    static String end(String out) { return out.substring(Math.max(0, out.length() - 110)).replace('\n', ' '); }

    static String sh(String command, String password) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", command).redirectErrorStream(true);
        if (password != null) pb.environment().put("MYSQL_ROOT_PASSWORD", password);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        p.waitFor();
        return (out.isEmpty() ? "" : out + "\n") + "[exit " + p.exitValue() + "]";
    }
}
