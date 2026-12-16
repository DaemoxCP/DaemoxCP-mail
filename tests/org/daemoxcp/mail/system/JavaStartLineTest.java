package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import org.daemoxcp.mail.util.Shell;

/**
 * The scripts that start the panel again (JavaUpdate): run.sh, written next to the jar, and the line that restarts the
 * panel under daemon(8) after a Java update. Until 16/12/2026 the folder went between two single quotes as it was,
 * and the start command's words as they were: a folder or an option with a quote or a space broke the script.
 *
 *  1. A word as sh reads it back (JavaUpdate.word): plain ones as they are, the others quoted; a space, a quote, a
 *     dollar, a backquote, a semicolon come back whole, and nothing runs.
 *  2. run.sh's text, run by sh, from a folder whose name has a space and a quote: it enters that folder and passes
 *     its arguments on as they were.
 *  3. The restart line: daemon(8)'s options in front, then one sh script that enters the folder and runs the command.
 *     Run by sh without daemon(8): it enters the folder, and the command runs there.
 *  4. The start command of this very process: sh -n reads the run.sh made with it.
 *  5. The start command of a Java started with an option that has a space, a quote and a backquote: sh reads it back
 *     word by word, the option whole, and nothing runs.
 *
 * On the VM (sh is FreeBSD's):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.JavaStartLineTest
 */
public class JavaStartLineTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Shell.Result sh(String script, String... values) {
        String[] cmd = new String[values.length + 4];
        cmd[0] = "/bin/sh"; cmd[1] = "-c"; cmd[2] = script; cmd[3] = "sh";
        System.arraycopy(values, 0, cmd, 4, values.length);
        return Shell.run(Duration.ofSeconds(30), cmd);
    }

    public static void main(String[] a) throws Exception {
        // Part 5's child: its own start command, and nothing else.
        if (a.length == 1 && a[0].equals("--start-command")) {
            System.out.print(JavaUpdate.startCommand(false));
            return;
        }
        Path base = Files.createTempDirectory("start-line-");
        Path dir = Files.createDirectory(base.resolve("panel's folder $HOME `x`; y"));
        Path marker = base.resolve("ran");
        try {
            System.out.println("== 1. A word as sh reads it back ==");
            check("a plain path stays as it is", JavaUpdate.word("/home/panel/daemoxcp-mail.jar").equals("/home/panel/daemoxcp-mail.jar"));
            check("a plain option stays as it is", JavaUpdate.word("-Dfile.encoding=UTF-8").equals("-Dfile.encoding=UTF-8"));
            String[] hard = {"a b", "it's", "$HOME", "`touch " + marker + "`", "x; touch " + marker, "", dir.toString()};
            for (String h : hard) {
                Shell.Result r = sh("printf '%s' " + JavaUpdate.word(h));
                check("[" + h + "] comes back whole", r.success() && r.output().equals(h));
            }
            check("  and nothing ran", !Files.exists(marker));

            System.out.println("\n== 2. run.sh ==");
            Path run = base.resolve("run.sh");
            Files.writeString(run, JavaUpdate.runShText(dir.toString(), "printf '%s|'"));
            check("sh -n reads it", Shell.run(Duration.ofSeconds(30), "/bin/sh", "-n", run.toString()).success());
            Shell.Result r = Shell.run(Duration.ofSeconds(30), "/bin/sh", run.toString(), "one two", "it's");
            check("its arguments passed on as they were: " + r.outputTrim(), r.success() && r.output().equals("one two|it's|"));
            Files.writeString(run, JavaUpdate.runShText(dir.toString(), "pwd"));
            r = Shell.run(Duration.ofSeconds(30), "/bin/sh", run.toString());
            check("it enters the folder: " + r.outputTrim(), r.success() && r.outputTrim().equals(dir.toRealPath().toString()));

            System.out.println("\n== 3. The restart line ==");
            String line = JavaUpdate.daemonLine("/var/log/daemoxcp mail.log", "daemoxcp_mail", dir.toString(), "pwd");
            String front = "/usr/sbin/daemon -f -o '/var/log/daemoxcp mail.log' -t daemoxcp_mail -- ";
            check("daemon(8)'s options first, the log's name whole", line.startsWith(front));
            r = sh(line.substring(front.length()));
            check("without daemon(8), the rest enters the folder: " + r.outputTrim(),
                    r.success() && r.outputTrim().equals(dir.toRealPath().toString()));
            r = sh(JavaUpdate.daemonLine("/l", "n", dir.toString(), "touch " + JavaUpdate.word(marker.toString()))
                    .substring("/usr/sbin/daemon -f -o /l -t n -- ".length()));
            check("  and runs the command there", r.success() && Files.exists(marker));
            Files.deleteIfExists(marker);

            System.out.println("\n== 4. This process's start command ==");
            // Not printed: the bench starts the tests with its own test values as options.
            String command = JavaUpdate.startCommand(false);
            Files.writeString(run, JavaUpdate.runShText(dir.toString(), command));
            check("sh -n reads the run.sh made with it", Shell.run(Duration.ofSeconds(30), "/bin/sh", "-n", run.toString()).success());

            System.out.println("\n== 5. A Java started with an option that has a space, a quote and a backquote ==");
            String option = "-Dprobe.word=it's a $HOME `touch " + marker + "`";
            Shell.Result child = Shell.run(Duration.ofSeconds(60), System.getProperty("java.home") + "/bin/java", option,
                    "-cp", System.getProperty("java.class.path"), JavaStartLineTest.class.getName(), "--start-command");
            check("its start command printed", child.success() && child.output().contains("probe.word"));
            r = sh("eval \"set -- $1\"; for w; do printf '%s\\n' \"$w\"; done", child.output());
            check("sh reads the option back whole", r.success() && r.output().lines().anyMatch(option::equals));
            check("  and nothing ran", !Files.exists(marker));
        } finally {
            try (var s = Files.walk(base)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
