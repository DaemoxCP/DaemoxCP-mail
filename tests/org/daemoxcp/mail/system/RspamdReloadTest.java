package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.util.ArrayList;
import java.util.List;

/**
 * Rspamd asked to read its configuration again (RspamdReload): what counts as taken, and when root tells the program itself.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RspamdReloadTest
 */
public class RspamdReloadTest {

    static int failed = 0;
    static final List<String> ran = new ArrayList<>();

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Shell.Result with(int service, String said, boolean late, boolean running, int signal) {
        ran.clear();
        return RspamdReload.run((limit, command) -> {
            ran.add(String.join(" ", command));
            List<String> c = List.of(command);
            return switch (command[0]) {
                case "service" -> new Shell.Result(service, said, late, c);
                case "/bin/pgrep" -> new Shell.Result(running ? 0 : 1, "", false, c);
                default -> new Shell.Result(signal, "", false, c);
            };
        });
    }

    public static void main(String[] a) {
        check("the service did it: nothing else is run", with(0, "syntax OK", false, true, 0).success() && ran.size() == 1);
        check("not running, or not installed: it reads the files when it starts", with(1, "rspamd not running?", false, false, 0).success()
                && ran.stream().noneMatch(c -> c.contains("pkill")));
        check("the files passed and the service's user may not tell the program: root does", with(1, "syntax OK\nkill: 41286: No such process", false, true, 0).success()
                && ran.get(ran.size() - 1).equals("/bin/pkill -HUP -F " + RspamdReload.PID));
        check("  nor can root: said", !with(1, "syntax OK", false, true, 1).success());
        check("the files do not pass: the service's answer, and the program goes on with those of before", with(1, "syntax error on line 3", false, true, 0).exitCode() == 1
                && ran.stream().noneMatch(c -> c.contains("pkill")));
        check("no answer in time: said", with(1, "syntax OK", true, true, 0).timedOut() && ran.size() == 1);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
