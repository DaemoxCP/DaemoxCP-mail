package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * A stop of the panel while it starts never leaves its web part running alone. Found on the VM on 16/12/2026: an
 * upgrade going back stopped the new panel a second after its start, while the root part waited for the web part to
 * answer; the root part stopped the web part only once it answered, so the web part stayed on port 2096 as
 * daemoxcp_mail, with its daemon(8) ready to restart it, and the way back waited for it in vain.
 *
 *  1. Stopped as soon as the root part runs, before the web part is launched: nothing of the panel stays.
 *  2. Stopped once the web part's supervisor is there, before the root part says it answers: the root part stops it;
 *     no supervisor, no web part, the port free.
 *  3. The panel started again answers, separated, as before the test.
 *
 * Each stop is "service daemoxcp_mail stop", as an upgrade's way back and an administrator do. Only on the VM, as root,
 * with the panel running separated (otherwise exit 2): it stops and starts the panel.
 *   java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.WebPartStopDuringStartE2ETest
 */
public class WebPartStopDuringStartE2ETest {

    static int failed = 0;
    static final Path LOG = Path.of("/var/db/daemoxcp-mail/panel.log");
    static final Path ROOT_PID = Path.of("/var/run/daemoxcp_mail.pid");
    static final String STARTED = "started: the web part answers on port";
    static final String WEB_STARTED = "Panel web part started as";

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String run(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        p.getOutputStream().close();
        byte[] out = p.getInputStream().readAllBytes();
        if (!p.waitFor(180, TimeUnit.SECONDS)) p.destroyForcibly();
        return new String(out, StandardCharsets.UTF_8).trim();
    }

    static int pidIn(Path f) {
        try {
            String s = Files.readString(f).trim();
            return s.matches("[0-9]{1,10}") ? Integer.parseInt(s) : -1;
        } catch (Exception e) {
            return -1;
        }
    }

    /** The web part's supervisor if it runs (pidfile, owner and title checked), otherwise -1. */
    static int supervisor() {
        return PanelSeparation.supervisor();
    }

    /** The pids of every web part of the panel (java ... --web-part run by daemoxcp_mail), however started. */
    static String webParts() throws Exception {
        return run("pgrep", "-u", PanelSeparation.USER, "-f", "--", "--web-part").replace('\n', ' ');
    }

    static boolean portFree() throws Exception {
        return run("sockstat", "-4", "-6", "-l", "-P", "tcp", "-p", "2096", "-q").isEmpty();
    }

    static long logLines() throws Exception {
        try (var lines = Files.lines(LOG, StandardCharsets.ISO_8859_1)) {
            return lines.count();
        }
    }

    static String logSince(long line) throws Exception {
        try (var lines = Files.lines(LOG, StandardCharsets.ISO_8859_1)) {
            return String.join("\n", lines.skip(line).toList());
        }
    }

    /** A web part left by a failed check: stopped by its exact pids, so that the machine ends as it began. */
    static void clearLeftover() throws Exception {
        int s = supervisor();
        if (s > 0) run("kill", "-TERM", String.valueOf(s));
        for (int i = 0; i < 40 && (supervisor() > 0 || !webParts().isEmpty()); i++) Thread.sleep(500);
        for (String pid : webParts().split(" ")) if (pid.matches("[0-9]{1,10}")) run("kill", "-KILL", pid);
    }

    /** Starts the panel and waits for its "started" line and the web part on the port. */
    static boolean startAndWait() throws Exception {
        long from = logLines();
        run("service", "daemoxcp_mail", "start");
        for (int i = 0; i < 180; i++) {
            Thread.sleep(1000);
            if (logSince(from).contains(STARTED) && !portFree()) return true;
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("Without -De2e.vm=yes this test does nothing: it stops and starts the panel.");
            return;
        }
        if (!"root".equals(System.getProperty("user.name")) || !Files.isRegularFile(Path.of("/usr/local/etc/rc.d/daemoxcp_mail"))
                || !run("service", "daemoxcp_mail", "status").contains("is running") || supervisor() <= 0) {
            System.out.println("This test needs root and the panel running separated (a web part's supervisor): not here.");
            System.exit(2);
        }

        try {
            stops();
        } finally {
            // Whatever happened above, the panel ends running, and nothing of a web part left alone.
            if (!run("service", "daemoxcp_mail", "status").contains("is running")) {
                clearLeftover();
                System.out.println("== 3. Started again ==");
                check("the panel starts and answers", startAndWait());
                check("separated, as before the test: a web part's supervisor", supervisor() > 0);
            }
        }
        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    static void stops() throws Exception {
        System.out.println("== 1. Stopped as soon as the root part runs ==");
        run("service", "daemoxcp_mail", "stop");
        check("the panel stopped for the test: no web part, the port free", supervisor() <= 0 && webParts().isEmpty() && portFree());
        int before = pidIn(PanelSeparation.supervisorPid());
        run("service", "daemoxcp_mail", "start");
        int root = -1;
        for (int i = 0; i < 100 && root <= 0; i++) { root = pidIn(ROOT_PID); if (root <= 0) Thread.sleep(50); }
        check("the root part runs (pid " + root + ")", root > 0);
        run("service", "daemoxcp_mail", "stop");
        Thread.sleep(3000);
        check("after the stop: no supervisor, no web part (" + webParts() + "), the port free", supervisor() <= 0 && webParts().isEmpty() && portFree());
        clearLeftover();

        System.out.println("== 2. Stopped while the root part waits for the web part ==");
        long from = logLines();
        run("service", "daemoxcp_mail", "start");
        int sup = -1;
        for (int i = 0; i < 1200 && sup <= 0; i++) {
            int s = supervisor();
            if (s > 0 && s != before) sup = s;
            else Thread.sleep(50);
        }
        boolean inTheWindow = sup > 0 && !logSince(from).contains(WEB_STARTED);
        check("the web part's supervisor is there (pid " + sup + ") and the root part has not said it answers yet", inTheWindow);
        run("service", "daemoxcp_mail", "stop");
        Thread.sleep(3000);
        String left = webParts();
        check("after the stop: no supervisor, no web part (" + left + "), the port free", supervisor() <= 0 && left.isEmpty() && portFree());
        clearLeftover();
    }
}
