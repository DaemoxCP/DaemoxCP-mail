package org.daemoxcp.mail.system;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * Whether a service runs, as the pages show it (ServiceState.running: the dashboard, ClamAV, the resolver, fail2ban),
 * with a fake service(8) that answers as rc.subr does. Until 14/12/2026 four copies:
 *  - the dashboard and fail2ban's page showed a stopped service as running: rc.subr says "redis is not running." with
 *    exit 1, and they took any output with the word "running";
 *  - the output was read to its end before the 5 seconds began: a status that hung held the request as long as it
 *    hung (here 30 seconds);
 *  - the dashboard wrote a line in the panel's log for every service at every refresh (1,631 on the VM).
 *
 *  1. The fake: running, stopped, unknown, a name of another shape, a status that hangs.
 *  2. Nothing in the panel's code reads a service's state from the word "running" any more (the check can fail).
 *  3. The machine's own service(8), read only.
 *
 * Usage (from the project root, on the VM, as root):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceStateTest
 */
public class ServiceStateTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Answers as rc.subr does; every name it is asked is appended to the file next to it. */
    static final String FAKE = """
            #!/bin/sh
            echo "$1" >> "$(dirname "$0")/asked"
            case "$1" in
              up) echo "up is running as pid 812."; exit 0;;
              down) echo "down is not running."; exit 1;;
              hang) echo "hang: waiting"; exec sleep 30;;
              *) echo "$1 does not exist in /etc/rc.d or the local startup directories"; exit 1;;
            esac
            """;

    /** What the panel writes while a check runs: log records from INFO up, and the console. */
    static final List<String> written = new CopyOnWriteArrayList<>();

    static boolean quietly(String service) {
        PrintStream out = System.out, err = System.err;
        ByteArrayOutputStream console = new ByteArrayOutputStream();
        System.setOut(new PrintStream(console, true));
        System.setErr(new PrintStream(console, true));
        try {
            return ServiceState.running(service);
        } finally {
            System.setOut(out);
            System.setErr(err);
            if (console.size() > 0) written.add("console: " + console.toString().trim());
        }
    }

    /** A line of code that decides a service's state from the word: contains("running"), contains("is running"). */
    static List<String> wordChecks(String file, String text) {
        List<String> found = new ArrayList<>();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String code = lines[i].replaceAll("//.*$", "");
            if (code.matches(".*\\.contains\\(\\s*\"(is )?running\"\\s*\\).*")) found.add(file + ":" + (i + 1) + " " + lines[i].trim());
        }
        return found;
    }

    public static void main(String[] args) throws Exception {
        Handler watch = new Handler() {
            @Override public void publish(LogRecord r) {
                if (r.getLevel().intValue() >= Level.INFO.intValue()) written.add(r.getLevel() + " " + r.getMessage());
            }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Logger.getLogger("").addHandler(watch);

        System.out.println("== 1. A fake service(8) ==");
        Path dir = Files.createTempDirectory("service-state");
        Path fake = dir.resolve("service"), asked = dir.resolve("asked");
        Files.writeString(fake, FAKE);
        Files.setPosixFilePermissions(fake, PosixFilePermissions.fromString("rwx------"));
        String real = ServiceState.program;
        ServiceState.program = fake.toString();
        try {
            check("a service that runs (exit 0, \"is running as pid\"): running", quietly("up"));
            check("a stopped service (exit 1, \"is not running.\"): stopped", !quietly("down"));
            check("a name that is no service: stopped", !quietly("nothing"));
            check("  nothing written in the log or on the console for these checks " + written, written.isEmpty());
            Files.deleteIfExists(asked);
            check("a name of another shape (../../tmp/x, an option, empty): stopped, and service(8) not even asked",
                    !quietly("../../tmp/x") && !quietly("-x") && !quietly("") && !quietly(null) && !Files.exists(asked));
            written.clear();
            long t0 = System.nanoTime();
            boolean hung = quietly("hang");
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check("a status that hangs: stopped, after at most " + ServiceState.TIMEOUT.toSeconds()
                    + " seconds and the kill (" + ms + " ms, the fake waits 30 s)", !hung && ms < 10_000);
            check("  one warning names the service " + written, written.stream().anyMatch(w ->
                    w.startsWith("WARNING [STATUS] hang: no answer within")));
        } finally {
            ServiceState.program = real;
            Files.deleteIfExists(asked);
            Files.deleteIfExists(fake);
            Files.deleteIfExists(dir);
        }

        System.out.println("\n== 2. No state read from the word any more ==");
        check("the check finds contains(\"running\") and contains(\"is running\")",
                wordChecks("Sample.java", "return out.toLowerCase().contains(\"running\");\nreturn o.contains(\"is running\");\n").size() == 2);
        check("  and not a log text that says running", wordChecks("Sample.java", "LOGGER.info(\"rspamd is running\");\n").isEmpty());
        List<String> found = new ArrayList<>();
        int files = 0;
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path f : s.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                files++;
                found.addAll(wordChecks(f.getFileName().toString(), Files.readString(f)));
            }
        }
        check("the panel's code: " + files + " files, none decides from the word" + (found.isEmpty() ? "" : " " + found),
                files > 100 && found.isEmpty());

        System.out.println("\n== 3. The machine's own service(8), read only ==");
        if (!Files.isExecutable(Path.of("/usr/sbin/service"))) {
            System.out.println("  (skipped: no /usr/sbin/service here)");
        } else {
            written.clear();
            // Whether it runs, asked another way: its process's command line
            for (String[] s : new String[][]{{"postfix", "postfix/master"}, {"dovecot", "sbin/dovecot"}, {"nginx", "nginx: master"},
                    {"fail2ban", "fail2ban-server"}})
                if (org.daemoxcp.mail.util.Shell.run("pgrep", "-f", s[1]).success())
                    check(s[0] + " runs here (pgrep " + s[1] + "): running", quietly(s[0]));
            check("a name that is no service: stopped", !quietly("daemoxcp-no-such-service"));
            check("  nothing written " + written, written.isEmpty());
        }

        Logger.getLogger("").removeHandler(watch);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
