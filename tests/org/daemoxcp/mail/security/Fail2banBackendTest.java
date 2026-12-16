package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * fail2ban reads every line of its logs: every jail on the polling backend (Fail2banAutoSetup.backendText).
 *
 * <p>On FreeBSD 15 the "auto" backend means pyinotify, which stops reading a log after a large write: on 16/12/2026
 * a burst of 3,000 lines was read up to line 251 and nothing after it again, and on the production server the
 * public jail missed some 115,000 failed requests in four weeks that way.
 * <ol>
 * <li>the texts: the panel's backend file, and the change of the panel's jail in jail.local, which takes away
 *     only a backend left at "auto" in that section (anywhere);</li>
 * <li>the files, in a folder of the test's own: the backend file written when missing (rw-r--r--), not again
 *     when the same, rewritten when an older one of the panel's, left when someone removed its first line;
 *     jail.local changed keeping its permissions, and not written when there is nothing to change (root, VM);</li>
 * <li>the configuration fail2ban would load (fail2ban-client -d), and the jails running now (the last "Jail 'x'
 *     uses" line of each in fail2ban's log or its copies, written when it was started): every one on polling;</li>
 * <li>the burst, on a jail of the test's own, added to the running fail2ban with the backend the configuration
 *     gives the panel's jail, watching a file of the test's own: 3,000 lines written one by one over some seconds,
 *     a line about every millisecond, as nginx writes a line for each request of a scan, while fail2ban is
 *     reading; then one line, then three a second apart; all counted. (The same 3,000 lines in one write, or
 *     written one by one without a pause, pyinotify reads whole: it is the stream that stops it. Measured.) No log of the server and no file of the configuration is written, and
 *     the jail bans no one (documentation addresses, a maxretry no burst reaches).</li>
 * </ol>
 * Root on the FreeBSD VM, with fail2ban running and the panel started with this jar (its start writes the file):
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banBackendTest
 */
public class Fail2banBackendTest {

    static int failed = 0;
    static final String CLIENT = "/usr/local/bin/fail2ban-client";
    static final Duration LIMIT = Duration.ofSeconds(30);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        texts();
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")
                || !Files.isExecutable(Path.of(CLIENT))) {
            System.out.println("\nThe other parts write as root and ask the running fail2ban: run as root on the FreeBSD VM.");
            System.exit(failed == 0 ? 2 : 1);
        }
        files();
        String backend = configured();
        running();
        burst(backend);
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void texts() {
        System.out.println("\n== 1. The texts");
        String file = Fail2banAutoSetup.backendText();
        check("the backend file starts with the panel's line, which keeps it the panel's",
                file.startsWith(Fail2banAutoSetup.BACKEND_MARKER + " "));
        check("  and sets polling for every jail ([DEFAULT] backend = polling, last)", file.endsWith("\n[DEFAULT]\nbackend = polling\n"));
        check("  in jail.d, as a .local file, which fail2ban reads after jail.local",
                Fail2banAutoSetup.BACKEND_FILE.equals("/usr/local/etc/fail2ban/jail.d/daemoxcp-mail-backend.local"));
        String jail = "[" + Fail2banAutoSetup.AUTH_JAIL + "]";
        String old = "[DEFAULT]\nbackend = auto\n\n# a note\n" + jail + "\nenabled  = true\nmaxretry = 5\nbackend  = auto\n"
                + "action   = pf\n\n[dovecot]\nbackend = auto\n";
        String now = Fail2banAutoSetup.withoutOldAutoBackend(old);
        check("the panel's jail: its \"backend  = auto\" goes (polling comes from the backend file)",
                now.contains(jail + "\nenabled  = true\nmaxretry = 5\naction"));
        check("  and nothing else changes (another section's auto, [DEFAULT]'s, the rest)",
                now.equals(old.replace("maxretry = 5\nbackend  = auto\n", "maxretry = 5\n")));
        check("  with spaces of any width, at the end of the file without a line break", Fail2banAutoSetup.withoutOldAutoBackend(jail + "\n  backend=auto  ")
                .equals(jail + "\n"));
        check("  with Windows line ends", Fail2banAutoSetup.withoutOldAutoBackend(jail + "\r\nbackend = auto\r\nbantime = 1\r\n")
                .equals(jail + "\r\nbantime = 1\r\n"));
        for (String kept : new String[]{jail + "\nbackend = pyinotify\n", jail + "\nbackend = polling\n", jail + "\n# backend = auto\n",
                jail + "\nbackend = auto # mine\n", "[other]\nbackend = auto\n", ""}) {
            check("  left as it is: " + kept.replace("\n", "\\n"), Fail2banAutoSetup.withoutOldAutoBackend(kept).equals(kept));
        }
    }

    static void files() throws Exception {
        System.out.println("\n== 2. The files the start writes, in a folder of the test's own");
        Path dir = Files.createTempDirectory("f2b-backend-");
        try {
            Path file = dir.resolve("daemoxcp-mail-backend.local");
            check("missing: written", Fail2banAutoSetup.writeBackendFile(file)
                    && Files.readString(file).equals(Fail2banAutoSetup.backendText()));
            check("  rw-r--r--, and no temporary file left", java.nio.file.attribute.PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(file)).equals("rw-r--r--") && dirList(dir).equals("daemoxcp-mail-backend.local"));
            check("  the same: not written again", !Fail2banAutoSetup.writeBackendFile(file));
            Files.writeString(file, Fail2banAutoSetup.BACKEND_MARKER + " older\n[DEFAULT]\nbackend = auto\n");
            Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
            check("  an older one of the panel's: rewritten, its permissions kept", Fail2banAutoSetup.writeBackendFile(file)
                    && Files.readString(file).equals(Fail2banAutoSetup.backendText()) && java.nio.file.attribute.PosixFilePermissions
                    .toString(Files.getPosixFilePermissions(file)).equals("rw-r-----"));
            String mine = "# mine\n[DEFAULT]\nbackend = pyinotify\n";
            Files.writeString(file, mine);
            check("  its first line removed: left alone", !Fail2banAutoSetup.writeBackendFile(file) && Files.readString(file).equals(mine));
            Path jail = dir.resolve("jail.local");
            String old = "[" + Fail2banAutoSetup.AUTH_JAIL + "]\nenabled  = true\nbackend  = auto\n";
            Files.writeString(jail, old);
            Files.setPosixFilePermissions(jail, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
            check("jail.local with the panel's old auto: changed, its permissions kept", Fail2banAutoSetup.dropOldAutoBackend(jail)
                    && Files.readString(jail).equals(old.replace("backend  = auto\n", "")) && java.nio.file.attribute.PosixFilePermissions
                    .toString(Files.getPosixFilePermissions(jail)).equals("rw-r-----"));
            java.nio.file.attribute.FileTime written = Files.getLastModifiedTime(jail);
            Files.setLastModifiedTime(jail, java.nio.file.attribute.FileTime.fromMillis(written.toMillis() - 60_000));
            check("  nothing to change: not written", !Fail2banAutoSetup.dropOldAutoBackend(jail)
                    && Files.getLastModifiedTime(jail).toMillis() == written.toMillis() - 60_000);
            check("  no jail.local: nothing", !Fail2banAutoSetup.dropOldAutoBackend(dir.resolve("none.local")));
        } finally {
            Shell.run(LIMIT, "rm", "-rf", dir.toString());
        }
    }

    static String dirList(Path dir) throws Exception {
        try (var s = Files.list(dir)) {
            return String.join(" ", s.map(p -> p.getFileName().toString()).sorted().toList());
        }
    }

    /**
     * The jails running now: the last "Jail 'x' uses <backend>" line of each says poller. fail2ban writes it when it
     * starts the jail, so after newsyslog rotated the log (Fail2banLog) it is in a copy: the copies are read too, the
     * oldest first (the compressed ones with bzcat). A jail whose line every copy has lost is restarted, which writes
     * it.
     */
    static void running() throws Exception {
        System.out.println("\n== 3b. The jails running now");
        Matcher list = Pattern.compile("Jail list:\\s*(.*)").matcher(Shell.run(LIMIT, CLIENT, "status").output());
        String[] jails = list.find() ? list.group(1).trim().split(",\\s*") : new String[0];
        check("fail2ban answers with its jails (" + jails.length + ")", jails.length > 1);
        java.util.List<String> log = logAndCopies();
        for (String j : jails) {
            String last = usesLine(log, j);
            if (last.isEmpty()) {
                System.out.println("  " + j + ": its line is in no copy of the log any more: the jail restarted");
                Shell.run(Duration.ofSeconds(60), CLIENT, "restart", j);
                last = usesLine(logAndCopies(), j);
            }
            check("  " + j + ": " + (last.isEmpty() ? "no line" : last), last.startsWith("poller"));
        }
    }

    static String usesLine(java.util.List<String> log, String jail) {
        String last = "";
        for (String l : log) {
            int at = l.indexOf("Jail '" + jail + "' uses ");
            if (at >= 0) last = l.substring(at + ("Jail '" + jail + "' uses ").length()).trim();
        }
        return last;
    }

    /** fail2ban's log and its copies, the oldest line first: .6.bz2 to .1.bz2 (bzcat), .0 as it is, then the log. */
    static java.util.List<String> logAndCopies() throws Exception {
        java.util.List<String> all = new java.util.ArrayList<>();
        for (int i = Fail2banLog.KEEP; i >= 0; i--) {
            Path plain = Path.of(Fail2banLog.LOG + "." + i);
            Path packed = Path.of(Fail2banLog.LOG + "." + i + ".bz2");
            if (Files.isRegularFile(plain)) all.addAll(Files.readAllLines(plain, StandardCharsets.ISO_8859_1));
            else if (Files.isRegularFile(packed))
                all.addAll(Shell.run(Duration.ofSeconds(60), "bzcat", packed.toString()).output().lines().toList());
        }
        all.addAll(Files.readAllLines(Path.of(Fail2banLog.LOG), StandardCharsets.ISO_8859_1));
        return all;
    }

    /** The backend of every jail fail2ban would load; returns the one of the panel's jail. */
    static String configured() {
        System.out.println("\n== 3. The configuration fail2ban would load");
        Shell.Result dump = Shell.run(Duration.ofSeconds(60), CLIENT, "-d");
        check("fail2ban-client -d reads it", dump.success());
        Matcher m = Pattern.compile("\\['add', '([^']+)', '([^']+)'\\]").matcher(dump.output());
        int jails = 0;
        String panel = "";
        while (m.find()) {
            jails++;
            check("  " + m.group(1) + ": " + m.group(2), m.group(2).equals("polling"));
            if (m.group(1).equals(Fail2banAutoSetup.AUTH_JAIL)) panel = m.group(2);
        }
        check("  the panel's jail among them, and more than one jail", !panel.isEmpty() && jails > 1);
        return panel.isEmpty() ? "auto" : panel;
    }

    static void burst(String backend) throws Exception {
        System.out.println("\n== 4. A burst, on a jail of the test's own with the panel's jail's backend (" + backend + ")");
        String name = "probe-burst-" + ProcessHandle.current().pid();
        Path dir = Files.createTempDirectory("f2b-burst-");
        Path log = dir.resolve("probe.log");
        Files.writeString(log, "");
        try {
            boolean added = Shell.run(LIMIT, CLIENT, "add", name, backend).success()
                    && Shell.run(LIMIT, CLIENT, "set", name, "addlogpath", log.toString(), "tail").success()
                    && Shell.run(LIMIT, CLIENT, "set", name, "addfailregex", "^\\s*(?:\\S+\\s+)?\\[PROBE\\] ip=<HOST>").success()
                    && Shell.run(LIMIT, CLIENT, "set", name, "datepattern", "^%Y-%m-%dT%H:%M:%S%z").success()
                    && Shell.run(LIMIT, CLIENT, "set", name, "findtime", "3600").success()
                    && Shell.run(LIMIT, CLIENT, "set", name, "maxretry", "1000000").success()
                    && Shell.run(LIMIT, CLIENT, "start", name).success();
            check("the jail " + name + " added and started", added);
            if (!added) return;
            Thread.sleep(2000);
            // 3,000 lines, one write each, about one a millisecond, taking turns among 30 documentation addresses
            // (RFC 5737): 203.0.113.201 to .230. Not more of them: fail2ban's log names every address the jail counts,
            // and the live tests (fail2ban-browser-test.js) ban addresses that log has never named; when this test
            // used 750, the few left were soon gone.
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(log.toFile(), true)) {
                for (int n = 0; n < 3000; n++) {
                    out.write(line("203.0.113." + (201 + n % 30)).getBytes(StandardCharsets.US_ASCII));
                    java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
                }
            }
            int afterBurst = waitFor(name, 3000, 30);
            check("3,000 lines written one by one in a stream: all counted (" + afterBurst + ")", afterBurst == 3000);
            append(log, line("203.0.113.251"));
            int afterOne = waitFor(name, afterBurst + 1, 15);
            check("  one line after it: counted (" + afterBurst + " -> " + afterOne + ")", afterOne == afterBurst + 1);
            for (int i = 0; i < 3; i++) {
                Thread.sleep(1000);
                append(log, line("203.0.113.252"));
            }
            int afterThree = waitFor(name, afterOne + 3, 15);
            check("  three more, a second apart: counted (" + afterOne + " -> " + afterThree + ")", afterThree == afterOne + 3);
        } finally {
            Shell.run(LIMIT, CLIENT, "stop", name);
            Shell.run(LIMIT, "rm", "-rf", dir.toString());
            check("the test's jail removed", !Shell.run(LIMIT, CLIENT, "status").output().contains(name));
        }
    }

    static String line(String address) {
        return DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC).format(Instant.now())
                + " [PROBE] ip=" + address + "\n";
    }

    static void append(Path log, String text) throws Exception {
        Files.writeString(log, text, StandardCharsets.UTF_8, StandardOpenOption.APPEND);
    }

    /** The jail's "Total failed", waited for until it reaches the number or the seconds pass. */
    static int waitFor(String jail, int wanted, int seconds) throws Exception {
        int seen = -1;
        for (int i = 0; i < seconds * 2; i++) {
            Matcher m = Pattern.compile("Total failed:\\s*(\\d+)").matcher(Shell.run(LIMIT, CLIENT, "status", jail).output());
            seen = m.find() ? Integer.parseInt(m.group(1)) : -1;
            if (seen >= wanted) return seen;
            Thread.sleep(500);
        }
        return seen;
    }
}
