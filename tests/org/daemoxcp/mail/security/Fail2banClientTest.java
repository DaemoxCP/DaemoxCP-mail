package org.daemoxcp.mail.security;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

/**
 * fail2ban-client's refused connections, tried again (Fail2banClient), and no answer never shown as a value.
 *
 * <ol>
 * <li>the source: no fail2ban-client run anywhere but in Fail2banClient;</li>
 * <li>the texts: fail2ban-client's refused connection, its other socket errors and fail2ban's own errors, as measured
 *     on the VM, told apart;</li>
 * <li>a socket of the test's own that refuses every connection (bound, then closed): the refused connection tried
 *     again with growing waits, then an exception that names it, from the manager's client too; no socket at all:
 *     the exception at once, not tried again; a link that refuses and, while the panel waits, starts pointing at
 *     fail2ban's socket: the answer, "pong"; fail2ban's own error (a jail that does not exist) is an answer, not an
 *     exception; and, while fail2ban does not answer, the pf check calls it a pause of fail2ban's, the status shows
 *     the fault, and a jail's live state is not a success (root, VM);</li>
 * <li>the fail2ban page's live state of every jail at once, as live_state_all asks it, 30 rounds: no value that is an
 *     error. Measured with the panel before this check, 22 values of 480 were (root, VM).</li>
 * </ol>
 */
public class Fail2banClientTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(30);
    static final Path REAL_SOCKET = Path.of("/var/run/fail2ban/fail2ban.sock");
    /** The page's text for a refused connection, in English: the test's thread asks in English, as a request would. */
    static final String REFUSED = noAnswer("[Errno 61] Connection refused");

    static String noAnswer(String error) {
        return I18n.t("en", "server.f2bm.noAnswer", Map.of("m", error));
    }

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        // The process speaks Italian outside a request; this thread is a request in English
        I18n.setCurrent("en");
        theSource();
        theTexts();
        if (!System.getProperty("os.name").contains("FreeBSD") || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("\nSections 3 and 4 only on FreeBSD, as root");
            System.out.println("\n" + (failed == 0 ? "ALL OK, sections 3 and 4 NOT TRIED" : failed + " CHECKS FAILED"));
            System.exit(failed == 0 ? 2 : 1);
        }
        // A short folder: a socket's path is at most 104 bytes on FreeBSD
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "f2bc-");
        try {
            refusedSockets(base);
        } finally {
            Fail2banClient.command = new String[] {Fail2banClient.PATH};
            Fail2banClient.retries = 6;
            Fail2banClient.firstWaitMillis = 50;
            Fail2banClient.sleeper = Thread::sleep;
            Shell.run(LIMIT, "rm", "-rf", base.toString());
        }
        everyJailAtOnce();
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    /** No Shell.run (or another run helper) given fail2ban-client: each one is a run that is not tried again. */
    static void theSource() throws Exception {
        System.out.println("\n== 1. fail2ban-client runs only in Fail2banClient");
        Pattern run = Pattern.compile(
                "\\brun\\s*\\([^;]*?(?:\"(?:/usr/local/bin/)?fail2ban-client[\" ]|Fail2banClient\\.PATH)", Pattern.DOTALL);
        List<String> found = new ArrayList<>();
        int files = 0;
        try (Stream<Path> all = Files.walk(Path.of("src/main/java"))) {
            for (Path f : (Iterable<Path>) all.filter(p -> p.toString().endsWith(".java"))::iterator) {
                files++;
                if (f.getFileName().toString().equals("Fail2banClient.java")) continue;
                Matcher m = run.matcher(Files.readString(f));
                while (m.find()) found.add(f.getFileName() + ": " + m.group().replaceAll("\\s+", " "));
            }
        }
        check("the sources read (" + files + ")", files > 300);
        for (String f : found) System.out.println("         " + f);
        check("no fail2ban-client run outside Fail2banClient" + (found.isEmpty() ? "" : " (" + found.size() + ")"),
                found.isEmpty());
        // The check finds what it looks for: the forms it is written against
        check("  it finds Shell.run(limit, \"fail2ban-client\", ...) over two lines",
                run.matcher("Shell.run(\n LONG, \"fail2ban-client\", \"reload\");").find());
        check("  it finds a helper given the full path",
                run.matcher("Fail2banHealthHandlers.run(5, \"/usr/local/bin/fail2ban-client\", \"status\");").find());
        check("  it finds Fail2banClient.PATH given to Shell.run",
                run.matcher("Shell.run(LIMIT, Fail2banClient.PATH, \"ping\");").find());
        check("  it finds a shell line that starts it",
                run.matcher("run(\"sh\", \"-c\", \"fail2ban-client get \\\"$1\\\" logpath 2>/dev/null\", \"sh\", name);").find());
        check("  it leaves Fail2banClient.run and the checks that it is installed",
                !run.matcher("Fail2banClient.run(LONG, \"reload\"); Shell.resolve(\"fail2ban-client\");").find());
    }

    static void theTexts() {
        System.out.println("\n== 2. The texts, as fail2ban-client prints them");
        String ping = "2026-12-16 09:52:09,869 fail2ban                [79442]: ERROR   [Errno 61] Connection refused";
        String other = "2026-12-16 09:52:09,869 fail2ban                [79442]: ERROR   "
                + "[[Errno 61] Connection refused] Unable to contact server. Is it running?";
        String missing = "2026-12-16 09:52:09,951 fail2ban                [80347]: ERROR   "
                + "Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?";
        String denied = "ERROR   Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)";
        String noJail = "Sorry but the jail 'nojail' does not exist\n"
                + "2026-12-16 09:52:10,102 fail2ban                [82564]: ERROR   NOK: ('nojail',)";
        check("the refused ping: refused, no answer", Fail2banClient.refused(ping) && Fail2banClient.noAnswer(ping));
        check("the refused command: refused, no answer",
                Fail2banClient.refused(other) && Fail2banClient.noAnswer(other));
        check("no socket: no answer, not refused",
                !Fail2banClient.refused(missing) && Fail2banClient.noAnswer(missing));
        check("the socket not allowed: no answer, not refused",
                !Fail2banClient.refused(denied) && Fail2banClient.noAnswer(denied));
        check("a jail that does not exist: an answer",
                !Fail2banClient.refused(noJail) && !Fail2banClient.noAnswer(noJail));
        check("nothing: an answer", !Fail2banClient.refused("") && !Fail2banClient.noAnswer(null));
    }

    static void refusedSockets(Path base) throws Exception {
        System.out.println("\n== 3. A socket that refuses, none at all, one that starts answering");
        check("fail2ban runs", new Fail2banManager().isRunning() && Files.exists(REAL_SOCKET));
        Path stale = base.resolve("stale.sock");
        try (ServerSocketChannel s = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            s.bind(UnixDomainSocketAddress.of(stale));
        }
        // Closed, the socket's file stays: a connection to it is refused
        check("the test's socket is there, closed", Files.exists(stale));

        Fail2banClient.command = new String[] {Fail2banClient.PATH, "-s", stale.toString()};
        Fail2banClient.retries = 3;
        Fail2banClient.firstWaitMillis = 100;
        // The waits asked, recorded instead of made: the time of fail2ban-client's own start would hide them
        List<Long> waits = new ArrayList<>();
        Fail2banClient.sleeper = waits::add;
        Shell.Result r;
        try {
            r = Fail2banClient.run(LIMIT, "ping");
        } finally {
            Fail2banClient.sleeper = Thread::sleep;
        }
        check("refused: exit 255, \"Connection refused\" (" + r.exitCode() + ")",
                r.exitCode() == 255 && Fail2banClient.refused(r.output()));
        check("tried again 3 times: 3 waits " + waits, waits.size() == 3);
        boolean doubling = waits.size() == 3;
        for (int i = 0; doubling && i < 3; i++) {
            long b = 100L << i;
            doubling = waits.get(i) >= b && waits.get(i) <= 2 * b;
        }
        check("  each twice the one before (100, 200, 400 ms), with a random part up to as much again", doubling);
        check("  the random part there: not every wait exactly its base",
                waits.size() == 3 && !(waits.get(0) == 100 && waits.get(1) == 200 && waits.get(2) == 400));
        long t0 = System.nanoTime();
        Fail2banClient.run(LIMIT, "ping");
        long ms = (System.nanoTime() - t0) / 1_000_000;
        check("  the waits made for real: 700 ms at least (" + ms + " ms)", ms >= 700);
        String message = "";
        try {
            Fail2banClient.answer(LIMIT, "ping");
        } catch (Fail2banClient.NoAnswer e) {
            message = e.getMessage();
        }
        check("no answer: an exception that names the refusal (" + message + ")", message.equals(REFUSED));
        message = "";
        try {
            Fail2banClient.answer(LIMIT, "status");
        } catch (Fail2banClient.NoAnswer e) {
            message = e.getMessage();
        }
        // For a command that is not a ping fail2ban-client adds "Unable to contact server": the same text on the page
        check("  the same text for a command that is not a ping (" + message + ")", message.equals(REFUSED));
        Fail2banManager m = new Fail2banManager();
        boolean thrown = false;
        try {
            m.client("status");
        } catch (Fail2banClient.NoAnswer e) {
            thrown = e.getMessage().contains("Connection refused");
        }
        check("the manager's client: the same exception, not the text as its answer", thrown);

        Fail2banManager.JailPf j = new Fail2banManager.JailPf();
        m.pfCheck.banCommandsOf("dovecot", j);
        check("the pf check: a pause of fail2ban's, not a fault of the jail",
                j.unreachable && !j.actionsOutput.contains("Errno") && j.banCommands.isEmpty());
        Fail2banManager.Fail2banStatus st = m.getStatus();
        check("the status: running, the fault shown, no jail made up (" + st.error + ")",
                st.running && REFUSED.equals(st.error) && st.activeJails.isEmpty());
        Fail2banManager.JailLiveState live = m.liveState.getJailLiveState("dovecot");
        // Its status runs on a thread of its own: the fault in the request's language, not the process's
        check("a jail's live state: not a success, the fault named in the request's language",
                !live.success && REFUSED.equals(live.error));

        Fail2banClient.firstWaitMillis = 500;
        Fail2banClient.command = new String[] {Fail2banClient.PATH, "-s", base.resolve("none.sock").toString()};
        t0 = System.nanoTime();
        message = "";
        try {
            Fail2banClient.answer(LIMIT, "ping");
        } catch (Fail2banClient.NoAnswer e) {
            message = e.getMessage();
        }
        ms = (System.nanoTime() - t0) / 1_000_000;
        check("no socket: no answer (" + message + ")", message.startsWith(noAnswer("Failed to access socket path")));
        check("  at once, not tried again: 500 ms would be the first wait (" + ms + " ms)", ms < 1500);

        Path link = base.resolve("link.sock");
        Files.createSymbolicLink(link, stale);
        Fail2banClient.command = new String[] {Fail2banClient.PATH, "-s", link.toString()};
        Fail2banClient.retries = 6;
        Fail2banClient.firstWaitMillis = 50;
        Thread later = Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(400);
                Path next = base.resolve("next.sock");
                Files.createSymbolicLink(next, REAL_SOCKET);
                Files.move(next, link, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception e) {
                System.out.println("         the link not changed: " + e);
            }
        });
        t0 = System.nanoTime();
        String answer = "";
        try {
            answer = Fail2banClient.answer(LIMIT, "ping");
        } catch (Exception e) {
            answer = e.toString();
        }
        ms = (System.nanoTime() - t0) / 1_000_000;
        later.join();
        check("refused, then fail2ban: its answer (" + answer + ", " + ms + " ms)",
                answer.equals("Server replied: pong") && ms >= 400);

        Fail2banClient.command = new String[] {Fail2banClient.PATH};
        String noJail = "";
        try {
            noJail = Fail2banClient.answer(LIMIT, "status", "nojail");
        } catch (Exception e) {
            noJail = e.toString();
        }
        check("fail2ban's own error is an answer: the jail does not exist", noJail.contains("does not exist"));
        Fail2banManager.JailStatus none = new Fail2banManager().getJailStatus("nojail");
        check("  the jail's status: it does not exist, no fault", !none.exists && none.error == null);
    }

    /** The fail2ban page's live state: every jail at once, each one six commands at once. */
    static void everyJailAtOnce() throws Exception {
        System.out.println("\n== 4. Every jail's live state at once, 30 rounds");
        Fail2banManager m = new Fail2banManager();
        List<String> jails = m.getStatus().activeJails;
        check("fail2ban's jails (" + jails.size() + ")", jails.size() > 1);
        int values = 0, errors = 0, notSuccess = 0;
        for (int round = 0; round < 30; round++) {
            try (var exec = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
                List<java.util.concurrent.Future<Fail2banManager.JailLiveState>> states = new ArrayList<>();
                for (String jail : jails) states.add(exec.submit(() -> m.liveState.getJailLiveState(jail)));
                for (var f : states) {
                    Fail2banManager.JailLiveState s = f.get();
                    if (!s.success) {
                        notSuccess++;
                        if (notSuccess <= 3) System.out.println("         not a success: " + s.name + ": " + s.error);
                    }
                    String[] all = {s.maxretry, s.findtime, s.bantime, s.logpath, s.ignoreip, s.statusRaw};
                    for (String v : all) {
                        values++;
                        if (v == null || v.contains("Errno") || v.contains("Unable to contact")
                                || v.contains(noAnswer("").strip())) {
                            errors++;
                            if (errors <= 3) System.out.println("         an error as a value in " + s.name + ": "
                                    + String.valueOf(v).lines().findFirst().orElse(""));
                        }
                    }
                }
            }
        }
        check("every jail's state a success, 30 times (" + notSuccess + " not)", notSuccess == 0);
        check("no value is an error: " + errors + " of " + values, errors == 0 && values >= 30 * 6 * 2);
    }
}
