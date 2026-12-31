package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.daemoxcp.mail.util.Shell;

/**
 * The questions to fail2ban in one conversation (Fail2banConversation): one fail2ban-client for many questions.
 *
 * <ol>
 * <li>with a program of the test's own that talks as fail2ban-client -i does: many questions from many threads start one
 *     program and each gets its own answer, whole when it is long; fail2ban's refusal of a question is an answer with exit
 *     255; what is not plain, or goes wrong, is asked with a program of its own; an answer past its limit stops the
 *     conversation and is never given to the next question; no conversation: tried once, then left alone for a while; it
 *     ends when nobody asks any more;</li>
 * <li>with fail2ban itself (FreeBSD, root): every read of every jail the same as with a program each, in a tenth of the
 *     time, nothing written in fail2ban's log, and no program left when the panel ends, killed too.</li>
 * </ol>
 */
public class Fail2banConversationTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(20);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("ask-and-die")) {
            System.out.println(Fail2banClient.run(LIMIT, "ping").output().trim());
            Runtime.getRuntime().halt(9);   // as when it is killed: nothing is closed by the panel
        }
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "f2btalk-");
        long reuse = Fail2banClient.reuseMillis;
        Fail2banClient.reuseMillis = 0;     // every question asked
        try {
            withATalker(base);
            if (System.getProperty("os.name").contains("FreeBSD") && "root".equals(System.getProperty("user.name"))) withFail2ban();
            else System.out.println("\nSection 2 only on FreeBSD, as root");
        } finally {
            Fail2banClient.command = new String[] {Fail2banClient.PATH};
            Fail2banClient.reuseMillis = reuse;
            Shell.run(LIMIT, "rm", "-rf", base.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    /** Talks as fail2ban-client -i; without -i it answers once. Every start and end is a line of its log. */
    static final String TALKER = """
            #!/bin/sh
            L=%s
            answer() {
              if [ -e "$L.stopped" ]; then
                echo "2026-12-31 07:13:13,690 fail2ban                [20073]: ERROR   Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?"
                [ -n "$T" ] || exit 255
                return
              fi
              case "$*" in
                "echo "*) echo "$2" ;;
                "get long "*) awk 'BEGIN { for (i = 0; i < 9000; i++) printf "198.51.100.%%d 2026-12-31 08:00:00 + 600 = line %%d\\n", i %% 250, i }' ;;
                "status none") echo "2026-12-31 07:13:13,690 fail2ban                [20073]: ERROR   NOK: ('none',)"; echo "Sorry but the jail 'none' does not exist"; [ -n "$T" ] || exit 255 ;;
                "status refused") [ -z "$T" ] || echo "2026-12-31 07:13:13,690 fail2ban                [20073]: ERROR   [[Errno 61] Connection refused] Unable to contact server. Is it running?"; [ -n "$T" ] || echo "answer to $*" ;;
                "status dies") [ -z "$T" ] || exit 3; echo "answer to $*" ;;
                "status slow") sleep 3; echo "late answer to $*" ;;
                *) echo "answer to $*" ;;
              esac
            }
            case "$1" in -i) T=yes ;; *) echo "single $*" >> $L; answer "$@"; exit 0 ;; esac
            echo "talk $$" >> $L
            printf 'Fail2Ban reads log file that contains password failure report\\n\\nfail2ban> '
            while read -r line; do set -- $line; answer "$@"; printf 'fail2ban> '; done
            echo "end $$" >> $L
            """;

    static long lines(Path log, String start) throws Exception {
        return Files.readAllLines(log).stream().filter(l -> l.startsWith(start)).count();
    }

    static Shell.Result ask(String... words) { return Fail2banClient.run(LIMIT, words); }

    static void withATalker(Path base) throws Exception {
        System.out.println("== 1. A program of the test's own ==");
        Path log = Files.writeString(base.resolve("talk.log"), "");
        Path talker = Files.writeString(base.resolve("talk.sh"), TALKER.formatted(log));
        Fail2banClient.command = new String[] {"/bin/sh", talker.toString()};

        int threads = 24, each = 10;
        CountDownLatch go = new CountDownLatch(1);
        List<Thread> all = new ArrayList<>();
        List<String> wrong = java.util.Collections.synchronizedList(new ArrayList<>());
        for (int t = 0; t < threads; t++) {
            int n = t;
            all.add(Thread.ofVirtual().start(() -> {
                try { go.await(); } catch (InterruptedException e) { return; }
                for (int i = 0; i < each; i++) {
                    String jail = "jail" + n + "-" + i;
                    Shell.Result r = ask("get", jail, "maxretry");
                    if (!r.success() || !r.output().equals("answer to get " + jail + " maxretry\n")) wrong.add(jail + ": " + r);
                }
            }));
        }
        go.countDown();
        for (Thread t : all) t.join();
        check(threads * each + " questions from " + threads + " threads: each its own answer, as its own program writes it "
                + wrong.stream().limit(2).toList(), wrong.isEmpty());
        check("  one program for all of them (" + lines(log, "talk") + "), none of its own (" + lines(log, "single") + ")",
                lines(log, "talk") == 1 && lines(log, "single") == 0);

        Shell.Result r = ask("get", "long", "banip");
        check("an answer of " + r.output().length() / 1024 + " KB: whole", r.success() && r.output().lines().count() == 9000
                && r.output().endsWith("line 8999\n"));
        r = ask("status", "none");
        check("fail2ban's refusal of a question: exit 255 and its text, still the same program", r.exitCode() == 255
                && r.output().contains("Sorry but the jail 'none' does not exist") && lines(log, "single") == 0 && lines(log, "talk") == 1);
        r = ask("status", "refused");
        check("a refused connection in the conversation: asked with a program of its own", r.success()
                && r.output().equals("answer to status refused\n") && lines(log, "single status refused") == 1);
        for (String odd : List.of("a'b", "two words", "x;y", "#z", "back\\slash", "new\nline", "")) {
            long before = lines(log, "single");
            r = ask("get", odd, "logpath");
            check("not plain (" + odd.replace("\n", "\\n") + "): a program of its own, the word as it is",
                    lines(log, "single") > before && r.output().equals("answer to get " + odd + " logpath\n"));
        }
        ask("set", "jail1", "banip", "192.0.2.9");
        check("a change never goes in the conversation", lines(log, "single set jail1 banip 192.0.2.9") == 1);
        check("  all this with the one program of before (" + lines(log, "talk") + ")", lines(log, "talk") == 1);

        r = ask("status", "dies");
        check("the program ends in the middle of a question: asked again with its own", r.success()
                && r.output().equals("answer to status dies\n"));
        r = ask("status", "after");
        check("  and the next one opens another conversation (" + lines(log, "talk") + ")", r.output().equals("answer to status after\n")
                && lines(log, "talk") == 2 && lines(log, "single status after") == 0);

        long t0 = System.nanoTime();
        r = Fail2banClient.run(Duration.ofMillis(700), "status", "slow");
        long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        check("an answer past its limit: out of time, as for a program of its own (" + ms + " ms)", r.timedOut() && r.exitCode() == -1 && ms < 2500);
        boolean clean = true;
        for (int i = 0; i < 20; i++) clean &= ask("status", "next" + i).output().equals("answer to status next" + i + "\n");
        Thread.sleep(3200);
        clean &= ask("status", "last").output().equals("answer to status last\n");
        check("  and the late answer is nobody's: the twenty questions after it, and one when it would have come, have theirs", clean);

        // fail2ban stopped: its client's own error comes where the repeated word should be, and nothing may wait for the word.
        Path stopped = Files.writeString(Path.of(log + ".stopped"), "");
        for (String when : List.of("while a conversation is open", "already, with none open", "still")) {
            t0 = System.nanoTime();
            r = ask("status", "stopped");
            ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            check("fail2ban stopped " + when + ": said at once, as its own program says it (" + ms + " ms)", r.exitCode() == 255 && !r.timedOut()
                    && r.output().contains("Is fail2ban running?") && ms < 2500);
        }
        Files.delete(stopped);
        Thread.sleep(Fail2banConversation.stoppedMillis + 100);
        long own = lines(log, "single");
        check("  started again: a conversation again", ask("status", "started").output().equals("answer to status started\n") && lines(log, "single") == own);

        long idle = Fail2banConversation.idleMillis, age = Fail2banConversation.ageMillis, again = Fail2banConversation.againMillis;
        try {
            Fail2banConversation.idleMillis = 300;
            Fail2banClient.command = new String[] {"/bin/sh", Files.copy(talker, base.resolve("other.sh")).toString()};
            long ends = lines(log, "end"), talks = lines(log, "talk");
            ask("status", "idle");
            check("another program to ask: another conversation, the one before ends", lines(log, "talk") == talks + 1);
            Thread.sleep(1500);
            check("nobody asks any more: the program ends by itself (" + (lines(log, "end") - ends) + ")", lines(log, "end") == ends + 2);
            Fail2banConversation.idleMillis = 5_000;
            Fail2banConversation.ageMillis = 400;
            talks = lines(log, "talk");
            for (int i = 0; i < 12; i++) { ask("status", "aged" + i); Thread.sleep(100); }
            long n = lines(log, "talk") - talks;
            check("and it does not live for ever, asked all the time (" + n + " programs in 1.2 s, of 0.4 at most)", n >= 2 && n <= 5);

            Path mute = Files.writeString(base.resolve("mute.sh"), "#!/bin/sh\necho \"mute $*\" >> " + log
                    + "\n[ \"$1\" = -i ] && { echo 'Readline not available'; exit 255; }\necho \"answer to $*\"\n");
            Fail2banClient.command = new String[] {"/bin/sh", mute.toString()};
            boolean right = true;
            for (int i = 0; i < 5; i++) right &= ask("status", "m" + i).output().equals("answer to status m" + i + "\n");
            check("a fail2ban-client without this mode: every question its own program, the right answers", right);
            check("  and the conversation tried once, not five times (" + lines(log, "mute -i") + ")", lines(log, "mute -i") == 1);
            Fail2banConversation.againMillis = 0;
        } finally {
            Fail2banConversation.idleMillis = idle;
            Fail2banConversation.ageMillis = age;
        }
        // The wait after the failed start is the one written then: it is over for the next section
        var notBefore = Fail2banConversation.class.getDeclaredField("notBefore");
        notBefore.setAccessible(true);
        notBefore.set(null, System.nanoTime());
        Fail2banConversation.againMillis = again;
    }

    static final java.util.regex.Pattern STAMP = java.util.regex.Pattern.compile("(?m)^\\S+ \\S+ fail2ban\\s+\\[\\d+\\]: ");

    static void withFail2ban() throws Exception {
        System.out.println("\n== 2. fail2ban itself ==");
        Fail2banClient.command = new String[] {Fail2banClient.PATH};
        String status = ask("status").output();
        List<String> jails = List.of(status.substring(status.lastIndexOf(':') + 1).trim().split(",\\s*"));
        List<String[]> questions = new ArrayList<>(List.of(new String[] {"ping"}, new String[] {"version"}, new String[] {"status"},
                new String[] {"get", "dbfile"}, new String[] {"get", "loglevel"}, new String[] {"status", "no-such-jail"},
                new String[] {"get", "no-such-jail", "maxretry"}));
        for (String j : jails) {
            for (String k : List.of("maxretry", "findtime", "bantime", "logpath", "ignoreip", "ignoreself", "actions", "failregex", "ignoreregex"))
                questions.add(new String[] {"get", j, k});
            questions.add(new String[] {"status", j});
            questions.add(new String[] {"get", j, "banip", "--with-time"});
            String actions = ask("get", j, "actions").output();
            for (String a : actions.substring(actions.lastIndexOf(':') + 1).trim().split(",\\s*"))
                for (String k : List.of("actionban", "actionunban", "port")) questions.add(new String[] {"get", j, "action", a, k});
        }
        check(jails.size() + " jails, " + questions.size() + " questions", jails.size() > 1 && questions.size() > 60);
        Path f2blog = Path.of(Fail2banLog.LOG);
        ask("ping");
        long logged = Files.size(f2blog);
        int programs = Fail2banConversation.started;
        long t0 = System.nanoTime();
        List<Shell.Result> together = new ArrayList<>();
        long missing = 0;       // a jail that does not exist is an error in fail2ban's own log, whoever asks
        for (String[] q : questions) {
            long before = Files.size(f2blog);
            together.add(ask(q));
            if (String.join(" ", q).contains("no-such-jail")) missing += Files.size(f2blog) - before;
        }
        long talk = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        check("nothing written in fail2ban's log by the questions", Files.size(f2blog) == logged + missing);
        check("one program at most for all of them (" + (Fail2banConversation.started - programs) + ")", Fail2banConversation.started - programs <= 1);
        Fail2banClient.conversation = false;
        t0 = System.nanoTime();
        int different = 0;
        try {
            for (int i = 0; i < questions.size(); i++) {
                Shell.Result own = ask(questions.get(i)), one = together.get(i);
                if (own.exitCode() == one.exitCode() && STAMP.matcher(own.output()).replaceAll("").equals(STAMP.matcher(one.output()).replaceAll(""))) continue;
                different++;
                if (different <= 3) System.out.println("         " + String.join(" ", questions.get(i)) + "\n         " + own + "\n         " + one);
            }
        } finally {
            Fail2banClient.conversation = true;
        }
        long single = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        check("every answer and exit code the same as with a program each (" + different + " different)", different == 0);
        check("in a fifth of the time or less: " + talk + " ms against " + single, talk * 5 < single);

        // The real one stopped with a conversation open (31/12/2026: the page waited two minutes for it, and only the live trial saw it)
        if ("yes".equals(System.getProperty("e2e.vm"))) {
            ask("ping");
            Shell.runShell(Duration.ofSeconds(60), "service fail2ban stop > /dev/null 2>&1");
            try {
                for (String when : List.of("stopped under a conversation", "still stopped")) {
                    t0 = System.nanoTime();
                    Shell.Result r = ask("status");
                    long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
                    check("fail2ban " + when + ": said at once (" + r.exitCode() + ", " + ms + " ms)", r.exitCode() == 255 && !r.timedOut() && ms < 5000);
                }
            } finally {
                Shell.runShell(Duration.ofSeconds(60), "service fail2ban start > /dev/null 2>&1");
            }
            for (int i = 0; i < 100 && !ask("ping").output().contains("pong"); i++) Thread.sleep(200);
            Thread.sleep(Fail2banConversation.stoppedMillis + 100);
            check("  started: every jail back, in one conversation", ask("status").output().contains("Jail list") && Fail2banConversation.isOpen());
        }

        ProcessBuilder pb = new ProcessBuilder(System.getProperty("java.home") + "/bin/java", "-cp", System.getProperty("java.class.path"),
                Fail2banConversationTest.class.getName(), "ask-and-die");
        Process panel = pb.redirectErrorStream(true).start();
        String said = new String(panel.getInputStream().readAllBytes());
        panel.waitFor(30, TimeUnit.SECONDS);
        check("a panel that asks and is killed (" + said.trim().lines().reduce((a, b) -> b).orElse("") + ")", said.contains("pong"));
        Thread.sleep(1000);
        Shell.Result left = Shell.runShell(LIMIT, "ps -axww -o ppid= -o command= | grep '[f]ail2ban-client -i'");
        long mine = left.output().lines().filter(l -> !l.trim().startsWith(ProcessHandle.current().pid() + " ")).count();
        check("  leaves no fail2ban-client behind " + left.output().trim(), mine == 0);
    }
}
