package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import org.daemoxcp.mail.util.Shell;

/**
 * The fail2ban page's opening, which took 47 seconds on the VM (17/12/2026): about 160 fail2ban-client started
 * together, most of them refused by fail2ban and tried again later.
 *
 * <ol>
 * <li>the places: never more than Fail2banClient.PARALLEL fail2ban-client at once, and as many when there are more to
 *     run;</li>
 * <li>a read asked while the same one is under way takes its answer; asked again later, it gets the answer again only
 *     while nothing changed: fail2ban's log and socket the same files, no command that changes something, not too
 *     old, and only an answer that succeeded; a command that changes something always runs on its own;</li>
 * <li>the light reads, with a fail2ban-client of the test's own that answers as fail2ban: the list of jails asks only
 *     "status", the banned list one "status" per jail and nothing about actions or logs, the full status still its
 *     ban commands (FreeBSD, root);</li>
 * <li>the sources: the live state of every jail and the banned list read the light list, every jail is asked
 *     together, a jail's live state waits 45 seconds, the health report starts its four reads together, and the page
 *     asks the live state once at its opening.</li>
 * </ol>
 */
public class Fail2banPageLoadTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(30);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "f2bload-");
        Path realSocket = Fail2banClient.socket, realLog = Fail2banClient.log;
        // fail2ban's socket and log of the test's own: the real ones change while it runs
        Fail2banClient.socket = Files.writeString(base.resolve("fail2ban.sock"), "");
        Fail2banClient.log = Files.writeString(base.resolve("fail2ban.log"), "");
        // Here each question has a program of its own, as when the conversation cannot be had (Fail2banConversationTest)
        Fail2banClient.conversation = false;
        try {
            places(base);
            sharedReads(base);
            if (System.getProperty("os.name").contains("FreeBSD") && "root".equals(System.getProperty("user.name"))) {
                lightReads(base);
            } else {
                System.out.println("\nSection 3 only on FreeBSD, as root");
            }
        } finally {
            Fail2banClient.command = new String[] {Fail2banClient.PATH};
            Fail2banClient.socket = realSocket;
            Fail2banClient.log = realLog;
            Shell.run(LIMIT, "rm", "-rf", base.toString());
        }
        theSources();
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    /** A fail2ban-client that writes "start" and "end" with its arguments around a pause, and answers its arguments. */
    static Path slowFake(Path base, String name, Path log) throws Exception {
        Path fake = base.resolve(name);
        Files.writeString(fake, "#!/bin/sh\necho \"start $*\" >> " + log + "\nsleep 0.4\necho \"end $*\" >> " + log
                + "\necho \"answer to $*\"\n");
        return fake;
    }

    /** Runs each argument list on a thread of its own, all released together; their outputs, in order. */
    static List<String> together(List<String[]> calls) throws Exception {
        CountDownLatch go = new CountDownLatch(1);
        List<String> outputs = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < calls.size(); i++) outputs.add(null);
        for (int i = 0; i < calls.size(); i++) {
            int n = i;
            threads.add(Thread.ofVirtual().start(() -> {
                try {
                    go.await();
                    outputs.set(n, Fail2banClient.run(LIMIT, calls.get(n)).output().trim());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }));
        }
        go.countDown();
        for (Thread t : threads) t.join();
        return outputs;
    }

    /** The most runs of the log at the same moment, from its "start" and "end" lines in order. */
    static int mostAtOnce(Path log) throws Exception {
        int now = 0, most = 0;
        for (String line : Files.readAllLines(log)) {
            if (line.startsWith("start ")) most = Math.max(most, ++now);
            else if (line.startsWith("end ")) now--;
        }
        return most;
    }

    static long starts(Path log, String args) throws Exception {
        return Files.readAllLines(log).stream().filter(l -> l.equals("start " + args)).count();
    }

    static void places(Path base) throws Exception {
        System.out.println("== 1. The places: at most " + Fail2banClient.PARALLEL + " fail2ban-client at once ==");
        Path log = base.resolve("places.log");
        Files.writeString(log, "");
        Fail2banClient.command = new String[] {"/bin/sh", slowFake(base, "places.sh", log).toString()};
        List<String[]> calls = new ArrayList<>();
        for (int i = 0; i < 3 * Fail2banClient.PARALLEL; i++) calls.add(new String[] {"get", "jail" + i, "maxretry"});
        long start = System.nanoTime();
        List<String> outputs = together(calls);
        long ms = (System.nanoTime() - start) / 1_000_000;
        int most = mostAtOnce(log);
        System.out.println("    " + calls.size() + " different reads in " + ms + " ms, at most " + most + " at once");
        check("never more than " + Fail2banClient.PARALLEL + " at once (" + most + ")", most <= Fail2banClient.PARALLEL);
        check("and as many when there are more to run", most == Fail2banClient.PARALLEL);
        boolean answers = true;
        for (int i = 0; i < calls.size(); i++) answers &= ("answer to get jail" + i + " maxretry").equals(outputs.get(i));
        check("each one got its own answer", answers);
        check("at least two at once in any case", Fail2banClient.PARALLEL >= 2);
    }

    static void sharedReads(Path base) throws Exception {
        System.out.println("\n== 2. A read under way is shared; asked again, its answer while nothing changed ==");
        Path log = base.resolve("shared.log");
        Files.writeString(log, "");
        Fail2banClient.command = new String[] {"/bin/sh", slowFake(base, "shared.sh", log).toString()};
        List<String[]> same = new ArrayList<>();
        for (int i = 0; i < 6; i++) same.add(new String[] {"status", "same-jail"});
        List<String> outputs = together(same);
        check("six identical reads at once: one fail2ban-client (" + starts(log, "status same-jail") + ")",
                starts(log, "status same-jail") == 1);
        check("  and all six got its answer", outputs.stream().allMatch("answer to status same-jail"::equals));
        String again = Fail2banClient.run(LIMIT, "status", "same-jail").output().trim();
        check("the same read again, nothing changed: its answer, no fail2ban-client (" + starts(log, "status same-jail")
                + ")", starts(log, "status same-jail") == 1 && again.equals("answer to status same-jail"));
        Files.writeString(Fail2banClient.log, "a ban\n", java.nio.file.StandardOpenOption.APPEND);
        Fail2banClient.run(LIMIT, "status", "same-jail");
        check("after a line in fail2ban's log: a new fail2ban-client (" + starts(log, "status same-jail") + ")",
                starts(log, "status same-jail") == 2);
        Fail2banClient.run(LIMIT, "status", "same-jail");
        check("  and then that answer again (" + starts(log, "status same-jail") + ")", starts(log, "status same-jail") == 2);
        Files.delete(Fail2banClient.socket);
        Thread.sleep(20);
        Files.writeString(Fail2banClient.socket, "");
        Fail2banClient.run(LIMIT, "status", "same-jail");
        check("after fail2ban started again, another socket: a new fail2ban-client (" + starts(log, "status same-jail")
                + ")", starts(log, "status same-jail") == 3);
        List<String[]> writes = new ArrayList<>();
        for (int i = 0; i < 3; i++) writes.add(new String[] {"set", "same-jail", "banip", "192.0.2.9"});
        together(writes);
        check("three identical changes at once: three fail2ban-client (" + starts(log, "set same-jail banip 192.0.2.9")
                + ")", starts(log, "set same-jail banip 192.0.2.9") == 3);
        Fail2banClient.run(LIMIT, "status", "same-jail");
        check("after a command that changes something: a new fail2ban-client (" + starts(log, "status same-jail") + ")",
                starts(log, "status same-jail") == 4);
        long window = Fail2banClient.reuseMillis;
        try {
            Fail2banClient.reuseMillis = 300;
            Thread.sleep(400);
            Fail2banClient.run(LIMIT, "status", "same-jail");
            check("after the time it is given again: a new fail2ban-client (" + starts(log, "status same-jail") + ")",
                    starts(log, "status same-jail") == 5);
        } finally {
            Fail2banClient.reuseMillis = window;
        }
        check("  given again for at most thirty seconds", Fail2banClient.reuseMillis == 30_000);
        Path failing = base.resolve("failing.sh");
        Files.writeString(failing, "#!/bin/sh\necho \"start $*\" >> " + log + "\necho \"end $*\" >> " + log
                + "\necho 'ERROR  NOK: (no-jail,)'\nexit 255\n");
        Fail2banClient.command = new String[] {"/bin/sh", failing.toString()};
        Fail2banClient.run(LIMIT, "status", "no-jail");
        Fail2banClient.run(LIMIT, "status", "no-jail");
        check("an answer that failed is not given again: two fail2ban-client (" + starts(log, "status no-jail") + ")",
                starts(log, "status no-jail") == 2);
        Fail2banClient.command = new String[] {"/bin/sh", slowFake(base, "looks.sh", log).toString()};
        Fail2banClient.run(LIMIT, "status", "kept-jail");
        for (String look : List.of("-d", "--dp", "-t")) Fail2banClient.run(LIMIT, look);
        Fail2banClient.run(LIMIT, "status", "kept-jail");
        check("looking at the files (-d, --dp, -t) leaves the answers kept (" + starts(log, "status kept-jail") + ")",
                starts(log, "status kept-jail") == 1);
        Fail2banClient.run(LIMIT, "-d");
        check("  and its own is asked anew each time (" + starts(log, "-d") + ")", starts(log, "-d") == 2);
        check("only reads are shared: status, get, ping, version, banned, --version",
                Fail2banClient.READS.equals(Set.of("status", "get", "ping", "version", "banned", "--version")));
    }

    static void lightReads(Path base) throws Exception {
        System.out.println("\n== 3. The light reads, with a fail2ban-client that answers as fail2ban ==");
        Path log = base.resolve("light.log");
        Path fake = base.resolve("light.sh");
        Files.writeString(fake, String.join("\n",
                "#!/bin/sh",
                "echo \"$*\" >> " + log,
                "case \"$*\" in",
                "  status) printf 'Status\\n|- Number of jail:\\t2\\n`- Jail list:\\ta-jail, b-jail\\n' ;;",
                "  'status a-jail') printf 'Status for the jail: a-jail\\n|- Filter\\n|  |- Currently failed:\\t0\\n"
                        + "|  |- Total failed:\\t5\\n|  `- File list:\\t/var/log/a\\n`- Actions\\n"
                        + "   |- Currently banned:\\t1\\n   |- Total banned:\\t2\\n   `- Banned IP list:\\t192.0.2.7\\n' ;;",
                "  'status b-jail') printf 'Status for the jail: b-jail\\n|- Filter\\n|  |- Currently failed:\\t0\\n"
                        + "|  |- Total failed:\\t0\\n|  `- File list:\\t/var/log/b\\n`- Actions\\n"
                        + "   |- Currently banned:\\t0\\n   |- Total banned:\\t0\\n   `- Banned IP list:\\t\\n' ;;",
                "  'get a-jail banip --with-time') printf '192.0.2.7 \\t2026-12-28 12:00:00 + 3600 = 2099-12-28 13:00:00\\n' ;;",
                "  'get b-jail banip --with-time') printf '\\n' ;;",
                "  'get '*' actions') printf 'The jail has the following actions:\\npf\\n' ;;",
                "  'get '*' action pf actionban') printf '/sbin/pfctl -a f2b/x -t x -T add <ip>\\n' ;;",
                "  'get '*' logpath') printf 'Current monitored log file(s):\\n`- /var/log/a\\n' ;;",
                "  *) echo ok ;;",
                "esac", ""));
        Fail2banClient.command = new String[] {"/bin/sh", fake.toString()};
        Fail2banManager m = new Fail2banManager();
        // Every read counted: none given again here
        long window = Fail2banClient.reuseMillis;
        Fail2banClient.reuseMillis = 0;
        try {
            countLightReads(m, log);
        } finally {
            Fail2banClient.reuseMillis = window;
        }
    }

    static void countLightReads(Fail2banManager m, Path log) throws Exception {

        Files.writeString(log, "");
        Fail2banManager.Fail2banStatus list = m.getJailList();
        check("the list of jails: " + list.activeJails, list.activeJails.equals(List.of("a-jail", "b-jail")));
        check("  from one fail2ban-client, \"status\" (" + Files.readAllLines(log) + ")",
                Files.readAllLines(log).equals(List.of("status")));

        Files.writeString(log, "");
        List<Fail2banBans.Banned> banned = m.bans.banned().bans().stream().filter(b -> !b.jail().isEmpty()).toList();
        List<String> asked = Files.readAllLines(log);
        check("the banned list: 192.0.2.7 in a-jail (" + banned.size() + ")", banned.size() == 1
                && "192.0.2.7".equals(banned.get(0).address()) && "a-jail".equals(banned.get(0).jail()));
        check("  from the list and one question per jail, nothing about actions or logs " + new TreeSet<>(asked),
                new TreeSet<>(asked).equals(new TreeSet<>(List.of("status", "get a-jail banip --with-time", "get b-jail banip --with-time")))
                && asked.size() == 3);

        Files.writeString(log, "");
        Fail2banManager.Fail2banStatus full = m.getStatus();
        asked = Files.readAllLines(log);
        check("the full status still reads each jail's actions and ban command and log",
                asked.contains("get a-jail actions") && asked.contains("get b-jail action pf actionban")
                && asked.contains("get a-jail logpath"));
        check("  and has both jails, in their order", full.jails.size() == 2 && "a-jail".equals(full.jails.get(0).name)
                && "b-jail".equals(full.jails.get(1).name) && full.totalBanned == 1);
    }

    static String source(String file) throws Exception {
        return Files.readString(Path.of("src/main/java/org/daemoxcp/mail/" + file));
    }

    static String page(String file) throws Exception {
        return Files.readString(Path.of("src/main/resources/pages/" + file));
    }

    static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) n++;
        return n;
    }

    static void theSources() throws Exception {
        System.out.println("\n== 4. The sources ==");
        String handlers = source("webserver/Fail2banHandlers.java");
        String liveAll = handlers.substring(handlers.indexOf("\"live_state_all\".equals(action)"));
        check("the page's wait for a jail is longer than the one the jail gives itself (45 s)", liveAll.contains("f.get(50, java.util.concurrent.TimeUnit.SECONDS)"));
        liveAll = liveAll.substring(0, liveAll.indexOf("response.put(\"jails\", arr);"));
        check("the live state of every jail reads the light list of jails", liveAll.contains("getJailList()")
                && !liveAll.contains("getStatus()"));
        String bans = source("security/Fail2banBans.java");
        String all = bans.substring(bans.indexOf("public All banned() {"), bans.indexOf("getRecentBans(int limit)"));
        check("the banned list reads the light list and one answer of each jail", all.contains("getJailList()")
                && all.contains("\"banip\", \"--with-time\"") && !all.contains("getStatus()"));
        check("  every jail together", all.contains("Fail2banManager.perJail("));
        String manager = source("security/Fail2banManager.java");
        String status = manager.substring(manager.indexOf("public Fail2banStatus getStatus() {"));
        status = status.substring(0, status.indexOf("\n    }\n"));
        check("the status asks every jail together", status.contains("perJail(status.activeJails"));
        check("the pf comparison asks every jail together",
                source("security/Fail2banPfCheck.java").contains("Fail2banManager.perJail(jails, jail -> {"));
        check("each jail's live state waits 45 seconds for its reads, as long as a page waits elsewhere",
                source("security/Fail2banLiveState.java").contains(".orTimeout(45, java.util.concurrent.TimeUnit.SECONDS)"));
        check("the ban diagnosis asks every jail together",
                source("security/BanActionRepair.java").contains("Fail2banManager.perJail(jails, BanActionRepair::banCommand)"));

        String health = source("webserver/Fail2banHealthHandlers.java");
        String report = health.substring(health.indexOf("private JSONObject buildFail2banHealthReport() {"));
        report = report.substring(0, report.indexOf("\n    }\n"));
        boolean started = report.contains("supplyAsync(I18n.withCurrentSupplier(() -> activeMailJails(expectedMailJails))")
                && report.contains("supplyAsync(I18n.withCurrentSupplier(server.fail2banManager.logChecks::reviewWatchedLogs)")
                && report.contains("supplyAsync(I18n.withCurrentSupplier(org.daemoxcp.mail.security.BanActionRepair::diagnosis)")
                && report.contains("supplyAsync(I18n.withCurrentSupplier(server.fail2banManager.pfCheck::compareBansWithPf)");
        check("the health report starts its four reads together, in the request's language", started);
        check("  and reads them where it used to ask them", report.contains("joined(activeJailsRead)")
                && report.contains("joined(reviewRead)") && report.contains("joined(banRead)")
                && report.contains("joined(pfRead)"));
        check("  without asking them again one after the other, but for pf's second read after a pause",
                !report.contains("reviewWatchedLogs()") && !report.contains("BanActionRepair.diagnosis()")
                && count(report, "compareBansWithPf()") == 1 && !report.contains("Fail2banClient.run("));

        String pages = page("jail-configuration.js") + page("security-jail.js") + page("security-health.js")
                + page("security.html");
        check("the page asks live_state_all from one place", count(pages, "action=live_state_all") == 1
                && page("jail-configuration.js").contains("function jailLiveStateAll(shared)"));
        check("  the jail selector and the opening's live state share it",
                page("jail-configuration.js").contains("jailLiveStateAll(true).then(")
                && page("security-health.js").contains("loadJailLiveState(true);")
                && page("security-jail.js").contains("jailLiveStateAll(shared === true)"));
        check("  and a refresh or a change asks it anew", count(pages, "loadJailLiveState(true)") == 1
                && page("security.html").contains("data-on-click=\"loadJailLiveState()\""));
    }
}
