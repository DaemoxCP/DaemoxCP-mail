package org.daemoxcp.mail.util;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A program is stopped also after the clock was stepped (ProcessStop). The clock is not touched: Java's note of when the
 * process started is moved, which is what a step does to it, in a second Java that may write there. First that Java alone
 * then stops nothing, or the rest would prove nothing. Then the sources: nobody stops a program in another way.
 *
 * <p>Anywhere with /bin/sleep and /bin/kill, from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ProcessStopTest
 */
public class ProcessStopTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + what);
        if (!ok) failed++;
    }

    /** The handles of a process number, taken a moment before: they have the time as it is now. */
    static final Map<String, Integer> KEPT = Map.of();

    static final Pattern STOPS = Pattern.compile("[.:](destroy|destroyForcibly)\\b");

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("moved")) {
            moved();
            System.exit(failed == 0 ? 0 : 1);
        }
        System.out.println("== The clock as it is ==");
        Process p = sleep();
        ProcessStop.force(p);
        check("stopped at once", ended(p));
        p = sleep();
        ProcessStop.ask(p);
        check("asked to end, it ends", ended(p));
        ProcessStop.force(p);
        check("one that has ended: nothing to do", !p.isAlive());
        p = tree();
        List<ProcessHandle> under = p.descendants().toList();
        ProcessStop.forceTree(p);
        check("with what it started (" + under.size() + "), and the shell does not go on with its next command", ended(p) && under.size() == 1 && gone(under.get(0)) && !next());

        p = new ProcessBuilder("/bin/sh", "-c", "/bin/sh -c \"trap '' TERM; while :; do /bin/sleep 1; done\" & wait").start();
        for (int i = 0; i < 100 && p.descendants().count() < 2; i++) Thread.sleep(20);
        under = p.descendants().toList();
        ProcessStop.stopTree(p, java.time.Duration.ofSeconds(1));
        check("asked first, then by force what does not listen (" + under.size() + ")", ended(p) && under.size() == 2 && gone(under.get(0)) && gone(under.get(1)));

        Process again = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "--add-opens", "java.base/java.lang=ALL-UNNAMED",
                "-cp", System.getProperty("java.class.path"), ProcessStopTest.class.getName(), "moved").inheritIO().start();
        check("the same after a step of the clock", again.waitFor(60, TimeUnit.SECONDS) && again.exitValue() == 0);

        System.out.println("== The sources ==");
        Path src = Path.of("src/main/java/org/daemoxcp/mail");
        List<String> others = new ArrayList<>();
        int read = 0;
        try (Stream<Path> all = Files.walk(src)) {
            for (Path f : all.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                read++;
                String name = f.getFileName().toString();
                if (name.equals("ProcessStop.java")) continue;
                int found = 0;
                for (String line : Files.readAllLines(f)) {
                    String l = line.strip();
                    if (l.startsWith("*") || l.startsWith("//") || l.startsWith("/*")) continue;
                    for (Matcher m = STOPS.matcher(l); m.find(); ) found++;
                }
                if (found != KEPT.getOrDefault(name, 0)) others.add(name + ": " + found);
            }
        }
        check(read + " sources read: every program is stopped from ProcessStop " + others, read > 200 && others.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** In a Java that may write in its own classes. */
    static void moved() throws Exception {
        System.out.println("== After a step of the clock ==");
        Process p = step(sleep());
        p.destroyForcibly();
        check("Java alone stops nothing, and does not say it", !p.waitFor(1, TimeUnit.SECONDS));
        ProcessStop.force(p);
        check("stopped at once", ended(p));
        p = step(sleep());
        ProcessStop.ask(p);
        check("asked to end, it ends", ended(p));
        p = step(tree());
        List<ProcessHandle> under = p.descendants().toList();
        ProcessStop.forceTree(p);
        check("with what it started (" + under.size() + "), and the shell does not go on with its next command", ended(p) && under.size() == 1 && gone(under.get(0)) && !next());
    }

    static Process step(Process p) throws Exception {
        var handle = p.getClass().getDeclaredField("processHandle");
        handle.setAccessible(true);
        Object h = handle.get(p);
        var start = h.getClass().getDeclaredField("startTime");
        start.setAccessible(true);
        start.setLong(h, start.getLong(h) - 2000);
        return p;
    }

    static Process sleep() throws Exception { return new ProcessBuilder("/bin/sleep", "120").start(); }

    /** A shell that waits for what it started, and does not end with it. */
    static Process tree() throws Exception {
        Process p = new ProcessBuilder("/bin/sh", "-c", "/bin/sleep 120; /bin/sleep " + NEXT).start();
        for (int i = 0; i < 100 && p.descendants().findAny().isEmpty(); i++) Thread.sleep(20);
        return p;
    }

    /** Its own number of seconds, so that nobody else's sleep is taken for it. */
    static final String NEXT = String.valueOf(1000 + ProcessHandle.current().pid());

    static boolean next() throws Exception {
        Thread.sleep(300);
        List<ProcessHandle> there = ProcessHandle.allProcesses().filter(h -> h.info().arguments().map(a -> a.length == 1 && a[0].equals(NEXT)).orElse(false)).toList();
        there.forEach(ProcessHandle::destroyForcibly);
        return !there.isEmpty();
    }

    static boolean ended(Process p) throws Exception { return p.waitFor(5, TimeUnit.SECONDS); }

    static boolean gone(ProcessHandle h) throws Exception {
        for (int i = 0; i < 100 && h.isAlive(); i++) Thread.sleep(20);
        return !h.isAlive();
    }
}
