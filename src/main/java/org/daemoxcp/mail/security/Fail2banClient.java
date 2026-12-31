package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.TranslatedError;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Every run of fail2ban-client in the panel goes through here: a refused connection is tried again.
 *
 * <p>fail2ban's server listens on its socket with a queue of one connection (asyncserver.py, {@code listen(1)}): while
 * it is answering one fail2ban-client, a second one that connects meanwhile finds the queue full, and on FreeBSD the
 * connection is refused at once. fail2ban-client then prints {@code [Errno 61] Connection refused} and exits with 255.
 * The fail2ban page asks six things of every jail at the same time, all the jails together: measured on the VM on
 * 16/12/2026, 20 rounds of it gave 22 refusals in 480 answers, and each one was shown where a number goes.
 *
 * <p>A refused connection sent nothing: the command did not reach fail2ban, so trying it again is safe for every
 * command, a ban included. The waits grow (50 ms, then twice as long each time, with a random part so that the
 * commands refused together do not come back together), up to 6 more tries, about 3 to 6 seconds in all.
 *
 * <p>And never more than {@link #PARALLEL} at once in the panel: the others wait for a place here, in order. Measured on
 * the VM on 17/12/2026: opening the fail2ban page started about 160 fail2ban-client together (seven for every jail in
 * each of the two live-state requests, four for every jail in each status). Each one is a Python process (0.2 s of
 * processor), most of them were refused and waited to try again, the VM's load went to 12, and the page's requests
 * took 15 to 45 seconds: its tests, which wait 30 seconds for the page to go quiet, failed. fail2ban answers one at a
 * time anyway: waiting for a place costs less than being refused.
 *
 * <p>And a question that only reads ({@link #READS}) asked while the same one is under way, waiting for its place
 * or running, takes that one's answer instead of starting another: the page's cards ask the status of every jail
 * four or five times together. A command that changes something always runs on its own.
 *
 * <p>And the same read asked again within {@link #reuseMillis} gets the answer again, while nothing has changed since
 * that answer was asked: fail2ban was not restarted (its socket is the same file), it wrote nothing in its log (a ban,
 * an unban, a failure found, a reload, a jail started or stopped: each one writes a line), and no command that changes
 * something ran here. The page's cards ask the same reads a few seconds apart: of about 113 fail2ban-client at the
 * page's opening, 49 were different, and with the panel just started the page took 30 seconds.
 *
 * <p>And the reads are asked in one conversation ({@link Fail2banConversation}, 31/12/2026): one program for all of them
 * instead of one each. What it cannot answer is asked as above.
 */
public final class Fail2banClient {

    public static final String PATH = "/usr/local/bin/fail2ban-client";

    /** The program and its first arguments; tests add {@code -s} and a socket of their own. */
    static String[] command = {PATH};
    /** How many more times a refused connection is tried, and the first wait; tests change them. */
    static int retries = 6;
    static long firstWaitMillis = 50;

    /**
     * How many fail2ban-client run at once in the panel: as many as the processors, at least two. Each one is
     * mostly its Python starting (0.2 s of processor, 0.4 s on the VM), and fail2ban's answer is quick: more than
     * the processors only wait for each other, and connect together more often, which fail2ban refuses.
     */
    static final int PARALLEL = Math.max(2, Runtime.getRuntime().availableProcessors());
    private static final Semaphore PLACES = new Semaphore(PARALLEL, true);

    /**
     * The fail2ban-client commands that only read: the same one asked together is asked once. {@code --version} is
     * fail2ban-client's own version: counted as a change, it threw away every answer kept at each health report.
     */
    static final Set<String> READS = Set.of("status", "get", "ping", "version", "banned", "--version");
    /**
     * What only looks at the files, or at nothing: it changes nothing, so the answers kept stay good; its own answer is never
     * kept, because the files change without a line in fail2ban's log. Until 31/12/2026 each {@code -d} threw every answer away.
     */
    static final Set<String> LOOKS = Set.of("-d", "--dp", "-t", "--str2sec");
    /** The reads in one conversation; tests that count the programs turn it off. */
    static boolean conversation = true;
    /** The reads under way, by program and arguments. */
    private static final ConcurrentHashMap<String, CompletableFuture<Shell.Result>> ASKING = new ConcurrentHashMap<>();

    /**
     * How long a read's answer is given again, when nothing changed since it was asked; tests change it. With the VM's
     * four processors busy the page's requests spread over twenty seconds: with ten the same reads ran again.
     */
    static long reuseMillis = 30_000;
    /** fail2ban's socket and log, whose files say whether something changed; tests use files of their own. */
    static Path socket = Path.of("/var/run/fail2ban/fail2ban.sock");
    static Path log = Path.of(Fail2banLog.LOG);
    /** A read's answer, the state when it was asked, and when. */
    private record Answer(Shell.Result result, String state, long askedAt) { }
    /** The last successful answer of each read, by program and arguments. */
    private static final ConcurrentHashMap<String, Answer> ANSWERED = new ConcurrentHashMap<>();
    /** One more for each command that changes something, before it runs and after. */
    private static final AtomicLong CHANGES = new AtomicLong();

    /** How a wait is made: tests record the waits asked instead of making them. */
    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }
    static Sleeper sleeper = Thread::sleep;

    /** fail2ban-client's own error line when the connection is refused: "[Errno 61] Connection refused". */
    private static final Pattern REFUSED = Pattern.compile("\\[Errno \\d+\\] Connection refused");

    private Fail2banClient() { }

    /**
     * fail2ban did not answer: the connection was refused every time, or there was no socket to connect to, or
     * fail2ban-client could not reach it. Never a value: fail2ban-client prints these instead of the answer. Its text
     * is for the page, in its language, with fail2ban-client's own error ("[Errno 61] Connection refused").
     */
    public static final class NoAnswer extends IOException implements TranslatedError {
        NoAnswer(String message) { super(message); }
    }

    /**
     * fail2ban-client with these arguments, each one a word of its own, within the time limit of each try; a refused
     * connection tried again. The result of the last try: an answer, fail2ban's own error (a jail that does not
     * exist, exit 255), or the refusal when it lasted. Each try waits first for one of the {@link #PARALLEL} places,
     * and leaves it while it waits to try again.
     */
    public static Shell.Result run(Duration limit, String... args) {
        if (args.length > 0 && LOOKS.contains(args[0])) return runOwn(limit, args);
        if (args.length == 0 || !READS.contains(args[0])) {
            changed();
            try {
                return runOwn(limit, args);
            } finally {
                changed();
            }
        }
        String key = String.join("\u0000", command) + "\u0001" + String.join("\u0000", args);
        String state = state();
        long now = System.nanoTime();
        Answer before = ANSWERED.get(key);
        if (before != null && before.state().equals(state)
                && now - before.askedAt() < TimeUnit.MILLISECONDS.toNanos(reuseMillis)) {
            return before.result();
        }
        CompletableFuture<Shell.Result> mine = new CompletableFuture<>();
        CompletableFuture<Shell.Result> asking = ASKING.putIfAbsent(key, mine);
        if (asking != null) {
            try {
                return asking.join();
            } catch (CompletionException e) {
                if (e.getCause() instanceof RuntimeException re) throw re;
                if (e.getCause() instanceof Error er) throw er;
                throw e;
            }
        }
        try {
            Shell.Result r = conversation && !args[0].startsWith("-") ? Fail2banConversation.ask(limit, command, args) : null;
            if (r == null) r = runOwn(limit, args);
            if (r.success()) keep(key, new Answer(r, state, now));
            mine.complete(r);
            return r;
        } catch (RuntimeException | Error e) {
            mine.completeExceptionally(e);
            throw e;
        } finally {
            ASKING.remove(key, mine);
        }
    }

    /** A command that changes something: no answer from before it is given again. */
    private static void changed() {
        CHANGES.incrementAndGet();
        ANSWERED.clear();
    }

    /** The answer kept, and the ones too old to be given again dropped, so that the list stays as long as the reads. */
    private static void keep(String key, Answer answer) {
        long limit = TimeUnit.MILLISECONDS.toNanos(reuseMillis);
        ANSWERED.values().removeIf(a -> answer.askedAt() - a.askedAt() >= limit);
        ANSWERED.put(key, answer);
    }

    /**
     * What an answer is given again for: the commands that changed something here, fail2ban's socket (another file at
     * each start) and its log (longer, or another file, at each line).
     */
    static String state() {
        return CHANGES.get() + "|" + fileState(socket) + "|" + fileState(log);
    }

    private static String fileState(Path path) {
        try {
            BasicFileAttributes a = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.fileKey() + ":" + a.creationTime().to(TimeUnit.NANOSECONDS) + ":"
                    + a.lastModifiedTime().to(TimeUnit.NANOSECONDS) + ":" + a.size();
        } catch (IOException e) {
            return "-";
        }
    }

    /** One fail2ban-client of this caller's own, with its places and its tries. */
    private static Shell.Result runOwn(Duration limit, String... args) {
        String[] argv = new String[command.length + args.length];
        System.arraycopy(command, 0, argv, 0, command.length);
        System.arraycopy(args, 0, argv, command.length, args.length);
        long wait = firstWaitMillis;
        for (int attempt = 0; ; attempt++) {
            Shell.Result r;
            PLACES.acquireUninterruptibly();
            try {
                r = Shell.run(limit, argv);
            } finally {
                PLACES.release();
            }
            if (r.success() || r.timedOut() || !refused(r.output()) || attempt >= retries) return r;
            try {
                sleeper.sleep(wait + ThreadLocalRandom.current().nextLong(wait + 1));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return r;
            }
            wait *= 2;
        }
    }

    /** The output is fail2ban-client's refused connection. */
    static boolean refused(String output) {
        return output != null && REFUSED.matcher(output).find();
    }

    /**
     * The output says fail2ban did not answer at all: the refused connection, "Unable to contact server" (another
     * error of the socket), "Failed to access socket path" (no socket: fail2ban is not running), or "Permission
     * denied to socket". The texts of fail2banclient.py, __logSocketError.
     */
    static boolean noAnswer(String output) {
        return output != null && (refused(output) || output.contains("Unable to contact server")
                || output.contains("Failed to access socket path") || output.contains("Permission denied to socket"));
    }

    /**
     * The answer of fail2ban-client with these arguments ({@link #run}), trimmed; fail2ban's own errors are answers
     * too ("Sorry but the jail 'x' does not exist"), which callers read. An exception when there is no answer to read:
     * out of time, not started, or {@link NoAnswer}.
     */
    static String answer(Duration limit, String... args) throws IOException {
        Shell.Result r = run(limit, args);
        if (r.timedOut())
            throw new IOException("no answer within " + limit.toSeconds() + " s: fail2ban-client "
                    + String.join(" ", args));
        if (r.exitCode() == -2) throw new IOException(r.output());
        if (!r.success() && noAnswer(r.output()))
            throw new NoAnswer(I18n.tr("server.f2bm.noAnswer", java.util.Map.of("m", firstErrorLine(r.output()))));
        return r.output().trim();
    }

    /**
     * fail2ban-client's error, without its time and process: "[Errno 61] Connection refused" for a refused connection,
     * whatever the command (for a ping it prints only that, for the others "[[Errno 61] Connection refused] Unable to
     * contact server. Is it running?"); otherwise its first line.
     */
    private static String firstErrorLine(String output) {
        java.util.regex.Matcher refused = REFUSED.matcher(output);
        if (refused.find()) return refused.group();
        String line = output.strip().lines().findFirst().orElse("");
        int i = line.indexOf("ERROR");
        return (i >= 0 ? line.substring(i + "ERROR".length()) : line).strip();
    }
}
