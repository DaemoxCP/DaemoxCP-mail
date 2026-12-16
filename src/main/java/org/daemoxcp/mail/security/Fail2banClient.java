package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.TranslatedError;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;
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
 */
public final class Fail2banClient {

    public static final String PATH = "/usr/local/bin/fail2ban-client";

    /** The program and its first arguments; tests add {@code -s} and a socket of their own. */
    static String[] command = {PATH};
    /** How many more times a refused connection is tried, and the first wait; tests change them. */
    static int retries = 6;
    static long firstWaitMillis = 50;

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
     * exist, exit 255), or the refusal when it lasted.
     */
    public static Shell.Result run(Duration limit, String... args) {
        String[] argv = new String[command.length + args.length];
        System.arraycopy(command, 0, argv, 0, command.length);
        System.arraycopy(args, 0, argv, command.length, args.length);
        long wait = firstWaitMillis;
        for (int attempt = 0; ; attempt++) {
            Shell.Result r = Shell.run(limit, argv);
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
