package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.ProcessStop;
import org.daemoxcp.mail.util.Shell;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * One fail2ban-client that answers many questions: its interactive mode ({@code -i}), with the panel at its input.
 *
 * <p>Each fail2ban-client is a Python that starts, asks one thing and ends: nearly all its time is the start. Measured on the
 * VM on 31/12/2026: 131 questions took 5.5 seconds as 131 programs, and 0.07 in one conversation, with the same text for
 * every answer. The Fail2ban page asks 70 to 95 of them when it opens.
 *
 * <p>Only questions that read come here ({@link Fail2banClient#READS}); whatever changes something keeps a program of its own,
 * with its exit code. One question at a time: fail2ban's server answers one connection at a time anyway.
 *
 * <p>After each question the panel asks fail2ban to repeat a word made for it ({@code echo}): the answer is what comes before
 * that word, whole and never another question's. When something is not as expected the answer here is null, and the question
 * is asked with a program of its own, as before: words that are not plain, an error that is not fail2ban's refusal, a program
 * that ended, one without this mode, and fail2ban stopped: it is fail2ban's server that repeats the word, so without it an error
 * comes in its place ({@link #unanswered}). Until that was looked for, the page waited two minutes for a fail2ban just stopped.
 *
 * <p>The program ends {@link #idleMillis} after the last question, and at the latest {@link #ageMillis} after its start: it
 * sees the end of its input. It does too when the panel ends, however it ends.
 */
final class Fail2banConversation {

    private static final Logger LOGGER = Logger.getLogger(Fail2banConversation.class.getName());

    /** What fail2banclient.py writes before it reads a command. */
    private static final String PROMPT = "fail2ban> ";
    /** A word with no meaning for shlex, which splits the line in the program: no quote, backslash, space, comment. */
    private static final Pattern PLAIN = Pattern.compile("[A-Za-z0-9._:@/-]+");
    /** fail2ban's refusal of a question, the first line of the answer: the single program ends with 255 for it. */
    private static final Pattern REFUSAL = Pattern.compile("\\A\\S+ \\S+ fail2ban\\s+\\[\\d+\\]: ERROR\\s+NOK: ");
    /** Any other line the program logs about itself: a socket that refuses, an answer it cannot lay out. */
    private static final Pattern LOGGED = Pattern.compile("(?m)^\\S+ \\S+ fail2ban\\S*\\s+\\[\\d+\\]: (ERROR|WARNING|CRITICAL)\\b");

    /** What takes the place of the word when fail2ban's server is not there: only lines the program logs. */
    private static final Pattern NO_SERVER = Pattern.compile("(\\S+ \\S+ fail2ban\\S*\\s+\\[\\d+\\]: ERROR[^\\n]*\\n)+");
    /** How long a program just started has to answer: one that says nothing is not waited for as long as a question. */
    private static final long START_NANOS = TimeUnit.SECONDS.toNanos(10);

    /** How long the program waits for another question, how long it lives, and how long after a failed start it is tried again. */
    static long idleMillis = 10_000;
    static long ageMillis = 60_000;
    static long againMillis = 60_000;
    /** How long after fail2ban was found stopped: it may be back at any time. */
    static long stoppedMillis = 1_000;

    /** Whose turn it is: one question at a time, in order. Everything below is read and written under it. */
    private static final ReentrantLock TURN = new ReentrantLock(true);
    private static Fail2banConversation open;
    private static long notBefore = System.nanoTime();
    private static boolean toldNoStart;
    /** How many programs were started for conversations: for the tests. */
    static int started;

    private final List<String> command;
    private final Process process;
    private final OutputStream questions;
    private final long startedAt = System.nanoTime();
    private volatile long askedAt = startedAt;
    /** What the program said since the last answer was taken. */
    private final ByteArrayOutputStream said = new ByteArrayOutputStream();
    private boolean over;
    /** Its last question had no answer because fail2ban's server is not there. */
    private boolean unanswered;

    private Fail2banConversation(String[] command) throws IOException {
        this.command = List.of(command);
        List<String> words = new ArrayList<>(this.command);
        words.add("-i");
        ProcessBuilder pb = new ProcessBuilder(words);
        Shell.applyPath(pb);
        // readline, which this mode loads, writes the terminal's own codes for some of them, even into a pipe
        pb.environment().put("TERM", "dumb");
        pb.redirectErrorStream(true);
        process = pb.start();
        questions = process.getOutputStream();
        Thread.ofVirtual().name("fail2ban-conversation").start(this::listen);
        started++;
    }

    /**
     * The answer to a question, as {@link Shell#run} would give it for a fail2ban-client of its own; null when it has to be
     * asked that way. The limit covers the wait for one's turn and the program's start.
     */
    static Shell.Result ask(Duration limit, String[] command, String... words) {
        for (String w : words) if (!PLAIN.matcher(w).matches()) return null;
        long until = System.nanoTime() + limit.toNanos();
        List<String> whole = new ArrayList<>(Arrays.asList(command));
        whole.addAll(Arrays.asList(words));
        try {
            if (!TURN.tryLock(limit.toNanos(), TimeUnit.NANOSECONDS)) return new Shell.Result(-1, "", true, whole);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Shell.Result(-3, "Interrupted: " + e.getMessage(), false, whole);
        }
        try {
            if (!ready(command, until)) return null;
            String answer = open.answerTo(String.join(" ", words), until);
            if (answer == null) {
                boolean late = System.nanoTime() >= until && !open.isOver();
                open.end();
                open = null;
                return late ? new Shell.Result(-1, "", true, whole) : null;
            }
            boolean refusal = REFUSAL.matcher(answer).find();
            if (!refusal && LOGGED.matcher(answer).find()) return null;
            return new Shell.Result(refusal ? 255 : 0, answer, false, whole);
        } catch (InterruptedException e) {
            if (open != null) open.end();
            open = null;
            Thread.currentThread().interrupt();
            return new Shell.Result(-3, "Interrupted: " + e.getMessage(), false, whole);
        } finally {
            TURN.unlock();
        }
    }

    /** A conversation open for this program: the one there is, or a new one that has already answered once. */
    private static boolean ready(String[] command, long until) throws InterruptedException {
        if (open != null) {
            if (!open.isOver() && open.command.equals(List.of(command)) && since(open.startedAt) < ageMillis) return true;
            open.end();
            open = null;
        }
        if (System.nanoTime() - notBefore < 0) return false;
        Fail2banConversation fresh = null;
        String first = null;
        String why = "";
        try {
            fresh = new Fail2banConversation(command);
            first = fresh.answerTo("", Math.min(until, System.nanoTime() + START_NANOS));
        } catch (IOException e) {
            why = e.getMessage();
        } finally {
            if (first == null && fresh != null) fresh.end();
        }
        if (first == null && fresh != null && fresh.unanswered) {
            notBefore = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(stoppedMillis);
            return false;
        }
        if (first == null) {
            notBefore = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(againMillis);
            if (!toldNoStart) LOGGER.info("fail2ban is asked one question at a time for a while (the interactive mode of fail2ban-client did not answer"
                    + (why.isEmpty() ? "" : ": " + why) + "): the Fail2ban page takes longer");
            toldNoStart = true;
            return false;
        }
        open = fresh;
        Thread.ofVirtual().name("fail2ban-conversation-end").start(fresh::endWhenIdle);
        return true;
    }

    /** What the program says between a question and its own word repeated; null when it ends, or does not get there in time. */
    private String answerTo(String question, long until) throws InterruptedException {
        String word = "daemoxcp-" + Long.toHexString(ThreadLocalRandom.current().nextLong() | Long.MIN_VALUE);
        byte[] end = (PROMPT + word + "\n" + PROMPT).getBytes(StandardCharsets.US_ASCII);
        synchronized (said) {
            // Nothing is said before a question is asked: what is there belongs to nobody
            if (!question.isEmpty() && said.size() > 0) return null;
        }
        try {
            questions.write(((question.isEmpty() ? "" : question + "\n") + "echo " + word + "\n").getBytes(StandardCharsets.US_ASCII));
            questions.flush();
        } catch (IOException e) {
            return null; // the program ended
        }
        synchronized (said) {
            while (true) {
                byte[] all = said.toByteArray();
                int from = all.length - end.length;
                if (from >= 0 && Arrays.equals(all, from, all.length, end, 0, end.length)) {
                    said.reset();
                    askedAt = System.nanoTime();
                    return new String(all, 0, from, StandardCharsets.UTF_8);
                }
                unanswered = unanswered(all);
                long left = until - System.nanoTime();
                if (unanswered || over || left <= 0) return null;
                said.wait(Math.max(1, TimeUnit.NANOSECONDS.toMillis(left)));
            }
        }
    }

    /** Does it end with errors of the program's own where the word should be, between the last two prompts? */
    private static boolean unanswered(byte[] all) {
        int from = Math.max(0, all.length - 4_096);
        String tail = new String(all, from, all.length - from, StandardCharsets.UTF_8);
        int last = tail.length() - PROMPT.length();
        int before = last > 0 && tail.endsWith(PROMPT) ? tail.lastIndexOf(PROMPT, last - 1) : -1;
        return before >= 0 && NO_SERVER.matcher(tail.substring(before + PROMPT.length(), last)).matches();
    }

    /** Reads what the program says until it ends, on a thread of its own: a full pipe would stop it. */
    private void listen() {
        byte[] part = new byte[16_384];
        try (InputStream answers = process.getInputStream()) {
            for (int n = answers.read(part); n >= 0; n = answers.read(part)) {
                synchronized (said) {
                    said.write(part, 0, n);
                    said.notifyAll();
                }
            }
        } catch (IOException e) {
            // stopped while it was read: over, as below
        } finally {
            synchronized (said) {
                over = true;
                said.notifyAll();
            }
        }
    }

    /** Is there a conversation now? For the tests. */
    static boolean isOpen() {
        TURN.lock();
        try { return open != null && !open.isOver(); } finally { TURN.unlock(); }
    }

    private boolean isOver() {
        synchronized (said) { return over; }
    }

    private static long since(long nanos) { return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - nanos); }

    /** Ends the conversation when nobody asks any more. */
    private void endWhenIdle() {
        try {
            while (true) {
                Thread.sleep(Math.max(20, Math.min(idleMillis - since(askedAt), ageMillis - since(startedAt))));
                TURN.lockInterruptibly();
                try {
                    if (open != this) return;
                    if (since(askedAt) < idleMillis && since(startedAt) < ageMillis) continue;
                    open = null;
                } finally {
                    TURN.unlock();
                }
                end();
                return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The end of its input, and by force if it does not end by itself: on a thread of its own, nobody waits for it. */
    private void end() {
        Thread.ofVirtual().name("fail2ban-conversation-end").start(() -> {
            try {
                questions.close();
            } catch (IOException e) {
                // already ended
            }
            try {
                if (!process.waitFor(2, TimeUnit.SECONDS)) ProcessStop.force(process);
            } catch (InterruptedException e) {
                ProcessStop.force(process);
                Thread.currentThread().interrupt();
            }
        });
    }
}
