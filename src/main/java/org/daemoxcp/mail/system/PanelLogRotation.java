package org.daemoxcp.mail.system;

import org.daemoxcp.mail.security.TemporaryFiles;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

/**
 * The panel's two logs set aside while it runs, not only when it starts. daemon(8) writes what each part prints:
 * panel.log for the root part (the rc script, {@link PanelRcScript#LOG}) and panel-web.log for the web part
 * ({@link PanelSeparation#webLog}). Until 15/12/2026 both were set aside past 10 MB only at the next start, so a panel
 * that ran for months, or a task that failed every minute, let them grow without an end.
 *
 * <p>Not newsyslog, which renames the file and signals the writer to open a new one: the root part's daemon(8)
 * writes no pidfile of its own (no -P in the rc script) nor opens a new file on a signal (no -H), and the web part's
 * supervisor writes its pidfile in a folder of daemoxcp_mail's, so newsyslog, as root, would signal whatever pid
 * that user writes there. daemon(8) opens both logs with O_APPEND (measured with procstat -f on 15/12/2026: flags
 * "-wa"), and a file opened that way can be emptied under its writer: its next line goes at the start. The root part
 * copies the log into NAME.1 first, the one copy that the start keeps too (the rc script, PanelSeparation): at most
 * 10 MB in the log and 10 MB in its copy.
 */
public final class PanelLogRotation {

    private static final Logger LOGGER = Logger.getLogger(PanelLogRotation.class.getName());

    /** The same limit as the start's (the rc script's 10485760, {@link PanelSeparation#LOG_LIMIT}). */
    static final long LIMIT = PanelSeparation.LOG_LIMIT;
    /** How often the sizes are looked at: a stat per log. */
    static final long PERIOD_SECONDS = 600;

    private static final AtomicBoolean started = new AtomicBoolean();
    private static volatile Instant lastWarning = Instant.EPOCH;

    private PanelLogRotation() {}

    /** The logs: the root part's and the web part's (absent in the single process mode); the tests put their own. */
    static List<Path> logs = List.of(Path.of(PanelRcScript.LOG), PanelSeparation.webLog);

    /** The copy that the log is set aside into: NAME.1, as at the start. */
    static Path copyOf(Path log) {
        return log.resolveSibling(log.getFileName() + ".1");
    }

    /**
     * Copies the log into NAME.1 and empties it, if it is past the limit. False if it is not (or there is none),
     * true if it was set aside; an exception if it could not be, with the log left as it was.
     *
     * <p>The size is read through a link, so that a link to something that is not a regular file is refused without
     * opening it (a FIFO would block); the log itself is opened without following links, so a link is refused there.
     * The copy is written into a new file of root's (0600), which replaces NAME.1 in one step (rename(2)); only then
     * is the log emptied. What daemon(8) appends while the copy is written and moved is copied too, up to the moment
     * before the truncation: only the lines written between the last look at the size and the truncation are lost
     * (measured on 15/12/2026: without the second copy a truncation lost about 80 lines of a fast writer, with it a
     * few).
     */
    static boolean rotate(Path log, long limit) throws IOException {
        PosixFileAttributes a;
        try {
            a = Files.readAttributes(log, PosixFileAttributes.class);
        } catch (NoSuchFileException e) {
            return false;
        }
        if (!a.isRegularFile()) throw new IOException(log + " is not a regular file");
        if (a.size() <= limit) return false;
        Path tmp = TemporaryFiles.file(log.getParent(), log.getFileName() + ".1.", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        boolean moved = false;
        try (FileChannel in = FileChannel.open(log, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             FileChannel out = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
            long done = copy(in, out, 0);
            Files.move(tmp, copyOf(log), StandardCopyOption.ATOMIC_MOVE);
            moved = true;
            // The channel still writes the same file, now NAME.1: the lines added meanwhile go there.
            copy(in, out, done);
            in.truncate(0);
        } finally {
            if (!moved) Files.deleteIfExists(tmp);
        }
        return true;
    }

    /** Copies from position "from" to the end, the end looked at again after every piece; the new position. */
    private static long copy(FileChannel in, FileChannel out, long from) throws IOException {
        long done = from;
        for (long size; (size = in.size()) > done; ) {
            long n = in.transferTo(done, size - done, out);
            if (n <= 0) break;
            done += n;
        }
        return done;
    }

    /** One look at both logs. Nothing leaves it: an Error too would stop every later run. */
    static void tick() {
        for (Path log : logs) {
            try {
                if (rotate(log, LIMIT))
                    LOGGER.info("[PanelLogRotation] " + log + " was past " + (LIMIT >> 20) + " MB: copied to "
                            + copyOf(log).getFileName() + " and emptied");
            } catch (Throwable t) {
                warn(log + " could not be set aside: " + t);
            }
        }
    }

    /** At most one warning an hour: a log that cannot be set aside must not fill itself with the reason. */
    private static void warn(String what) {
        Instant now = Instant.now();
        if (now.isBefore(lastWarning.plus(Duration.ofHours(1)))) return;
        lastWarning = now;
        LOGGER.warning("[PanelLogRotation] " + what);
    }

    /** In the root part (or the single process), once: a look every ten minutes, the first after one. */
    public static void start() {
        if (!started.compareAndSet(false, true)) return;
        ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "panel-log-rotation");
            t.setDaemon(true);
            return t;
        });
        s.scheduleWithFixedDelay(PanelLogRotation::tick, 60, PERIOD_SECONDS, TimeUnit.SECONDS);
    }
}
