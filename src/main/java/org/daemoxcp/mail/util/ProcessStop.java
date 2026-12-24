package org.daemoxcp.mail.util;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.locks.LockSupport;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A program the panel started, stopped for sure.
 *
 * <p>Java signals a process only while its start time is still the one it read when it started it. FreeBSD counts that
 * time from the moment of the boot, which moves with every step of the clock (ntpd's, or a virtual machine's that slept):
 * from then on destroy() and destroyForcibly() send nothing and say nothing, and a command past its time limit stayed there
 * for good (measured on the test VM on 23/12/2026: a step of two seconds is enough). Then the signal goes with kill(1): as
 * long as Java has not seen the process end, its number is still its own.
 *
 * <p>Every program the panel starts is stopped from here (ProcessStopTest reads the sources). A handle taken by its number
 * a moment before (ProcessHandle.of, descendants) has the time as it is now, and needs none of this.
 */
public final class ProcessStop {

    private static final Logger LOGGER = Logger.getLogger(ProcessStop.class.getName());

    private ProcessStop() {}

    /** Stopped at once (SIGKILL). */
    public static void force(Process p) { signal(p, true); }

    /** Asked to end (SIGTERM). */
    public static void ask(Process p) { signal(p, false); }

    /**
     * With what it started, at once: a shell's children keep the output open after the shell is gone. The first the
     * process itself: a shell whose command is stopped goes on with the next one.
     */
    public static void forceTree(Process p) {
        List<ProcessHandle> under = p.descendants().toList();
        force(p);
        under.forEach(ProcessHandle::destroyForcibly);
    }

    /**
     * With what it started: asked to end first, by force what is still there after {@code patience}. The process first here
     * too; what it started is remembered, because once the process is gone nobody knows any more whose it was.
     */
    public static void stopTree(Process p, Duration patience) {
        List<ProcessHandle> under = p.descendants().toList();
        ask(p);
        under.forEach(ProcessHandle::destroy);
        long until = System.nanoTime() + patience.toNanos();
        while (System.nanoTime() < until && (p.isAlive() || under.stream().anyMatch(ProcessHandle::isAlive))) {
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        if (p.isAlive()) force(p);
        under.stream().filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly);
    }

    private static void signal(Process p, boolean force) {
        boolean known = known(p);
        // Also when it sends nothing: it closes the process's streams, and who reads them ends.
        if (force) p.destroyForcibly();
        else p.destroy();
        if (known) return;
        // Ended a moment ago, or the clock was stepped: the first is seen at once.
        for (int i = 0; i < 20 && p.isAlive(); i++) LockSupport.parkNanos(5_000_000);
        if (!p.isAlive()) return;
        String pid = String.valueOf(p.pid());
        LOGGER.log(Level.INFO, "The clock was stepped after process {0} was started: stopped with kill(1)", pid);
        try {
            new ProcessBuilder("/bin/kill", force ? "-KILL" : "-TERM", pid).start();
            for (int i = 0; force && i < 400 && p.isAlive(); i++) LockSupport.parkNanos(5_000_000);
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Process " + pid + " not stopped", e);
        }
    }

    /** Whether Java still finds the process it started, and so signals it. */
    private static boolean known(Process p) {
        try {
            return p.toHandle().isAlive();
        } catch (UnsupportedOperationException e) {
            return true; // not one of the system's processes
        }
    }
}
