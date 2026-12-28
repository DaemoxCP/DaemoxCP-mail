package org.daemoxcp.mail.util;

/**
 * What a process does when it is stopped. A service can be stopped while it is still starting: the JVM then refuses a new
 * shutdown hook ("Shutdown in progress"), and until 28/12/2026 the start ended with that error and its trace in the log,
 * without what the hook was for. The same class in both panels.
 */
public final class AtStop {

    private AtStop() {}

    /** Runs it at the stop; at once when the stop has begun already. */
    public static void run(Runnable end) {
        try {
            Runtime.getRuntime().addShutdownHook(new Thread(end, "at-stop"));
        } catch (IllegalStateException stopping) {
            end.run();
        }
    }
}
