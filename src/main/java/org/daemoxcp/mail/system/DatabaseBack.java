package org.daemoxcp.mail.system;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.file.Files;
import java.time.Duration;
import java.util.function.BooleanSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A panel started while MySQL does not answer (28/12/2026). Its pages say so, and nothing that a start does with the database
 * is done; when MySQL answers the service starts again by itself, once, and is the panel of always. Until then such a panel
 * went on saying that the database does not answer, also with MySQL back, until somebody restarted it.
 */
public final class DatabaseBack {

    private static final Logger LOGGER = Logger.getLogger(DatabaseBack.class.getName());

    /** How often it is looked at, and how long a start waits for a MySQL that is starting too, at the server's boot. */
    static Duration every = Duration.ofSeconds(5), patience = Duration.ofSeconds(30);
    static BooleanSupplier installed = () -> Files.isExecutable(java.nio.file.Path.of("/usr/local/libexec/mysqld"));
    static Runnable startAgain = DatabaseBack::restartService;

    private DatabaseBack() {}

    /** Before the start: MySQL is there and is given a moment to answer. Nothing to wait for where it is not installed. */
    public static void await(MailDatabase db) { await(db::answers); }

    static boolean await(BooleanSupplier answers) {
        if (!installed.getAsBoolean() || answers.getAsBoolean()) return true;
        LOGGER.info("[DatabaseBack] MySQL does not answer yet: waiting for it, " + patience.toSeconds() + " seconds at most");
        long end = System.nanoTime() + patience.toNanos();
        while (System.nanoTime() < end) {
            if (!pause()) return false;
            if (answers.getAsBoolean()) return true;
        }
        return false;
    }

    /** After a start without MySQL: looks at it until it answers, then the service starts again. */
    public static void watch(MailDatabase db) {
        Thread t = new Thread(() -> follow(db::answers, SetupState::running), "database-back");
        t.setDaemon(true);
        t.start();
    }

    /** {@code busy}: an installation is at work, which starts and stops MySQL, and the panel, by itself. */
    static void follow(BooleanSupplier answers, BooleanSupplier busy) {
        while (pause()) {
            try {
                if (busy.getAsBoolean() || !answers.getAsBoolean()) continue;
                LOGGER.info("[DatabaseBack] MySQL answers again: the panel starts again");
                startAgain.run();
                return;
            } catch (RuntimeException e) {
                LOGGER.log(Level.WARNING, "[DatabaseBack] whether MySQL is back could not be looked at", e);
            }
        }
    }

    private static boolean pause() {
        try {
            Thread.sleep(every.toMillis());
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** The service, from a process of its own: this one is stopped by it. */
    private static void restartService() {
        try {
            if (!Files.readString(ServiceStart.pidFile).strip().equals(String.valueOf(ProcessHandle.current().pid()))) {
                LOGGER.info("[DatabaseBack] this panel was not started as a service: start it again by hand");
                return;
            }
        } catch (IOException e) {
            LOGGER.log(Level.INFO, "[DatabaseBack] this panel was not started as a service: start it again by hand", e);
            return;
        }
        Shell.Result r = Shell.run(Duration.ofSeconds(30), "/usr/sbin/daemon", "-f", "/usr/sbin/service", PanelRcScript.NAME, "restart");
        if (!r.success()) LOGGER.warning("[DatabaseBack] the service could not be started again: " + r.outputTrim());
    }
}
