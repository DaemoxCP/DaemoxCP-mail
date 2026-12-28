package org.daemoxcp.mail.system;

import org.daemoxcp.mail.database.MailDatabase;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The panel and a MySQL that does not answer (DatabaseBack), and a start that never gives the pages to root (28/12/2026):
 *  1. a start waits for a MySQL that is starting too, and not for one that is not installed nor for ever;
 *  2. started without it, the panel starts again once, when it answers, and not while an installation is at work;
 *  3. a database nobody listens on: "does not answer", without a word and without an exception;
 *  4. the sources: the one-process mode only by an administrator's choice, and the separation refused by nothing that can
 *     happen by itself (MySQL down, no administrator yet).
 *
 * Usage, from the repository's folder: java -cp daemoxcp-mail.jar:<tests> org.daemoxcp.mail.system.DatabaseBackTest
 */
public class DatabaseBackTest {

    static int failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        DatabaseBack.every = Duration.ofMillis(20);
        DatabaseBack.patience = Duration.ofMillis(400);

        System.out.println("== 1. Before the start ==");
        AtomicInteger asked = new AtomicInteger();
        DatabaseBack.installed = () -> false;
        check("MySQL not installed: not asked, not waited for", DatabaseBack.await(() -> { asked.incrementAndGet(); return false; }) && asked.get() == 0);
        DatabaseBack.installed = () -> true;
        check("it answers: on at once", DatabaseBack.await(() -> asked.incrementAndGet() == 1) && asked.get() == 1);
        asked.set(0);
        check("it answers the fourth time: waited for", DatabaseBack.await(() -> asked.incrementAndGet() == 4) && asked.get() == 4);
        long from = System.nanoTime();
        boolean never = DatabaseBack.await(() -> false);
        long took = Duration.ofNanos(System.nanoTime() - from).toMillis();
        check("it never answers: given up after its time (" + took + " ms)", !never && took >= 400 && took < 5000);

        System.out.println("\n== 2. After a start without it ==");
        AtomicInteger again = new AtomicInteger();
        DatabaseBack.startAgain = again::incrementAndGet;
        asked.set(0);
        AtomicInteger busy = new AtomicInteger();
        DatabaseBack.follow(() -> asked.incrementAndGet() >= 3, () -> busy.incrementAndGet() <= 2);
        check("started again once, when it answers (asked " + asked.get() + " times)", again.get() == 1 && asked.get() == 3);
        check("  and MySQL not even asked while an installation is at work", busy.get() == 5);
        asked.set(0);
        DatabaseBack.follow(() -> { if (asked.incrementAndGet() == 1) throw new IllegalStateException("planted"); return true; }, () -> false);
        check("  a look that breaks does not end it", again.get() == 2 && asked.get() == 2);

        System.out.println("\n== 3. Nobody listens ==");
        MailDatabase db = new MailDatabase();
        db.setHost("127.0.0.1");
        db.setPort(1);
        db.setDatabase("none");
        db.setCredentials("none", "none");
        check("does not answer, and says nothing", !db.answers());

        System.out.println("\n== 4. The sources ==");
        String start = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/RootPartStart.java"));
        String parts = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/PanelSeparation.java"));
        int legacy = start.indexOf("Mode.LEGACY");
        check("one process in one place only, where an administrator asked for it", legacy > 0 && start.indexOf("Mode.LEGACY", legacy + 1) < 0
                && start.lastIndexOf("if (", legacy) == start.indexOf("if (org.daemoxcp.mail.system.PanelSeparation.oneProcess())"));
        check("  a switch by hand, or a user that is not root", parts.contains("return switchedOff() || !\"root\".equals(System.getProperty(\"user.name\"));"));
        check("the separation asks neither for MySQL nor for an administrator", parts.contains("public static String prepare(int port) {")
                && !parts.contains("mysqlAvailable") && !parts.contains("setupRequired"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
