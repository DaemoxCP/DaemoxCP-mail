package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.daemoxcp.mail.util.Shell;

/**
 * The permanent ban's file has one lock (Fail2banPermanentBans.PERMANENT_BAN_LOCK), and every operation on it takes it.
 *
 * <p>Until 16/12/2026 add, remove and list were synchronized on the manager, and the reload from the page and the
 * repair of the file's lines took no lock at all: a repair that rewrote the file while the page added an address wrote
 * back the list it had read before, without that address; and pfctl reading the old list during an add dropped the
 * new address from the table.
 *
 * <p>Each check holds the lock itself, starts the operation in a thread of its own, and sees that it waits: nothing
 * done after 400 ms; released, it ends. Nothing touches the server's list: add and remove are given a value that is no
 * address (they refuse it once they have the lock), list only reads, making the file finds it there, and the repair
 * and the reload work on a list and a pf table of their own (removed after). Root on the FreeBSD VM (pfctl):
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.PermanentBanLockTest
 */
public class PermanentBanLockTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    interface Operation { Object run() throws Exception; }

    /** The operation waits while the lock is held, and ends once it is released: its result, or its error. */
    static boolean waitsForTheLock(String what, Operation op, java.util.function.Predicate<Object> ended)
            throws Exception {
        AtomicReference<Object> outcome = new AtomicReference<>();
        Thread t;
        boolean waited;
        synchronized (Fail2banPermanentBans.PERMANENT_BAN_LOCK) {
            t = new Thread(() -> {
                try {
                    Object r = op.run();
                    outcome.set(r == null ? "null" : r);
                } catch (Exception e) {
                    outcome.set(e);
                }
            }, "permanent-ban-lock-" + what);
            t.start();
            t.join(400);
            waited = t.isAlive() && outcome.get() == null;
        }
        t.join(10_000);
        boolean ok = waited && !t.isAlive() && ended.test(outcome.get());
        // An error is shown by its class only: its message is in the panel's language
        Object o = outcome.get();
        String shown = o instanceof Exception e ? e.getClass().getSimpleName() : String.valueOf(o);
        check(what + ": waits for the lock" + (waited ? "" : " (it did not)") + ", then ends (" + shown + ")", ok);
        return ok;
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
            System.out.println("pfctl is needed: run it as root on the FreeBSD VM.");
            System.exit(2);
        }
        Fail2banManager manager = new Fail2banManager();
        Path dir = Files.createTempDirectory("permaban-lock-");
        String table = "probe_permaban_lock_" + ProcessHandle.current().pid();
        try {
            System.out.println("== The operations on the server's list (nothing written)");
            waitsForTheLock("add", () -> manager.permanent.addPermanentBan("not-an-address"),
                    o -> o instanceof IllegalArgumentException);
            waitsForTheLock("remove", () -> manager.permanent.removePermanentBan("not-an-address"),
                    o -> o instanceof IllegalArgumentException);
            waitsForTheLock("list", manager.permanent::listPermanentBans, o -> o instanceof java.util.List);
            if (Files.exists(Path.of(Fail2banManager.PERMABAN_FILE))) {
                waitsForTheLock("making the file (it is there: nothing made)", () -> {
                    manager.permanent.ensurePermanentBanFile();
                    return "done";
                }, "done"::equals);
            } else {
                check("the server's list is there, for the check of making it", false);
            }

            System.out.println("\n== The repair and the reload (a list and a table of their own)");
            Path list = dir.resolve("permaban.list");
            Files.writeString(list, Fail2banManager.PERMABAN_HEADER + "192.0.2.1\nabc:def\n", StandardCharsets.UTF_8);
            waitsForTheLock("the repair of the lines", () -> Fail2banPermanentBans.permanentBanFileRepair(list),
                    o -> Integer.valueOf(1).equals(o));
            check("  and it repaired the list", Files.readString(list, StandardCharsets.UTF_8)
                    .contains(Fail2banPermanentBans.NOT_AN_ADDRESS + "abc:def"));
            Files.writeString(list, "192.0.2.7\n", StandardCharsets.UTF_8);
            waitsForTheLock("the reload into pf", () -> manager.permanent.permanentBanReload(list, table),
                    Boolean.TRUE::equals);
            check("  and it loaded the list",
                    Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", table, "-T", "show").output().trim()
                            .equals("192.0.2.7"));
        } finally {
            Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", table, "-T", "kill");
            Shell.run(Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
