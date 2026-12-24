package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

/**
 * An installation of the mail server stopped halfway: when the panel knows it, and which copy of the server is the one to
 * go back to. Needs no root and touches no boot environment: the logs are in a folder of its own, the copies are given.
 *
 *   java -cp tests:target/daemoxcp-mail.jar org.daemoxcp.mail.system.ReinstallHalfwayTest
 */
public class ReinstallHalfwayTest {

    static int passed, failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (ok) passed++; else failed++;
    }

    static final String T1 = "reinstall-2026-01-01-100000", T2 = "reinstall-2026-01-02-100000", T3 = "reinstall-2026-01-03-100000";
    static final String STARTED = "[PHASE 1/10] Cleaning up existing installation...\n";

    /** An installation in the logs. {@code exit}, {@code where}: null for no such file. */
    static String run(Path dir, String base, String log, String exit, String where) throws Exception {
        Files.writeString(dir.resolve(base + ".log"), log);
        if (exit != null) Files.writeString(dir.resolve(base + ".exit"), exit + "\n");
        if (where != null) Files.writeString(dir.resolve(base + ".be"), where + "\n");
        return dir.resolve(base + ".log").toString();
    }

    static void empty(Path dir) throws Exception {
        try (Stream<Path> all = Files.list(dir)) { for (Path p : all.toList()) Files.delete(p); }
    }

    static PackageWayBack.Copy copy(String day, boolean held, String holds) {
        return new PackageWayBack.Copy("reinstall-before-2026-01-" + day + "-100005", held, holds);
    }

    static String names(List<PackageWayBack.Copy> l) {
        StringBuilder s = new StringBuilder();
        for (PackageWayBack.Copy c : l) s.append(c.name(), 25, 27).append(' ');
        return s.toString().trim();
    }

    public static void main(String[] args) throws Exception {
        Path base = Files.createTempDirectory("reinstall-halfway"), logs = Files.createDirectory(base.resolve("logs"));
        ReinstallJob.dir = logs;
        InstallQuestion.vmail = base.resolve("vmail");
        InstallQuestion.installed = base.resolve("mysql-virtual-domains.cf");
        String[] here = {"default"};
        JobResume.bootEnvironment = () -> here[0];

        System.out.println("== 1. The installation that stopped ==");
        check("no installation ever: nothing", ReinstallJob.lastFailed().isEmpty() && !ReinstallJob.serverHalfway());
        String first = run(logs, T1, STARTED, null, "default");
        check("no outcome (killed, or the server restarted): it is the one", ReinstallJob.lastFailed().equals(first) && ReinstallJob.serverHalfway());
        run(logs, T1, STARTED, "1", "default");
        check("outcome 1: it is the one", ReinstallJob.lastFailed().equals(first));
        run(logs, T2, "[STOPPED] no network\n", "1", "default");
        check("a later attempt that did not start changes nothing: still the one before", ReinstallJob.lastFailed().equals(first) && ReinstallJob.serverHalfway());
        String second = run(logs, T3, STARTED, null, "default");
        check("a later one that stopped halfway too: it is the one", ReinstallJob.lastFailed().equals(second));
        run(logs, T3, STARTED, "0", "default");
        check("a later one that went well: nothing any more", ReinstallJob.lastFailed().isEmpty() && !ReinstallJob.serverHalfway());

        System.out.println("== 2. After going back to another boot environment ==");
        empty(logs);
        first = run(logs, T1, STARTED, null, "default");
        here[0] = "reinstall-before-2026-01-01-100005";
        check("the installation was on the system one has gone back from: nothing", ReinstallJob.lastFailed().isEmpty() && !ReinstallJob.serverHalfway());
        Files.delete(logs.resolve(T1 + ".be"));
        check("  not written where (an earlier panel): known from the times", ReinstallJob.lastFailed().isEmpty());
        second = run(logs, T2, STARTED, null, null);
        check("  an installation that stopped after having gone back: it is the one", ReinstallJob.lastFailed().equals(second));
        here[0] = "default";
        check("  back on the system of the first ones: the last is the one", ReinstallJob.lastFailed().equals(second));
        here[0] = "";
        check("a system without boot environments: the same", ReinstallJob.lastFailed().equals(second));
        here[0] = "default";

        System.out.println("== 3. Put right by hand ==");
        check("stopped halfway: no mail here", ReinstallJob.serverHalfway());
        Files.createDirectories(base.resolve("vmail/example.net/anna/cur"));
        check("  a domain with mail, without Postfix's files: still halfway", ReinstallJob.serverHalfway());
        Files.writeString(InstallQuestion.installed, "");
        check("  with both: a mail server at work, not told for ever", !ReinstallJob.serverHalfway());
        check("  the copy made of it is a whole one, with its domain", PackageWayBack.holdsNow().equals("mail-1"));
        Files.delete(InstallQuestion.installed);
        check("  the copy made of one halfway says so", PackageWayBack.holdsNow().equals(PackageWayBack.HALFWAY));
        empty(logs);
        Files.delete(base.resolve("vmail/example.net/anna/cur")); Files.delete(base.resolve("vmail/example.net/anna")); Files.delete(base.resolve("vmail/example.net"));
        check("  a new server: nothing in it", PackageWayBack.holdsNow().equals(PackageWayBack.NOTHING));
        Files.writeString(InstallQuestion.installed, "");
        check("  a mail server without mail", PackageWayBack.holdsNow().equals("mail-0"));

        System.out.println("== 4. The logs that are kept ==");
        first = run(logs, "reinstall-2025-12-01-100000", STARTED, null, "default");
        for (int i = 10; i < 25; i++) run(logs, "reinstall-2026-02-" + i + "-100000", "[STOPPED] no network\n", "1", "default");
        ReinstallJob.prune();
        try (Stream<Path> all = Files.list(logs)) {
            List<String> left = all.map(p -> p.getFileName().toString()).sorted().toList();
            check("the last " + ReinstallJob.KEEP + ", and the one stopped halfway: " + left.size() + " files", left.size() == (ReinstallJob.KEEP + 1) * 3 - 1
                    && left.contains("reinstall-2025-12-01-100000.log") && !left.contains("reinstall-2026-02-14-100000.be"));
        }
        check("  still known", ReinstallJob.lastFailed().equals(first));

        System.out.println("== 5. The copy to go back to ==");
        PackageWayBack.Copy a = copy("01", false, "mail-3"), b = copy("02", false, "halfway"), c = copy("03", false, "halfway"), d = copy("04", false, "mail-2");
        check("no copy: none", PackageWayBack.best(List.of()) == null);
        check("after an attempt halfway and one more: the one with the mail", PackageWayBack.best(List.of(c, b, a)) == a);
        check("after an installation on a whole server: that server", PackageWayBack.best(List.of(d, c, b, a)) == d);
        check("only copies of a server halfway: the last", PackageWayBack.best(List.of(c, b)) == c);
        PackageWayBack.Copy old = copy("02", false, "");
        check("one of an earlier panel, which did not write what it holds: whole", PackageWayBack.best(List.of(c, old, a)) == old);

        System.out.println("== 6. The copies that are removed ==");
        check("attempts halfway never take the place of the one with the mail: " + names(PackageWayBack.surplus(List.of(c, b, a))),
                PackageWayBack.surplus(List.of(c, b, a)).equals(List.of(b)));
        PackageWayBack.Copy e = copy("05", false, "mail-2"), f = copy("06", false, "mail-2");
        check("of the whole ones the last " + PackageWayBack.REINSTALL_KEEP + " stay: " + names(PackageWayBack.surplus(List.of(f, e, d, c, a))),
                PackageWayBack.surplus(List.of(f, e, d, c, a)).equals(List.of(d, a)));
        PackageWayBack.Copy used = copy("01", true, "mail-3");
        check("the one in use, or of the next start: never", PackageWayBack.surplus(List.of(f, e, used)).isEmpty());

        try (Stream<Path> all = Files.walk(base)) { for (Path p : all.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p); }
        System.out.println(passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
