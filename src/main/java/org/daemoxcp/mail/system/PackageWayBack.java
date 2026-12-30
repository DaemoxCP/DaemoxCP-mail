package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.logging.Logger;

/**
 * The way back of a package job: a boot environment created BEFORE touching them.
 *
 * Measured on the VM on 2026-11-06 (finding 147): after a guided upgrade there was no new boot
 * environment, and the previous package was nowhere to be found. An upgrade that breaks a service
 * could only be chased forward. The release upgrade already made its boot environment (and did not
 * start without it): now all package jobs do it.
 *
 * The rules:
 *  - on a system with boot environments (bectl check succeeds) the job does NOT start if the
 *    creation fails: it is the same choice as for the release upgrade;
 *  - on a system without them (UFS), we go ahead as before, and the log says so;
 *  - if in the end no package changed (a refused job, an empty plan), the boot environment just
 *    created is removed: otherwise the refusals would push out the real ways back;
 *  - if something changed, the last KEEP created before a package job are kept and the oldest
 *    are removed. Never the one in use nor the one for the next boot. The snapshot it was born
 *    from is removed only if no other clone uses it.
 *
 * The prefix is different from the release upgrade's ("before-"): the last way back of the
 * release upgrade (lastPanelBootEnvironment) must not become that of a package upgrade.
 */
public final class PackageWayBack {

    private PackageWayBack() {}

    private static final Logger LOGGER = Logger.getLogger(PackageWayBack.class.getName());

    static final String PREFIX = "packages-before-";
    static final int KEEP = 3;

    /** The names this class creates and can therefore remove: nothing else gets through. */
    static final java.util.regex.Pattern OWN = java.util.regex.Pattern.compile(
            "^packages-before-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}-[a-z0-9-]{1,40}$");

    /*
     * The way back of the full reinstallation from the menu has its own name and its own pruning.
     * Before, it was "packages-before-...-reinstall" and counted among the KEEP of the package jobs:
     * three upgrades after a reinstallation removed it (finding 162), and a test launched on the
     * clone after three reinstallations had removed a real one. Now the package jobs do not see it,
     * and it prunes only its own: it is the only copy of the server from before (configurations,
     * mailboxes, databases), and a reinstallation is done rarely.
     */
    static final String REINSTALL_PREFIX = "reinstall-before-";
    static final int REINSTALL_KEEP = 2;

    /**
     * What such a copy holds, written on it (a property of its file system) when it is made: NOTHING, no mail server yet;
     * HALFWAY, a mail server whose installation had stopped halfway; "mail-3", a mail server with three domains. Until
     * 24/12/2026 they were all alike: after an installation cut halfway and done again, option 6 went back to the broken
     * server, and a third one removed the copy that had the mail. One made by an earlier panel says nothing: whole.
     */
    static final String HOLDS = "daemoxcp-mail:holds";
    static final String NOTHING = "nothing", HALFWAY = "halfway";

    /** A copy made before a complete installation. {@code held}: in use now or at the next start, never to be removed. */
    record Copy(String name, boolean held, String holds) {
        boolean halfway() { return HALFWAY.equals(holds); }
        boolean noMailServer() { return NOTHING.equals(holds); }
    }
    public static final java.util.regex.Pattern REINSTALL_OWN = java.util.regex.Pattern.compile(
            "^reinstall-before-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}$");

    /** The data that, if they sit inside the boot environment, go back with it. */
    static final List<String> DATA = List.of("/var/vmail", "/var/db/mysql");

    /** What is known after before(): the name created ("" if none) and the packages' fingerprint. */
    public record Prepared(String name, String inventory) {}

    /** A fixed script run by sh, with the values as its arguments "$1", "$2"...: never pasted into its text. */
    private static Shell.Result run(String script, int seconds, String... values) {
        return Shell.runShellWith(Duration.ofSeconds(seconds), script, values);
    }

    static String inventory() {
        return run("pkg query %n-%v 2>/dev/null | sort | sha256", 120).outputTrim();
    }

    /** The name of a new boot environment for the job 'kind', with the UTC time: alphabetical order is time order. */
    static String nameFor(String kind, ZonedDateTime when) {
        String k = (kind == null ? "job" : kind.toLowerCase(java.util.Locale.ROOT)).replaceAll("[^a-z0-9-]", "-");
        if (k.isEmpty()) k = "job";
        if (k.length() > 40) k = k.substring(0, 40);
        return PREFIX + when.withZoneSameInstant(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmmss")) + "-" + k;
    }

    /**
     * Before the job. Creates the boot environment and writes how to go back. Throws
     * IllegalStateException if the system has boot environments but the creation fails: the
     * caller must not touch the packages.
     */
    public static Prepared before(Consumer<String> log, String kind) {
        return create(log, nameFor(kind, ZonedDateTime.now()));
    }

    /** The name of the way back of a reinstallation, with the UTC time. */
    static String reinstallName(ZonedDateTime when) {
        return REINSTALL_PREFIX + when.withZoneSameInstant(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmmss"));
    }

    /**
     * The free space the reinstallation wants before starting. Measured on the VM: with the
     * packages already installed the reinstallation wrote 54 MB net (2026-11-06, finding 170);
     * with the eleven main packages to download and reinstall, and pkg's cache empty, 358 MB,
     * 81 of them cache (2026-11-07, finding 174). 1 GB is almost three times the worst measured case,
     * for the peaks during extraction and for the mail that arrives meanwhile. A disk that fills up
     * halfway leaves mail off worse than a reinstallation that does not start.
     */
    static long reinstallMinFree = 1L << 30;

    /**
     * Before the reinstallation, on systems with boot environments: if the pool has less than
     * reinstallMinFree free, the reason for the refusal; otherwise null, and the log says how much
     * space the way back will keep occupied. Measured (finding 170): the reinstallation empties
     * /var/vmail and recreates MySQL, but the old blocks are not freed, the way back's snapshot keeps
     * them. With 500 MB of mail, 516 MB. As long as the way back is there, the new mail fills the
     * disk next to the old.
     */
    public static String reinstallSpace(Consumer<String> log) {
        if (!run("bectl check", 30).success()) return null;
        String root = run("zfs list -H -o name / 2>/dev/null", 30).outputTrim();
        String avail = root.isEmpty() ? "" : run("zfs get -Hp -o value available \"$1\" 2>/dev/null", 30, root).outputTrim();
        if (!avail.matches("[0-9]+")) return null;      // unknown: nothing is stopped for this
        long free = Long.parseLong(avail);
        long data = 0;
        for (String path : dataInside()) {
            String kb = run("du -sk \"$1\" 2>/dev/null | cut -f1", 600, path).outputTrim();
            if (kb.matches("[0-9]+")) data += Long.parseLong(kb) * 1024;
        }
        if (free < reinstallMinFree)
            return I18n.tr("server.reinstall.noSpace", Map.of("free", mb(free), "need", mb(reinstallMinFree)));
        log.accept(I18n.tr("server.reinstall.wayBackSpace", Map.of("data", mb(data), "free", mb(free))));
        return null;
    }

    static String mb(long bytes) {
        return String.valueOf(Math.round(bytes / 1048576.0));
    }

    /**
     * The space a way back really keeps occupied: the blocks only it has, that is those of the
     * snapshot it was born from (zfs "used" of the snapshot). The "used" of the boot environment, just
     * created, is 0: bectl list and the tab said "0 MB" for a way back that held 516
     * (measured, finding 170). -1 if unknown.
     */
    static long pinnedBytes(String name) {
        String root = run("zfs list -H -o name / 2>/dev/null", 30).outputTrim();
        String parent = root.contains("/") ? root.substring(0, root.lastIndexOf('/')) : "";
        if (parent.isEmpty()) return -1;
        String origin = run("zfs get -H -o value origin \"$1\"/\"$2\" 2>/dev/null", 30, parent, name).outputTrim();
        if (!origin.contains("@")) return -1;
        String used = run("zfs get -Hp -o value used \"$1\" 2>/dev/null", 30, origin).outputTrim();
        return used.matches("[0-9]+") ? Long.parseLong(used) : -1;
    }

    /** Where the boot environments are ("zroot/ROOT"), "" if it is not known. */
    private static String parent() {
        String root = run("zfs list -H -o name / 2>/dev/null", 30).outputTrim();
        return root.contains("/") ? root.substring(0, root.lastIndexOf('/')) : "";
    }

    /** The copies made before the complete installations, the most recent first. */
    static List<Copy> reinstallCopies() {
        String parent = parent();
        Map<String, String> holds = new java.util.HashMap<>();
        if (!parent.isEmpty())
            for (String line : run("zfs get -H -d 1 -t filesystem -o name,value \"$1\" \"$2\" 2>/dev/null", 30, HOLDS, parent).outputTrim().split("\n")) {
                String[] f = line.split("\t");
                if (f.length == 2 && !f[1].trim().equals("-")) holds.put(f[0].trim().substring(f[0].trim().lastIndexOf('/') + 1), f[1].trim());
            }
        List<Copy> out = new ArrayList<>();
        for (String line : run("bectl list -H 2>/dev/null", 60).outputTrim().split("\n")) {
            String[] f = line.split("\t");
            String name = f[0].trim();
            // N = in use now, R = at the next boot, T = only at the next boot.
            if (f.length >= 2 && REINSTALL_OWN.matcher(name).matches())
                out.add(new Copy(name, f[1].matches(".*[NRT].*"), holds.getOrDefault(name, "")));
        }
        out.sort(java.util.Comparator.comparing(Copy::name).reversed());
        return out;
    }

    /** The copy to go back to: the most recent whole one, or the most recent if none is whole; null if there is none. Pure. */
    static Copy best(List<Copy> newestFirst) {
        for (Copy c : newestFirst) if (!c.halfway()) return c;
        return newestFirst.isEmpty() ? null : newestFirst.get(0);
    }

    static Copy bestCopy() {
        return best(reinstallCopies());
    }

    /** The way back of a reinstallation on this system (the last whole one), or "" if there is none. */
    static String reinstallWayBack() {
        Copy c = bestCopy();
        return c == null ? "" : c.name();
    }

    /** What a copy made now would hold. */
    static String holdsNow() {
        if (ReinstallJob.serverHalfway()) return HALFWAY;
        int domains = InstallQuestion.domains().size();
        return domains == 0 && !java.nio.file.Files.exists(InstallQuestion.installed) ? NOTHING : "mail-" + domains;
    }

    /** Before the full reinstallation: like {@link #before}, with the reinstallation's name, and what it holds. */
    public static Prepared beforeInstallation(Consumer<String> log) {
        String holds = holdsNow();
        Prepared p = create(log, reinstallName(ZonedDateTime.now()));
        if (!p.name().isEmpty()) {
            Shell.Result s = run("zfs set \"$1\"=\"$2\" \"$3\"/\"$4\" 2>&1", 30, HOLDS, holds, parent(), p.name());
            if (!s.success()) LOGGER.warning("What " + p.name() + " holds (" + holds + ") could not be written on it: " + s.outputTrim());
        }
        return p;
    }

    private static Prepared create(Consumer<String> log, String name) {
        String inv = inventory();
        if (!run("bectl check", 30).success()) {
            log.accept(I18n.tr("server.um.x.wbUnsupported"));
            return new Prepared("", inv);
        }
        Shell.Result c = run("bectl create \"$1\" 2>&1", 300, name);
        boolean listed = run("bectl list -H 2>/dev/null | cut -f1", 60).outputTrim().lines().anyMatch(name::equals);
        if (!c.success() || !listed) {
            String err = c.outputTrim().isEmpty() ? "exit " + c.exitCode() : c.outputTrim();
            throw org.daemoxcp.mail.util.ShownException.of("server.um.x.wbFailed", Map.of("name", name, "err", err));
        }
        log.accept(I18n.tr("server.um.x.wbCreated", Map.of("name", name)));
        log.accept(I18n.tr("server.um.x.wbHowBack", Map.of("name", name)));
        List<String> inside = dataInside();
        if (!inside.isEmpty())
            log.accept(I18n.tr("server.um.x.wbDataInside", Map.of("paths", String.join(", ", inside))));
        LOGGER.info("Way back created before a package job: " + name);
        return new Prepared(name, inv);
    }

    /**
     * After the job, however it ended. If no package changed, the boot environment just
     * created is not needed and is removed; otherwise the oldest ones are pruned.
     */
    public static void after(Consumer<String> log, Prepared p) {
        if (p == null || p.name().isEmpty()) return;
        if (p.inventory().equals(inventory()) && !p.inventory().isEmpty()) {
            String err = destroy(p.name());
            log.accept(err == null ? I18n.tr("server.um.x.wbNotNeeded", Map.of("name", p.name()))
                                   : I18n.tr("server.um.x.wbPruneFailed", Map.of("name", p.name(), "err", err)));
            return;
        }
        prune(log, KEEP);
    }

    /**
     * After the full reinstallation from the menu. Unlike the package jobs, there identical
     * packages do not mean that nothing changed: the script stops the services, deletes and
     * rewrites the configurations, empties /var/vmail and recreates the MySQL tables even when it
     * installs nothing new. So the boot environment is removed only if the script stopped
     * BEFORE changing anything ({@code systemTouched} false: it did not reach phase 1) and the
     * packages are identical; otherwise it stays, we say how to go back to it, and the oldest are pruned.
     */
    public static void afterInstallation(Consumer<String> log, Prepared p, boolean systemTouched) {
        if (p == null || p.name().isEmpty()) return;
        if (!systemTouched && p.inventory().equals(inventory()) && !p.inventory().isEmpty()) {
            String err = destroy(p.name());
            log.accept(err == null ? I18n.tr("server.reinstall.wayBackNotNeeded", Map.of("name", p.name()))
                                   : I18n.tr("server.um.x.wbPruneFailed", Map.of("name", p.name(), "err", err)));
            return;
        }
        List<Copy> copies = reinstallCopies();
        Copy best = best(copies);
        if (best == null || best.name().equals(p.name())) log.accept(I18n.tr("server.reinstall.wayBackKept", Map.of("name", p.name())));
        else log.accept(I18n.tr("server.reinstall.wayBackWhole", Map.of("name", best.name())));
        for (Copy c : surplus(copies)) {
            String err = destroy(c.name());
            if (err != null) log.accept(I18n.tr("server.um.x.wbPruneFailed", Map.of("name", c.name(), "err", err)));
            else if (c.halfway()) log.accept(I18n.tr("server.reinstall.wayBackHalfwayPruned", Map.of("name", c.name())));
            else log.accept(I18n.tr("server.reinstall.wayBackPruned", Map.of("name", c.name(), "keep", String.valueOf(REINSTALL_KEEP))));
        }
    }

    /**
     * The copies to remove: beyond the last REINSTALL_KEEP whole ones, and beyond the last one of a server stopped halfway,
     * which are counted apart so that attempts that fail never take the place of the server that had the mail. Pure.
     */
    static List<Copy> surplus(List<Copy> newestFirst) {
        List<Copy> out = new ArrayList<>();
        int whole = 0, halfway = 0;
        for (Copy c : newestFirst) {
            if (c.held()) continue;
            if (c.halfway() ? ++halfway > 1 : ++whole > REINSTALL_KEEP) out.add(c);
        }
        return out;
    }

    /** Removes the oldest package boot environments, keeping the last 'keep'. */
    static void prune(Consumer<String> log, int keep) {
        List<String> own = new ArrayList<>();
        for (String line : run("bectl list -H 2>/dev/null", 60).outputTrim().split("\n")) {
            String[] f = line.split("\t");
            if (f.length < 2 || !OWN.matcher(f[0].trim()).matches()) continue;
            // N = in use now, R = at the next boot, T = only at the next boot: never touch them.
            if (f[1].contains("N") || f[1].contains("R") || f[1].contains("T")) continue;
            own.add(f[0].trim());
        }
        java.util.Collections.sort(own);
        for (int i = 0; i < own.size() - keep; i++) {
            String err = destroy(own.get(i));
            log.accept(err == null ? I18n.tr("server.um.x.wbPruned", Map.of("name", own.get(i), "keep", String.valueOf(keep)))
                                   : I18n.tr("server.um.x.wbPruneFailed", Map.of("name", own.get(i), "err", err)));
        }
    }

    /** Removes a boot environment created by this class (remove). null if removed, otherwise the reason. */
    static String destroy(String name) {
        if (!OWN.matcher(name).matches() && !REINSTALL_OWN.matcher(name).matches())
            return "not a boot environment made before a package job or a reinstallation";
        return remove(name);
    }

    /**
     * Removes a boot environment, whoever made it, and the snapshot it was born from if no other clone uses it: without
     * that, what was deleted from the system since keeps its space. The caller has checked that it is not in use and does
     * not boot at the next restart. null if removed, otherwise the reason. It does not use "bectl destroy -o": after a
     * promotion the origin snapshot may belong to another boot environment.
     */
    static String remove(String name) {
        String parent = parent();
        String origin = parent.isEmpty() ? "" : run("zfs get -H -o value origin \"$1\"/\"$2\" 2>/dev/null", 30, parent, name).outputTrim();
        Shell.Result d = run("bectl destroy -F \"$1\" 2>&1", 300, name);
        if (!d.success()) return d.outputTrim().isEmpty() ? "exit " + d.exitCode() : d.outputTrim();
        if (origin.matches(SNAPSHOT)) {
            String clones = run("zfs get -H -o value clones \"$1\" 2>/dev/null", 30, origin).outputTrim();
            if (clones.isEmpty() || "-".equals(clones)) run("zfs destroy \"$1\" 2>&1", 120, origin);
        }
        return null;
    }

    /**
     * The space deleting a boot environment gives back: what it holds itself, plus the blocks of the snapshot it was
     * born from when no other boot environment was born from it (that snapshot goes too, remove). -1 if unknown.
     */
    static long heldBytes(String name) {
        String parent = parent();
        if (parent.isEmpty()) return -1;
        String own = run("zfs get -Hp -o value used \"$1\"/\"$2\" 2>/dev/null", 30, parent, name).outputTrim();
        if (!own.matches("[0-9]{1,18}")) return -1;
        long held = Long.parseLong(own);
        String origin = run("zfs get -H -o value origin \"$1\"/\"$2\" 2>/dev/null", 30, parent, name).outputTrim();
        if (!origin.matches(SNAPSHOT)) return held;
        if (!run("zfs get -H -o value clones \"$1\" 2>/dev/null", 30, origin).outputTrim().equals(parent + "/" + name)) return held;
        String snapshot = run("zfs get -Hp -o value used \"$1\" 2>/dev/null", 30, origin).outputTrim();
        return snapshot.matches("[0-9]{1,18}") ? held + Long.parseLong(snapshot) : held;
    }

    /** The name bectl gives the snapshot it makes for a new boot environment. Any other is one that somebody made, and stays. */
    private static final String SNAPSHOT = "[A-Za-z0-9_./:-]+@[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}-[0-9]+";

    /** Which of the DATA sit inside the boot environment in use (that is, would go back with it). */
    static List<String> dataInside() {
        List<String> r = new ArrayList<>();
        String root = run("zfs list -H -o name / 2>/dev/null", 30).outputTrim();
        if (root.isEmpty()) return r;
        for (String path : DATA) {
            if (!new java.io.File(path).isDirectory()) continue;
            String ds = run("zfs list -H -o name \"$1\" 2>/dev/null", 30, path).outputTrim();
            if (ds.equals(root) || ds.startsWith(root + "/")) r.add(path);
        }
        return r;
    }
}
