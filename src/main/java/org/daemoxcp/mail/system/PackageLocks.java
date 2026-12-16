package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.logging.Level;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The packages the panel keeps locked: the policy of which ones, locked and unlocked by hand, the note on the
 * server that says why, the marks pkg keeps on each of them, and the trace of a lock changed during a job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PackageLocks {

    private PackageLocks() {}


    // ===================== the locking rule =====================

    /**
     * The mail stack packages stay locked: that is how a pkg upgrade, from here or from
     * SSH, does not replace them without the checks of the guided update. The only exceptions
     * are those an administrator unlocked with the panel: that choice is remembered
     * (setting pkg.unlocked_by_admin) and respected.
     */
    static final String UNLOCKED_BY_HAND = "pkg.unlocked_by_admin";

    // ===================== the lock trace on the machine =====================

    /**
     * Where the panel explains, on the machine, why those packages are locked.
     *
     * The lock does not expire and nobody removes it at shutdown: it is the rule, and it is right
     * as long as the panel is there. But if the panel is uninstalled, or simply never starts
     * again, those packages stay locked forever -- and a locked package does not even
     * receive security fixes.
     *
     * Who would notice? Measured on the FreeBSD 15.1 VM on 2026-10-23, with 40 packages
     * locked: `pkg upgrade` names the locked ones in a passing line, does not put them in the
     * summary and ends with exit status ZERO. From the system one cannot tell who locked them,
     * nor why, nor how to free them: `pkg lock -l` lists the names and nothing else.
     *
     * This file is the answer to those three questions, and it outlives the panel.
     */
    static final String LOCK_NOTE = "/var/db/daemoxcp-mail/locked-packages.txt";

    /** Where the note lives. It is a variable only so that the tests do not write in /var/db. */
    static Path lockNotePath = Paths.get(LOCK_NOTE);

    /** The command that frees everything, written in one place only because it appears in several texts. */
    static final String UNLOCK_ALL_COMMAND = "pkg unlock -a -y";

    /** The key of the annotation in the pkg database. */
    static final String MARK_KEY = Product.ID + "_lock";

    /** The value: it points to the note and to the command that frees everything. */
    static final String MARK_VALUE = "locked by " + Product.NAME + ": see " + LOCK_NOTE
            + " - unlock with " + UNLOCK_ALL_COMMAND;

    /** A fixed script, with the values as its arguments "$1", "$2"...: never pasted into its text. */
    private static boolean ok(String script, String... values) { return UpdateManager.ok(script, 30, values); }

    /** A command given word by word, run without a shell: nothing in it is ever read as shell code. */
    private static boolean runs(java.util.List<String> command, int seconds) {
        return Shell.run(Duration.ofSeconds(seconds), command.toArray(String[]::new)).success();
    }

    /**
     * A package counts as locked only if it appears as a WHOLE LINE in `pkg lock -l`.
     * With a naive contains(), "curl" would match inside "php84-curl-8.4.19" and the
     * panel would declare locked a package that is not.
     */
    static boolean locked(String lockList, String name) {
        for (String line : lockList.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.endsWith(":")) continue;   // "Currently locked packages:"
            if (t.equals(name)) return true;
            // In "name-version" there is ONLY ONE cut: the last hyphen, and what follows
            // must be a version, that is, start with a digit. Trying every hyphen,
            // "php84-curl-8.4.24" also produced the prefix "php84", and the panel
            // declared php84 locked because of one of its extensions. FreeBSD port
            // versions contain no hyphens (8.4.24, 1.7.2,1, 1.1.0_8, 25.0.3+9.f.1),
            // so a single cut is enough and is exact.
            int d = t.lastIndexOf('-');
            if (d > 0 && d + 1 < t.length() && Character.isDigit(t.charAt(d + 1))
                    && t.substring(0, d).equals(name)) return true;
        }
        return false;
    }

    /**
     * Locks or unlocks the packages. Waits for the package turn: changing the locks
     * while a job has removed them and must put them back would corrupt its restore.
     * With the list of an interrupted job on disk, instead, it may: putting the locks back is
     * exactly the remedy.
     */
    public static JSONObject packagesLock(boolean lock, String onlyThis) {
        String id = "lock-" + System.nanoTime();
        String refusal = PackageQueue.takeForLocks(id, I18n.tr("server.um.packagesLock.1"));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        try {
            JSONObject outcome = changeLocks(lock, onlyThis);
            // The trace on the machine states how things are now: if an administrator unlocks
            // from the panel, neither the note nor the annotation must keep calling it locked.
            refreshLockTrace();
            return outcome;
        }
        finally { PackageQueue.release(id); }
    }

    private static JSONObject changeLocks(boolean lock, String onlyThis) {
        if (!onlyThis.isEmpty() && !UpdateManager.isValidName(onlyThis)) {
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.changeLocks.1"));
        }
        StringBuilder log = new StringBuilder();
        int changedCount = 0;
        boolean found = false;
        JSONArray st = PackageOverview.packagesStatus().getJSONArray("packages");
        for (int i = 0; i < st.length(); i++) {
            JSONObject p = st.getJSONObject(i);
            String name = p.getString("name");
            if (!onlyThis.isEmpty() && !onlyThis.equals(name)) continue;
            found = true;
            if (p.getBoolean("locked") == lock) {
                log.append("  ").append(name).append(": ").append(I18n.tr("server.um.x.lockAlready")).append("\n");
                continue;
            }
            boolean done = lock ? ok("pkg lock -y \"$1\"", name) : ok("pkg unlock -y \"$1\"", name);
            log.append("  ").append(name).append(": ")
               .append(done ? (lock ? I18n.tr("server.um.x.lockDone") : I18n.tr("server.um.x.unlockDone")) : I18n.tr("server.um.x.lockFailed")).append("\n");
            if (done) { changedCount++; rememberUnlock(name, !lock); }
        }
        // A package that is not part of the stack (a vulnerable dependency, one locked by hand):
        // the packages table shows it with its button, so it is locked or unlocked like the others.
        if (!onlyThis.isEmpty() && !found) {
            String[] iv = PackagePlan.installed().get(onlyThis);
            if (iv == null) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.ov.notInstalled", java.util.Map.of("name", onlyThis)));
            if ("1".equals(iv[1]) == lock) log.append("  ").append(onlyThis).append(": ").append(I18n.tr("server.um.x.lockAlready")).append("\n");
            else {
                boolean done = lock ? ok("pkg lock -y \"$1\"", onlyThis) : ok("pkg unlock -y \"$1\"", onlyThis);
                log.append("  ").append(onlyThis).append(": ")
                   .append(done ? (lock ? I18n.tr("server.um.x.lockDone") : I18n.tr("server.um.x.unlockDone")) : I18n.tr("server.um.x.lockFailed")).append("\n");
                if (done) { changedCount++; rememberUnlock(onlyThis, !lock); }
            }
        }
        return new JSONObject().put("success", true).put("changed", changedCount).put("output", log.toString());
    }

    /** Remembers (or forgets) that an administrator unlocked this package on purpose. */
    static void rememberUnlock(String name, boolean unlocked) {
        synchronized (UpdateManager.class) {
            if (org.daemoxcp.mail.Main.mailDatabase == null) return;
            Set<String> r = UpdateManager.unlockedByHand();
            if (unlocked) r.add(name); else r.remove(name);
            if (r.isEmpty()) org.daemoxcp.mail.Main.mailDatabase.deleteSetting(UNLOCKED_BY_HAND);
            else org.daemoxcp.mail.Main.mailDatabase.setSetting(UNLOCKED_BY_HAND, String.join(",", r));
        }
    }

    /**
     * At startup: locks every installed stack package that is not locked, except those
     * unlocked on purpose by an administrator. Does nothing if there is the state of an
     * interrupted job (that must be restored first) or if the panel database does not respond:
     * without the list of the intended unlocks it would lock those too.
     */
    public static String applyLockPolicy() {
        if (PackageQueue.statePresent() || org.daemoxcp.mail.Main.mailDatabase == null) return "";
        // This one too runs at the startup of every process: if another panel is working on the
        // packages, the locks it removed are its own (finding 147). For example the complete
        // reinstallation from the menu, which unlocked them on purpose: locking them now would
        // stop its pkg halfway (finding 154). It is said in the log: by returning "" as when there
        // is nothing to do, whoever read the service log did not know the rule had been skipped.
        String refusal = PackageQueue.takeForLocks("startup-lock-policy", I18n.tr("server.recovery.turnLockPolicy"));
        if (refusal != null) {
            // The caller prints it in the service log: in English, with who holds the turn, not with the
            // translated reason (EnglishLogsTest).
            String msg = "Package lock rule not applied at this start (it is applied at the next one): the package turn is held by "
                    + PackageQueue.holderForLog();
            UpdateManager.LOGGER.info(msg);
            return msg;
        }
        try {
            // With the turn in hand, look again: a job's list may have appeared between the
            // first look and the turn, and then that one must be restored first.
            if (PackageQueue.statePresent()) return "";
            return applyLockPolicyOnTurn();
        }
        finally { PackageQueue.release("startup-lock-policy"); }
    }

    private static String applyLockPolicyOnTurn() {
        Set<String> unlockedByHand = UpdateManager.unlockedByHand();
        List<String> lockedPackages = new ArrayList<>(), failed = new ArrayList<>();
        JSONArray st = PackageOverview.packagesStatus().getJSONArray("packages");
        for (int i = 0; i < st.length(); i++) {
            JSONObject p = st.getJSONObject(i);
            String n = p.getString("name");
            if (p.getBoolean("locked") || unlockedByHand.contains(n) || !UpdateManager.isValidName(n)) continue;
            if (ok("pkg lock -y \"$1\"", n)) lockedPackages.add(n); else failed.add(n);
        }
        // The trace is brought back up to date at every startup, even when there was nothing to lock:
        // it states how things are NOW, and a trace that falls behind is worse than no trace at all.
        // It is also the point that repairs what fell behind outside the panel: the script
        // that updates Java locks again with pkg lock and then restarts the panel.
        refreshLockTrace();
        if (lockedPackages.isEmpty() && failed.isEmpty()) return "";
        String msg = "Mail stack packages locked at startup: " + (lockedPackages.isEmpty() ? "none" : String.join(", ", lockedPackages))
                + (failed.isEmpty() ? "" : "; could not lock: " + String.join(", ", failed));
        UpdateManager.LOGGER.info(msg);
        return msg;
    }

    /**
     * The text of the note. Pure function: it receives the list and the moment, so it can be tested.
     *
     * In English like every comment the panel writes on the machine (EnglishComments, 22/11/2026: the pkg branch
     * override, the fail2ban filter, the permaban list): it is read by whoever administers the server, not by the
     * program. Never in the language of whoever triggered the write: the note is rewritten also inside the jobs
     * started from the pages, and it would change language depending on who clicked. Until 1.0.2 it was written in
     * Italian; it is rewritten at every start (refreshLockTrace), so a server of before gets it in English at the
     * first start, with no migration of its own.
     */
    static String lockNoteText(java.util.Collection<String> locked, String when) {
        return lockNoteText(locked, when, "en");
    }

    /**
     * The note in a given language. The texts live in the language files (server.lockNote.*, r11);
     * each paragraph is split here into comment lines, so a translation cannot break the
     * format: outside the comments only the package names remain, which is what gets read.
     */
    static String lockNoteText(java.util.Collection<String> locked, String when, String lang) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(PanelMarker.WRITTEN).append(" on ").append(when).append(" (UTC).\n");
        noteComment(sb, I18n.t(lang, "server.lockNote.title"));
        sb.append("#\n");
        noteComment(sb, I18n.t(lang, "server.lockNote.why"));
        sb.append("#\n");
        noteComment(sb, I18n.t(lang, "server.lockNote.how"));
        sb.append("#\n");
        noteComment(sb, I18n.t(lang, "server.lockNote.warning"));
        sb.append("#\n");
        sb.append("#     ").append(UNLOCK_ALL_COMMAND).append("\n");
        sb.append("#\n");
        noteComment(sb, I18n.t(lang, "server.lockNote.single"));
        noteComment(sb, I18n.t(lang, "server.lockNote.state"));
        sb.append("\n");
        if (locked.isEmpty()) noteComment(sb, I18n.t(lang, "server.lockNote.none"));
        for (String n : locked) sb.append(n).append('\n');
        return sb.toString();
    }

    /** A paragraph as "# " lines of at most 84 columns, broken between words. */
    private static void noteComment(StringBuilder sb, String text) {
        StringBuilder line = new StringBuilder();
        for (String word : text.trim().split("\\s+")) {
            if (line.length() > 0 && line.length() + 1 + word.length() > 82) {
                sb.append("# ").append(line).append('\n');
                line.setLength(0);
            }
            if (line.length() > 0) line.append(' ');
            line.append(word);
        }
        if (line.length() > 0) sb.append("# ").append(line).append('\n');
    }

    /**
     * Writes the note with the packages locked NOW. If there are none, it deletes it:
     * a note listing locks that no longer exist would send people looking for a problem
     * that is not there.
     */
    static void writeLockNote() {
        synchronized (UpdateManager.class) {
            try {
                Set<String> locked = new TreeSet<>();
                for (String n : UpdateManager.lockedNames()) if (UpdateManager.roleOf(n) != null) locked.add(n);
                Path f = lockNotePath;
                if (locked.isEmpty()) { Files.deleteIfExists(f); return; }
                if (f.getParent() != null) Files.createDirectories(f.getParent());
                String when = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
                // Atomic write: a file read halfway by someone investigating a stopped server
                // would be a way to go wrong precisely at the worst moment.
                Path tmp = f.resolveSibling(f.getFileName() + ".tmp");
                Files.writeString(tmp, lockNoteText(locked, when), StandardCharsets.UTF_8);
                Files.move(tmp, f, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } catch (Exception e) {
                // The note is an explanation, not a mechanism: if it cannot be written, the panel
                // works anyway. But it is said, because without it the machine no longer
                // explains its own locks.
                UpdateManager.LOGGER.log(Level.WARNING, "Cannot write " + lockNotePath, e);
            }
        }
    }

    /**
     * The warning about the packages that would stay locked without the panel, or "" if
     * there are none.
     *
     * It is needed where someone is taking the panel out of the way: it is the only moment when
     * the question "and the locks?" arises by itself, and it is the moment when nobody asked it.
     */
    static String locksStayWarning() {
        Set<String> locked = new TreeSet<>();
        for (String n : UpdateManager.lockedNames()) if (UpdateManager.roleOf(n) != null) locked.add(n);
        if (locked.isEmpty()) return "";
        return I18n.tr("server.um.x.locksStayWarning", java.util.Map.of(
                "n", String.valueOf(locked.size()), "cmd", UNLOCK_ALL_COMMAND, "file", LOCK_NOTE));
    }

    /**
     * The lock trace brought back in line with the machine: the note and the annotations.
     *
     * It is called where the locks can be changed: at startup, from the locks button
     * and at the end of every job on the package turn (withLockTrace). It never
     * throws: the trace is an explanation, not a mechanism, and a failure of it must not
     * make the job that called it fail.
     */
    static void refreshLockTrace() {
        writeLockNote();
        try {
            int[] done = syncLockMarks();
            if (done[0] + done[1] + done[2] > 0)
                UpdateManager.LOGGER.info("Lock marks: " + done[0] + " added, " + done[1] + " removed, " + done[2] + " rewritten");
        } catch (RuntimeException e) {
            UpdateManager.LOGGER.log(Level.WARNING, "Cannot update the lock marks", e);
        }
    }

    /**
     * The job on the package turn, with the lock trace brought back in line when it
     * ends, even with an error. It wraps ALL the jobs of the turn, so a new job
     * that locks again does not have to remember it.
     */
    static Runnable withLockTrace(Runnable work) {
        return () -> {
            try { work.run(); }
            finally { refreshLockTrace(); }
        };
    }

    /**
     * Puts the annotation on every package locked by the panel that does not have it, and removes
     * it from those that no longer are. Returns {added, removed}.
     *
     * The annotation is the sign at the point where someone asks the question: whoever sees
     * "nginx-1.30.6,3 is locked and may not be modified" and investigates with `pkg info -A nginx`
     * finds the line, and the line points to the note.
     *
     * Before, only the package just locked at startup was annotated. Measured on the FreeBSD
     * 15.1 VM on 2026-10-24: reinstalling a package -- and so also updating it -- deletes
     * its annotations, and no re-locking rewrote them. Of 39 packages locked by the
     * panel the annotation was on one, redis: the sign disappeared precisely from the
     * packages the panel had updated.
     *
     * It costs two reads (pkg query) and one command for each sign to change, so in steady
     * state none. If one of the two reads fails nothing is touched: with the list of locks
     * empty because of an error, the signs would be removed from all of them.
     *
     * The locked ones are read with pkg query and not with "pkg lock -l": measured on the VM on
     * 2026-11-07 (pkg 2.8.4), with no package locked "pkg lock -l" exits with 1 ("No locked
     * packages were found"), that is, like an error, and everything stopped here: the signs left
     * on the unlocked packages never went away again (finding 173). The same trap as
     * InstallLocks.real().
     */
    static int[] syncLockMarks() {
        Shell.Result lock = Shell.runShell(Duration.ofSeconds(30), "pkg query -e '%k = 1' '%n-%v'");
        Shell.Result annotations = Shell.runShell(Duration.ofSeconds(60), "pkg query -a '%n %At %Av'");
        if (!lock.success() || !annotations.success()) {
            UpdateManager.LOGGER.warning("Lock marks not updated: cannot read the locks or the annotations");
            return new int[]{0, 0, 0};
        }
        Set<String> locked = new TreeSet<>();
        for (String n : UpdateManager.lockedNames(lock.outputTrim())) if (UpdateManager.roleOf(n) != null) locked.add(n);
        String out = annotations.outputTrim();
        int added = 0, removed = 0, rewritten = 0;
        for (java.util.List<String> cmd : lockMarkCommands(locked, markedIn(out), staleMarksIn(out))) {
            if (!runs(cmd, 20)) continue;
            switch (cmd.get(3)) {
                case "-A" -> added++;
                case "-M" -> rewritten++;
                default -> removed++;
            }
        }
        // The signs with the previous key (section "pkgMarkKeys"): the one with the current key has just been
        // put on by the loop above on the locked packages, so the old ones are simply removed.
        for (java.util.List<String> cmd : oldKeyCommands(out)) if (runs(cmd, 20)) rewritten++;
        return new int[]{added, removed, rewritten};
    }

    /**
     * The packages that carry the panel's annotation, from an output of
     * `pkg query -a '%n %At %Av'` (or '%n %At'): one line per annotation, "name key value".
     * Pure function.
     */
    static Set<String> markedIn(String output) {
        Set<String> r = new TreeSet<>();
        for (String line : output.split("\n")) {
            String[] c = line.trim().split(" ", 3);
            if (c.length >= 2 && MARK_KEY.equals(c[1]) && UpdateManager.isValidName(c[0])) r.add(c[0]);
        }
        return r;
    }

    /**
     * Those whose sign no longer says what the panel writes now: the previous text, in
     * Italian, on servers installed before the end of October 2026. The sign is only an
     * explanation for whoever reads it with pkg info -A, so there is no need to recognize it: it
     * is enough that it is not the current one. Pure function, on the output of
     * `pkg query -a '%n %At %Av'`.
     */
    static Set<String> staleMarksIn(String output) {
        Set<String> r = new TreeSet<>();
        for (String line : output.split("\n")) {
            String[] c = line.trim().split(" ", 3);
            if (c.length >= 2 && MARK_KEY.equals(c[1]) && UpdateManager.isValidName(c[0])
                    && !(c.length == 3 && MARK_VALUE.equals(c[2]))) r.add(c[0]);
        }
        return r;
    }

    /**
     * The commands that bring the signs from the annotated state to the locked one: add
     * where missing, remove where the lock is no longer there. Pure function, so it can be tested.
     *
     * The rule is the same as the note's (the mail stack, locked now): the two traces
     * must say the same thing.
     */
    static java.util.List<java.util.List<String>> lockMarkCommands(Set<String> locked, Set<String> marked) {
        return lockMarkCommands(locked, marked, Set.of());
    }

    /** As above, and in addition rewrites the signs left with the previous text on the packages still locked. */
    static java.util.List<java.util.List<String>> lockMarkCommands(Set<String> locked, Set<String> marked, Set<String> stale) {
        java.util.List<java.util.List<String>> r = new ArrayList<>();
        for (String n : new TreeSet<>(stale)) {
            if (!locked.contains(n) || !marked.contains(n)) continue;
            java.util.List<String> cmd = rewriteMarkCommand(n);
            if (cmd != null) r.add(cmd);
        }
        for (String n : new TreeSet<>(locked)) {
            if (marked.contains(n)) continue;
            java.util.List<String> cmd = markCommand(n);
            if (cmd != null) r.add(cmd);
        }
        for (String n : new TreeSet<>(marked)) {
            if (locked.contains(n)) continue;
            java.util.List<String> cmd = removeMarkCommand(n);
            if (cmd != null) r.add(cmd);
        }
        return r;
    }

    /** The command that removes the annotation, or null if the name does not pass the filter. */
    static java.util.List<String> removeMarkCommand(String name) {
        if (!UpdateManager.isValidName(name)) return null;
        return java.util.List.of("pkg", "annotate", "-y", "-D", name, MARK_KEY);
    }

    /**
     * The commands that remove the signs with a previous key (section "pkgMarkKeys" of legacy-names.json), from
     * an output of `pkg query -a '%n %At %Av'`. Pure function.
     */
    static java.util.List<java.util.List<String>> oldKeyCommands(String output) {
        java.util.List<java.util.List<String>> r = new ArrayList<>();
        java.util.List<String> oldKeys = LegacyNames.oldNamesOf("pkgMarkKeys", MARK_KEY);
        for (String line : output.split("\n")) {
            String[] c = line.trim().split(" ", 3);
            if (c.length >= 2 && oldKeys.contains(c[1]) && UpdateManager.isValidName(c[0]))
                r.add(java.util.List.of("pkg", "annotate", "-y", "-D", c[0], c[1]));
        }
        return r;
    }

    /**
     * The command that writes the annotation, word by word, or null if the name does not pass the filter.
     *
     * The value holds spaces and a path. Until 16/12/2026 the command was a line for sh, with the value
     * between quotes; now each word reaches pkg as it is, run without a shell (LockMarksTest runs it on
     * the real pkg database).
     */
    static java.util.List<String> markCommand(String name) {
        if (!UpdateManager.isValidName(name)) return null;
        return java.util.List.of("pkg", "annotate", "-y", "-A", name, MARK_KEY, MARK_VALUE);
    }

    /** The command that rewrites the value of a sign already there, or null if the name does not pass the filter. */
    static java.util.List<String> rewriteMarkCommand(String name) {
        if (!UpdateManager.isValidName(name)) return null;
        return java.util.List.of("pkg", "annotate", "-y", "-M", name, MARK_KEY, MARK_VALUE);
    }
}
