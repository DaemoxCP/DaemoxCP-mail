package org.daemoxcp.mail.system;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.daemoxcp.mail.util.Shell;

/**
 * The "locked by the panel" mark must be on every package the panel keeps locked, and only on
 * those.
 *
 * Before, only the package locked at start was annotated. Measured on the FreeBSD 15.1 VM on
 * 24/10/2026: reinstalling a package (so also upgrading it) deletes its annotations — nginx
 * annotated, nginx 1.30.6,3 reinstalled from the cache, annotation gone — and no relocking wrote
 * them again. Of 39 protected packages the annotation was on one.
 *
 * Checks 1-3 are pure. Check 4 works on real pkg, if there is one, and puts the marks back exactly
 * as it found them, whatever the outcome.
 */
public class LockMarksTest {

    private static int failures = 0;

    public static void main(String[] args) {

        // --- 1. Who carries the mark, from an output of pkg query -a '%n %At' ---
        String output = String.join("\n",
                "alsa-lib FreeBSD_version",
                "nginx cpe",
                "nginx repository",
                "redis " + PackageLocks.MARK_KEY,
                "redis cpe",
                "postfix-mysql " + PackageLocks.MARK_KEY,
                "pkg: warning: something on stderr",
                "rm;-rf " + PackageLocks.MARK_KEY,
                "dovecot mail_panel_lock",
                "");
        Set<String> marked = PackageLocks.markedIn(output);
        check("from pkg's output: redis and postfix-mysql", marked.equals(Set.of("redis", "postfix-mysql")));
        check("  a stderr line is not a package", !marked.contains("pkg:"));
        check("  a name that does not pass the filter does not get in", marked.stream().noneMatch(n -> n.contains(";")));
        check("empty output: no mark", PackageLocks.markedIn("").isEmpty());
        // The key of before the product name (DaemoxCP Mail, 17/11/2026): it is not today's mark, it is removed.
        check("the key of before is not today's mark", !marked.contains("dovecot"));
        check("  and it goes away: one command, for that package and that key",
                PackageLocks.oldKeyCommands(output).equals(
                        List.of(List.of("pkg", "annotate", "-y", "-D", "dovecot", "mail_panel_lock"))));

        // --- 1-bis. The mark's text, from pkg query -a '%n %At %Av' ---
        // On the servers installed before the value is the Italian one: there is no need to
        // recognise it, it is enough that it is not today's. The panel rewrites it, only on the
        // packages still locked.
        String withValues = String.join("\n",
                "nginx repository FreeBSD",
                "redis " + PackageLocks.MARK_KEY + " " + PackageLocks.MARK_VALUE,
                "postfix-mysql " + PackageLocks.MARK_KEY + " an old text: see the note",
                "dovecot " + PackageLocks.MARK_KEY,
                "lmdb " + PackageLocks.MARK_KEY + " an old text",
                "");
        check("with the values the same marks are read",
             PackageLocks.markedIn(withValues).equals(Set.of("redis", "postfix-mysql", "dovecot", "lmdb")));
        check("  and those with the old text (or without text): postfix-mysql, dovecot, lmdb",
             PackageLocks.staleMarksIn(withValues).equals(Set.of("postfix-mysql", "dovecot", "lmdb")));
        List<List<String>> rw = PackageLocks.lockMarkCommands(Set.of("redis", "postfix-mysql", "dovecot"),
                PackageLocks.markedIn(withValues), PackageLocks.staleMarksIn(withValues));
        check("postfix-mysql and dovecot, locked, are rewritten; lmdb, no longer locked, is removed (" + rw + ")",
             rw.size() == 3 && rw.contains(PackageLocks.rewriteMarkCommand("postfix-mysql"))
                     && rw.contains(PackageLocks.rewriteMarkCommand("dovecot")) && rw.contains(PackageLocks.removeMarkCommand("lmdb")));
        check("the value is in English and points to the note and to the unlock command",
             PackageLocks.MARK_VALUE.startsWith("locked by DaemoxCP Mail: see ")
                     && PackageLocks.MARK_VALUE.contains(PackageLocks.LOCK_NOTE) && PackageLocks.MARK_VALUE.contains(PackageLocks.UNLOCK_ALL_COMMAND));
        check("the rewriting command uses -M with the same value as the one that sets it",
             List.of("pkg", "annotate", "-y", "-M", "nginx", PackageLocks.MARK_KEY, PackageLocks.MARK_VALUE)
                             .equals(PackageLocks.rewriteMarkCommand("nginx"))
                     && PackageLocks.markCommand("nginx").getLast().equals(PackageLocks.MARK_VALUE)
                     && PackageLocks.rewriteMarkCommand("x; rm -rf /") == null);

        // --- 2. The commands to bring the marks where they are needed ---
        List<List<String>> c = PackageLocks.lockMarkCommands(
                Set.of("nginx", "redis", "dovecot"), Set.of("redis", "lmdb"));
        check("three commands: two to set, one to remove (" + c.size() + ")", c.size() == 3);
        check("  it puts the mark on dovecot", c.stream().anyMatch(x -> x.subList(3, 5).equals(List.of("-A", "dovecot"))));
        check("  and on nginx", c.stream().anyMatch(x -> x.subList(3, 5).equals(List.of("-A", "nginx"))));
        check("  it does not touch redis, which has it", c.stream().noneMatch(x -> x.contains("redis")));
        check("  it removes lmdb's, which is no longer locked",
             c.contains(PackageLocks.removeMarkCommand("lmdb")));
        check("  and the removing command names the key and the package",
             List.of("pkg", "annotate", "-y", "-D", "lmdb", "daemoxcp_mail_lock").equals(PackageLocks.removeMarkCommand("lmdb")));
        check("everything even: no command",
             PackageLocks.lockMarkCommands(Set.of("nginx"), Set.of("nginx")).isEmpty());
        check("a name that does not pass the filter produces no command",
             PackageLocks.lockMarkCommands(Set.of("ngi nx; rm -rf /"), Set.of()).isEmpty()
             && PackageLocks.removeMarkCommand("x; rm -rf /") == null);

        // --- 3. The measured machine: 39 locked, the mark on one ---
        Set<String> thirtyNine = new TreeSet<>();
        for (int i = 0; i < 38; i++) thirtyNine.add("package" + i);
        thirtyNine.add("redis");
        check("39 locked and a single mark: 38 to set, nothing to remove",
             PackageLocks.lockMarkCommands(thirtyNine, Set.of("redis")).size() == 38);

        // --- 4. On real pkg ---
        if (!Shell.runShell(Duration.ofSeconds(10), "command -v pkg").success()) {
            System.out.println("  --   real pkg: pkg is not on this machine, skipped");
        } else {
            onRealPkg();
            // --- 5. No locked package (finding 173): it unlocks everything, only on a clone ---
            if ("yes".equals(System.getProperty("e2e.vm"))) withNothingLocked();
            else System.out.println("  --   no locked package: it needs -De2e.vm=yes (it unlocks everything, on a clone)");
        }

        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        if (failures > 0) System.exit(1);
    }

    private static void onRealPkg() {
        Set<String> markedBefore = markedNow();
        Set<String> locked = panelLocked();
        if (locked.isEmpty()) {
            System.out.println("  --   real pkg: no package of the stack locked, skipped");
            return;
        }
        String one = locked.iterator().next();
        String free = firstUnlocked();
        try {
            PackageLocks.syncLockMarks();
            check("real pkg: after the sync the mark is on all and only the "
                 + locked.size() + " bloccati", markedNow().equals(locked));

            // The mark lost by an upgrade, and one left on an unlocked package
            sh("pkg annotate -y -D " + one + " " + PackageLocks.MARK_KEY);
            if (free != null) sh(PackageLocks.markCommand(free));
            int[] done = PackageLocks.syncLockMarks();
            check("  the mark removed from " + one + " comes back", markedNow().contains(one));
            if (free != null) {
                check("  the one put on " + free + ", which is not locked, goes away",
                     !markedNow().contains(free));
                check("  and the sync counts it: 1 set, 1 removed (" + done[0] + ", " + done[1] + ")",
                     done[0] == 1 && done[1] == 1);
            }
            check("  and a second time there is nothing to do",
                 java.util.Arrays.equals(PackageLocks.syncLockMarks(), new int[]{0, 0, 0}));

            // The mark with the old text, as a server installed before leaves it.
            sh("pkg annotate -y -M " + one + " " + PackageLocks.MARK_KEY + " 'an old text'");
            int[] again = PackageLocks.syncLockMarks();
            check("  " + one + "'s mark with the old text is rewritten (" + again[2] + "), and says today's",
                 again[2] == 1 && sh("pkg annotate -S " + one + " " + PackageLocks.MARK_KEY).contains(PackageLocks.MARK_VALUE));
        } finally {
            // As I found them, mark by mark.
            Set<String> now = markedNow();
            for (String n : now) if (!markedBefore.contains(n)) sh("pkg annotate -y -D " + n + " " + PackageLocks.MARK_KEY);
            for (String n : markedBefore) if (!now.contains(n)) sh(PackageLocks.markCommand(n));
        }
        check("  and the test leaves the marks as it found them", markedNow().equals(markedBefore));
    }

    /**
     * Without any locked package "pkg lock -l" exits with 1, and the sync took it for an error and
     * removed nothing. Everything is unlocked, a mark is put on any package, and the sync must
     * remove it. Then locks and marks as before.
     */
    private static void withNothingLocked() {
        Set<String> lockedBefore = new TreeSet<>(List.of(sh("pkg query -e '%k = 1' '%n'").split("\n")));
        lockedBefore.removeIf(String::isBlank);
        Set<String> markedBefore = markedNow();
        String any = sh("pkg query -a '%n' | head -1").trim();
        try {
            sh("pkg unlock -a -y");
            check("nothing locked: pkg lock -l exits with 1 (the trap)",
                 !Shell.runShell(Duration.ofSeconds(30), "pkg lock -l").success());
            sh(PackageLocks.markCommand(any));
            int[] done = PackageLocks.syncLockMarks();
            check("  the mark on " + any + ", which is not locked, goes away (" + done[1] + " removed)",
                 !markedNow().contains(any) && done[1] >= 1);
            check("  and no mark stays on an unlocked package", markedNow().isEmpty());
        } finally {
            for (String n : lockedBefore) sh("pkg lock -y " + n);
            Set<String> now = markedNow();
            for (String n : now) if (!markedBefore.contains(n)) sh("pkg annotate -y -D " + n + " " + PackageLocks.MARK_KEY);
            for (String n : markedBefore) if (!now.contains(n)) sh(PackageLocks.markCommand(n));
        }
        Set<String> lockedAfter = new TreeSet<>(List.of(sh("pkg query -e '%k = 1' '%n'").split("\n")));
        lockedAfter.removeIf(String::isBlank);
        check("  and the test puts locks and marks back as it found them",
             lockedAfter.equals(lockedBefore) && markedNow().equals(markedBefore));
    }

    private static Set<String> markedNow() {
        return PackageLocks.markedIn(sh("pkg query -a '%n %At'"));
    }

    /** The same rule as the note: the mail stack, locked now. */
    private static Set<String> panelLocked() {
        Set<String> r = new TreeSet<>();
        for (String line : sh("sed -n '/^[a-z]/p' " + PackageLocks.LOCK_NOTE + " 2>/dev/null").split("\n")) {
            if (!line.isBlank()) r.add(line.trim());
        }
        // The note is the one of the last start: only what is really locked now is kept.
        r.retainAll(UpdateManager.lockedNames(sh("pkg lock -l")));
        return r;
    }

    private static String firstUnlocked() {
        String r = sh("pkg query -a '%k %n' | awk '$1 == 0 {print $2; exit}'").trim();
        return r.isEmpty() ? null : r;
    }

    private static String sh(String cmd) {
        return Shell.runShell(Duration.ofSeconds(60), cmd).outputTrim();
    }

    /** A mark command as the panel runs it: word by word, without a shell. */
    private static String sh(List<String> command) {
        return Shell.run(Duration.ofSeconds(60), command.toArray(String[]::new)).outputTrim();
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + name);
        if (!ok) failures++;
    }
}
