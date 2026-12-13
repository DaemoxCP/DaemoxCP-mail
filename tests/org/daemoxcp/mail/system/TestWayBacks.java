package org.daemoxcp.mail.system;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The boot environments at the end of a test that runs real package jobs, against those before it.
 *
 * Every package job makes a way back first (PackageWayBack) and the panel keeps only the last {@link
 * PackageWayBack#KEEP}: a test with more jobs than that removes, by the panel's own rule, the package way backs that
 * were there before it (the one an earlier test or a real update left). That is not the test leaving something
 * behind, and the tests used to call it one: on 13/12/2026 InstallScriptDriftTest was red on a VM where the live
 * test "everything" had left its way back, as the panel does.
 */
final class TestWayBacks {

    private TestWayBacks() {}

    /**
     * Null if the boot environments after are those before: none the test made is left, and every one missing is a
     * package way back from before, removed by the panel's rule. Otherwise what is wrong. {@code before} and
     * {@code after} are the names, one per line, as {@code bectl list -H | cut -f1} prints them.
     */
    static String problem(String before, String after) {
        Set<String> was = names(before), is = names(after);
        Set<String> left = new TreeSet<>(is);
        left.removeAll(was);
        Set<String> gone = new TreeSet<>(was);
        gone.removeAll(is);
        List<String> notPruned = gone.stream().filter(n -> !n.startsWith(PackageWayBack.PREFIX)).toList();
        if (!left.isEmpty()) return "left by the test: " + left;
        if (!notPruned.isEmpty()) return "missing, and not a package way back the panel prunes: " + notPruned;
        return null;
    }

    /** The package way backs from before that the panel removed, for the test's output ("" if none). */
    static String pruned(String before, String after) {
        Set<String> gone = new TreeSet<>(names(before));
        gone.removeAll(names(after));
        return gone.isEmpty() ? "" : "the panel removed its older way backs, keeping the last " + PackageWayBack.KEEP
                + ": " + String.join(", ", gone);
    }

    private static Set<String> names(String list) {
        return Arrays.stream(list.split("\n")).map(String::trim).filter(s -> !s.isEmpty())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    /** The rule on its own, each case with the answer it must give. */
    public static void main(String[] args) {
        String base = "default\nreinstall-before-2026-12-13-203034\n";
        String old = PackageWayBack.PREFIX + "2026-12-13-212336-update-everything";
        String mine = PackageWayBack.PREFIX + "2026-12-13-223034-guided-update";
        int failed = 0;
        failed += expect("the same", problem(base, base) == null);
        failed += expect("an older package way back pruned", problem(base + old, base) == null);
        failed += expect("  and said", pruned(base + old, base).contains(old));
        failed += expect("one the test made left", problem(base, base + mine) != null);
        failed += expect("another boot environment missing", problem(base, "default") != null);
        failed += expect("the order and blank lines do not count", problem(base, "\n" + "reinstall-before-2026-12-13-203034\ndefault") == null);
        System.out.println(failed == 0 ? "ALL OK" : failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static int expect(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + what);
        return ok ? 0 : 1;
    }
}
