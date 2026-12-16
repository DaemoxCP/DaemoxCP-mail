package org.daemoxcp.mail.system;

import java.util.List;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The lock buttons of the Updates page, for real (PackageLocks.packagesLock): pkg lock and pkg unlock with the
 * package's name as "$1" (SHELL-VALUES.md). No other test locked or unlocked a package: the lock marks and the lock
 * note were tested, the lock itself was not.
 *
 *  1. A package of the mail server, locked now: unlocked, then locked again; each time pkg says so (%k), and the
 *     page says one package changed.
 *  2. A small package outside the mail server, not locked: locked, then unlocked again, the same way.
 *  3. A name that is not valid, and a name of no installed package: refused, nothing changed.
 *
 * Every lock is put back as it was, whatever happens. On the VM, as root, with the mail server installed (exit 2
 * elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.LockChangesTest
 */
public class LockChangesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String locked(String name) {
        return UpdateManager.sh("pkg query %k \"$1\" 2>/dev/null", 20, name).trim();
    }

    static void putBack(String name, String was) {
        if (!was.equals(locked(name)))
            UpdateManager.ok("1".equals(was) ? "pkg lock -y \"$1\"" : "pkg unlock -y \"$1\"", 30, name);
    }

    public static void main(String[] a) throws Exception {
        String stack = "";
        JSONArray st = PackageOverview.packagesStatus().getJSONArray("packages");
        for (int i = 0; i < st.length() && stack.isEmpty(); i++) {
            JSONObject p = st.getJSONObject(i);
            if (p.optBoolean("locked") && UpdateManager.isValidName(p.optString("name"))) stack = p.getString("name");
        }
        String small = "";
        for (String c : List.of("indexinfo", "pkgconf", "gettext-runtime"))
            if (small.isEmpty() && "0".equals(locked(c))) small = c;
        if (stack.isEmpty() || small.isEmpty()) {
            System.out.println("NOT RUN HERE: needs a locked package of the mail server and a small unlocked one");
            System.exit(2);
        }
        String stackWas = locked(stack), smallWas = locked(small);
        try {
            System.out.println("== 1. " + stack + ", a package of the mail server ==");
            JSONObject r = PackageLocks.packagesLock(false, stack);
            check("unlocked: " + r.optString("output").trim() + " " + r.optString("error"),
                    r.optBoolean("success") && r.optInt("changed") == 1 && "0".equals(locked(stack)));
            r = PackageLocks.packagesLock(true, stack);
            check("  and locked again",
                    r.optBoolean("success") && r.optInt("changed") == 1 && "1".equals(locked(stack)));

            System.out.println("\n== 2. " + small + ", outside the mail server ==");
            r = PackageLocks.packagesLock(true, small);
            check("locked: " + r.optString("output").trim() + " " + r.optString("error"),
                    r.optBoolean("success") && r.optInt("changed") == 1 && "1".equals(locked(small)));
            r = PackageLocks.packagesLock(false, small);
            check("  and unlocked again",
                    r.optBoolean("success") && r.optInt("changed") == 1 && "0".equals(locked(small)));

            System.out.println("\n== 3. Names that are refused ==");
            r = PackageLocks.packagesLock(true, small + "'; true");
            check("a name that is not valid: refused, " + small + " not locked",
                    !r.optBoolean("success") && "0".equals(locked(small)));
            r = PackageLocks.packagesLock(true, "daemoxcp-no-package");
            check("a name of no installed package: refused", !r.optBoolean("success"));
        } finally {
            putBack(stack, stackWas);
            putBack(small, smallWas);
        }
        check("every lock as it was: " + stack + " " + locked(stack) + ", " + small + " " + locked(small),
                stackWas.equals(locked(stack)) && smallWas.equals(locked(small)));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
