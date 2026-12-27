package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;

/**
 * Deleting a boot environment from the page gives back the space it held, and says how much (27/12/2026,
 * BootEnvironments.deleteBootEnvironment, PackageWayBack.heldBytes and remove). It said the list's own column.
 *
 * <p>On FreeBSD with ZFS, as root: 24 MB written in the system, a boot environment made, the 24 MB deleted from the
 * system (so only the boot environment holds them), the boot environment deleted from the page. The answer says them,
 * the environment and the snapshot it was born from are gone, the others are as they were. The one in use is refused.
 *
 *   java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.WayBackDeletionE2ETest
 */
public class WayBackDeletionE2ETest {

    private static int failed = 0;
    private static final Duration T = Duration.ofSeconds(120);

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static String out(String script, String... values) {
        return Shell.runShellWith(T, script, values).outputTrim();
    }

    public static void main(String[] args) throws Exception {
        if (!"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("SKIPPED: only on the test VM (-De2e.vm=yes)");
            return;
        }
        I18n.setProcessLanguage("en");
        String root = out("zfs list -H -o name / 2>/dev/null");
        String in = out("zfs list -H -o name /root 2>/dev/null");
        if (!root.contains("/") || !in.equals(root)) throw new IllegalStateException("the system is not on a boot environment, or /root is not in it");
        String parent = root.substring(0, root.lastIndexOf('/')), name = "deletion-test-" + ProcessHandle.current().pid();
        String others = out("bectl list -H | cut -f1 | sort"), snapshots = out("zfs list -H -t snapshot -o name | sort");
        Path file = Files.createTempFile(Path.of("/root"), "way-back-", ".bin");
        try {
            byte[] b = new byte[24 * 1024 * 1024];
            new SecureRandom().nextBytes(b);   // nothing zfs can compress
            Files.write(file, b);
            out("sync");
            Shell.Result made = Shell.runShellWith(T, "bectl create \"$1\" 2>&1", name);
            check("made (" + made.outputTrim() + ")", made.success());
            String origin = out("zfs get -H -o value origin \"$1\"/\"$2\"", parent, name);
            Files.delete(file);
            out("sync; sleep 6; sync");   // zfs counts at the end of a transaction group
            long held = PackageWayBack.heldBytes(name);
            check("what it holds: the 24 MB deleted since, at least (" + held + ")", held >= 24L * 1024 * 1024 && held < 400L * 1024 * 1024);
            JSONObject refused = BootEnvironments.deleteBootEnvironment(root.substring(root.lastIndexOf('/') + 1));
            check("the one in use: refused", !refused.optBoolean("success") && !refused.optString("error").isEmpty());
            JSONObject r = BootEnvironments.deleteBootEnvironment(name);
            check("deleted, with the space said (" + r.optString("note") + ")", r.optBoolean("success") && r.optString("space").endsWith(" MB")
                    && Integer.parseInt(r.optString("space").replaceAll("\\D", "")) >= 24 && r.optString("note").contains(r.optString("space")));
            check("  the snapshot it was born from gone too (" + origin + ")", origin.contains("@") && out("zfs list -H -t snapshot -o name").lines().noneMatch(origin::equals));
            check("  the others as they were", out("bectl list -H | cut -f1 | sort").equals(others) && out("zfs list -H -t snapshot -o name | sort").equals(snapshots));
            check("one that is not there: said", !BootEnvironments.deleteBootEnvironment(name).optBoolean("success"));
        } finally {
            Files.deleteIfExists(file);
            if (out("bectl list -H | cut -f1").lines().anyMatch(name::equals)) out("bectl destroy -Fo \"$1\"", name);
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
