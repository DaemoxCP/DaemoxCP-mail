package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the system pages read with the shell, since 16/12/2026 with every value as an argument of its own
 * (SHELL-VALUES.md): the defaults table, the boot environments, the panel's start at boot, the Java package, and the
 * scheduled restart.
 *
 *  1. Defaults consistency: what is installed of each component is what pkg says, read here on its own.
 *  2. A boot environment by its exact name: the active one is there, its name with one letter more or less, with a
 *     dot in place of a letter, or with a new line and another name is not (the old searches were patterns: a dot
 *     matched any letter, and grep reads a new line as a second pattern).
 *  3. The panel starts at boot (rc.d script and rcvar), and the Java it runs on is an installed package.
 *  4. The restart: the preview finds shutdown and daemon and lists the running services; then a restart is really
 *     scheduled 60 minutes ahead, with its message whole as one argument, and cancelled at once. If the cancel fails,
 *     the test kills the shutdown process itself and fails.
 *
 * On the VM, as root, with the panel installed as a service (exit 2 elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SystemReadsTest
 */
public class SystemReadsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static TreeSet<String> words(String s) {
        TreeSet<String> out = new TreeSet<>();
        for (String w : s.trim().split("\\s+")) if (!w.isEmpty()) out.add(w);
        return out;
    }

    static String installed(JSONArray lines, String component) {
        for (int i = 0; i < lines.length(); i++)
            if (component.equals(lines.getJSONObject(i).getString("component")))
                return lines.getJSONObject(i).getString("installed");
        return "";
    }

    static String outcome(String component, String defaultValue, String installed) {
        return SystemChecks.outcomeOf(component, defaultValue, installed)[0];
    }

    public static void main(String[] a) throws Exception {
        if (!UpdateManager.ok("command -v bectl >/dev/null 2>&1", 10)
                || !PanelBootStart.autoStart().optBoolean("installed")) {
            System.out.println("NOT RUN HERE: needs FreeBSD with the panel installed as a service");
            System.exit(2);
        }

        System.out.println("== 1. Defaults consistency ==");
        List<String> names = List.of(UpdateManager.sh("pkg query %n", 60).split("\n"));
        String[][] expected = {
            {"MySQL", "^mysql[0-9]+-server$"}, {"PHP", "^php[0-9]+$"}, {"OpenSSL", "^openssl[0-9]*$"},
            {"Java", "^openjdk[0-9]+$"},
        };
        JSONArray lines = SystemChecks.defaultsConsistency().getJSONArray("lines");
        for (String[] e : expected) {
            TreeSet<String> want = new TreeSet<>();
            for (String n : names) if (n.trim().matches(e[1])) want.add(n.trim());
            check(e[0] + ": " + want, want.equals(words(installed(lines, e[0]))));
        }
        TreeSet<String> py = new TreeSet<>();
        for (String n : names)
            if (n.trim().matches("py[0-9]+-.*")) py.add(n.trim().substring(0, n.trim().indexOf('-')));
        check("Python: " + py, py.equals(words(installed(lines, "Python"))));
        check("  six components, each with its reason", lines.length() == 6
                && lines.toList().stream().allMatch(l -> !((java.util.Map<?, ?>) l).get("why").toString().isBlank()));

        // PHP's default went from 8.4 to 8.5 with 2026Q4: the 8.4 the panel installs is built by FreeBSD too, and is no fault.
        check("  PHP: the default, another that is built too, two no longer built, two together",
                "consistent".equals(outcome("PHP", "8.5", "php85")) && "built-too".equals(outcome("PHP", "8.5", "php84"))
                && "DIVERGES".equals(outcome("PHP", "8.5", "php74")) && "DIVERGES".equals(outcome("PHP", "8.5", "php82")) && "MIXED".equals(outcome("PHP", "8.5", "php84 php85")));
        check("  the others: only the default is in order", "DIVERGES".equals(outcome("MySQL", "8.4", "mysql97-server"))
                && "consistent".equals(outcome("MySQL", "8.4", "mysql84-server")) && "MIXED".equals(outcome("Python", "3.12", "py311 py312"))
                && "absent".equals(outcome("Java", "25", "")) && "port-beside-base".equals(outcome("OpenSSL", "base", "openssl35")));

        System.out.println("\n== 2. A boot environment by its exact name ==");
        String active = "";
        for (String l : UpdateManager.sh("bectl list -H 2>/dev/null", 30).split("\n")) {
            String[] c = l.split("\t");
            if (c.length > 1 && c[1].contains("N")) active = c[0];
        }
        check("the active one is there: " + active, !active.isEmpty() && BootEnvironments.exists(active));
        check("  with one more letter it is not", !BootEnvironments.exists(active + "x"));
        check("  with a dot in place of its last letter it is not",
                active.length() > 1 && !BootEnvironments.exists(active.substring(0, active.length() - 1) + "."));
        check("  nor two names in one value (grep read a new line as two patterns)",
                !BootEnvironments.exists(active + "\n" + active) && !BootEnvironments.exists("x\n" + active));
        check("  nor its name without the last letter",
                active.length() > 1 && !BootEnvironments.exists(active.substring(0, active.length() - 1)));
        check("  nor an empty name", !BootEnvironments.exists("") && !BootEnvironments.exists(null));

        System.out.println("\n== 3. The panel at boot, and its Java ==");
        JSONObject boot = PanelBootStart.autoStart();
        check("the rc.d script is there and enabled: " + boot.optString("path") + ", " + boot.optString("sysrcValue"),
                boot.optBoolean("installed") && boot.optBoolean("enabled"));
        String jvm = JavaUpdate.jvmPackage();
        check("the Java the panel runs on is the package " + jvm, jvm.matches("openjdk[0-9]+(-jre)?")
                && UpdateManager.ok("pkg info -e \"$1\"", 15, jvm));

        System.out.println("\n== 4. The restart ==");
        JSONObject preview = ServerReboot.restartServer(false, 5);
        check("the preview finds shutdown and daemon: " + preview.optString("shutdownPath") + ", "
                + preview.optString("daemonPath"), preview.optString("shutdownPath").endsWith("/shutdown")
                && preview.optString("daemonPath").endsWith("/daemon"));
        List<String> services = new ArrayList<>();
        for (Object s : preview.optJSONArray("services") == null ? new JSONArray() : preview.getJSONArray("services"))
            services.add((String) s);
        check("  and lists the running services: " + services, services.contains("postfix"));
        if (!UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null", 20).isBlank()) {
            System.out.println("  NOT RUN HERE: a shutdown is already scheduled");
        } else if (ServerReboot.runningWork() != null) {
            System.out.println("  NOT RUN HERE: a job is running (" + ServerReboot.runningWork() + ")");
        } else {
            JSONObject r = ServerReboot.restartServer(true, 60);
            String pid = UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null | head -1", 20).trim();
            String line = pid.matches("[0-9]+") ? UpdateManager.sh("ps -o command= -p \"$1\"", 20, pid) : "";
            try {
                check("a restart scheduled 60 minutes ahead: " + r.optBoolean("success"), r.optBoolean("success")
                        && pid.matches("[0-9]+"));
                check("  shutdown got -r +60 and the message whole: " + line, line.contains("-r +60")
                        && line.contains("Restart requested by"));
            } finally {
                JSONObject c = ServerReboot.cancelReboot();
                check("  and cancelled: " + c.optString("note"),
                        c.optBoolean("success") && c.optBoolean("existedBefore"));
                String still = UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null | head -1", 20).trim();
                if (still.matches("[0-9]+")) {
                    UpdateManager.ok("kill \"$1\"", 20, still);
                    check("  KILLED BY THE TEST: the shutdown process " + still, false);
                }
                check("  no shutdown process left", UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null", 20).isBlank());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
