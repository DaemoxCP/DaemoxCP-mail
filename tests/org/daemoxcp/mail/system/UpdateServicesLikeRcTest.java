package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.TimeUnit;

/**
 * The update program's snapshot (daemoxcp-mail-update, carried by the jar) lists the services rc runs, as
 * "service -e" lists them. Before, enabled_local read every file of rc.d: an old script a package upgrade leaves as
 * NAME.pkgsave (same name= and rcvar, never run) was said DOWN, and the same code stopped the update of a real
 * server of DaemoxCP Web where nothing was wrong (20/12/2026). Here: ten scripts in a folder of its own, only the
 * one rc runs listed; the program of before, without the scratch names or without -s nostart, each caught; on the
 * machine, the same list as service -e.
 *
 * <p>On FreeBSD only (rc.subr and rcorder choose); as any user, nothing outside its own temporary folder written:
 *   java -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.system.UpdateServicesLikeRcTest
 */
public class UpdateServicesLikeRcTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** sh -c with the text, its first argument the folder; what it wrote (stderr with it). */
    static String sh(String text, String arg) throws Exception {
        Process p = new ProcessBuilder("/bin/sh", "-c", text, "sh", arg).redirectErrorStream(true).start();
        p.getOutputStream().close();
        byte[] b = p.getInputStream().readAllBytes();
        if (!p.waitFor(60, TimeUnit.SECONDS)) p.destroyForcibly();
        return new String(b, StandardCharsets.UTF_8);
    }

    /** One function of the program written as a subshell, "name() (", to its closing parenthesis alone on a line. */
    static String subshellFn(String text, String name) {
        int i = text.indexOf("\n" + name + "() (");
        if (i < 0) throw new IllegalStateException("no function " + name + "() ( in the program");
        int e = text.indexOf("\n)\n", i);
        return text.substring(i + 1, e + 3);
    }

    public static void main(String[] args) throws Exception {
        if (!System.getProperty("os.name").toLowerCase().contains("freebsd") || !Files.isRegularFile(Path.of("/etc/rc.subr"))) {
            System.out.println("SKIP on " + System.getProperty("os.name") + ": rc.subr and rcorder choose");
            System.exit(2);
        }
        String text = new String(PanelUpdate.carried(), StandardCharsets.UTF_8);
        String fnText = subshellFn(text, "enabled_local");
        Path base = Files.createTempDirectory("update-services-like-rc.");
        try {
            System.out.println("== The services of the snapshot: the ones rc runs ==");
            Path dir = Files.createDirectory(base.resolve("rc.d"));
            String fake = "daemoxcptest";
            // name: {PROVIDE or "" for none, KEYWORD, executable}; every rcvar is set to YES before the call.
            Object[][] files = {
                {fake + "_a", "a", "", true},              // the one rc runs
                {fake + "_a.pkgsave", "a", "", true},      // what a package upgrade leaves: same PROVIDE, name, rcvar
                {fake + "_a.sample", "a_sample", "", true},
                {fake + "_a.bak", "a_bak", "", true},
                {fake + "_a.orig", "a_orig", "", true},
                {fake + "_a~", "a_tilde", "", true},
                {fake + "_b", "b", "", false},             // not executable
                {fake + "_c", "", "", true},               // no PROVIDE line
                {fake + "_d", "d", "nostart", true},       // rcorder -s nostart
            };
            StringBuilder enable = new StringBuilder();
            for (Object[] f : files) {
                String name = ((String) f[0]).replaceAll("[.~].*$", "");
                String provide = (String) f[1];
                String body = "#!/bin/sh\n" + (provide.isEmpty() ? "" : "# PROVIDE: " + fake + "_" + provide + "\n")
                        + "# REQUIRE: LOGIN\n" + (((String) f[2]).isEmpty() ? "" : "# KEYWORD: " + f[2] + "\n")
                        + ". /etc/rc.subr\nname=\"" + name + "\"\nrcvar=\"" + name + "_enable\"\n";
                Path p = dir.resolve((String) f[0]);
                Files.writeString(p, body, StandardCharsets.UTF_8);
                Files.setPosixFilePermissions(p, PosixFilePermissions.fromString((Boolean) f[3] ? "rwxr-xr-x" : "rw-r--r--"));
                enable.append(name).append("_enable=YES\n");
            }
            // One whose rcvar is not set in the environment: never listed.
            Path off = dir.resolve(fake + "_e");
            Files.writeString(off, "#!/bin/sh\n# PROVIDE: " + fake + "_e\n. /etc/rc.subr\nname=\"" + fake + "_e\"\n"
                    + "rcvar=\"" + fake + "_e_enable\"\n", StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(off, PosixFilePermissions.fromString("rwxr-xr-x"));
            String call = "set -u\n" + enable + "RC_DIR=$1; enabled_local | sort\n";
            String listed = sh(fnText + call, dir.toString()).strip();
            check("only the script rc runs: not its .pkgsave, .sample, scratch copies, a script not executable, without"
                    + " PROVIDE, with nostart, or not enabled (listed: " + listed.replace('\n', ' ') + ")",
                    listed.equals(fake + "_a"));
            String every = fnText.replaceAll("(?s)    local_startup=.*?\\n    for file in [^\\n]*\\n",
                    "    for file in \"\\$RC_DIR\"/*; do\n");
            check("  (every file of the folder, as before 20/12/2026: the .pkgsave listed)",
                    sh(every + call, dir.toString()).contains(fake + "_a.pkgsave") && !every.contains("find_local_scripts_new"));
            String noScratch = fnText.replace("        case ${file##*/} in *[~#]|*.OLD|*.bak|*.orig|*,v) continue ;; esac\n", "");
            check("  (without the scratch names: the .bak listed)",
                    !noScratch.equals(fnText) && sh(noScratch + call, dir.toString()).contains(fake + "_a.bak"));
            String allKeywords = fnText.replace("rcorder -s nostart", "rcorder");
            check("  (rcorder without -s nostart: the nostart script listed)",
                    !allKeywords.equals(fnText) && sh(allKeywords + call, dir.toString()).contains(fake + "_d"));
            String noSetU = fnText.replace("    set +u\n", "");
            check("  (the function under the program's set -u, without its own set +u: says the same or less, never more)",
                    !noSetU.equals(fnText) && !sh(noSetU + call, dir.toString()).contains(fake + "_a.pkgsave"));

            System.out.println("== On this machine ==");
            String mine = sh(fnText + "set -u\nRC_DIR=/usr/local/etc/rc.d; enabled_local | sort\n", "").strip();
            String rc = sh("service -e | grep '^/usr/local/etc/rc.d/' | sed 's|.*/||' | sort", "").strip();
            check("the same services as service -e (" + mine.replace('\n', ' ') + ")", !mine.isEmpty() && mine.equals(rc));
            check("the program names the folder once, as rc's local_startup", text.contains("\nRC_DIR=/usr/local/etc/rc.d\n")
                    && fnText.contains("    local_startup=$RC_DIR\n") && !fnText.contains("/usr/local/etc/rc.d/*"));
        } finally {
            try (var walk = Files.walk(base)) {
                for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    private UpdateServicesLikeRcTest() {}
}
