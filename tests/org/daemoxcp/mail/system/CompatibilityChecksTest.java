package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;
import org.json.JSONObject;

/**
 * CompatibilityChecks with real files and the real Postfix (SHELL-VALUES.md, group 1: its values went from the
 * shell's text to "$1" and "$@", and until then it had no test of its own).
 *
 * <p>Part 1: which Dovecot files count, on a tree made here: the conf.d/*.conf glob only through an active
 * !include, a relative include resolved against the folder of the file that holds it, an args = path, and commented
 * lines bringing nothing in. Part 2: the Postfix level raised from the panel: the copy of main.cf before, the value
 * written, Postfix still up; main.cf and its level put back as they were at the end, whatever happens.
 *
 * <p>On the VM, as root, from the repository's folder:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.CompatibilityChecksTest
 */
public class CompatibilityChecksTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static void write(Path p, String text) throws Exception {
        Files.createDirectories(p.getParent());
        Files.writeString(p, text, StandardCharsets.UTF_8);
    }

    static void delete(Path root) throws Exception {
        if (!Files.exists(root)) return;
        try (Stream<Path> s = Files.walk(root)) {
            for (Path p : s.sorted(Comparator.reverseOrder()).toList()) Files.delete(p);
        }
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The Dovecot files that count");
        Path root = Files.createTempDirectory(Path.of("/var/tmp"), "compat-test.");
        try {
            Path dir = root.resolve("dovecot");
            String d = dir.toString();
            write(dir.resolve("dovecot.conf"), "!include conf.d/*.conf\n#!include_try local.conf\n");
            write(dir.resolve("local.conf"), "# only through a commented include\n");
            write(dir.resolve("conf.d/10-auth.conf"), "!include auth-sql.conf.ext\n#!include auth-system.conf.ext\n");
            write(dir.resolve("conf.d/20-imap.conf"), "protocol imap {\n}\n");
            write(dir.resolve("conf.d/auth-sql.conf.ext"),
                    "passdb sql {\n  args = " + d + "/dovecot-sql.conf.ext\n}\n");
            write(dir.resolve("conf.d/auth-system.conf.ext"), "passdb pam {\n}\n");
            write(dir.resolve("dovecot-sql.conf.ext"), "driver = mysql\n");
            write(dir.resolve("example-config/dovecot.conf"), "# the examples' tree\n");
            Set<String> found = new TreeSet<>(CompatibilityChecks.fileDovecotIn(d));
            Set<String> expected = new TreeSet<>(List.of(d + "/dovecot.conf", d + "/conf.d/10-auth.conf",
                    d + "/conf.d/20-imap.conf", d + "/conf.d/auth-sql.conf.ext", d + "/dovecot-sql.conf.ext"));
            System.out.println("    " + found.stream().map(f -> f.substring(d.length() + 1)).toList());
            check("the files found are dovecot.conf, the conf.d glob, the relative include and the args = path",
                    found.equals(expected));
            check("  a commented include brings nothing in (local.conf, auth-system.conf.ext)",
                    !found.contains(d + "/local.conf") && !found.contains(d + "/conf.d/auth-system.conf.ext"));
            Files.writeString(dir.resolve("dovecot.conf"), "#!include conf.d/*.conf\n");
            check("  with the glob's include commented out: dovecot.conf only",
                    CompatibilityChecks.fileDovecotIn(d).equals(List.of(d + "/dovecot.conf")));
            check("  a folder without dovecot.conf: nothing",
                    CompatibilityChecks.fileDovecotIn(root.resolve("none").toString()).isEmpty());
        } finally {
            delete(root);
        }
        check("the tree removed", !Files.exists(root));

        System.out.println("\n== 2. The Postfix level, raised from the panel");
        String dir = UpdateManager.sh("postconf -h config_directory 2>/dev/null", 20).trim();
        Path mainCf = Path.of(dir.isEmpty() ? "/usr/local/etc/postfix" : dir, "main.cf");
        if (!Files.isRegularFile(mainCf) || !UpdateManager.ok("service postfix status", 30)) {
            System.out.println("NOT RUN HERE: no running Postfix");
            System.exit(2);
        }
        byte[] saved = Files.readAllBytes(mainCf);
        String level = UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim();
        String copy = null;
        try {
            check("a lower level is refused, before any copy",
                    !CompatibilityChecks.raisePostfixCompatibilityLevel("2").getBoolean("success"));
            check("a target that is not a level is refused", !CompatibilityChecks
                    .raisePostfixCompatibilityLevel("3.11; touch /var/tmp/x").getBoolean("success"));
            UpdateManager.sh("postconf -e compatibility_level=3.6", 30);
            JSONObject r = CompatibilityChecks.raisePostfixCompatibilityLevel("3.11");
            copy = r.optString("copy", null);
            System.out.println("    before " + r.optString("before") + ", after " + r.optString("after")
                    + ", copy " + copy + ", up " + r.optBoolean("active"));
            check("raised from 3.6 to 3.11, Postfix still up", r.optBoolean("success")
                    && "3.6".equals(r.optString("before")) && "3.11".equals(r.optString("after"))
                    && r.optBoolean("active"));
            check("  the level written in main.cf",
                    "3.11".equals(UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim()));
            check("  the copy is main.cf as it was before, with 3.6", copy != null && r.optBoolean("copyOk")
                    && Files.readString(Path.of(copy)).matches("(?s)(.*\n)?compatibility_level = 3\\.6\n.*"));
            check("  already at that level: nothing done, no other copy",
                    CompatibilityChecks.raisePostfixCompatibilityLevel("3.11").optBoolean("alreadyAtLevel"));
        } finally {
            Files.write(mainCf, saved);
            UpdateManager.sh("postfix reload 2>&1", 60);
            if (copy != null && copy.startsWith("/var/db/daemoxcp-mail/main.cf-")) Files.deleteIfExists(Path.of(copy));
        }
        check("main.cf put back as it was, with its level " + level,
                java.util.Arrays.equals(saved, Files.readAllBytes(mainCf))
                && level.equals(UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim()));
        check("  Postfix up", UpdateManager.ok("service postfix status", 30));
        check("  the copy removed", copy == null || !Files.exists(Path.of(copy)));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
