package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The Updates page's Python leftovers (PythonTransition.interpreterReferences): the files that still run an old
 * interpreter are found by grep in folders that others than root write (/home, Roundcube's temp and logs folders), and a
 * file's name is the name its owner gave it. Until 14/12/2026 each name went into "pkg which -q " + file, "test -x " +
 * file and a grep, run by sh as root: a script called {@code x;touch FILE;y} ran touch as root when the page asked
 * (system.view). Now the name reaches those commands as an argument of its own.
 *
 * <p>Four files that run a made-up Python 3.99, in a folder of the test under /home, named with a semicolon, with $( ),
 * with backticks and with a new line: the commands written in the names must leave nothing behind, and each file is
 * reported by its exact name, as runnable or not (grep gives the names ending with a zero byte, not with a new line). Only interpreterReferences is used, so the test runs the same on the sources before:
 * there the names' commands run.
 *
 * <p>On the VM, as root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PythonReferenceNamesTest
 */
public class PythonReferenceNamesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<String> files(JSONArray a) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) out.add(a.getJSONObject(i).getString("file"));
        return out;
    }

    static JSONObject entry(JSONArray a, String file) {
        for (int i = 0; i < a.length(); i++) if (a.getJSONObject(i).getString("file").equals(file)) return a.getJSONObject(i);
        return null;
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !Files.isDirectory(Path.of("/home"))) {
            System.out.println("NOT TRIED: it runs as root, on a machine with /home");
            System.exit(2);
        }
        // The names' commands write in the working directory (a name has no slash): a folder of the test for both
        Path dir = Files.createTempDirectory(Path.of("/home"), "pyref-");
        String mark = "pyref-mark-" + Long.toHexString(System.nanoTime());
        Path cwd = Path.of("").toAbsolutePath();
        String[] names = { "x;touch " + mark + "-1;y", "d$(touch " + mark + "-2)d", "b`touch " + mark + "-3`b", "new\nline" };
        // The interpreter's line is put together here: written whole, this file (under /root in the suite's copy, one
        // of the folders searched) would be a file that runs Python 3.99 too.
        String interpreter = "#!/usr/local/bin/python" + "3." + (90 + 9);
        String shebang = interpreter + "\nprint('hello')\n";
        for (int i = 0; i < names.length; i++) {
            Path f = dir.resolve(names[i]);
            Files.writeString(f, shebang);
            Files.setPosixFilePermissions(f, PosixFilePermissions.fromString(i == 0 ? "rwxr-xr-x" : "rw-r--r--"));
        }
        try {
            System.out.println("== 1. The names are names");
            JSONObject r = PythonTransition.interpreterReferences("399");
            JSONArray issues = r.getJSONArray("issues"), quotes = r.getJSONArray("quotes"), harmless = r.getJSONArray("harmless");
            for (int i = 1; i <= 3; i++) {
                Path m = cwd.resolve(mark + "-" + i);
                check("the command in name " + i + " ran nowhere", !Files.exists(m) && !Files.exists(dir.resolve(mark + "-" + i)));
                Files.deleteIfExists(m);
            }
            String runnable = dir.resolve(names[0]).toString();
            check("the runnable one is reported as a problem, by its exact name: " + files(issues), entry(issues, runnable) != null
                    && entry(issues, runnable).getBoolean("runnable"));
            check("the other two as quotations, not runnable, by their exact names: " + files(quotes),
                    entry(quotes, dir.resolve(names[1]).toString()) != null && entry(quotes, dir.resolve(names[2]).toString()) != null
                    && !entry(quotes, dir.resolve(names[1]).toString()).getBoolean("runnable"));
            check("a name with a new line is one name, not two: " + files(quotes).size() + " quotations",
                    entry(quotes, dir.resolve(names[3]).toString()) != null && files(quotes).size() == 3
                    && entry(quotes, dir.resolve(names[3]).toString()).getString("line").equals(interpreter));
            check("each with the line that runs the interpreter", entry(issues, runnable) != null
                    && entry(issues, runnable).getString("line").equals(interpreter));
            check("owned by no package", entry(issues, runnable) != null && !entry(issues, runnable).getString("owner").startsWith("py"));
            check("four reviewed, nothing else runs Python 3.99 (" + r.getInt("reviewed") + ")", r.getInt("reviewed") == 4
                    && harmless.length() == 0);
        } finally {
            try (var s = Files.list(dir)) { for (Path p : s.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(dir);
        }
        check("the test's folder removed", !Files.exists(dir));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
