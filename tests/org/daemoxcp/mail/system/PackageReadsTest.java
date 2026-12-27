package org.daemoxcp.mail.system;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the package pages read with the shell: whether the panel uses a package (PanelUsage.panelUsage), what removing
 * it would break (PackageRemoval.deepAnalysis), the libraries a package wants (packagesWithMissingLibraries) and
 * whether the panel wrote dovecot.conf (PackageMaintenance.dovecotConfByPanel). Since 16/12/2026 every value reaches
 * the shell as an argument of its own (SHELL-VALUES.md): the jar's path, the package's name, grep's patterns.
 *
 *  1. Shell.grepPatterns: "-e" and the word, the short words left out, a word with a quote and a space kept whole.
 *  2. The panel's jar, copied into a folder whose name has spaces, a quote and $(touch ...), read by a second Java
 *     process started from it: panelUsage and deepAnalysis read every byte of the panel's classes (the sum the jar
 *     itself declares), with tar and with unzip, find the Dovecot commands the panel calls, and name exactly the
 *     classes that hold one of the package's paths; nothing in the folder's name runs. The panel's classes that only
 *     look at a program do not block its removal, those that use it do; openssl's is only looked at.
 *  3. The libraries: ldconfig -r read by name (the old search never matched), a library the linker knows found even
 *     where the folder search does not reach, one that does not exist called missing.
 *  4. dovecot.conf by the panel: today's signature, an earlier one, none, and a path with a space.
 *
 * On the VM, as root, with Dovecot installed (exit 2 elsewhere):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PackageReadsTest
 */
public class PackageReadsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Run as the second process, from the copied jar: prints what it reads as one JSON line. */
    static void child(String pkg) {
        String jar = JavaUpdate.jarPath();
        JSONObject out = new JSONObject().put("jar", jar)
                .put("panelUsage", PanelUsage.panelUsage(pkg))
                .put("deepAnalysis", PackageRemoval.deepAnalysis(pkg))
                .put("tarBytes", UpdateManager.sh(PanelUsage.JAR_CLASSES + " | wc -c", 120, jar, "tar").trim())
                .put("unzipBytes", UpdateManager.ok("command -v unzip >/dev/null 2>&1", 15)
                        ? UpdateManager.sh(PanelUsage.JAR_CLASSES + " | wc -c", 120, jar, "unzip").trim() : "");
        System.out.println(out);
    }

    public static void main(String[] a) throws Exception {
        if (a.length == 2 && a[0].equals("child")) { child(a[1]); return; }
        String pkg = UpdateManager.sh("pkg which -q /usr/local/bin/doveadm 2>/dev/null", 30).trim()
                .replaceAll("-[^-]*$", "");
        String jar = JavaUpdate.jarPath();
        if (pkg.isEmpty() || jar.isEmpty() || !UpdateManager.ok("pkg info -e \"$1\"", 20, pkg)) {
            System.out.println("NOT RUN HERE: needs FreeBSD with Dovecot installed, and the panel's jar");
            System.exit(2);
        }

        System.out.println("== 1. grep's patterns ==");
        List<String> p = Shell.grepPatterns(List.of("ab", "abcd", "x'y z"), 3, "");
        check("-e and each word, the short one left out: " + p, p.equals(List.of("-e", "abcd", "-e", "x'y z")));
        check("  with a suffix", Shell.grepPatterns(List.of("abcd"), 1, " ").equals(List.of("-e", "abcd ")));
        check("  nothing long enough: no arguments", Shell.grepPatterns(List.of("ab"), 3, "").isEmpty());
        List<String> v = new ArrayList<>(List.of("abcd\nx'y z\nzzz"));
        v.addAll(p);
        Shell.Result r = Shell.runShellWith(java.time.Duration.ofSeconds(10),
                "t=$1; shift; printf '%s\\n' \"$t\" | grep -cF \"$@\"", v.toArray(String[]::new));
        check("  grep finds the two lines, the quote and the space inside one word", "2".equals(r.output().trim()));

        System.out.println("\n== 2. The jar in a folder with a hostile name, read by a second process ==");
        Path work = Files.createTempDirectory(Path.of("/var/tmp"), "package-reads.");
        Path folder = work.resolve("jar dir 'q' $(touch pwned) ; touch pwned2");
        try {
            Files.createDirectories(folder);
            Path copy = folder.resolve("daemoxcp-mail.jar");
            Files.copy(Path.of(jar), copy);
            String tests = Path.of(PackageReadsTest.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                    .toString();
            String javaBin = ProcessHandle.current().info().command().orElse("java");
            ProcessBuilder pb = new ProcessBuilder(javaBin, "-cp", tests + ":" + copy,
                    PackageReadsTest.class.getName(), "child", pkg).directory(work.toFile());
            pb.redirectErrorStream(true);
            pb.redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
            Process pr = pb.start();
            String all = new String(pr.getInputStream().readAllBytes());
            boolean ended = pr.waitFor(15, java.util.concurrent.TimeUnit.MINUTES);
            String last = "";
            for (String l : all.split("\n")) if (l.startsWith("{")) last = l;
            check("the second process ended and printed what it read", ended && !last.isEmpty());
            if (last.isEmpty()) {
                System.out.println(all.length() > 2000 ? all.substring(all.length() - 2000) : all);
                throw new IllegalStateException("no output from the second process");
            }
            JSONObject o = new JSONObject(last);
            check("  it ran from the copy: " + o.getString("jar"), copy.toString().equals(o.getString("jar")));

            long declared = 0;
            List<String[]> classes = new ArrayList<>();
            try (ZipFile z = new ZipFile(copy.toFile())) {
                for (ZipEntry e : Collections.list(z.entries())) {
                    if (e.isDirectory() || !e.getName().startsWith("org/daemoxcp/mail/")) continue;
                    declared += e.getSize();
                    try (InputStream in = z.getInputStream(e)) {
                        classes.add(new String[]{e.getName(), new String(in.readAllBytes(),
                                java.nio.charset.StandardCharsets.ISO_8859_1)});
                    }
                }
            }
            JSONObject u = o.getJSONObject("panelUsage");
            check("panelUsage read every byte of the panel's classes: " + u.optLong("bytesRead") + " of " + declared,
                    u.optBoolean("readSucceeded") && u.optLong("bytesRead") == declared);
            check("  unzip reads the same bytes as tar",
                    o.getString("unzipBytes").isEmpty() || o.getString("unzipBytes").equals(String.valueOf(declared)));
            check("  and tar, through the same text", o.getString("tarBytes").equals(String.valueOf(declared)));
            JSONObject doveadm = null;
            JSONArray used = u.optJSONArray("commandsUsed");
            for (int i = 0; used != null && i < used.length(); i++)
                if ("doveadm".equals(used.getJSONObject(i).optString("command"))) doveadm = used.getJSONObject(i);
            check("  doveadm is among the commands the panel uses, as a word and with arguments: " + doveadm,
                    doveadm != null && doveadm.optInt("occurrences") > 0 && doveadm.optInt("withArguments") > 0);
            check("  so the verdict is that the panel uses " + pkg + ": " + u.optString("verdict"),
                    u.optString("verdict").startsWith("USES"));

            JSONObject d = o.getJSONObject("deepAnalysis");
            check("deepAnalysis read the jar: " + d.optLong("jarBytes"), d.optBoolean("jarRead")
                    && d.optLong("jarBytes") == declared);
            List<String> searched = new ArrayList<>();
            for (Object s : d.getJSONArray("searched")) searched.add((String) s);
            Set<String> expected = new TreeSet<>(), found = new TreeSet<>();
            for (String[] c : classes)
                if (c[0].endsWith(".class") && searched.stream().anyMatch(c[1]::contains))
                    expected.add(c[0].substring(c[0].lastIndexOf('/') + 1).replace(".class", ""));
            for (Object x : d.getJSONArray("inJar")) found.add(((JSONObject) x).getString("className"));
            check("  it names exactly the classes holding one of the package's " + searched.size() + " paths: "
                    + found.size(), !expected.isEmpty() && expected.equals(found));
            Set<String> looking = new TreeSet<>(), blocking = new TreeSet<>();
            for (Object x : d.getJSONArray("inJar")) (((JSONObject) x).getBoolean("selfReference") ? looking : blocking)
                    .add(((JSONObject) x).getString("className").replaceFirst("\\$.*", ""));
            check("  the classes that use Dovecot block its removal: " + blocking.size() + ", those that only look do not: " + looking,
                    !blocking.isEmpty() && d.getInt("blockingJars") >= blocking.size() && looking.stream().noneMatch(blocking::contains));
            // "Remove openssl" was refused every time for the panel's own check of it (found on 27/12/2026).
            Set<String> openssl = new TreeSet<>();
            for (String[] c : classes) if (c[0].endsWith(".class") && c[1].contains("/usr/local/bin/openssl"))
                openssl.add(c[0].substring(c[0].lastIndexOf('/') + 1).replace(".class", ""));
            check("  the classes that name the openssl package's program only look at it: " + openssl,
                    !openssl.isEmpty() && openssl.stream().allMatch(PackageRemoval::onlyLooks));
            JSONObject etc = null;
            JSONArray places = d.optJSONArray("places");
            for (int i = 0; places != null && i < places.length(); i++)
                if ("/usr/local/etc".equals(places.getJSONObject(i).optString("where"))) etc = places.getJSONObject(i);
            check("  in /usr/local/etc it looked at the text files and found the package's names: " + (etc == null
                    ? "-" : etc.optInt("filesReviewed") + " files, " + etc.optInt("hold") + " names"),
                    etc != null && etc.optInt("filesReviewed") > 0 && etc.optInt("hold") > 0);
            boolean linesOk = etc != null;
            for (Object line : etc == null ? new JSONArray() : etc.getJSONArray("breakOnes"))
                linesOk &= searched.stream().anyMatch(((String) line)::contains);
            check("  every line it shows holds one of the paths", linesOk);
            check("nothing in the folder's name ran", !Files.exists(work.resolve("pwned"))
                    && !Files.exists(work.resolve("pwned2")) && !Files.exists(folder.resolve("pwned")));
        } finally {
            try (var s = Files.walk(work)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }

        System.out.println("\n== 3. The libraries a package wants ==");
        Set<String> known = PackageRemoval.linkerLibraries(UpdateManager.sh("ldconfig -r 2>/dev/null", 30));
        check("the linker's libraries read by name: " + known.size(), known.contains("libc.so.7") && known.size() > 50);
        check("  a line without an arrow is no library",
                PackageRemoval.linkerLibraries("/var/run/ld-elf.so.hints:\n\tsearch directories: /lib\n").isEmpty());
        check("  the name after the last slash",
                PackageRemoval.linkerLibraries("\t3:-lx.1 => /usr/local/lib/a/b/c/libx.so.1\n")
                        .equals(Set.of("libx.so.1")));
        check("a library the linker knows is there, even beyond the folder search",
                PackageRemoval.libraryPresent("libdeep.so.9", Set.of("libdeep.so.9")));
        check("  one in the folders is there without the linker", PackageRemoval.libraryPresent("libc.so.7", Set.of()));
        check("  one that is nowhere is missing",
                !PackageRemoval.libraryPresent("libdaemoxcp-not-there.so.1", known));
        JSONObject missing = PackageRemoval.packagesWithMissingLibraries();
        check("no installed package misses a library here: " + missing.optJSONArray("missingLibs"),
                missing.optBoolean("success") && missing.getJSONArray("missingLibs").isEmpty());

        System.out.println("\n== 4. dovecot.conf written by the panel ==");
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "dovecot conf.");
        try {
            List<String> forms = PanelMarker.forms("dovecotSignature",
                    org.daemoxcp.mail.scripts.DovecotConfig.SIGNATURE);
            Path now = dir.resolve("today's.conf"), old = dir.resolve("old one.conf"), none = dir.resolve("none.conf");
            Files.writeString(now, "# x - " + forms.get(0) + "\nprotocols = imap\n");
            Files.writeString(old, "# x - " + forms.get(forms.size() - 1) + "\n");
            Files.writeString(none, "protocols = imap\n# -e " + forms.get(0).substring(1) + "\n");
            check("today's signature, in a folder with a space: by the panel",
                    PackageMaintenance.dovecotConfByPanel(now.toString()));
            check("  the oldest one too (" + forms.size() + " forms)", forms.size() > 1
                    && PackageMaintenance.dovecotConfByPanel(old.toString()));
            check("  no signature: not by the panel", !PackageMaintenance.dovecotConfByPanel(none.toString()));
            check("  no file: not by the panel",
                    !PackageMaintenance.dovecotConfByPanel(dir.resolve("missing.conf").toString()));
        } finally {
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
