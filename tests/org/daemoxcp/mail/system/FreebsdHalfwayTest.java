package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * FreebsdHalfway: an update of FreeBSD left halfway is recognized for what it is, and the old libraries are taken away
 * only when nobody asks for them; those in use are kept where the programs find them. The search (find, grep) is the real
 * one, on files made here.
 */
public class FreebsdHalfwayTest {

    static int failed;
    static Path d;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path file(String name, String text) throws Exception {
        Path p = d.resolve(name);
        Files.createDirectories(p.getParent());
        Files.writeString(p, text);
        return p;
    }

    /** A binary that asks for these libraries: the ELF mark, and the names as a linked program holds them. */
    static Path program(String name, String... libraries) throws Exception {
        Path p = d.resolve(name);
        Files.createDirectories(p.getParent());
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        b.write(new byte[]{0x7f, 'E', 'L', 'F', 2, 1, 1, 0});
        for (String l : libraries) { b.write(0); b.write(l.getBytes()); }
        b.write(0);
        Files.write(p, b.toByteArray());
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        return p;
    }

    static void marks(String... names) throws Exception {
        for (String m : List.of("kerneldone", "worlddone", "kernelfirst")) Files.deleteIfExists(FreebsdHalfway.pending().resolve(m));
        for (String m : names) Files.createFile(FreebsdHalfway.pending().resolve(m));
    }

    static void clean(Path p) throws Exception {
        if (!Files.exists(p)) return;
        try (var w = Files.walk(p)) {
            for (Path x : w.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(x);
        }
    }

    private static String found = "";

    /**
     * The panel's own search for libz.so.6 with other tools before the system's: its exit code. Through users(), never
     * the script itself: a constant is copied into this class when it is compiled, and a changed one would not be seen.
     */
    private static int searched(Path tools) {
        FreebsdHalfway.toolsFirst = tools.toString();
        try {
            found = String.valueOf(FreebsdHalfway.users(List.of(d.resolve("local")), Set.of("libother.so.9", "libz.so.6")));
            return 0;
        } catch (IllegalStateException e) {
            found = "";
            java.util.regex.Matcher code = java.util.regex.Pattern.compile("exit (-?[0-9]+)").matcher(String.valueOf(e.getMessage()));
            return code.find() ? Integer.parseInt(code.group(1)) : -1;
        } finally {
            FreebsdHalfway.toolsFirst = "";
        }
    }

    public static void main(String[] args) throws Exception {
        I18n.setProcessLanguage("en");
        d = Files.createTempDirectory("freebsd-halfway");
        OsPatchSteps.workDir = d.resolve("fu");
        FreebsdHalfway.base = d.resolve("base");
        FreebsdHalfway.roots = List.of(d.resolve("local"), d.resolve("home"));
        FreebsdHalfway.known = List.of(d.resolve("known"));
        FreebsdHalfway.keptIn = d.resolve("local/lib/compat/pkg");
        Path ld = program("ldconfig");
        Files.writeString(ld, "#!/bin/sh\necho \"$*\" >> '" + d + "/ldconfig.calls'\nexit $(cat '" + d + "/ldconfig.code')\n");
        FreebsdHalfway.ldconfig = ld.toString();
        file("ldconfig.code", "0");
        Path p = FreebsdHalfway.pending();
        Files.createDirectories(p);

        System.out.println("== 1. What is left ==");
        var sha = java.security.MessageDigest.getInstance("SHA-256").digest("/\n".getBytes());
        check("the system's own folder: the SHA-256 of \"/\" and a line end, as freebsd-update names it",
                java.util.HexFormat.of().formatHex(sha).equals(FreebsdHalfway.HOST));
        marks();
        check("downloaded only: nothing is halfway", FreebsdHalfway.left("15.1-RELEASE", "15.1-RELEASE") == FreebsdHalfway.Left.NOTHING);
        marks("kernelfirst", "kerneldone");
        check("a release upgrade with its kernel not running yet: a restart first",
                FreebsdHalfway.left("15.1-RELEASE", "15.0-RELEASE-p4") == FreebsdHalfway.Left.RESTART);
        check("  after the restart: the system's files are left", FreebsdHalfway.left("15.1-RELEASE", "15.1-RELEASE") == FreebsdHalfway.Left.WORLD);
        marks("kerneldone");
        check("patches interrupted after the kernel: the system's files, without waiting for a restart",
                FreebsdHalfway.left("15.1-RELEASE-p8", "15.1-RELEASE-p3") == FreebsdHalfway.Left.WORLD);
        check("what is finished before any restart: the files and the libraries, never a new release's kernel", FreebsdHalfway.Left.WORLD.beforeRestart()
                && FreebsdHalfway.Left.LIBRARIES.beforeRestart() && !FreebsdHalfway.Left.RESTART.beforeRestart() && !FreebsdHalfway.Left.NOTHING.beforeRestart());
        marks("kernelfirst", "kerneldone", "worlddone");
        check("only the last run missing: the old libraries, whatever kernel runs", FreebsdHalfway.left("15.1-RELEASE-p3", "15.1-RELEASE-p3") == FreebsdHalfway.Left.LIBRARIES
                && FreebsdHalfway.left("15.1-RELEASE-p8", "15.1-RELEASE-p3") == FreebsdHalfway.Left.LIBRARIES);
        Path jail = OsPatchSteps.workDir.resolve("0000aaaa-install");
        Files.createDirectories(jail);
        Files.createFile(jail.resolve("kerneldone"));
        marks();
        check("a jail's update halfway is not this system's", FreebsdHalfway.left("a", "a") == FreebsdHalfway.Left.NOTHING);

        System.out.println("== 2. The libraries that go ==");
        String keep = "/usr/lib/libz.so.6|f|0|0|0444|0|aa|\n/lib/libc.so.7|f|0|0|0444|0|bb|\n";
        file("fu/" + FreebsdHalfway.HOST + "-install/INDEX-NEW", keep + "/usr/lib/libnew.so.2|f|0|0|0444|0|cc|\n");
        file("fu/" + FreebsdHalfway.HOST + "-install/INDEX-OLD", keep
                + "/usr/lib/libold.so.12|f|0|0|0444|0|dd|\n/lib/libdeep.so.3|f|0|0|0444|0|ee|\n/usr/lib/libgone.so.1|f|0|0|0444|0|ff|\n"
                + "/usr/lib/libold.so|L|0|0|0755|0|libold.so.12|\n/boot/lib/libboot.so.1|f|0|0|0444|0|11|\n/usr/lib/libdir.so.9|d|0|0|0755|0||\n");
        program("base/usr/lib/libold.so.12", "libdeep.so.3", "libold.so.12");
        program("base/lib/libdeep.so.3", "libdeep.so.3");
        check("in the old list, not in the new one, and still here: " + FreebsdHalfway.librariesToRemove(),
                FreebsdHalfway.librariesToRemove().equals(List.of("/lib/libdeep.so.3", "/usr/lib/libold.so.12")));

        System.out.println("== 3. Who uses them ==");
        program("known/pkg", "libc.so.7");
        file("local/share/doc.txt", "libold.so.12 was removed\n");
        Files.setPosixFilePermissions(file("local/bin/script.sh", "#!/bin/sh\n# libold.so.12\n"), PosixFilePermissions.fromString("rwxr-xr-x"));
        program("local/bin/modern", "libz.so.6");
        marks("kerneldone", "worlddone");
        List<String> log = new ArrayList<>();
        check("texts and scripts are not users: nobody, nothing kept", FreebsdHalfway.keepWanted(log::add) == null
                && !Files.exists(FreebsdHalfway.keptIn) && String.join("\n", log).contains("nobody uses them any more"));
        check("  and the packages need not go first", !FreebsdHalfway.waitsForPackages());
        Path user = program("home/site/bin/tool", "libold.so.12");
        log.clear();
        String why = FreebsdHalfway.keepWanted(log::add);
        check("a program of a site asks for one: kept, with the one that library needs in turn: " + log, why == null
                && Files.mismatch(d.resolve("base/usr/lib/libold.so.12"), FreebsdHalfway.keptIn.resolve("libold.so.12")) == -1
                && Files.exists(FreebsdHalfway.keptIn.resolve("libdeep.so.3")));
        check("  the loader told, and the log names the program", Files.readString(d.resolve("ldconfig.calls")).trim().equals("-m " + FreebsdHalfway.keptIn)
                && String.join("\n", log).contains(user.toString()));
        clean(FreebsdHalfway.keptIn);
        check("a program with a library with no executable bit is found too", !FreebsdHalfway.users(List.of(d.resolve("local")), Set.of("libz.so.6")).isEmpty());
        file("ldconfig.code", "1");
        why = FreebsdHalfway.keepWanted(log::add);
        check("the loader not told: the last run is not made", why != null && why.contains("could not be kept"));
        file("ldconfig.code", "0");
        clean(FreebsdHalfway.keptIn);
        Files.delete(d.resolve("known/pkg"));
        why = FreebsdHalfway.keepWanted(log::add);
        check("a search that does not find even the C library's users is not believed", why != null && why.contains("could not be checked")
                && !Files.exists(FreebsdHalfway.keptIn));
        program("known/pkg", "libc.so.7");
        // A grep that is stopped, or that cannot read a file, leaves files not searched: that is not "nobody".
        Path tools = Files.createDirectories(d.resolve("tools"));
        String real = org.daemoxcp.mail.util.Shell.runShell("command -v grep").outputTrim();
        Path fake = tools.resolve("grep");
        String[][] cases = {{"a grep that is killed", "kill -KILL $$"}, {"a grep with no memory left", "echo 'memory exhausted' >&2; exit 2"}};
        for (String[] c : cases) {
            Files.writeString(fake, "#!/bin/sh\n" + c[1] + "\n");
            Files.setPosixFilePermissions(fake, PosixFilePermissions.fromString("rwxr-xr-x"));
            check("the search with " + c[0] + ": not believed (exit " + searched(tools) + ")", searched(tools) != 0);
        }
        Files.writeString(fake, "#!/bin/sh\n[ $# -gt 5 ] && exit 2\nexec " + real + " \"$@\"\n");
        check("  a group of files it could not read whole is read again one by one: believed", searched(tools) == 0 && found.contains("local/bin/modern"));
        Files.delete(fake);
        Path cut = tools.resolve("find");
        Files.writeString(cut, "#!/bin/sh\n/usr/bin/find \"$@\" | head -c 40\nkill -KILL $$\n");
        Files.setPosixFilePermissions(cut, PosixFilePermissions.fromString("rwxr-xr-x"));
        int stopped = searched(tools);
        check("find stopped before the end of its list: not believed (exit " + stopped + ")", stopped == 3);
        check("  and that list never on the disk, where a full disk cuts it in silence", !FreebsdHalfway.SEARCH.replace("2>/dev/null", "").contains(">"));
        Files.delete(cut);
        Files.writeString(fake, "#!/bin/sh\necho /usr/local/bin/pkg\nkill -KILL $$\n");
        Files.setPosixFilePermissions(fake, PosixFilePermissions.fromString("rwxr-xr-x"));
        FreebsdHalfway.toolsFirst = tools.toString();
        String halfway = "";
        try { FreebsdHalfway.users(List.of(d.resolve("local")), Set.of("libz.so.6")); } catch (IllegalStateException e) { halfway = e.getMessage(); }
        FreebsdHalfway.toolsFirst = "";
        clean(tools);
        check("  and one that stopped is an error, whatever it had found (" + halfway + ")", halfway.contains("stopped halfway"));
        Files.delete(d.resolve("fu/" + FreebsdHalfway.HOST + "-install/INDEX-NEW"));
        why = FreebsdHalfway.keepWanted(log::add);
        check("freebsd-update's list missing: not known, so nothing is removed", why != null && why.contains("could not be checked"));
        check("  and the packages go first, the safe side", FreebsdHalfway.waitsForPackages());

        clean(d);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
