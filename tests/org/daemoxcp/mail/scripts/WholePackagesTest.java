package org.daemoxcp.mail.scripts;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * {@link WholePackages}: what an attempt cut by a power failure had put in is installed again by the next one, and nothing else.
 * The same test in both panels. The script's own functions are run on a folder of the test, with a pkg of the test that answers
 * from a file: no package of this server is touched. (With the real pkg: the kit's menu-faults.zsh, which empties a file of a
 * package after each cut.)
 *
 * Usage: java -cp tests:daemoxcp-mail.jar org.daemoxcp.mail.scripts.WholePackagesTest
 */
public class WholePackagesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** pkg as the functions call it, from db ("name version time locked", and where it came from); what it is asked to change goes in did. */
    static final String PKG = """
pkg() {
    case "$1 $2" in
        "query %n %v %t") cut -d' ' -f1-3 "$T/db" ;;
        "query %n %v %t %R") awk '{ print $1, $2, $3, ($5 == "" ? "FreeBSD-ports" : $5) }' "$T/db" ;;
        "rquery %n") shift 2; for n in "$@"; do case " $NOT_THERE " in *" $n "*) ;; *) echo "$n" ;; esac; done ;;
        "query %k %n") awk -v n="$3" '$1 == n { print $4, $1 }' "$T/db" ;;
        *) echo "$*" >> "$T/did"; case $1 in install) return ${PKG_ANSWERS:-0} ;; esac ;;
    esac
}
fsync() { echo "fsync ${1##*/}" >> "$T/disk"; }
sync() { echo "sync list=$([ -e "$T/state/packages-at-work" ] && echo there)" >> "$T/disk"; }
zpool() { echo "zpool $*" >> "$T/disk"; }
""";

    static Path dir;

    record Ran(int exit, String said, String did, String disk) {}

    static Ran run(String function, String... before) throws Exception {
        Files.deleteIfExists(dir.resolve("did"));
        Files.deleteIfExists(dir.resolve("disk"));
        String text = WholePackages.SHELL.replaceAll("/var/db/daemoxcp-[a-z]+", "\\$T/state");
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", "T=" + dir + "\n" + text + PKG + String.join("\n", before) + "\n" + function);
        Path out = dir.resolve("out");
        Process p = pb.redirectErrorStream(true).redirectOutput(out.toFile()).start();
        if (!p.waitFor(30, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IllegalStateException("it did not end: " + function);
        }
        return new Ran(p.exitValue(), Files.readString(out), read("did"), read("disk"));
    }

    static String read(String name) throws Exception {
        Path f = dir.resolve(name);
        return Files.exists(f) ? Files.readString(f) : "";
    }

    static void db(String... lines) throws Exception { Files.write(dir.resolve("db"), List.of(lines)); }

    public static void main(String[] args) throws Exception {
        dir = Files.createTempDirectory("whole-packages-");
        try {
            Path list = dir.resolve("state/packages-at-work");
            check("the list is in the panel's own folder", WholePackages.SHELL.lines().filter(l -> l.startsWith("PACKAGES_AT_WORK=")).toList()
                    .equals(List.of("PACKAGES_AT_WORK=/var/db/" + (WholePackages.class.getName().contains(".web.") ? "daemoxcp-web" : "daemoxcp-mail") + "/packages-at-work")));

            System.out.println("\n== The first attempt ==");
            db("pkg 2.9.2 100 0", "openjdk25 25.0.5 110 1", "zlib 1.3 120 0", "nano 8.1 130 0");
            Ran r = run("packages_begin");
            check("nothing is installed again", r.exit() == 0 && r.did().isEmpty() && r.said().isEmpty());
            check("the packages of before are written", Files.exists(list) && Files.readString(list).equals("nano 8.1 130\nopenjdk25 25.0.5 110\npkg 2.9.2 100\nzlib 1.3 120\n"));
            check("and are on the disk before any package is put in", r.disk().equals("fsync packages-at-work.new\nfsync packages-at-work\n"));
            r = run("packages_end");
            check("at the end everything goes on the disk first, then the list goes", r.disk().equals("sync list=there\nzpool sync\n") && !Files.exists(list));

            System.out.println("\n== Tried again after a cut ==");
            run("packages_begin");
            db("pkg 2.9.2 100 0", "openjdk25 25.0.6 500 1", "zlib 1.3.1 501 1", "nano 8.1 502 0", "clamav 1.5.5 503 0", "openjdk17 17.0.9 504 0", "tool-of-theirs 1.0 505 0 unknown-repository");
            String kept = Files.readString(list);
            r = run("packages_begin");
            check("the new, the updated and the reinstalled ones: again; not what did not change, nor the Java that was here, nor somebody's own", r.exit() == 0
                    && r.did().equals("unlock -q -y zlib\ninstall -f -y -U clamav nano openjdk17 zlib\nlock -q -y zlib\n"));
            check("it says so, and which", r.said().contains("stopped") && r.said().contains("  clamav nano openjdk17 zlib\n"));
            check("the list stays the one of before the cut: cut again, all of them again", Files.readString(list).equals(kept));
            r = run("packages_begin", "PKG_ANSWERS=3");
            check("pkg does not manage: said, answered 1, protected again, the list kept", r.exit() == 1 && r.said().contains("ERROR") && r.said().contains("3")
                    && r.did().endsWith("lock -q -y zlib\n") && Files.readString(list).equals(kept));
            r = run("packages_begin", "NOT_THERE='nano'");
            check("one the catalogue does not have any more: said, and it does not stop the others", r.exit() == 0 && r.said().contains("nano was put in")
                    && r.did().contains("install -f -y -U clamav openjdk17 zlib\n"));
            r = run("packages_begin", "NOT_THERE='clamav nano openjdk17 zlib'");
            check("  nor when there is no other", r.exit() == 0 && r.did().isEmpty());
            r = run("packages_begin", "NOT_THERE='pkg clamav nano openjdk17 zlib'");
            check("the catalogue cannot be read: said, answered 1, the list kept", r.exit() == 1 && r.said().contains("catalogue") && r.did().isEmpty() && Files.readString(list).equals(kept));
            r = run("packages_cut");
            check("asked only which", r.said().equals("clamav\nnano\nopenjdk17\nzlib\n") && r.did().isEmpty());
            db("pkg 2.9.2 100 0", "openjdk25 25.0.5 110 1", "zlib 1.3 120 0", "nano 8.1 130 0");
            r = run("packages_cut");
            check("  nothing when nothing was put in", r.exit() == 0 && r.said().isEmpty());
            r = run("packages_begin");
            check("cut before any package was put in: nothing again", r.exit() == 0 && r.did().isEmpty() && r.said().isEmpty());
            run("packages_end");

            System.out.println("\n== The list cannot be written ==");
            r = run("packages_begin", "fsync() { return 1; }");
            check("said, and answered 1: no package without it", r.exit() == 1 && r.said().contains("ERROR") && !Files.exists(list));
        } finally {
            try (var files = Files.walk(dir)) {
                for (Path p : files.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
