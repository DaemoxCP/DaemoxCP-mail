package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * TemporaryFiles: a panel stopped in the middle (a kill, a power cut) leaves no temporary file for good. Whoever makes
 * a new one removes the unfinished ones of the same name first.
 *
 *  1. Files: the old one of its own goes; a younger one, a copy with an old date just made (COPY_ATTRIBUTES), a link,
 *     a folder, another user's, another name and a name that somebody chose stay.
 *  2. Folders: the old one goes with what is in it, links included, and nothing where the links lead; one with something
 *     mounted inside, one too deep, a younger one, a link in place of a folder and another user's stay.
 *  3. A folder that cannot be read is no reason to stop.
 *  4. The sources: no temporary file made anywhere else, and no mktemp in the panel's shell lines but the ones that
 *     clean up by themselves.
 *
 * As root on the VM (owners, a mounted file system): folders of its own under /var/tmp, removed at the end.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.TemporaryFilesTest
 */
public class TemporaryFilesTest {

    static int failed = 0;
    static final int FILE = 0100000, FOLDER = 0040000;
    static final Duration AGE = TemporaryFiles.AGE;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static boolean there(Path p) { return Files.exists(p, LinkOption.NOFOLLOW_LINKS); }

    static Path file(Path p, String text) throws Exception { return Files.writeString(p, text, StandardCharsets.UTF_8); }

    /** The moment that is this much later than now: what was made a moment ago is that old. */
    static Instant in(Duration d) { return Instant.now().plus(d); }

    static int run(String... command) throws Exception {
        Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
        p.getInputStream().readAllBytes();
        return p.waitFor();
    }

    static void files(Path base) throws Exception {
        System.out.println("== 1. Files ==");
        Path dir = Files.createDirectory(base.resolve("files"));
        Path target = file(base.resolve("target"), "keep\n");
        Path mine = file(dir.resolve(".state.123.tmp"), "a secret");
        Path link = Files.createSymbolicLink(dir.resolve(".state.124.tmp"), target);
        Path folder = Files.createDirectory(dir.resolve(".state.125.tmp"));
        Path other = file(dir.resolve(".state.126.tmp"), "another user's");
        Files.setOwner(other, dir.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("nobody"));
        Path named = file(dir.resolve(".state.backup.tmp"), "a name somebody chose");
        Path name = file(dir.resolve(".states.127.tmp"), "another name");
        Path suffix = file(dir.resolve(".state.128.tmp.old"), "another end");

        check("nothing goes while they are young", TemporaryFiles.removeLeft(dir, ".state.", ".tmp", FILE, AGE, in(AGE.minusMinutes(1))) == 0 && there(mine));
        Files.setLastModifiedTime(mine, FileTime.from(Instant.now().minus(Duration.ofDays(300))));
        check("nor one with an old date, made a moment ago (a copy with the dates of its original)",
                TemporaryFiles.removeLeft(dir, ".state.", ".tmp", FILE, AGE, in(Duration.ofMinutes(1))) == 0 && there(mine));
        check("later: the unfinished file goes, and only that", TemporaryFiles.removeLeft(dir, ".state.", ".tmp", FILE, AGE, in(AGE.plusMinutes(1))) == 1 && !there(mine));
        check("  a link with the name stays, and what it leads to", Files.isSymbolicLink(link) && "keep\n".equals(Files.readString(target)));
        check("  a folder with the name, another user's file, a name somebody chose, another name, another end stay",
                there(folder) && there(other) && there(named) && there(name) && there(suffix));

        Path made = TemporaryFiles.file(dir, ".state.", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        check("the new one: in the folder, with its name, empty, its owner's alone (" + made.getFileName() + ")",
                made.getParent().equals(dir) && made.getFileName().toString().matches("\\.state\\.[0-9]{1,20}\\.tmp") && Files.size(made) == 0
                && PosixFilePermissions.toString(Files.getPosixFilePermissions(made)).equals("rw-------"));
        Path again = TemporaryFiles.file(dir, ".state.", ".tmp");
        check("a second one at once: the first stays, whoever is writing it", there(made) && there(again));

        Path copy = TemporaryFiles.file(dir, ".saved-", ".saved");
        Path original = file(base.resolve("original.conf"), "a = 1\n");
        Files.setLastModifiedTime(original, FileTime.from(Instant.now().minus(Duration.ofDays(300))));
        Files.copy(original, copy, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
        TemporaryFiles.file(dir, ".saved-", ".saved");
        check("Dovecot's file kept aside with its old date (COPY_ATTRIBUTES) is not taken for an unfinished one", there(copy));
    }

    static void folders(Path base) throws Exception {
        System.out.println("== 2. Folders ==");
        Path dir = Files.createDirectory(base.resolve("folders"));
        Path outside = Files.createDirectory(base.resolve("outside"));
        Path kept = file(outside.resolve("kept"), "keep\n");
        Path mine = Files.createDirectory(dir.resolve("new.1"));
        file(mine.resolve("key.pem"), "a key that never became a certificate");
        Files.createSymbolicLink(mine.resolve("to-a-folder"), outside);
        Files.createSymbolicLink(mine.resolve("to-a-file"), kept);
        file(Files.createDirectories(mine.resolve("a/b")).resolve("c"), "below");
        Path link = Files.createSymbolicLink(dir.resolve("new.2"), outside);
        Path other = Files.createDirectory(dir.resolve("new.3"));
        Files.setOwner(other, dir.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("nobody"));
        Path plain = file(dir.resolve("new.4"), "a file");
        Path deep = Files.createDirectory(dir.resolve("new.5"));
        Path bottom = deep;
        for (int i = 0; i < TemporaryFiles.DEPTH + 1; i++) bottom = Files.createDirectory(bottom.resolve("d"));
        file(bottom.resolve("bottom"), "x");
        Path mounted = Files.createDirectory(dir.resolve("new.6"));
        Path point = Files.createDirectory(mounted.resolve("mnt"));
        boolean mount = run("/sbin/mount", "-t", "tmpfs", "tmpfs", point.toString()) == 0;
        check("a file system mounted inside one of them", mount);
        file(point.resolve("system"), "the mounted system's");
        Path itself = Files.createDirectory(dir.resolve("new.7"));
        boolean mountItself = run("/sbin/mount", "-t", "tmpfs", "tmpfs", itself.toString()) == 0;
        file(itself.resolve("system"), "the mounted system's");
        try {
            check("nothing goes while they are young", TemporaryFiles.removeLeft(dir, "new.", "", FOLDER, AGE, Instant.now()) == 0 && there(mine));
            check("a longer age is respected", TemporaryFiles.removeLeft(dir, "new.", "", FOLDER, Duration.ofHours(6), in(Duration.ofHours(5))) == 0 && there(mine));
            int n = TemporaryFiles.removeLeft(dir, "new.", "", FOLDER, AGE, in(AGE.plusMinutes(1)));
            check("later: the unfinished folder goes with what is in it, and only that (" + n + ")", n == 1 && !there(mine));
            check("  nothing where its links led", there(kept) && "keep\n".equals(Files.readString(kept)));
            check("  a link in place of a folder, another user's folder and a file with the name stay", Files.isSymbolicLink(link) && there(other) && there(plain));
            check("  what is deeper than " + TemporaryFiles.DEPTH + " stays", there(bottom.resolve("bottom")));
            check("  what is mounted inside one stays whole", mount && there(point.resolve("system")));
            check("  what is mounted on one stays whole", mountItself && there(itself.resolve("system")));
        } finally {
            if (mount) run("/sbin/umount", point.toString());
            if (mountItself) run("/sbin/umount", itself.toString());
        }
        Path made = TemporaryFiles.folder(dir, "new.");
        check("the new one: a folder, its owner's alone", Files.isDirectory(made) && PosixFilePermissions.toString(Files.getPosixFilePermissions(made)).equals("rwx------"));
    }

    static void unreadable(Path base) throws Exception {
        System.out.println("== 3. A folder that cannot be read ==");
        check("not there: nothing removed, no exception", TemporaryFiles.removeLeft(base.resolve("missing"), "x", "", FILE, AGE, Instant.now()) == 0);
        boolean refused = false;
        try { TemporaryFiles.file(base.resolve("missing"), "x", ""); } catch (java.io.IOException e) { refused = true; }
        check("  and the new one in it is refused by the system, as always", refused);
        check("the system's folder is a real one", Files.isDirectory(TemporaryFiles.system()));
    }

    static void sources() throws Exception {
        System.out.println("== 4. The sources ==");
        Pattern make = Pattern.compile("createTemp(File|Directory)\\(");
        Pattern shell = Pattern.compile("mktemp");
        List<String> outside = new ArrayList<>(), shells = new ArrayList<>();
        int uses = 0;
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path f : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String name = f.getFileName().toString();
                if (name.equals("TemporaryFiles.java")) continue;
                int line = 0;
                for (String l : Files.readAllLines(f, StandardCharsets.UTF_8)) {
                    line++;
                    if (make.matcher(l).find()) outside.add(name + ":" + line);
                    String t = l.strip();
                    if (shell.matcher(l).find() && !t.startsWith("//") && !t.startsWith("/*") && !t.startsWith("*") && !t.startsWith("#") && !shells.contains(name)) shells.add(name);
                    for (Matcher m = Pattern.compile("TemporaryFiles\\.(file|folder)\\(").matcher(l); m.find(); ) uses++;
                }
            }
        }
        check("no temporary file or folder made elsewhere " + outside, outside.isEmpty());
        check(uses + " made here (27 on 25/12/2026)", uses >= 27);
        // LocalResolverScript, MailInstallDatabase: the installation's script, once. ReinstallReturn: a boot environment is
        // mounted there, nothing may ever remove what is in it. SpamLearning: Dovecot's program, its folder is emptied by the
        // panel.
        check("mktemp in the shell lines only where it is known why " + shells,
                shells.equals(List.of("LocalResolverScript.java", "MailInstallDatabase.java", "ReinstallReturn.java", "SpamLearning.java")));
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name"))) {
            System.out.println("SKIP: run as root (owners, a mounted file system)");
            System.exit(2);
        }
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "temporary-files-test.");
        try {
            files(base);
            folders(base);
            unreadable(base);
            sources();
        } finally {
            try (Stream<Path> s = Files.walk(base)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
