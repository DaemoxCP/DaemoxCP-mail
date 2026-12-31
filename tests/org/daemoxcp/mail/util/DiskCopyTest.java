package org.daemoxcp.mail.util;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** The copy kept of a file is on the disk before the file is touched: in Java with DiskCopy, in the shell with fsync or sync. */
public class DiskCopyTest {

    private static int failed;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Files.copy that needs no DiskCopy: the class, and why. */
    private static final Map<String, String> JAVA = Map.of(
            "FtpJail", "the jail's folder, on the disk as a whole before it takes its place (FtpServer.rebuilt)",
            "PhpJails", "the jail's folder, on the disk as a whole before it is said to be ready (make)",
            "SitesBeforeUpdate", "a copy to read from, removed at once");

    /** Shell copies without a sync beside them: a piece of the line, and why. */
    private static final Map<String, String> SHELL = Map.ofEntries(
            Map.entry("/etc/resolv.conf", "put back by the same command, if at all"),
            Map.entry("/etc/resolvconf.conf", "put back by the same command, if at all"),
            Map.entry("\"$1/$n\" \"$2/$n\"", "the way back: the copy stays"),
            Map.entry("\\\"$1\\\"/my.cnf /usr/local/etc", "the way back: the copy stays"),
            Map.entry("\\\"$1\\\"/my.cnf \\\"$2\\\"", "the way back: the copy stays"),
            Map.entry("\\\"$1\\\"/nginx.conf \\\"$2\\\"", "the way back: the copy stays"),
            Map.entry("\\\"$1\\\"/nginx-\\\"$2\\\"", "the way back: the copy stays"),
            Map.entry("\\\"$1\\\"/config.inc.php", "the way back: the copy stays"),
            Map.entry("30, copy, mainCf", "the way back: the copy stays"),
            Map.entry("etc-2.4-refused", "the way back: the copy stays"),
            Map.entry("cp -p \" + v", "a command that is only shown"),
            Map.entry("\\\"$1\\\"/. \\\"$2\\\"/", "a copy to work on"),
            Map.entry("\\\"$1\\\"/. \\\"$t\\\"/", "a copy to work on"),
            Map.entry("tar -cHzf", "the whole disk is written out before anything is deleted"),
            Map.entry("cp -RPp \"$m/$i\"", "written out before the originals are removed"),
            Map.entry("/etc.tar", "a boot environment is made after it, which writes everything out"),
            Map.entry("usr/local/etc/mysql/my.cnf \\\"$1\\\"/my.cnf", "written out with the data, before anything is removed"),
            Map.entry("/my.cnf\", SystemApi.MYCNF, backupDir", "written out with the data, before anything is removed"),
            Map.entry("\\\"$2\\\"/datadir", "written out with the data, before anything is removed"),
            Map.entry("tar -cpf - ", "from a snapshot, into a system that is not in use"));

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("diskcopy-"), a = dir.resolve("a"), b = dir.resolve("b"), l = dir.resolve("l"), c = dir.resolve("c");
        try {
            Files.writeString(a, "theirs\n");
            Files.setPosixFilePermissions(a, PosixFilePermissions.fromString("r--------"));
            DiskCopy.copy(a, b, StandardCopyOption.COPY_ATTRIBUTES);
            check("the same text, with its rights", Files.readString(b).equals("theirs\n") && PosixFilePermissions.toString(Files.getPosixFilePermissions(b)).equals("r--------"));
            boolean refused = false;
            try {
                DiskCopy.copy(a, b);
            } catch (FileAlreadyExistsException e) {
                refused = true;
            }
            check("never over a file that is there, unless told", refused);
            Files.delete(b);
            DiskCopy.write(b, "as it was\n".getBytes(java.nio.charset.StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            check("a text kept: written, and only where nothing is when asked so", Files.readString(b).equals("as it was\n"));
            Files.createSymbolicLink(l, Path.of("nowhere"));
            DiskCopy.copy(l, c, LinkOption.NOFOLLOW_LINKS);
            check("a link is copied as a link", Files.isSymbolicLink(c) && Files.readSymbolicLink(c).toString().equals("nowhere"));
        } finally {
            for (Path p : List.of(a, b, l, c, dir)) Files.deleteIfExists(p);
        }

        Pattern shell = Pattern.compile("(?<![\\w/.-])(cp -[A-Za-z]*[pR]|tar -c|mv \"?\\$\\{?(WORK|TMP|tmp|t)\\b)"), out = Pattern.compile("\\bf?sync\\b");
        // A move out of a temporary folder is a copy too: /tmp and /var/tmp are other file systems on ZFS.
        // What was read of a file, written somewhere else before the file is changed.
        Pattern kept = Pattern.compile("Files\\.write(String)?\\((copy|b|bak|backup|kept|Path\\.of\\((MAIN_)?COPY\\)), ");
        List<String> java = new ArrayList<>(), lines = new ArrayList<>();
        int seen = 0;
        try (var walk = Files.walk(Path.of("src/main/java"))) {
            for (Path f : walk.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String name = f.getFileName().toString().replace(".java", "");
                List<String> text = Files.readAllLines(f);
                for (int i = 0; i < text.size(); i++) {
                    String s = text.get(i).strip();
                    if (s.startsWith("*") || s.startsWith("//") || s.startsWith("/*") || s.startsWith("#")) continue;
                    if (s.contains("Files.copy(") && !name.equals("DiskCopy") && !JAVA.containsKey(name) && !s.contains("(f, link, LinkOption.NOFOLLOW_LINKS"))
                        java.add(name + ":" + (i + 1));
                    if (kept.matcher(s).find()) java.add(name + ":" + (i + 1));
                    if (!shell.matcher(s).find()) continue;
                    seen++;
                    if (!out.matcher(String.join("\n", text.subList(i, Math.min(text.size(), i + 7)))).find() && SHELL.keySet().stream().noneMatch(s::contains))
                        lines.add(name + ":" + (i + 1));
                }
            }
        }
        check("every copy in Java goes through DiskCopy, or is said here why not " + java, java.isEmpty());
        check("every copy in the shell is written out, or is said here why not (" + seen + ") " + lines, seen > 5 && lines.isEmpty());
        String given = LinkTarget.shell("/x");
        check("a linked folder's copy is on the disk before the link goes", given.indexOf("cp -RHp") < given.indexOf("\n            sync\n") && given.indexOf("            sync\n") < given.indexOf("rm \"$linked\"\n")
                && given.contains("\n            sync\n"));
        System.out.println(failed == 0 ? "DiskCopyTest: all OK" : "DiskCopyTest: " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
