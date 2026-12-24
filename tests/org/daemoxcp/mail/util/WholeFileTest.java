package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.stream.Stream;

/**
 * WholeFile: a configuration file is the new one, whole, or the one of before, whole; its owner, group and permissions
 * stay. As root on FreeBSD also with a disk that is really full (a memory disk of 4 MB) and with another owner.
 */
public class WholeFileTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String mode(Path p) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS));
    }

    static List<String> names(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    static int run(String... cmd) throws Exception {
        return new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start().waitFor();
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("whole-file");
        try {
            Path conf = Files.writeString(dir.resolve("main.cf"), "old\n");
            Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("rw-r-----"));
            Object before = Files.readAttributes(conf, "unix:ino").get("ino");
            WholeFile.write(conf, "new\n");
            check("replaced, its permissions the same, nothing beside it", Files.readString(conf).equals("new\n") && mode(conf).equals("rw-r-----")
                    && names(dir).equals(List.of("main.cf")));
            check("  in one move: another file at the same name", !before.equals(Files.readAttributes(conf, "unix:ino").get("ino")));
            WholeFile.write(conf, List.of("a", "b"));
            check("lines: each with its end, as Files.write", Files.readString(conf).equals("a\nb\n"));
            WholeFile.write(conf, new byte[0]);
            check("empty on purpose: empty", Files.size(conf) == 0);

            Path made = dir.resolve("new.conf"), same = Files.writeString(dir.resolve("same.conf"), "x");
            WholeFile.write(made, "x");
            check("a file not there yet: made, with the permissions any new file gets (" + mode(made) + ")", mode(made).equals(mode(same)));

            Path link = Files.createSymbolicLink(dir.resolve("link.conf"), conf);
            WholeFile.write(link, "through the link\n");
            check("a link: what it leads to is replaced, the link stays", Files.isSymbolicLink(link) && Files.readString(conf).equals("through the link\n")
                    && mode(conf).equals("rw-r-----"));

            Path folder = Files.createDirectory(dir.resolve("folder"));
            boolean refused = false;
            try { WholeFile.write(folder, "x"); } catch (IOException e) { refused = true; }
            check("a folder in its place: refused", refused && Files.isDirectory(folder));

            Path closed = Files.createDirectory(dir.resolve("closed"));
            Path inside = Files.writeString(closed.resolve("own.conf"), "old");
            Files.setPosixFilePermissions(closed, PosixFilePermissions.fromString("r-xr-xr-x"));
            WholeFile.write(inside, "new");
            check("in a folder where no file may be made: written in place", Files.readString(inside).equals("new") && names(closed).equals(List.of("own.conf")));
            Files.setPosixFilePermissions(closed, PosixFilePermissions.fromString("rwx------"));

            if ("root".equals(System.getProperty("user.name")) && System.getProperty("os.name").equals("FreeBSD")) asRoot(dir);
            else System.out.println("  NOT TRIED the full disk and another owner: root on FreeBSD only");
        } finally {
            try (Stream<Path> s = Files.walk(dir)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void asRoot(Path dir) throws Exception {
        Path conf = Files.writeString(dir.resolve("service.conf"), "old");
        run("/usr/sbin/chown", "nobody:mail", conf.toString());
        Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("rw-r-----"));
        WholeFile.write(conf, "new");
        PosixFileAttributes a = Files.readAttributes(conf, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        check("another owner and group: they stay", a.owner().getName().equals("nobody") && a.group().getName().equals("mail") && mode(conf).equals("rw-r-----")
                && Files.readString(conf).equals("new"));

        Path disk = Files.createDirectory(dir.resolve("disk"));
        if (run("/sbin/mdmfs", "-s", "4m", "md97", disk.toString()) != 0) {
            check("a disk of 4 MB made", false);
            return;
        }
        try {
            Path cf = Files.writeString(disk.resolve("main.cf"), "myhostname = mail.example.com\n");
            try (java.io.OutputStream out = Files.newOutputStream(disk.resolve("filler"))) {
                byte[] block = new byte[4096];
                while (true) out.write(block);
            } catch (IOException full) {
                // the disk is full: what was wanted
            }
            boolean said = false;
            try { WholeFile.write(cf, "x".repeat(200_000)); } catch (IOException e) { said = true; }
            check("the disk really full: said, and the file of before is whole", said && Files.readString(cf).equals("myhostname = mail.example.com\n"));
            try (DirectoryStream<Path> left = Files.newDirectoryStream(disk, ".main.cf.*")) {
                check("  nothing half written left beside it", !left.iterator().hasNext());
            }
        } finally {
            run("/sbin/umount", "-f", disk.toString());
            run("/sbin/mdconfig", "-d", "-u", "97");
        }
    }
}
