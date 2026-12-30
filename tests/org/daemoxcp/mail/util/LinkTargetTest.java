package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;

/** {@link LinkTarget}, as root: where what is written goes, and the links that are refused. */
public class LinkTargetTest {

    private static int failed;

    private static void check(String what, boolean ok) {
        if (!ok) failed++;
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
    }

    private static String refused(Path file) {
        try {
            return "written in " + LinkTarget.of(file);
        } catch (IOException e) {
            return e.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("link-target").toRealPath();
        try {
            Path etc = Files.createDirectories(dir.resolve("etc")), git = Files.createDirectories(dir.resolve("git/etc")), theirs = Files.createDirectory(dir.resolve("theirs"));
            for (Path p : new Path[] {dir, etc, git, git.getParent()}) Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
            Path file = Files.writeString(git.resolve("a.conf"), "mine\n"), plain = Files.writeString(etc.resolve("plain.conf"), "x\n");
            check("no link: the file itself", LinkTarget.of(plain).equals(plain));
            check("a file not there yet: the same", LinkTarget.of(etc.resolve("new.conf")).equals(etc.resolve("new.conf")));
            Path link = Files.createSymbolicLink(etc.resolve("a.conf"), file);
            check("a link: what it leads to", LinkTarget.of(link).equals(file));
            check("a relative one too", LinkTarget.of(Files.createSymbolicLink(etc.resolve("b.conf"), Path.of("../git/etc/a.conf"))).equals(file));
            Files.createSymbolicLink(dir.resolve("way"), git);
            check("through a folder that is a link", LinkTarget.of(Files.createSymbolicLink(etc.resolve("c.conf"), dir.resolve("way/a.conf"))).equals(file));
            check("a link to a link", LinkTarget.of(Files.createSymbolicLink(etc.resolve("d.conf"), link)).equals(file));
            Path nowhere = Files.createSymbolicLink(etc.resolve("e.conf"), dir.resolve("missing"));
            check("one that leads nowhere: itself", LinkTarget.of(nowhere).equals(nowhere));
            check("one to a folder: refused", refused(Files.createSymbolicLink(etc.resolve("f.conf"), git)).contains("not a file"));

            check("a folder that is a link: the file where it is", LinkTarget.of(dir.resolve("way/a.conf")).equals(file) && LinkTarget.of(dir.resolve("way/new.conf")).equals(git.resolve("new.conf")));
            check("  the link somebody made: the folder, once the file is there", dir.resolve("way").equals(LinkTarget.link(dir.resolve("way/a.conf"))) && LinkTarget.link(dir.resolve("way/new.conf")) == null);
            check("  or the file itself; none for a plain one", link.equals(LinkTarget.link(link)) && LinkTarget.link(plain) == null && nowhere.equals(LinkTarget.link(nowhere)));
            Path moved = Files.createDirectories(dir.resolve("disk/etc/app")), disk = Files.createDirectories(dir.resolve("s"));
            Files.writeString(moved.resolve("x"), "x\n");
            Files.createSymbolicLink(disk.resolve("etc"), dir.resolve("disk/etc"));
            check("  a folder of the system on another disk is nobody's configuration", LinkTarget.link(disk.resolve("etc/app/x")) == null && LinkTarget.of(disk.resolve("etc/app/x")).equals(disk.resolve("etc/app/x")));

            // An installation: a copy in the place of each link, theirs as it was
            Path conf = Files.createDirectory(dir.resolve("conf")), own = Files.createDirectory(dir.resolve("own"));
            Files.writeString(own.resolve("in.conf"), "in\n");
            Files.createSymbolicLink(own.resolve("inner"), Path.of("in.conf"));
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r-----"));
            Files.createSymbolicLink(conf.resolve("file"), file);
            Files.createSymbolicLink(conf.resolve("folder"), own);
            Files.createSymbolicLink(conf.resolve("lost"), dir.resolve("missing"));
            Files.writeString(conf.resolve("plain"), "plain\n");
            // A program of theirs that runs as its owner, in the folder; and a copy left by an attempt cut before it was put in place.
            Path runs = Files.writeString(own.resolve("runs"), "#!/bin/sh\n");
            Files.setAttribute(runs, "unix:mode", 06755);
            Files.createDirectory(conf.resolve("cut.unlinked"));
            Files.writeString(conf.resolve("cut.unlinked/copy"), "whole\n");
            Path script = Files.writeString(dir.resolve("unlink.sh"), "set -e\n" + LinkTarget.shell(conf + "/file", conf + "/folder", conf + "/folder/in.conf", conf + "/lost", conf + "/plain", conf + "/none", conf + "/cut")
                    + "echo new > " + conf + "/file; echo new > " + conf + "/folder/in.conf\n");
            Process p = new ProcessBuilder("/bin/sh", script.toString()).redirectErrorStream(true).start();
            String said = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            check("an installation over links: done, and said", p.waitFor() == 0 && said.contains(conf + "/file was a link: " + file) && said.contains(conf + "/folder was a link: " + own) && !said.contains("plain"));
            check("  their file and their folder are as they were", Files.readString(file).equals("mine\n") && Files.readString(own.resolve("in.conf")).equals("in\n"));
            check("  what is written goes into the copies, with the rights of theirs", Files.readString(conf.resolve("file")).equals("new\n") && Files.readString(conf.resolve("folder/in.conf")).equals("new\n")
                    && !Files.isSymbolicLink(conf.resolve("file")) && !Files.isSymbolicLink(conf.resolve("folder"))
                    && PosixFilePermissions.toString(Files.getPosixFilePermissions(conf.resolve("file"))).equals("rw-r-----"));
            check("  a link inside a folder is still one, one that led nowhere is gone, nothing is left over", Files.isSymbolicLink(conf.resolve("folder/inner"))
                    && !Files.exists(conf.resolve("lost"), java.nio.file.LinkOption.NOFOLLOW_LINKS) && Files.readString(conf.resolve("plain")).equals("plain\n") && conf.toFile().list().length == 4);
            check("  a program that runs as its owner does not in the copy, which is root's; theirs still does", ((int) Files.getAttribute(conf.resolve("folder/runs"), "unix:mode") & 07777) == 0755
                    && ((int) Files.getAttribute(conf.resolve("folder/runs"), "unix:uid")) == 0 && ((int) Files.getAttribute(runs, "unix:mode") & 07777) == 06755);
            check("  the copy of an attempt cut before it was put in place is there now", Files.readString(conf.resolve("cut")).equals("whole\n"));

            // A folder of another user, holding first the file, then a link to one of root's
            var nobody = dir.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("nobody");
            Files.writeString(theirs.resolve("g.conf"), "x\n");
            Files.createSymbolicLink(theirs.resolve("h.conf"), file);
            Files.setOwner(theirs, nobody);
            check("a file in a folder of another user: refused, and it says which", refused(Files.createSymbolicLink(etc.resolve("g.conf"), theirs.resolve("g.conf"))).contains(theirs + ", on the way"));
            check("a link of root's to one another user can change: refused", refused(Files.createSymbolicLink(etc.resolve("h.conf"), theirs.resolve("h.conf"))).contains(theirs + ", on the way"));
            check("the link itself in such a folder: refused", refused(theirs.resolve("h.conf")).contains(theirs + ", on the way"));
            Files.createSymbolicLink(dir.resolve("app"), theirs);
            check("a folder that is a link to one of another user: refused, for a new file too", refused(dir.resolve("app/g.conf")).contains("is in a folder that is a link, and " + theirs)
                    && refused(dir.resolve("app/new.conf")).contains(theirs + ", on the way"));
            Files.setPosixFilePermissions(git, PosixFilePermissions.fromString("rwxrwxrwx"));
            check("a folder everybody writes in: refused", refused(link).contains(git + ", on the way"));
        } finally {
            try (var all = Files.walk(dir)) { all.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete()); }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
