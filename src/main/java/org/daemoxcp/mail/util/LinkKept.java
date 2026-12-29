package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * rc.conf and Postfix's two files when somebody put a link in their place, to a file of theirs. {@code postconf -e} and
 * {@code sysrc} write a new file and give it the old one's name: the link was gone, and the file it led to never knew of the
 * change (measured on 29/12/2026; sysrc also gives the new file the link's own permissions, 0755). After a command that may
 * have done so, what it wrote goes in the file of theirs, and the link comes back. Where {@link LinkTarget} refuses that
 * file, the link comes back all the same and the command counts as failed, with the reason. The same class in both panels.
 */
public final class LinkKept {

    // A variable only so that the tests have files of their own.
    static List<Path> files = List.of(Path.of("/etc/rc.conf"), Path.of("/etc/rc.conf.local"),
            Path.of("/usr/local/etc/postfix/main.cf"), Path.of("/usr/local/etc/postfix/master.cf"));

    /** One such link: what it says, the file it leads to, or why that one is not written. */
    private record Link(Path file, Path to, Path target, String refused) {}

    /** Two at once on the same link: the second one's change would be lost between the first one's and the link put back. */
    private static final ReentrantLock ONE = new ReentrantLock();

    private final List<Link> links = new ArrayList<>();
    private boolean held;

    private LinkKept() {}

    /** Before a command, whatever it is: looks only when it names one of the two programs, or runs a script. */
    public static LinkKept before(List<String> cmd) {
        LinkKept k = new LinkKept();
        if (cmd == null || cmd.stream().noneMatch(w -> w != null && (w.contains("sysrc") || w.contains("postconf") || w.endsWith(".sh")))) return k;
        if (files.stream().noneMatch(Files::isSymbolicLink)) return k;
        try {
            k.held = ONE.tryLock(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        for (Path f : files) {
            if (!Files.isSymbolicLink(f) || !Files.exists(f)) continue;
            try {
                Path to = Files.readSymbolicLink(f), target = null;
                String refused = null;
                try { target = LinkTarget.of(f); } catch (IOException e) { refused = e.getMessage(); }
                k.links.add(new Link(f, to, target, refused));
            } catch (IOException e) {
                // taken away in this very instant: there is no link to keep
            }
        }
        return k;
    }

    /** Those that lead where the panel does not write, for whoever is about to need them: "/etc/rc.conf (/home/ann)". */
    public static List<String> refused() {
        List<String> out = new ArrayList<>();
        for (Path f : files) {
            try {
                LinkTarget.of(f);
            } catch (LinkTarget.Refused e) {
                out.add(f + " (" + e.folder + ")");
            } catch (IOException e) {
                out.add(f.toString());
            }
        }
        return out;
    }

    /** After it, always: the links it replaced are put back. Null, or why what it wrote is not in the files they lead to. */
    public String after() {
        String wrong = null;
        try {
            for (Link l : links) {
                if (Files.isSymbolicLink(l.file) || !Files.isRegularFile(l.file)) continue;
                try {
                    if (l.target == null) wrong = l.refused;
                    else write(l.target, Files.readAllBytes(l.file));
                    Path back = l.file.resolveSibling("." + l.file.getFileName() + ".link");
                    Files.deleteIfExists(back);
                    Files.createSymbolicLink(back, l.to);
                    Files.move(back, l.file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException e) {
                    wrong = l.file + " was a link to " + l.to + " and is a file now: " + e;
                }
            }
        } finally {
            if (held) ONE.unlock();
            held = false;
            links.clear();
        }
        return wrong;
    }

    /** Beside it and moved over it, with the owner and the permissions it has. */
    private static void write(Path file, byte[] text) throws IOException {
        if (Arrays.equals(Files.readAllBytes(file), text)) return;
        PosixFileAttributes a = Files.readAttributes(file, PosixFileAttributes.class);
        Path half = file.resolveSibling("." + file.getFileName() + ".new");
        Files.deleteIfExists(half);
        Files.createFile(half, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.write(half, text);
        PosixFileAttributeView v = Files.getFileAttributeView(half, PosixFileAttributeView.class);
        v.setOwner(a.owner());
        v.setGroup(a.group());
        v.setPermissions(a.permissions());
        Files.move(half, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
