package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * rc.conf and Postfix's two files when somebody put a link in their place, to a file of theirs. {@code postconf -e} and
 * {@code sysrc} write a new file and give it the old one's name: the link was gone, and the file it led to never knew of the
 * change (measured on 29/12/2026; sysrc also gives the new file the link's own permissions, 0755). After a command that may
 * have done so, what it wrote goes in the file of theirs, and the link comes back. Where {@link LinkTarget} refuses that
 * file, the link comes back all the same and the command counts as failed, with the reason; so it does when the link refused is the
 * folder they are in, and the file says again what it said. In that folder what a script or a package wrote stays: they take minutes,
 * and in them somebody may have changed the file by hand. The same class in both panels.
 */
public final class LinkKept {

    // A variable only so that the tests have files of their own.
    static List<Path> files = List.of(Path.of("/etc/rc.conf"), Path.of("/etc/rc.conf.local"),
            Path.of("/usr/local/etc/postfix/main.cf"), Path.of("/usr/local/etc/postfix/master.cf"));

    /** The panel and the terminal's menu are two programs: one at a time in this file, each time a link is there to keep. */
    private static final Path TURN = Path.of(System.getProperty("daemoxcp.by.hand.dir", "/var/db/daemoxcp-mail"), "links.lock");

    /**
     * One such link: what it says, the file it leads to, or why that one is not written. Of a file whose folder is the link nothing is
     * replaced: only when it is refused it is here, with no link of its own ({@code to}) and with what it said before the command; not
     * for a script or a package, in whose minutes somebody may have changed the file by hand.
     */
    private record Link(Path file, Path to, Path target, String refused, byte[] was) {}

    /** Two at once on the same link: the second one's change would be lost between the first one's and the link put back. */
    private static final ReentrantLock ONE = new ReentrantLock();

    /** The links that gave their place to a file of the panel's because somebody asked for it, and when (nanoTime). */
    private static final Map<Path, Long> GIVEN = new ConcurrentHashMap<>();

    private final long began = System.nanoTime();
    private final List<Link> links = new ArrayList<>();
    private boolean held, late;
    private FileChannel turn;

    private LinkKept() {}

    /** Before a command, whatever it is: looks only when it names one of the two programs, or runs a script; a package may run them too. */
    public static LinkKept before(List<String> cmd) {
        LinkKept k = new LinkKept();
        if (cmd == null) return k;
        boolean theTwo = cmd.stream().anyMatch(w -> w != null && (w.contains("sysrc") || w.contains("postconf")));
        boolean script = cmd.stream().anyMatch(w -> w != null && w.endsWith(".sh"));
        boolean packages = !theTwo && !script && cmd.stream().anyMatch(w -> w != null && PKG.matcher(w).find());
        if (!theTwo && !script && !packages) return k;
        k.late = !theTwo;
        if (files.stream().noneMatch(f -> Files.isWritable(f.getParent()))) return k;   // the web part, not root: it can replace nothing
        if (files.stream().allMatch(f -> LinkTarget.link(f) == null)) return k;
        // Packages take minutes, and so does a script (acme.sh asking for a certificate): nobody waits for them, and what they
        // replaced is put right in an instant at the end.
        if (!k.late) k.take();
        for (Path f : files) {
            if (LinkTarget.link(f) == null || !Files.exists(f)) continue;
            try {
                Path to = Files.isSymbolicLink(f) ? Files.readSymbolicLink(f) : null, target = null;
                String refused = null;
                try { target = LinkTarget.of(f); } catch (IOException e) { refused = e.getMessage(); }
                if (to != null || refused != null && !k.late) k.links.add(new Link(f, to, target, refused, to != null ? null : Files.readAllBytes(f)));
            } catch (IOException e) {
                // taken away in this very instant: there is no link to keep
            }
        }
        return k;
    }

    /**
     * A link's place taken by a file, on purpose: no command that began before puts the link back, nor writes through it what is in the
     * file now (on 29/12/2026 a reading of rc.conf that ended just after did both).
     */
    public static void replace(Path link, Path file) throws IOException {
        LinkKept k = new LinkKept();
        k.take();
        try {
            Files.move(file, link, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            GIVEN.put(link, System.nanoTime());
        } finally {
            k.leave();
        }
    }

    /** The link put back in its place, after {@link #replace}: from now on it is kept as before. */
    public static void giveBack(Path link, Path kept) throws IOException {
        LinkKept k = new LinkKept();
        k.take();
        try {
            Files.move(kept, link, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            GIVEN.remove(link);
        } finally {
            k.leave();
        }
    }

    private static final Pattern PKG = Pattern.compile("(^|[^A-Za-z0-9_-])pkg(-static)?($|[^A-Za-z0-9_-])");

    private void take() {
        try {
            held = ONE.tryLock(60, TimeUnit.SECONDS);
            if (!held) return;
            turn = FileChannel.open(TURN, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            for (int i = 0; i < 600 && turn.tryLock() == null; i++) Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException e) {
            // no folder of the panel's yet: the menu, before the installation, and nobody else runs
        }
    }

    private void leave() {
        try {
            if (turn != null) turn.close();
        } catch (IOException e) {
            // its lock goes with the program, at the latest
        }
        turn = null;
        if (held) ONE.unlock();
        held = false;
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
            if (late && links.stream().anyMatch(l -> !Files.isSymbolicLink(l.file))) take();
            for (Link l : links) {
                if (Files.isSymbolicLink(l.file) || !Files.isRegularFile(l.file)) continue;
                if (l.to != null && GIVEN.containsKey(l.file) && GIVEN.get(l.file) - began > 0) continue;
                try {
                    if (l.to == null) {
                        if (Arrays.equals(Files.readAllBytes(l.file), l.was)) continue;
                        write(l.file, l.was);
                        wrong = l.refused;
                        continue;
                    }
                    if (l.target == null) wrong = l.refused;
                    else write(l.target, Files.readAllBytes(l.file));
                    Path back = l.file.resolveSibling("." + l.file.getFileName() + ".link");
                    Files.deleteIfExists(back);
                    Files.createSymbolicLink(back, l.to);
                    Files.move(back, l.file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException e) {
                    wrong = l.to == null ? l.refused + ", and what the command wrote there is not taken back: " + e
                            : l.file + " was a link to " + l.to + " and is a file now: " + e;
                }
            }
        } finally {
            leave();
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
