package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * rc.conf and Postfix's two files when somebody put a link in their place, to a file of theirs. {@code postconf -e} and
 * {@code sysrc} write a new file and give it the old one's name: the link was gone, and the file it led to never knew of the
 * change (measured on 29/12/2026; sysrc also gives the new file the link's own permissions, 0755). After a command that may
 * have done so, what it wrote goes in the file of theirs, and the link comes back. Where {@link LinkTarget} refuses that
 * file, the link comes back all the same and the command counts as failed, with the reason; so it does when the link refused is the
 * folder they are in, and the file says again what it said. In that folder what a script or a package wrote stays: they take minutes,
 * and in them somebody may have changed the file by hand. The same class in both panels.
 *
 * <p>When the power goes in those minutes, or the program is killed, nobody is there to put the link back: on 30/12/2026 a server
 * whose installation was cut started again with a file of its own as rc.conf, and what the installation had turned on was not in the
 * file of theirs. So each link has a trace on the disk while a command may replace it, and the next command that looks after the
 * links puts right first what a trace nobody holds any more tells of.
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

    /** The links of the commands under way, one file each, locked by the program that runs the command. */
    private static final Path TRACES = TURN.resolveSibling("links-at-work");

    /** This program's own traces: never opened a second time, or the lock would go with the first of the two that is closed. */
    private static final Map<Path, Path> MINE = new ConcurrentHashMap<>();

    /**
     * sysrc makes its new file in /tmp, another file system on every FreeBSD installed on ZFS, and its {@code mv} is then a copy: with the
     * power gone in the next seconds rc.conf came back EMPTY, a link or not, and the server started without its name and its network
     * (measured on 30/12/2026). Made in /etc, it takes its name in one instant with its text. This function for the scripts, at their
     * beginning; {@link #beside} for the commands.
     */
    public static final String SYSRC = "sysrc() { TMPDIR=/etc /usr/sbin/sysrc \"$@\"; }\n";

    // FreeBSD writes it at every start: what was made after it is not of a command that a power cut stopped. A variable for the tests.
    static Path started = Path.of("/var/run/dmesg.boot");

    private static final Logger LOGGER = Logger.getLogger(LinkKept.class.getName());

    /** Two at once on the same link: the second one's change would be lost between the first one's and the link put back. */
    private static final ReentrantLock ONE = new ReentrantLock();

    /** The links that gave their place to a file of the panel's because somebody asked for it, and when (nanoTime). */
    private static final Map<Path, Long> GIVEN = new ConcurrentHashMap<>();

    private final long began = System.nanoTime();
    private final List<Link> links = new ArrayList<>();
    private final Map<Path, FileChannel> traces = new HashMap<>();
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
        putRight();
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
        k.trace();
        return k;
    }

    /** Before a program is started, whoever starts it: sysrc, or a line of shell that has it, makes its new file in /etc ({@link #SYSRC}). */
    public static void beside(ProcessBuilder pb) {
        List<String> c = pb.command();
        if (c.isEmpty()) return;
        String first = c.getFirst().substring(c.getFirst().lastIndexOf('/') + 1);
        if (first.equals("sysrc")) pb.environment().put("TMPDIR", "/etc");
        else if (first.equals("sh") && c.size() > 2 && c.get(1).equals("-c") && c.get(2).contains("sysrc ") && !c.get(2).startsWith(SYSRC)) {
            List<String> words = new ArrayList<>(c);
            words.set(2, SYSRC + c.get(2));
            pb.command(words);
        }
    }

    /** Nothing there, or a file with nothing in it: what a cut leaves of a file that came from another file system. */
    private static boolean nothing(Path f) throws IOException {
        return !Files.exists(f, LinkOption.NOFOLLOW_LINKS) || Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS) && Files.size(f) == 0;
    }

    /** On the disk before the command starts: what each link says, and a fingerprint of the file it leads to. */
    private void trace() {
        // Without the panel's folder (the menu's first page) there is no installation to cut yet.
        if (links.stream().noneMatch(l -> l.to != null) || !Files.isDirectory(TRACES.getParent())) return;
        if (late) take();      // a quick one has it already
        try {
            if (!Files.isDirectory(TRACES, LinkOption.NOFOLLOW_LINKS))
                Files.createDirectory(TRACES, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            for (Link l : links) {
                if (l.to == null) continue;
                Path t = TRACES.resolve(UUID.randomUUID().toString());
                MINE.put(t, l.file);
                FileChannel c = FileChannel.open(t, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                traces.put(t, c);
                c.tryLock();
                c.write(ByteBuffer.wrap(new JSONObject().put("link", l.file.toString()).put("to", l.to.toString())
                        .put("was", l.target == null ? "" : fingerprint(l.target)).toString().getBytes(StandardCharsets.UTF_8)));
                // A quick one ends in the same instant for the disk too; a script's own changes may get there before this.
                if (late) c.force(true);
            }
        } catch (IOException e) {
            LOGGER.log(LinkTarget.level(e), "[LinkKept] no trace of the links on the disk, a power cut now would leave files in their place: {0}", e.getMessage());
        } finally {
            if (late) leave();
        }
    }

    /** The command is over, and its links are in their place. */
    private void untrace() {
        traces.forEach((t, c) -> {
            try (c) {
                Files.deleteIfExists(t);
            } catch (IOException e) {
                // nobody holds it any more: the link is in its place, and there is nothing to put right
            }
            MINE.remove(t);
        });
        traces.clear();
    }

    /** What a power cut, or a program killed, left halfway: the traces nobody holds. */
    private static void putRight() {
        List<Path> left = others();
        if (left.isEmpty()) return;
        LinkKept k = new LinkKept();
        k.take();
        try {
            for (Path t : left) {
                try (FileChannel c = FileChannel.open(t, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                    if (c.tryLock() == null) continue;
                    ByteBuffer text = ByteBuffer.allocate((int) c.size());
                    while (text.hasRemaining() && c.read(text) > 0) continue;
                    JSONObject o = new JSONObject(new String(text.array(), StandardCharsets.UTF_8));
                    putRight(Path.of(o.getString("link")), Path.of(o.getString("to")), o.getString("was"), Files.getLastModifiedTime(t));
                    Files.deleteIfExists(t);
                } catch (NoSuchFileException e) {
                    // its command ended meanwhile
                } catch (JSONException e) {
                    Files.deleteIfExists(t);     // cut while it was being written: its command had not started
                }
            }
        } catch (IOException e) {
            LOGGER.log(LinkTarget.level(e), "[LinkKept] a link a power cut had taken away is not put back: {0}", e.getMessage());
        } finally {
            k.leave();
        }
    }

    private static void putRight(Path file, Path to, String was, FileTime trace) throws IOException {
        // The last step of a sysrc somebody runs by hand is not one instant, from /tmp: the cut may leave nothing there, or an empty file.
        boolean gone = nothing(file);
        if (!files.contains(file) || !gone && !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return;
        FileTime born = gone ? null : Files.readAttributes(file, PosixFileAttributes.class).creationTime();
        if (!gone && Files.exists(started)) {
            FileTime start = Files.getLastModifiedTime(started);
            if (trace.compareTo(start) < 0 && born.compareTo(start) > 0) {
                LOGGER.log(Level.INFO, "[LinkKept] {0} was a link to {1} when a command was cut halfway, and was replaced since then: it stays as it is",
                        new Object[]{file, to});
                return;
            }
        }
        Path back = file.resolveSibling("." + file.getFileName() + ".link"), target = null;
        Files.deleteIfExists(back);
        Files.createSymbolicLink(back, to);
        try {
            try { target = LinkTarget.of(back); } catch (LinkTarget.Refused e) { target = null; }
            // What sysrc adds goes through the link, until the first value it changes puts a file in its place: theirs may be another than before
            // the command, but not newer than that file (30/12/2026; its birth is in whole seconds here).
            // The two the same: cut just before the link came back.
            if (target != null && !gone && !fingerprint(target).equals(was) && !fingerprint(target).equals(fingerprint(file))
                    && ((FileTime) Files.getAttribute(target, "unix:ctime")).toInstant().isAfter(born.toInstant().plusSeconds(1))) {
                LOGGER.log(Level.INFO, "[LinkKept] {0} was a link to {1} until a command was cut halfway; that file was changed since then: both stay as they are",
                        new Object[]{file, to});
                return;
            }
            if (target != null && !gone) write(target, Files.readAllBytes(file));
            Files.move(back, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            LOGGER.log(Level.INFO, "[LinkKept] {0} is a link to {1} again, after a command cut halfway", new Object[]{file, to});
        } catch (NoSuchFileException e) {
            // the file it led to is not there any more: what is here stays
        } finally {
            Files.deleteIfExists(back);
        }
    }

    private static List<Path> others() {
        if (!Files.isDirectory(TRACES, LinkOption.NOFOLLOW_LINKS)) return List.of();
        try (var all = Files.list(TRACES)) {
            return all.filter(t -> !MINE.containsKey(t)).toList();
        } catch (IOException e) {
            return List.of();
        }
    }

    private static String fingerprint(Path file) throws IOException {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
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
            // Nor does a command that is cut from now on: its trace of this link goes.
            for (Path t : others()) {
                try {
                    if (Files.readString(t).contains("\"link\":" + JSONObject.quote(link.toString()))) Files.deleteIfExists(t);
                } catch (NoSuchFileException e) {
                    // its command ended meanwhile
                }
            }
            for (Map.Entry<Path, Path> t : MINE.entrySet()) if (t.getValue().equals(link)) Files.deleteIfExists(t.getKey());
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
                // One of the two programs, stopped in the middle of its last step: nothing there. A script may have taken the link away on purpose.
                boolean gone = !Files.exists(l.file, LinkOption.NOFOLLOW_LINKS);
                if (Files.isSymbolicLink(l.file) || (gone ? late || l.to == null : !Files.isRegularFile(l.file))) continue;
                if (l.to != null && GIVEN.containsKey(l.file) && GIVEN.get(l.file) - began > 0) continue;
                try {
                    if (l.to == null) {
                        if (Arrays.equals(Files.readAllBytes(l.file), l.was)) continue;
                        write(l.file, l.was);
                        wrong = l.refused;
                        continue;
                    }
                    if (l.target == null) wrong = l.refused;
                    else if (!nothing(l.file)) write(l.target, Files.readAllBytes(l.file));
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
            untrace();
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
