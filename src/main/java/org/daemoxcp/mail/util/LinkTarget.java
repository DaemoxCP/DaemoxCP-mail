package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.Set;

/**
 * Where a configuration file is written when somebody put a link in its place, to a file of theirs (their configuration
 * kept in git, for one): there, so that the link and the file stay what they made. Only through folders of root's that
 * nobody else can change, at every step: elsewhere whoever owns the folder would choose what root writes over. The same
 * class in both panels.
 */
public final class LinkTarget {

    private LinkTarget() {}

    /** How the log speaks of a file that was not written: where the panel does not write through a link is how the server is, not a fault. */
    public static java.util.logging.Level level(Throwable e) {
        return e instanceof Refused ? java.util.logging.Level.INFO : java.util.logging.Level.WARNING;
    }

    /** What the link leads to goes through a folder that is not root's alone. */
    public static final class Refused extends IOException {
        public final Path file, folder;

        Refused(Path file, Path folder) {
            super((Files.isSymbolicLink(file) ? file + " is a link, and " + folder + ", on the way to its file," : file + " is in a folder that is a link, and " + folder + ", on the way to it,")
                    + " is not root's alone: not written");
            this.file = file;
            this.folder = folder;
        }
    }

    /** The system's own folders: one of them that is a link, or one above them, is how the disks are laid out and nobody's configuration. */
    private static final Set<String> SYSTEM = Set.of("etc", "boot", "db", "var", "usr", "local", "home", "root", "tmp");

    private static Path onTheWay(Path file) {
        for (Path p = file.toAbsolutePath().normalize(); p.getFileName() != null && !SYSTEM.contains(p.getFileName().toString()); p = p.getParent())
            if (Files.isSymbolicLink(p)) return p;
        return null;
    }

    /** The link of somebody's that a file is, or that a folder it is in is ({@code /usr/local/etc/nginx}); null when there is none. */
    public static Path link(Path file) {
        Path link = onTheWay(file);
        return link != null && (Files.isSymbolicLink(file) || Files.exists(file)) ? link : null;
    }

    /**
     * The file itself when no link leads to it, or when it is one that leads nowhere; otherwise what it leads to, or an error that says
     * which folder is not root's alone. A file that is not there yet, in a folder that is a link, too.
     */
    public static Path of(Path file) throws IOException {
        if (onTheWay(file) == null || Files.isSymbolicLink(file) && !Files.exists(file)) return file;
        Path top = file.toAbsolutePath().getRoot(), at = top;
        Deque<Path> left = new ArrayDeque<>();
        for (Path name : file.toAbsolutePath()) left.add(name);
        for (int links = 0; !left.isEmpty(); ) {
            Path name = left.pop();
            if (name.toString().isEmpty() || name.toString().equals(".")) continue;
            if (name.toString().equals("..")) {
                if (at.getParent() != null) at = at.getParent();
                continue;
            }
            rootsAlone(at, file);
            Path next = at.resolve(name);
            if (!Files.isSymbolicLink(next)) {
                at = next;
                continue;
            }
            if (++links > 32) throw new IOException(file + " is a link that leads to too many others: not written");
            Path to = Files.readSymbolicLink(next);
            if (to.isAbsolute()) at = top;
            for (int i = to.getNameCount() - 1; i >= 0; i--) left.push(to.getName(i));
        }
        if (Files.exists(at, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(at, LinkOption.NOFOLLOW_LINKS)) throw new IOException(file + " is a link to something that is not a file: not written");
        return at;
    }

    /**
     * For an installation, which writes its files from the start: the lines of sh(1) that put in the place of each link a copy
     * of what it leads to. What is written next goes there, and somebody's own file or folder stays as it is.
     */
    public static String shell(String... paths) {
        return """
                # A file or a folder of the configuration that is a link to somebody's own: a copy takes the link's place, so that
                # what is written from here on goes there, and theirs stays as it is. The copy is root's, and only root changes it.
                for linked in %s; do
                    if [ -L "$linked" ]; then
                        rm -rf "$linked.unlinked"
                        if [ -e "$linked" ]; then
                            # Made in a folder only root enters: whoever theirs belongs to must not reach it before it is root's, and
                            # a program of theirs that runs as its owner must not become one that runs as root.
                            mkdir -m 700 "$linked.unlinked"
                            cp -RHp "$linked" "$linked.unlinked/copy" || exit 1
                            chown -RP root "$linked.unlinked/copy"
                            find "$linked.unlinked/copy" ! -type l -perm +06022 -exec chmod go-w,ug-s {} +
                            # On the disk before it takes the link's place: with the power gone in the next seconds its files would be empty.
                            sync
                            echo "  $linked was a link: $(readlink -f "$linked") stays as it is, a copy of it takes the link's place"
                        fi
                        rm "$linked"
                    fi
                    # Also the one of an attempt cut just before this line: with the link gone, the copy is whole.
                    [ -e "$linked" ] || [ ! -e "$linked.unlinked/copy" ] || mv "$linked.unlinked/copy" "$linked"
                    rm -rf "$linked.unlinked"
                done
                """.formatted(String.join(" ", paths));
    }

    /** A copy that takes the place of somebody's link is root's to change, and nobody else's, whoever theirs belongs to. */
    public static void rootsOwn(Path copy) throws IOException {
        Files.setAttribute(copy, "unix:uid", 0, LinkOption.NOFOLLOW_LINKS);
        Set<PosixFilePermission> may = Files.getPosixFilePermissions(copy, LinkOption.NOFOLLOW_LINKS);
        if (may.removeAll(Set.of(PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE))) Files.setPosixFilePermissions(copy, may);
    }

    /** Root's, and of nobody else to write: but for wheel's members, and for folders like /tmp, where nobody takes away what is another's. */
    private static void rootsAlone(Path folder, Path file) throws IOException {
        Map<String, Object> a = Files.readAttributes(folder, "unix:mode,uid,gid", LinkOption.NOFOLLOW_LINKS);
        int mode = (int) a.get("mode");
        boolean others = (mode & 02) != 0 || (mode & 020) != 0 && (int) a.get("gid") != 0;
        if ((int) a.get("uid") != 0 || others && (mode & 01000) == 0)
            throw new Refused(file, folder);
    }
}
