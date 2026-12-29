package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;

/**
 * Where a configuration file is written when somebody put a link in its place, to a file of theirs (their configuration
 * kept in git, for one): there, so that the link and the file stay what they made. Only through folders of root's that
 * nobody else can change, at every step: elsewhere whoever owns the folder would choose what root writes over. The same
 * class in both panels.
 */
public final class LinkTarget {

    private LinkTarget() {}

    /** What the link leads to goes through a folder that is not root's alone. */
    public static final class Refused extends IOException {
        public final Path file, folder;

        Refused(Path file, Path folder) {
            super(file + " is a link, and " + folder + ", on the way to its file, is not root's alone: not written");
            this.file = file;
            this.folder = folder;
        }
    }

    /** The file itself when it is no link, or one that leads nowhere; otherwise what it leads to, or an error that says which folder is not root's alone. */
    public static Path of(Path file) throws IOException {
        if (!Files.isSymbolicLink(file) || !Files.exists(file)) return file;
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
        if (!Files.isRegularFile(at, LinkOption.NOFOLLOW_LINKS)) throw new IOException(file + " is a link to something that is not a file: not written");
        return at;
    }

    /**
     * For an installation, which writes its files from the start: the lines of sh(1) that put in the place of each link a copy
     * of what it leads to. What is written next goes there, and somebody's own file or folder stays as it is.
     */
    public static String shell(String... paths) {
        return """
                # A file or a folder of the configuration that is a link to somebody's own: a copy takes the link's place, so that
                # what is written from here on goes there, and theirs stays as it is.
                for linked in %s; do
                    [ -L "$linked" ] || continue
                    if [ -e "$linked" ]; then
                        rm -rf "$linked.unlinked"
                        cp -RHp "$linked" "$linked.unlinked" || exit 1
                        echo "  $linked was a link: $(readlink -f "$linked") stays as it is, a copy of it takes the link's place"
                    fi
                    rm "$linked"
                    [ ! -e "$linked.unlinked" ] || mv "$linked.unlinked" "$linked"
                done
                """.formatted(String.join(" ", paths));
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
