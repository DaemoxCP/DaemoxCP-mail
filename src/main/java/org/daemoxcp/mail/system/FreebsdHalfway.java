package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An update of FreeBSD left halfway: found, and finished, so that no server stays between two versions.
 *
 * <p>freebsd-update installs in up to three runs: the kernel, then (a release upgrade restarts here) the rest of the
 * system, then the old shared libraries taken away. What it has already done it keeps in {@code <hash>-install}, as the
 * empty files {@code kerneldone} and {@code worlddone}. While they are there, {@code freebsd-update fetch} refuses every
 * new patch ("You have a partially completed upgrade pending"). A real server was found so on 23/12/2026: a release
 * upgrade of September whose last run nobody had made, and no patch since.
 *
 * <p>The last run deletes the old release's libraries whoever uses them: before it, the panel looks for the programs that
 * still ask for one, and keeps those libraries in the folder FreeBSD's ports use for that ({@link #keptIn}).
 */
public final class FreebsdHalfway {

    private static final Logger LOGGER = Logger.getLogger(FreebsdHalfway.class.getName());

    private FreebsdHalfway() {}

    /** What is left of an update: nothing, a restart before going on, the system's files, or only the old libraries. */
    public enum Left { NOTHING, RESTART, WORLD, LIBRARIES }

    /**
     * The name freebsd-update gives this system's updates: the SHA-256 of its base folder, "/" and a line end. A jail's
     * updates are in the same folder under another name, and are not this system's.
     */
    static final String HOST = "f465c3739385890c221dff1a05e578c6cae0d0430e46996d319db7439f884336";

    /** Where the programs FreeBSD did not install are: the packages', the sites', root's. Tests put others here. */
    static List<Path> roots = List.of(Path.of("/usr/local"), Path.of("/home"), Path.of("/root"), Path.of("/opt"), Path.of("/srv"));
    /** Programs that certainly ask for the C library: if the search does not find even them, it is not believed. */
    static List<Path> known = List.of(Path.of("/usr/local/bin"), Path.of("/usr/local/sbin"));
    static String cLibrary = "libc.so.7";
    /** Where FreeBSD's ports keep the old libraries still in use; the system's loader already looks there (rc.conf). */
    static Path keptIn = Path.of("/usr/local/lib/compat/pkg");
    static String ldconfig = "/sbin/ldconfig";
    /** The system's folder, above the paths in freebsd-update's lists; tests put another here. */
    static Path base = Path.of("/");

    /** A versioned library in freebsd-update's lists ("path|type|..."), as its own last run chooses them. */
    private static final Pattern LIBRARY = Pattern.compile("^(/[^|]*/lib/[^|]*\\.so\\.[0-9]+|/lib/[^|]*\\.so\\.[0-9]+)\\|([^|]*)\\|.*");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_.+-]{1,120}");

    /** This system's update, downloaded or halfway. */
    static Path pending() {
        return OsPatchSteps.workDir.resolve(HOST + "-install");
    }

    /**
     * What is left of an update already begun. An update only downloaded, or stopped before the kernel was whole, is
     * NOTHING: freebsd-update compares every file again and puts it right by itself.
     *
     * @param installedKernel freebsd-version -k
     * @param runningKernel   uname -r
     */
    static Left left(String installedKernel, String runningKernel) {
        Path p = pending();
        if (!Files.exists(p.resolve("kerneldone"))) return Left.NOTHING;
        if (Files.exists(p.resolve("worlddone"))) return Left.LIBRARIES;
        // A release upgrade installs its files only on the new kernel: freebsd-update asks for the restart itself.
        if (Files.exists(p.resolve("kernelfirst")) && !installedKernel.equals(runningKernel)) return Left.RESTART;
        return Left.WORLD;
    }

    /** The libraries the last run takes away: in the old list, not in the new one, and still here. */
    static List<String> librariesToRemove() {
        Set<String> old = libraries(pending().resolve("INDEX-OLD"));
        old.removeAll(libraries(pending().resolve("INDEX-NEW")));
        old.removeIf(f -> !Files.exists(onDisk(f), LinkOption.NOFOLLOW_LINKS));
        return new ArrayList<>(old);
    }

    private static Path onDisk(String listed) {
        return base.resolve(listed.substring(1));
    }

    private static Set<String> libraries(Path index) {
        Set<String> out = new TreeSet<>();
        try (var lines = Files.lines(index, StandardCharsets.ISO_8859_1)) {
            lines.forEach(l -> {
                Matcher m = LIBRARY.matcher(l);
                if (m.matches() && !"d".equals(m.group(2)) && !l.startsWith("/boot/")) out.add(m.group(1));
            });
        } catch (IOException | java.io.UncheckedIOException e) {
            throw new IllegalStateException("freebsd-update's list " + index.getFileName() + " cannot be read", e);
        }
        return out;
    }

    /**
     * The search, whole or not believed: a grep that was stopped (no memory left, for example) leaves files not searched,
     * and "nobody uses it" would then be a guess. find may miss what goes away while it looks (its code 1), and nothing
     * else; on a full disk it says nothing at all (measured, 23/12/2026), so the list must end with its last line; a group of files grep could not read whole is read again one by one, and only what is gone is passed over. A variable only for the tests.
     */
    static String search = "list=$1; files=$2; shift 2; "
            + "find -H \"$@\" -type f \\( -perm +111 -o -name '*.so*' \\) -print0 > \"$files\" 2>/dev/null; "
            + "[ $? -le 1 ] || exit 3; printf '/dev/null\\0' >> \"$files\" 2>/dev/null; "
            + "[ \"$(tail -c 10 \"$files\" | tr -d '\\0')\" = /dev/null ] || exit 4; "
            + "xargs -0 sh -c 'grep -lsF -f \"$0\" -- \"$@\"; [ $? -le 1 ] && exit 0; "
            + "for f do [ -e \"$f\" ] || continue; grep -lsF -f \"$0\" -- \"$f\"; [ $? -le 1 ] || [ ! -e \"$f\" ] || exit 255; done; exit 0' "
            + "\"$list\" < \"$files\" 2>/dev/null";

    /**
     * The programs and libraries under those folders that name one of these libraries: a program linked to a library
     * holds its name as it is, and so does one that opens it by itself. Only binaries: a text that speaks of it is not
     * a user.
     */
    static List<Path> users(List<Path> folders, Set<String> names) {
        List<Path> here = folders.stream().filter(Files::isDirectory).toList();
        if (names.isEmpty() || here.isEmpty()) return List.of();
        for (String n : names) if (!NAME.matcher(n).matches()) throw new IllegalStateException("a library's name of another shape");
        Path list = null, files = null;
        try {
            list = Files.createTempFile("old-libraries", ".txt", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.write(list, names);
            files = Files.createTempFile("old-libraries", ".files", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            List<String> values = new ArrayList<>(List.of(list.toString(), files.toString()));
            for (Path f : here) values.add(f.toString());
            Shell.Result r = Shell.runShellWith(Duration.ofMinutes(15), search, values.toArray(new String[0]));
            if (r.timedOut()) throw new IllegalStateException("the search for who uses the old libraries did not end in time");
            if (!r.success()) throw new IllegalStateException("the search for who uses the old libraries stopped halfway (exit " + r.exitCode() + ")");
            return r.output().lines().map(String::trim).filter(l -> l.startsWith("/")).distinct().map(Path::of).filter(FreebsdHalfway::binary).toList();
        } catch (IOException e) {
            throw new IllegalStateException("the search for who uses the old libraries could not start", e);
        } finally {
            for (Path f : new Path[]{list, files})
                if (f != null) try { Files.deleteIfExists(f); } catch (IOException ignored) { }
        }
    }

    private static boolean binary(Path f) {
        try (InputStream in = Files.newInputStream(f)) {
            byte[] b = in.readNBytes(4);
            return b.length == 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F';
        } catch (IOException e) {
            return true;      // not read: a user, the safe side
        }
    }

    private static String name(String listed) {
        return listed.substring(listed.lastIndexOf('/') + 1);
    }

    /** The programs that still ask for one of the libraries to remove. */
    static List<Path> usersOfOldLibraries() {
        Set<String> names = new TreeSet<>();
        for (String l : librariesToRemove()) names.add(name(l));
        return users(roots, names);
    }

    /**
     * Is only the last run left, and does an installed package still ask for a library it would take away? Then the
     * packages go first: their new versions are built for this FreeBSD.
     */
    public static boolean waitsForPackages() {
        try {
            return Files.exists(pending().resolve("worlddone")) && users(List.of(Path.of("/usr/local")), namesToRemove()).size() > 0;
        } catch (RuntimeException e) {
            LOGGER.log(Level.WARNING, "[FreebsdHalfway] who uses the old libraries is not known", e);
            return true;
        }
    }

    private static Set<String> namesToRemove() {
        Set<String> names = new TreeSet<>();
        for (String l : librariesToRemove()) names.add(name(l));
        return names;
    }

    /**
     * Before the last run: the old libraries somebody still asks for are copied where the loader finds them, with those
     * they need themselves. Nobody asks: said, and nothing copied.
     *
     * @return null when the last run can be made, otherwise why not
     */
    static String keepWanted(Consumer<String> log) {
        try {
            List<String> going = librariesToRemove();
            if (going.isEmpty()) return null;
            Set<String> names = namesToRemove();
            log.accept("    " + I18n.tr(going.size() == 1 ? "server.osPatch.halfway.oldLibraries.one" : "server.osPatch.halfway.oldLibraries.other",
                    Map.of("n", String.valueOf(going.size()))));
            if (users(known, Set.of(cLibrary)).isEmpty()) return I18n.tr("server.osPatch.halfway.searchNotBelieved");
            List<Path> users = users(roots, names);
            if (users.isEmpty()) {
                log.accept("    " + I18n.tr("server.osPatch.halfway.nobody"));
                return null;
            }
            Set<String> wanted = new LinkedHashSet<>();
            for (Path u : users) wanted.addAll(namedIn(u, names));
            // The old libraries these need in turn: a program may ask only for the first of them.
            for (boolean more = true; more; ) {
                more = false;
                for (String l : going)
                    if (wanted.contains(name(l)) && wanted.addAll(namedIn(onDisk(l), names))) more = true;
            }
            Files.createDirectories(keptIn);
            for (String l : going) {
                if (!wanted.contains(name(l))) continue;
                Path from = onDisk(l), to = keptIn.resolve(name(l));
                Files.copy(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
                if (Files.mismatch(from, to) != -1) return I18n.tr("server.osPatch.halfway.notKept", Map.of("name", name(l)));
            }
            if (!Shell.run(Duration.ofSeconds(60), ldconfig, "-m", keptIn.toString()).success())
                return I18n.tr("server.osPatch.halfway.notKept", Map.of("name", String.join(", ", wanted)));
            log.accept("    " + I18n.tr("server.osPatch.halfway.kept", Map.of("list", String.join(", ", wanted), "dir", keptIn.toString(),
                    "users", String.join(", ", users.stream().limit(10).map(Path::toString).toList()) + (users.size() > 10 ? ", ..." : ""))));
            LOGGER.info("[FreebsdHalfway] old libraries kept in " + keptIn + " for " + users.size() + " programs: " + wanted);
            return null;
        } catch (IOException | RuntimeException e) {
            LOGGER.log(Level.WARNING, "[FreebsdHalfway] the old libraries could not be checked", e);
            return I18n.tr("server.osPatch.halfway.searchNotBelieved");
        }
    }

    /** Which of these names that file holds. */
    private static Set<String> namedIn(Path f, Set<String> names) {
        Set<String> out = new TreeSet<>();
        for (String n : names)
            if (!n.equals(f.getFileName().toString())
                    && Shell.run(Duration.ofSeconds(60), "grep", "-qF", "-e", n, "--", f.toString()).success()) out.add(n);
        return out;
    }
}
