package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * The catalogs pkg has downloaded, put aside while those of another branch are downloaded.
 *
 * pkg throws a repository's catalog away as soon as its address changes ("has a wrong packagesite, need to re-create
 * database"), before it has the new one: with the package servers out of reach the branch did not change and the server was
 * left without a catalog at all, while the panel said the one from before was still there (measured on the test machine on
 * 27/12/2026; with the same address pkg does keep it). So the folders go aside with a rename, in the same file system: no
 * copy, no space of theirs; the new ones are made by pkg. If the download fails they come back as they were.
 *
 * Created by Pietro Giuseppe D'Amico.
 */
final class CatalogAside {

    private static final Logger LOGGER = Logger.getLogger(CatalogAside.class.getName());

    static final Path REPOS = Path.of("/var/db/pkg/repos");
    /** Beside REPOS, root's folder: pkg does not look at it. */
    static final Path ASIDE = Path.of("/var/db/pkg/.daemoxcp-catalogs");

    private final Path repos, aside;

    CatalogAside(Path repos, Path aside) {
        this.repos = repos;
        this.aside = aside;
    }

    static CatalogAside real() {
        return new CatalogAside(REPOS, ASIDE);
    }

    /** At the panel's start: what a change cut by a power failure left. The branch is the one asked, its catalog is downloaded again. */
    static void dropLeft() {
        real().drop();
    }

    /** Every catalog aside. If one cannot go, those already moved come back: false, and pkg does what it did. */
    boolean put() {
        try {
            remove(aside);
            if (!Files.isDirectory(repos, LinkOption.NOFOLLOW_LINKS)) return false;
            Files.createDirectory(aside, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            for (Path p : list(repos)) Files.move(p, aside.resolve(p.getFileName()), StandardCopyOption.ATOMIC_MOVE);
            return true;
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "[CatalogAside] the catalogs of now not put aside", e);
            back();
            return false;
        }
    }

    /** The catalogs from before in their place, instead of what a failed download left there. Whether they are. */
    boolean back() {
        try {
            if (!Files.isDirectory(aside, LinkOption.NOFOLLOW_LINKS)) return false;
            for (Path p : list(aside)) {
                Path place = repos.resolve(p.getFileName());
                remove(place);
                Files.move(p, place, StandardCopyOption.ATOMIC_MOVE);
            }
            Files.delete(aside);
            return true;
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "[CatalogAside] the catalogs from before not put back", e);
            return false;
        }
    }

    /** The new ones are there: those from before go. */
    void drop() {
        try {
            remove(aside);
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "[CatalogAside] the catalogs from before not removed", e);
        }
    }

    private static List<Path> list(Path folder) throws IOException {
        try (Stream<Path> s = Files.list(folder)) {
            return s.sorted().toList();
        }
    }

    /** A folder and what is in it, never through a link. Nothing if it is not there. */
    private static void remove(Path p) throws IOException {
        if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) return;
        Files.walkFileTree(p, new SimpleFileVisitor<>() {
            @Override public FileVisitResult visitFile(Path f, BasicFileAttributes a) throws IOException {
                Files.delete(f);
                return FileVisitResult.CONTINUE;
            }

            @Override public FileVisitResult postVisitDirectory(Path d, IOException e) throws IOException {
                if (e != null) throw e;
                Files.delete(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
