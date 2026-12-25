package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Says to the programs outside the panel that its start is complete: a file with the pid of the root part.
 *
 * <p>The sign-in page is not enough to know it. Measured on the test VM on 24/12/2026: the web part answers on the port two
 * seconds after the start, and the root part, without which nobody can do anything, is ready eight seconds later. The script
 * that updates the panel's Java asked for the page only: a new Java on which the web part starts and the root part does not
 * would have been called good.
 */
public final class StartedMark {

    private static final Logger LOGGER = Logger.getLogger(StartedMark.class.getName());

    private StartedMark() {}

    /** In the panel's folder under /var/run: root's, and the web part cannot write in it. */
    static Path file() { return PanelSeparation.runDir.resolve("started"); }

    /** The start is complete: from here on this panel answers whatever it is asked. */
    public static void write() {
        Path f = file(), half = f.resolveSibling("started.new");
        try {
            Files.createDirectories(f.getParent());
            Files.deleteIfExists(half);
            Files.writeString(half, ProcessHandle.current().pid() + "\n", java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE);
            Files.move(half, f, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "[StartedMark] " + f + " not written: the update of the panel's Java would not see that this panel has started", e);
        }
    }

    /**
     * Whether the file is there, for who is about to count on it; written again if somebody took it away while the panel
     * runs. A panel that cannot write it is not asked for it: without this every update would be undone.
     */
    static boolean present() {
        if (!Files.exists(file())) write();
        return Files.exists(file());
    }

    /** At the beginning of a start and at the end of the panel's life. */
    public static void clear() {
        try { Files.deleteIfExists(file()); }
        catch (IOException e) { LOGGER.log(Level.WARNING, "[StartedMark] " + file() + " not removed", e); }
    }
}
