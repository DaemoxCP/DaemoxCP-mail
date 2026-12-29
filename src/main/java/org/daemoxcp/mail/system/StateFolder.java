package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.logging.Logger;

/**
 * The panel's own folder in /var/db, which users other than root go through to reach what is theirs there (the web part, nginx,
 * the webmail's PHP). On a new server the terminal menu is the first to write in it, with the umask of whoever opened it: with
 * the 077 or 027 of a hardened server it came out closed to all of them (29/12/2026). What is private in it has rights of its
 * own. The same class in both panels.
 */
public final class StateFolder {

    private static final Logger LOGGER = Logger.getLogger(StateFolder.class.getName());

    private StateFolder() {}

    /** At the start of every process of root's: rwxr-xr-x, if others could not go through it. */
    public static void open() { open(Followers.STATE); }

    static void open(java.nio.file.Path folder) {
        try {
            if (!Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)
                    || Files.getPosixFilePermissions(folder, LinkOption.NOFOLLOW_LINKS).contains(PosixFilePermission.OTHERS_EXECUTE)) return;
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxr-xr-x"));
            LOGGER.info("[StateFolder] DONE: " + folder + " can be gone through by the services that have files there");
        } catch (IOException e) {
            LOGGER.warning("[StateFolder] " + folder + " may be closed to the services that have files there: " + e.getMessage());
        }
    }
}
