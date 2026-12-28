package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.logging.Logger;

import org.daemoxcp.mail.security.ServiceFolderFile;
import org.daemoxcp.mail.util.Shell;

/**
 * Takes the immutable flag off /var/unbound/forward.conf where a version of the panel until 1.0.9 put it
 * ({@code chflags schg}, when Unbound's forwarders were turned off from the Diagnostics page). A file that root cannot
 * change, and does not know why, is not something a panel leaves on a server; and it was not needed: with
 * {@code local_unbound_forwarders="none"} FreeBSD's own setup of the resolver recurses, and unbound.conf no longer includes
 * the file. Only a file with the panel's own first line; the flag goes on the name itself, never through a link.
 */
public final class ForwardConfUnlocked {

    private static final Logger LOGGER = Logger.getLogger(ForwardConfUnlocked.class.getName());

    static Path file = Path.of("/var/unbound/forward.conf");
    /** The first words of the file the panel wrote. */
    static final String OURS = "# DaemoxCP Mail:";

    private ForwardConfUnlocked() {}

    public static void ensureAtBoot() {
        try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || !PanelMarker.immutableFlags(file).contains("schg")) return;
            if (!ServiceFolderFile.read(file, 64 * 1024).startsWith(OURS)) return;
            Shell.Result r = Shell.run(Duration.ofSeconds(5), "/bin/chflags", "-h", "noschg", file.toString());
            if (r.success()) LOGGER.info("[ForwardConfUnlocked] " + file + " can be changed again: the panel no longer locks it");
            else LOGGER.warning("[ForwardConfUnlocked] chflags noschg " + file + ": " + r.outputTrim());
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[ForwardConfUnlocked] " + file + " left as it is: " + e.getMessage());
        }
    }
}
