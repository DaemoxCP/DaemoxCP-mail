package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.CopyOption;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * A copy that is on the disk before anything else is done: the one kept of a file that is about to be written, replaced or
 * removed. The same in both panels.
 *
 * <p>Without this the copy's text reaches the disk up to five seconds later, and the new file, which is written whole, at
 * once: with the power gone in between, the copy was there and empty (measured on 30/12/2026, somebody's own nginx folder
 * during an installation).
 */
public final class DiskCopy {

    private DiskCopy() {}

    /** As Files.copy, and the copy is on the disk. */
    public static void copy(Path from, Path to, CopyOption... options) throws IOException {
        Files.copy(from, to, options);
        if (!Files.isRegularFile(to, LinkOption.NOFOLLOW_LINKS)) return;   // a link has no text of its own
        try (FileChannel c = FileChannel.open(to, StandardOpenOption.READ)) {
            c.force(true);
        }
    }
}
