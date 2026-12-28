package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The log lines of the terminal menu in a file, menu.log, instead of on the terminal.
 *
 * <p>Until 23/12/2026 they came out between the lines of an installation ("Dec 23, 2026 6:29:51 PM org.daemoxcp...
 * INFO: ..."): who installs read a program's names in the middle of the sentences written for them. The warnings stay on
 * the terminal too: they say that something did not go well. While the panel runs in the terminal (the menu's "Start")
 * the lines are what one wants to see: {@link #stop()} gives them back.
 */
public final class MenuLog extends Handler {

    /** Past this size the file becomes menu.log.1, the one before it gone. */
    static final long LIMIT = 1024 * 1024;

    private static MenuLog current;

    private final Path file;
    /** The level each handler of the terminal had. */
    private final Map<Handler, Level> before = new HashMap<>();

    private MenuLog(Path file) { this.file = file; }

    /** From now on in this file; a second call changes nothing. */
    public static synchronized void start(Path file) {
        if (current != null) return;
        MenuLog log = new MenuLog(file);
        log.setFormatter(new EnglishLogFormat());
        Logger root = Logger.getLogger("");
        for (Handler h : root.getHandlers()) {
            log.before.put(h, h.getLevel());
            h.setLevel(Level.WARNING);
        }
        root.addHandler(log);
        current = log;
    }

    /**
     * The menu is on the screen: from now on not even the warnings go to the terminal, where they would be drawn over its
     * pages. What did not go well is in the pages, written for who reads them; the lines are in the file.
     */
    public static synchronized void screen() {
        if (current != null) for (Handler h : current.before.keySet()) h.setLevel(Level.OFF);
    }

    /** On the terminal again, as before {@link #start}. */
    public static synchronized void stop() {
        if (current == null) return;
        MenuLog log = current;
        current = null;
        Logger.getLogger("").removeHandler(log);
        log.before.forEach(Handler::setLevel);
    }

    @Override
    public synchronized void publish(LogRecord record) {
        if (!isLoggable(record)) return;
        String text = getFormatter().format(record);
        try {
            write(text);
        } catch (IOException e) {
            // Not writable (a full disk, a link in its place): the lines are worth more on the terminal than nowhere.
            stop();
            if (record.getLevel().intValue() < Level.WARNING.intValue()) System.err.print(text);
        }
    }

    private void write(String text) throws IOException {
        Path folder = file.getParent();
        if (!Files.isDirectory(folder)) {
            Files.createDirectories(folder);
            // Not the caller's umask: the same as the panel gives it.
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
        if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && Files.size(file) > LIMIT)
            Files.move(file, file.resolveSibling(file.getFileName() + ".1"), StandardCopyOption.REPLACE_EXISTING);
        try (FileChannel c = FileChannel.open(file, Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND,
                LinkOption.NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ByteBuffer b = ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
            while (b.hasRemaining()) c.write(b);
        }
    }

    @Override public void flush() {}
    @Override public void close() {}
}
