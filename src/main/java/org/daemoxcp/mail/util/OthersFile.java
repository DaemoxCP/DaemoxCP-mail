package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;

/**
 * A file read by root in a folder that belongs to somebody else: a site, the resolver, Kafka, MySQL, Dovecot. Whoever owns
 * the folder can put anything under the name, at any moment, also between a look at it and its opening. A link is not
 * followed. A FIFO is not waited for: opened for reading alone it stops whoever opens it until somebody writes there, and
 * the panel's start with it (measured on the VM on 29/12/2026); opened for reading and writing it opens at once, and read
 * by position it answers "Illegal seek". Nothing is ever written. The parts of the panel that are not root may not write
 * there: they open for reading alone. The same class in both panels.
 */
public final class OthersFile {

    private OthersFile() {}

    private static final Set<OpenOption> READING = Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
    private static final Set<OpenOption> HOW = !"root".equals(System.getProperty("user.name")) ? READING
            : Set.of(StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);

    /** Its first {@code most} bytes, fewer when it is shorter. */
    public static byte[] read(Path file, int most) throws IOException {
        try (SeekableByteChannel c = Files.newByteChannel(file, HOW)) {
            return read(c, most);
        } catch (FileSystemException e) {
            if (!"Operation not permitted".equals(e.getReason()) || !locked(file)) throw e;
        }
        try (SeekableByteChannel c = Files.newByteChannel(file, READING)) {
            return read(c, most);
        }
    }

    /** A file locked by root (chflags schg) opens for no writing, and nobody else can take it away or put another in its place. */
    private static boolean locked(Path file) {
        return Shell.run(Duration.ofSeconds(5), "/usr/bin/stat", "-f", "%Sf %HT", file.toString()).outputTrim().matches("(\\S+,)?schg(,\\S+)? Regular File");
    }

    /** The same, by its name in a folder already open. */
    public static byte[] read(SecureDirectoryStream<Path> folder, Path name, int most) throws IOException {
        try (SeekableByteChannel c = folder.newByteChannel(name, HOW)) {
            return read(c, most);
        }
    }

    private static byte[] read(SeekableByteChannel c, int most) throws IOException {
        FileChannel f = (FileChannel) c;
        ByteBuffer b = ByteBuffer.allocate((int) Math.min(Math.max(f.size(), 0) + 1, most));
        while (true) {
            int n = f.read(b, b.position());
            if (n < 0 || b.position() == most) return Arrays.copyOf(b.array(), b.position());
            // It grew since its size was asked.
            if (!b.hasRemaining()) b = ByteBuffer.allocate((int) Math.min(2L * b.capacity() + 8192, most)).put(b.flip());
        }
    }
}
