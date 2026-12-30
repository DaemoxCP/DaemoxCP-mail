package org.daemoxcp.mail.util;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The text of a configuration file, whatever its administrator wrote it in. It is UTF-8; a byte that is not (a comment with an accented
 * letter of ISO 8859-1, one byte long) stays in the text as a character of its own that no text has, and {@link #bytes} writes it back
 * as that byte. So the panel reads and changes such a file, and every letter it does not change stays as it was. Until 29/12/2026 the
 * file could not be read at all, and what the panel had to do there was not done. The same class in both panels.
 */
public final class FileText {

    /** Where a byte that is not UTF-8 goes, from 0x80 to 0xFF: half of a pair, which alone is no character. */
    private static final char ODD = '\uDC00';

    private FileText() {}

    public static String read(Path file) throws IOException { return of(Files.readAllBytes(file)); }

    /** Its lines, without their ends. */
    public static List<String> lines(Path file) throws IOException { return new ArrayList<>(read(file).lines().toList()); }

    public static String of(byte[] content) {
        CharsetDecoder d = StandardCharsets.UTF_8.newDecoder();
        ByteBuffer in = ByteBuffer.wrap(content);
        try {
            return d.decode(in).toString();
        } catch (CharacterCodingException e) {
            // one byte at a time then, where it is not UTF-8
        }
        d.reset();
        in.rewind();
        CharBuffer out = CharBuffer.allocate(content.length + 1);
        while (true) {
            CoderResult r = d.decode(in, out, true);
            if (r.isUnderflow()) return out.flip().toString();
            for (int i = 0; i < r.length(); i++) out.put((char) (ODD + (in.get() & 0xFF)));
        }
    }

    /** What to write in the file: UTF-8, and the bytes that were not as they were. */
    public static byte[] bytes(String text) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(text.length() + 16);
        int from = 0;
        for (int i = 0; i < text.length(); i++) {
            if (!odd(text, i)) continue;
            out.writeBytes(text.substring(from, i).getBytes(StandardCharsets.UTF_8));
            out.write(text.charAt(i) - ODD);
            from = i + 1;
        }
        out.writeBytes(text.substring(from).getBytes(StandardCharsets.UTF_8));
        return out.toByteArray();
    }

    /** For a page: those bytes as the letters they are in ISO 8859-1. */
    public static String shown(String text) {
        StringBuilder out = new StringBuilder(text);
        for (int i = 0; i < text.length(); i++) if (odd(text, i)) out.setCharAt(i, (char) (text.charAt(i) - ODD));
        return out.toString();
    }

    private static boolean odd(String text, int i) {
        char c = text.charAt(i);
        return c >= ODD + 0x80 && c <= ODD + 0xFF && (i == 0 || !Character.isHighSurrogate(text.charAt(i - 1)));
    }
}
