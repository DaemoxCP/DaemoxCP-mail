package org.daemoxcp.mail.util;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * The last line worth reading of an installation's log, for "what is it doing now" in the terminal menu. The same class
 * in both panels.
 */
public final class LastLine {

    private LastLine() {}

    /** Of this log, at most {@code width} long; "" when there is none. */
    public static String of(Path log, int width) {
        try (RandomAccessFile f = new RandomAccessFile(log.toFile(), "r")) {
            long from = Math.max(0, f.length() - 8192);
            f.seek(from);
            byte[] b = new byte[(int) (f.length() - from)];
            f.readFully(b);
            return in(new String(b, StandardCharsets.UTF_8), width);
        } catch (IOException e) {
            return "";
        }
    }

    /**
     * Pure. The marks and frames of the scripts' output are left out, and what a progress line wrote over itself. A heading
     * (--- nginx ---) begins a part: nothing of the part before it is what is being done now. A line that is only a file's
     * path is one of a list (freebsd-update writes hundreds of them): it does not say what is being done.
     */
    public static String in(String text, int width) {
        String found = "";
        for (String line : text.split("\n")) {
            String[] written = line.split("\r");
            String s = (written.length == 0 ? "" : written[written.length - 1]).replaceAll("\\p{Cntrl}\\[[0-9;]*[A-Za-z]", "").replaceAll("\\p{Cntrl}", " ")
                    .replaceAll("^[\\s|=-]*(\\[[A-Z]+\\]\\s*)?", "").strip();
            if (line.matches("--- .* ---\\s*")) found = "";
            else if (!line.matches("=== .* ===\\s*") && s.chars().filter(Character::isLetter).count() > 2 && !s.matches("/\\S+")) found = s;
        }
        return found.length() > width ? found.substring(0, width - 4) + " ..." : found;
    }
}
