package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * How the program was opened, looked at before it writes anything. Its configuration is in "database/" of the current
 * folder: opened from another one (java -jar /home/panel/daemoxcp-mail.jar from /root) it made a new and empty panel
 * there, and "--check" described that one. Opened by a user other than root, the menu stopped at the first file it could
 * not write. Both are said now, with the line to write (23/12/2026).
 */
public final class PanelFolder {

    private PanelFolder() {}

    /** sysexits(3): EX_CONFIG for the folder, EX_NOPERM for the user. */
    public static final int NOT_HERE = 78, NOT_ROOT = 77;

    /** Why the program does not start: the exit, the text's key and what is in it. */
    public record Refusal(int exit, String key, Map<String, String> values) {}

    /** For this process; args without --lang. */
    public static Refusal refusal(List<String> args) {
        String jar = PanelSeparation.jarPath();
        return refusal(args, Path.of("").toAbsolutePath(), jar == null ? null : Path.of(jar), "root".equals(System.getProperty("user.name")));
    }

    /** The folder's refusal, then the user's; null when the program was opened as it should. */
    static Refusal refusal(List<String> args, Path current, Path jar, boolean root) {
        Path own = elsewhere(current, jar);
        String line = own == null ? "" : "cd " + own + " && java -jar " + jar.getFileName() + (args.isEmpty() ? "" : " " + String.join(" ", args));
        if (own != null) return new Refusal(NOT_HERE, "console.opened.folder", Map.of("dir", own.toString(), "command", line));
        // Without an argument it is the terminal menu; the commands and the service say it themselves, each its own way.
        if (!root && args.isEmpty()) return new Refusal(NOT_ROOT, "console.opened.root", Map.of());
        return null;
    }

    /**
     * The jar's folder, when the current one is another and has no panel in it. A panel that was always opened from a
     * folder other than its jar's has its database there, and stays as it is. Null also when the jar is not known (tests).
     */
    static Path elsewhere(Path current, Path jar) {
        if (jar == null) return null;
        Path own = jar.toAbsolutePath().normalize().getParent();
        if (own == null || same(own, current) || Files.isDirectory(current.resolve("database"))) return null;
        return own;
    }

    private static boolean same(Path a, Path b) {
        try {
            return Files.isSameFile(a, b);
        } catch (java.io.IOException e) {
            return a.equals(b.toAbsolutePath().normalize());
        }
    }
}
