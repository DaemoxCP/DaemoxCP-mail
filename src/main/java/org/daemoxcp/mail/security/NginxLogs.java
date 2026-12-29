package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.PanelMarker;
import org.daemoxcp.mail.system.WebProtection;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import java.util.regex.PatternSyntaxException;

/**
 * nginx's logs rotated (28/12/2026). On FreeBSD nothing rotates them, neither nginx's package nor the system: on a real
 * server the log of the public addresses was 75 MB after six weeks, and every visitor's address was kept for ever. A file
 * of the panel's for newsyslog, {@code daemoxcp-mail-nginx.conf}: nginx's access and error logs and the public
 * addresses', every night, fourteen kept, compressed, 640; then USR1 to nginx, which opens them again (its workers, www,
 * can enter /var/log/nginx: it is root's 755). fail2ban follows a log by its name, and reads the new one.
 *
 * <p>A log another newsyslog file already rotates (the server's owner chose their own: two lines would rotate it twice)
 * is left to it. No file without nginx's log folder. At every start; the second time, nothing.
 */
public final class NginxLogs {

    private static final Logger LOGGER = Logger.getLogger(NginxLogs.class.getName());

    private NginxLogs() {}

    /** The panel's newsyslog file; the tests put their own. */
    static Path conf = Path.of("/usr/local/etc/newsyslog.conf.d/daemoxcp-mail-nginx.conf");
    /** nginx's log folder and its pid file; the tests put theirs. */
    static Path folder = Path.of("/var/log/nginx"), pid = Path.of("/var/run/nginx.pid");
    static final List<String> NAMES = List.of("access.log", "error.log", Path.of(WebProtection.ACCESS_LOG).getFileName().toString());
    static final int KEEP = 14;
    private static final int MAX = 256 << 10;

    /** newsyslog's file for these logs, null for none. Pure. */
    static String text(List<Path> logs, Path pid) {
        if (logs.isEmpty()) return null;
        StringBuilder sb = new StringBuilder("# " + PanelMarker.WRITTEN + ": nginx's logs, rotated every night, " + KEEP + " kept,\n"
                + "# then USR1 to nginx, which opens them again.\n"
                + "# A log another newsyslog file rotates is left to that one.\n"
                + "# logfilename\t\t[owner:group]\tmode\tcount\tsize\twhen\tflags\tpid_file\tsignal\n");
        for (Path log : logs) sb.append(log).append("\twww:www\t640\t").append(KEEP).append("\t*\t@T00\tJ\t").append(pid).append("\tSIGUSR1\n");
        return sb.toString();
    }

    /** A line of the text rotates the log: its first word is the log's path, or a pattern that takes it. Pure. */
    static boolean rotates(String text, Path log) {
        if (text == null) return false;
        for (String line : text.split("\n")) {
            String first = line.strip().split("\\s+")[0];
            if (first.equals(log.toString())) return true;
            if (first.startsWith("/") && first.matches(".*[*?\\[].*")) {
                try {
                    if (FileSystems.getDefault().getPathMatcher("glob:" + first).matches(log)) return true;
                } catch (PatternSyntaxException e) { /* not a pattern newsyslog would take either */ }
            }
        }
        return false;
    }

    /** What newsyslog reads and is not the panel's file: the system's, and the ones its folders include. */
    private static List<String> others() throws IOException {
        List<String> out = new ArrayList<>();
        out.add(AcmeKeys.read(Fail2banLog.systemConf, MAX));
        for (Path dir : Fail2banLog.confDirs) {
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) continue;
            try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "[!.]*.conf")) {
                for (Path f : files)
                    if (!f.toAbsolutePath().equals(conf.toAbsolutePath())) out.add(AcmeKeys.read(f, MAX));
            }
        }
        return out;
    }

    /** The file as it should be on this server; null: none. */
    static String wanted() throws IOException {
        List<Path> logs = new ArrayList<>();
        if (Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)) {
            List<String> others = others();
            for (String n : NAMES)
                if (others.stream().noneMatch(t -> rotates(t, folder.resolve(n)))) logs.add(folder.resolve(n));
        }
        return text(logs, pid);
    }

    /** The file as it should be now: true when written or removed, false when it already was. */
    static synchronized boolean ensure() throws IOException {
        String text = wanted();
        if (text == null) return Files.deleteIfExists(conf);
        if (text.equals(AcmeKeys.read(conf, MAX))) return false;
        if (!Files.isDirectory(conf.getParent(), LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(conf.getParent());
        MailCertificate.atomic(conf, text, "rw-r--r--");
        return true;
    }

    /** At every start: never an error of its own, only said. */
    public static void ensureQuietly() {
        try {
            if (ensure()) LOGGER.info("[NginxLogs] DONE: " + conf + (Files.exists(conf, LinkOption.NOFOLLOW_LINKS)
                    ? " written: nginx's logs rotated every night, " + KEEP + " kept"
                    : " removed (no nginx, or other newsyslog files rotate its logs)"));
        } catch (Throwable t) {
            LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(t), "[NginxLogs] " + conf + " not written: " + t.getMessage());
        }
    }
}
