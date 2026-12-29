package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * fail2ban's own log rotated. fail2ban writes {@code /var/log/fail2ban.log} (a line for each failure a jail finds,
 * each ban and unban), and on FreeBSD nothing rotated it: neither its package nor the system has a newsyslog line
 * for it. Measured on 16/12/2026: 15.7 MB and 125,000 lines on the production server, never rotated since May, while
 * a jail had been blind for four weeks; the panel reads it whole for the latest bans. A file of the panel's for
 * newsyslog, {@code daemoxcp-mail-fail2ban.conf}, while fail2ban is installed: at 10 MB, seven kept, compressed but
 * the newest ({@code .0}, read by the latest bans after a rotation), root's 600 as fail2ban makes it; then SIGUSR1 to
 * fail2ban, which closes its log and opens the new one (fail2ban 1.1.1, server.py: the signal does what
 * {@code fail2ban-client flushlogs} does). The pid file is the one fail2ban's configuration names.
 *
 * <p>Not written when another newsyslog file already rotates the log (the server's owner chose their own: two lines
 * would rotate it twice), and removed when fail2ban is not installed. At every start, from {@link Fail2banAutoSetup};
 * the second time, nothing.
 */
public final class Fail2banLog {

    private static final Logger LOGGER = Logger.getLogger(Fail2banLog.class.getName());

    private Fail2banLog() {}

    /** The panel's newsyslog file; the tests put their own. */
    static Path conf = Path.of("/usr/local/etc/newsyslog.conf.d/daemoxcp-mail-fail2ban.conf");
    /** The system's newsyslog file and the folders it includes ({@code [!.]*.conf} of each); the tests put theirs. */
    static Path systemConf = Path.of("/etc/newsyslog.conf");
    static List<Path> confDirs = List.of(Path.of("/etc/newsyslog.conf.d"), Path.of("/usr/local/etc/newsyslog.conf.d"));
    /** fail2ban's configuration folder; the tests put their own. */
    static Path fail2banDir = Path.of("/usr/local/etc/fail2ban");
    static final String LOG = "/var/log/fail2ban.log";
    static final String DEFAULT_PID_FILE = "/var/run/fail2ban/fail2ban.pid";
    static final int KEEP = 7;
    static final int SIZE_KB = 10240;
    private static final int MAX = 64 << 10;

    /**
     * newsyslog's file for fail2ban's log. Flags: B, no line of newsyslog's own written in it (it is not syslog's
     * format); J, the old copies compressed with bzip2; P, the newest copy left as it is. Pure.
     */
    static String text(String pidFile) {
        return "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": fail2ban's log, rotated at " + (SIZE_KB / 1024)
                + " MB, " + KEEP + " kept, the newest not compressed;\n"
                + "# then SIGUSR1 to fail2ban, which opens the new log.\n"
                + "# Not written while another newsyslog file rotates it.\n"
                + "# logfilename\t\t[owner:group]\tmode\tcount\tsize\twhen\tflags\tpid_file\tsignal\n"
                + LOG + "\troot:wheel\t600\t" + KEEP + "\t" + SIZE_KB + "\t*\tBJP\t" + pidFile + "\tSIGUSR1\n";
    }

    /** A line of the text rotates fail2ban's log: its first word is the log's path (a comment's never is). Pure. */
    static boolean rotates(String text) {
        if (text == null) return false;
        for (String line : text.split("\n"))
            if (line.strip().split("\\s+")[0].equals(LOG)) return true;
        return false;
    }

    /** Another file newsyslog reads rotates the log: the system's, or one its folders include, not the panel's. */
    static boolean rotatedElsewhere() throws IOException {
        if (rotates(AcmeKeys.read(systemConf, MAX))) return true;
        for (Path dir : confDirs) {
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) continue;
            // newsyslog.conf includes each folder's [!.]*.conf: a .sample or a hidden file is not read
            try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "[!.]*.conf")) {
                for (Path f : files)
                    if (!f.toAbsolutePath().equals(conf.toAbsolutePath()) && rotates(AcmeKeys.read(f, MAX)))
                        return true;
            }
        }
        return false;
    }

    /**
     * The pid file fail2ban's configuration names: its files in fail2ban's own order (fail2ban.conf, fail2ban.d/*.conf,
     * fail2ban.local, fail2ban.d/*.local), the last {@code pidfile} of a {@code [Definition]} section winning. A value
     * that is not a plain absolute path (a blank, an interpolation, a "..") is not taken: the default is.
     */
    static String pidFile() throws IOException {
        List<Path> files = new ArrayList<>();
        files.add(fail2banDir.resolve("fail2ban.conf"));
        files.addAll(sorted(fail2banDir.resolve("fail2ban.d"), "*.conf"));
        files.add(fail2banDir.resolve("fail2ban.local"));
        files.addAll(sorted(fail2banDir.resolve("fail2ban.d"), "*.local"));
        String found = DEFAULT_PID_FILE;
        for (Path f : files) {
            String text = AcmeKeys.read(f, MAX);
            if (text == null) continue;
            String section = "";
            for (String line : text.split("\n")) {
                String t = line.strip();
                if (t.startsWith("[") && t.endsWith("]")) {
                    section = t.substring(1, t.length() - 1).strip();
                    continue;
                }
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("^pidfile\\s*[=:]\\s*(.*)$").matcher(t);
                if (!section.equals("Definition") || !m.matches()) continue;
                // An inline comment after a blank
                String value = m.group(1).replaceAll("\\s+[;#].*$", "").strip();
                if (value.matches("/[A-Za-z0-9._/-]{1,255}") && !("/" + value + "/").contains("/../")) found = value;
            }
        }
        return found;
    }

    private static List<Path> sorted(Path dir, String glob) throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return out;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, glob)) {
            for (Path f : files) out.add(f);
        }
        out.sort(null);
        return out;
    }

    /** The file as it should be now: true when written or removed, false when it already was. */
    public static synchronized boolean ensure() throws IOException {
        String text = wanted();
        if (text == null) return Files.deleteIfExists(conf);
        if (text.equals(AcmeKeys.read(conf, MAX))) return false;
        if (!Files.isDirectory(conf.getParent(), LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(conf.getParent());
        MailCertificate.atomic(conf, text, "rw-r--r--");
        return true;
    }

    /** The file as it should be on this server; null: none. */
    static String wanted() throws IOException {
        return Files.isDirectory(fail2banDir, LinkOption.NOFOLLOW_LINKS) && !rotatedElsewhere() ? text(pidFile()) : null;
    }

    /** Never an error of its own, only said. */
    public static void ensureQuietly() {
        try {
            if (ensure()) LOGGER.info("[Fail2banLog] DONE: " + conf + (Files.exists(conf, LinkOption.NOFOLLOW_LINKS)
                    ? " written: fail2ban's log rotated at " + (SIZE_KB / 1024) + " MB, " + KEEP + " kept"
                    : " removed (fail2ban not installed, or another newsyslog file rotates its log)"));
        } catch (Throwable t) {
            LOGGER.log(org.daemoxcp.mail.util.LinkTarget.level(t), "[Fail2banLog] " + conf + " not written: " + t.getMessage());
        }
    }
}
