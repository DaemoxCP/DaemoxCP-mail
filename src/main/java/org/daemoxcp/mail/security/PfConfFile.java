package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Set;

import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;

/**
 * /etc/pf.conf replaced in one way only. Until 15/12/2026 each of its writers did it in its own way: the countries'
 * anchor and table limit (PfFirewallManager) wrote it in place without asking pfctl, and kept it when pf refused to
 * load it, so at the next boot pf would refuse it again and every port would stay open; the Firewall page's
 * fail2ban anchor wrote it in place and asked pfctl afterwards; the boot's permaban anchor moved a file from the
 * temporary folder, another file system, so the move was a copy with a moment without pf.conf, and left it 0600.
 *
 * <p>Here the new text is written next to pf.conf (the same folder: the move is a rename(2)) and read by
 * {@code pfctl -nf}; only if pfctl accepts it is pf.conf copied aside (ConfigBackups) and replaced, in one step and
 * with its mode. If pf then refuses to load it, the text of before goes back the same way and is loaded.
 */
public final class PfConfFile {

    /** The file; the tests put their own. */
    static Path conf = Path.of("/etc/pf.conf");
    /** pfctl; the tests put a stand-in that checks with the real one and records the loads. */
    static String pfctl = "/sbin/pfctl";
    static final Duration LIMIT = Duration.ofSeconds(30);
    /** The mode of a pf.conf that did not exist: the one PfPolicy and the Firewall page always gave it. */
    static final Set<PosixFilePermission> NEW_MODE = PosixFilePermissions.fromString("rw-r--r--");

    private PfConfFile() {}

    public static Path path() { return conf; }

    /** What replace() did: the copy of the pf.conf of before (null if there was none or nothing changed), or why not. */
    public record Replaced(Path backup, String refused) {
        public boolean done() { return refused == null; }
    }

    /** Replaces pf.conf with "next" if pfctl accepts it; when it does not, pf.conf is not touched and no copy is made. */
    public static Replaced replace(String next) throws IOException {
        String theirs = PfPolicy.theirFile();
        if (theirs != null) return new Replaced(null, "pf reads its rules from " + theirs + " (pf_rules in rc.conf), not from " + conf);
        Path tmp = written(next);
        try {
            Shell.Result check = Shell.run(LIMIT, pfctl, "-nf", tmp.toString());
            if (!check.success())
                return new Replaced(null, check.timedOut() ? "pfctl -nf did not answer in " + LIMIT.toSeconds() + " s"
                        : check.outputTrim());
            Path backup = Files.exists(conf, LinkOption.NOFOLLOW_LINKS)
                    ? org.daemoxcp.mail.system.ConfigBackups.copy(conf, StandardCopyOption.COPY_ATTRIBUTES) : null;
            // The panel's own file stays the panel's; to somebody else's only what they asked for is added.
            if (!Files.exists(conf, LinkOption.NOFOLLOW_LINKS) || PfPolicy.panels(FileText.read(conf))) PfWritten.add(next);
            Files.move(tmp, org.daemoxcp.mail.util.LinkTarget.of(conf), StandardCopyOption.ATOMIC_MOVE);
            tmp = null;
            return new Replaced(backup, null);
        } finally {
            if (tmp != null) Files.deleteIfExists(tmp);
        }
    }

    /** Puts "before" back in pf.conf, in one step and with its mode: it is what was there, so pfctl is not asked. */
    public static void putBack(String before) throws IOException {
        Path tmp = written(before);
        try {
            Files.move(tmp, org.daemoxcp.mail.util.LinkTarget.of(conf), StandardCopyOption.ATOMIC_MOVE);
            tmp = null;
            PfWritten.settle(before);
        } finally {
            if (tmp != null) Files.deleteIfExists(tmp);
        }
    }

    /**
     * Loads pf.conf into pf, if pf is enabled (a disabled pf reads it when it starts); if pf refuses it, puts "before"
     * back and loads that. Null if loaded or pf is disabled, otherwise pf's answer to the new file.
     */
    public static String loadOrPutBack(String before) throws IOException {
        Shell.Result load = enabled() ? Shell.run(LIMIT, pfctl, "-f", conf.toString()) : null;
        if (load == null || load.success()) {
            PfWritten.settle(FileText.read(conf));
            return null;
        }
        putBack(before);
        Shell.run(LIMIT, pfctl, "-f", conf.toString());
        return load.timedOut() ? "pfctl -f did not answer in " + LIMIT.toSeconds() + " s" : load.outputTrim();
    }

    /**
     * pfctl talks to the kernel through /dev/pf: without the module not even the syntax test starts. Loading it applies no
     * rule (pf loaded and off does not look at the traffic).
     */
    static void module() {
        if (!Shell.run(Duration.ofSeconds(10), "kldstat", "-q", "-m", "pf").success())
            Shell.run(Duration.ofSeconds(20), "kldload", "pf");
    }

    /** Why pf refuses these rules, on one line, or "" when it accepts them. Nothing is loaded. */
    static String refused(String text) {
        module();
        Shell.Result r = Shell.runWithInput(LIMIT, text, pfctl, "-nf", "-");
        if (r.success()) return "";
        String said = r.timedOut() ? "pfctl -nf did not answer in " + LIMIT.toSeconds() + " s" : r.outputTrim().replaceAll("\\s*\\R\\s*", "; ");
        return said.isEmpty() ? "pfctl -nf exited with " + r.exitCode() : said.length() > 300 ? said.substring(0, 300) : said;
    }

    /** pf has the panel's rules: its first one closes everything that is not let in. */
    static boolean inForce() {
        return Shell.run(Duration.ofSeconds(15), pfctl, "-sr").output().contains("block drop in all");
    }

    /** pf is enabled: "Status: Enabled" in pfctl -s info, whose exit code is 0 either way. */
    public static boolean enabled() {
        return Shell.run(Duration.ofSeconds(15), pfctl, "-s", "info").output().contains("Status: Enabled");
    }

    /** The text in a new file next to pf.conf, with pf.conf's mode (or {@link #NEW_MODE}); root's, as the panel is. */
    private static Path written(String text) throws IOException {
        // Beside the file a link of somebody's leads to: it is moved over that one, and the link stays.
        Path at = org.daemoxcp.mail.util.LinkTarget.of(conf);
        Set<PosixFilePermission> mode = Files.exists(at) ? Files.getPosixFilePermissions(at) : NEW_MODE;
        Path tmp = TemporaryFiles.file(at.getParent(), "." + at.getFileName() + ".", ".panel-new",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.write(tmp, FileText.bytes(text));
            Files.setPosixFilePermissions(tmp, mode);
            return tmp;
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
    }
}
