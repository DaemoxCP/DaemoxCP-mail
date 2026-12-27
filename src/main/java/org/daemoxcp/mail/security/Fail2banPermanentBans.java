package org.daemoxcp.mail.security;

import java.nio.file.*;

/**
 * The permanent ban: the list of addresses kept in a file that pf.conf loads into its table, changed from the page,
 * written beside and renamed, its lines that are not addresses made comments so that pf always loads it.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4m). Made with it, which it holds in manager; it
 * holds this in permanent.
 */
public final class Fail2banPermanentBans {

    private static final java.util.logging.Logger LOGGER =
            java.util.logging.Logger.getLogger(Fail2banPermanentBans.class.getName());

    private final Fail2banManager manager;

    /**
     * The permanent ban's file is one, and so is its lock: adding, removing, listing, making the file, the reload into
     * pf and the repair of its lines all take it. Until 16/12/2026 add, remove and list were synchronized on
     * Fail2banManager, and the reload and the repair at the start took no lock at all: a repair that rewrote the file
     * while the page added an address wrote back the list it had read before, without that address.
     */
    static final Object PERMANENT_BAN_LOCK = new Object();

    /** The start of a line of the permanent ban's file the panel made a comment, before the line's own text. */
    static final String NOT_AN_ADDRESS = "# not an address, left out by the panel: ";

    Fail2banPermanentBans(Fail2banManager manager) {
        this.manager = manager;
    }

    /**
     * Adds an IP to the permaban list.
     * - Adds it to the file (with dedup)
     * - Adds it at runtime to the pf table
     * Returns true if the IP was actually added (false if already present).
     */
    public boolean addPermanentBan(String ip) throws Exception {
        synchronized (PERMANENT_BAN_LOCK) {
            if (!manager.isValidIp(ip)) throw org.daemoxcp.mail.util.ShownException.Argument.of("server.badIp");

            ensurePermanentBanFile();
            java.util.Set<String> current = readPermanentBanFile();
            if (current.contains(ip)) return false; // already present, no-op
            current.add(ip);
            writePermabanFile(current);

            // Sync runtime with pfctl (if pf is active)
            // Even if pfctl fails (e.g. table not created yet), the file is already written
            org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10), "/sbin/pfctl", "-t", Fail2banManager.PERMABAN_TABLE, "-T", "add", ip);
            BannedVisitors.permanentBans(java.util.List.copyOf(current));   // the panel and the webmail refuse it too

            return true;
        }
    }

    /**
     * Removes an IP from the permaban list.
     * Returns true if removed, false if it was not present.
     */
    public boolean removePermanentBan(String ip) throws Exception {
        synchronized (PERMANENT_BAN_LOCK) {
            if (!manager.isValidIp(ip)) throw org.daemoxcp.mail.util.ShownException.Argument.of("server.badIp");

            java.util.Set<String> current = readPermanentBanFile();
            if (!current.contains(ip)) return false;
            current.remove(ip);
            writePermabanFile(current);

            org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10), "/sbin/pfctl", "-t", Fail2banManager.PERMABAN_TABLE, "-T", "delete", ip);
            BannedVisitors.permanentBans(java.util.List.copyOf(current));

            return true;
        }
    }

    /** Returns the current list of permabanned IPs. */
    public java.util.List<String> listPermanentBans() {
        synchronized (PERMANENT_BAN_LOCK) {
            try {
                return new java.util.ArrayList<>(readPermanentBanFile());
            } catch (Exception e) {
                return new java.util.ArrayList<>();
            }
        }
    }

    /** Returns the IPs currently loaded in the pf table <permaban> (runtime). */
    public java.util.Set<String> listPermanentBanRuntime() {
        java.util.Set<String> result = new java.util.HashSet<>();
        // Shell.run: the output was read to its end before the wait of 5 seconds, so the limit never fired
        String out = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "/sbin/pfctl", "-t", Fail2banManager.PERMABAN_TABLE, "-T", "show").output();
        for (String line : out.split("\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && manager.isValidIp(trimmed)) result.add(trimmed);
        }
        return result;
    }

    /**
     * Reloads the pf table from the file (e.g. after a panel restart): its lines that are not addresses made
     * comments first ({@link #permanentBanFileRepair}), then pfctl -t permaban -T replace -f the file.
     */
    public boolean reloadPermanentBanFromFile() {
        try {
            ensurePermanentBanFile();
            boolean loaded = permanentBanReload(Paths.get(Fail2banManager.PERMABAN_FILE), Fail2banManager.PERMABAN_TABLE);
            BannedVisitors.permanentBans(listPermanentBans());
            return loaded;
        } catch (Exception e) {
            LOGGER.warning("The permanent ban could not be loaded into pf: " + e.getMessage());
            return false;
        }
    }

    /** The list's bad lines made comments, then the list loaded into the pf table; the two are parameters for the tests. */
    boolean permanentBanReload(Path list, String table) throws java.io.IOException {
        // Under the lock: an address added while pfctl reads the list it had before would be dropped from the table
        synchronized (PERMANENT_BAN_LOCK) {
            repairLines(list);
            // Shell.run: exitValue() after a wait of 10 seconds that ran out threw, and the pfctl kept running
            return org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10),
                    "/sbin/pfctl", "-t", table, "-T", "replace", "-f", list.toString()).success();
        }
    }

    /**
     * The permanent ban's file with each line that is not an address made a comment, its text kept after
     * {@link #NOT_AN_ADDRESS}; says how many lines it changed, and which, in the panel's log.
     *
     * <p>pf reads this file itself: pf.conf loads it into its table ("table &lt;permaban&gt; persist file"), at the
     * machine's start and at every load of the rules. Measured on 16/12/2026: with one line pfctl cannot read
     * ("abc:def", "999.999.999.999") it refuses the file, and with it the WHOLE pf.conf ("contains bad data"), so no
     * rule of the panel is loaded; {@code pfctl -T replace -f} loads nothing; and a word on a line pfctl looks up in
     * DNS, and would block whatever the name points to. A comment it skips. The panel's own check let "abc:def"
     * into the list until 16/12/2026; a hand can write anything. Written beside and renamed, with the file's
     * permissions, under the file's lock ({@link #PERMANENT_BAN_LOCK}).
     */
    static int permanentBanFileRepair(Path list) throws java.io.IOException {
        synchronized (PERMANENT_BAN_LOCK) {
            return repairLines(list);
        }
    }

    /** {@link #permanentBanFileRepair}'s work, for who holds the lock: the reload takes it once, around both. */
    private static int repairLines(Path list) throws java.io.IOException {
        if (!Files.isRegularFile(list, LinkOption.NOFOLLOW_LINKS)) return 0;
        java.util.List<String> lines = Files.readAllLines(list, java.nio.charset.StandardCharsets.ISO_8859_1);
        java.util.List<Integer> changed = new java.util.ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String t = lines.get(i).trim();
            if (t.isEmpty() || t.startsWith("#") || InputValidator.isValidIp(t)) continue;
            // Only printable ASCII is kept of it, and at most 100 characters: the line stays one line of comment
            String kept = t.replaceAll("[^\\x20-\\x7E]", "?");
            lines.set(i, NOT_AN_ADDRESS + (kept.length() > 100 ? kept.substring(0, 100) : kept));
            changed.add(i + 1);
        }
        if (changed.isEmpty()) return 0;
        Path tmp = TemporaryFiles.file(list.toAbsolutePath().getParent(), ".permaban-", ".tmp");
        try {
            Files.writeString(tmp, String.join("\n", lines) + "\n", java.nio.charset.StandardCharsets.ISO_8859_1);
            try {
                Files.setPosixFilePermissions(tmp, Files.getPosixFilePermissions(list, LinkOption.NOFOLLOW_LINKS));
            } catch (Exception ignored) {}
            Files.move(tmp, list, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
        LOGGER.warning(list + ": " + changed.size() + " line(s) not an address made comments, so that pf loads the"
                + " file and pf.conf: line(s) " + changed);
        return changed.size();
    }

    /** The list's folder and file, made if missing, under the file's lock. */
    void ensurePermanentBanFile() throws java.io.IOException {
        synchronized (PERMANENT_BAN_LOCK) {
            Path dir = Paths.get(Fail2banManager.PERMABAN_DIR);
            if (!Files.isDirectory(dir)) Files.createDirectories(dir);
            Path file = Paths.get(Fail2banManager.PERMABAN_FILE);
            if (!Files.exists(file)) Files.createFile(file);
        }
    }

    /** Reads the file ignoring empty lines, comments (#) and invalid IPs. */
    private java.util.Set<String> readPermanentBanFile() throws java.io.IOException {
        java.util.LinkedHashSet<String> set = new java.util.LinkedHashSet<>();
        Path file = Paths.get(Fail2banManager.PERMABAN_FILE);
        if (!Files.exists(file)) return set;
        for (String line : Files.readAllLines(file, java.nio.charset.StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            if (manager.isValidIp(trimmed)) set.add(trimmed);
        }
        return set;
    }

    private void writePermabanFile(java.util.Set<String> ips) throws java.io.IOException {
        ensurePermanentBanFile();
        StringBuilder content = new StringBuilder(Fail2banManager.PERMABAN_HEADER);
        for (String ip : ips) content.append(ip).append("\n");
        // Written beside and renamed: until 16/12/2026 the list was emptied and written again in place, and a stop
        // in between left it empty or cut, every permanent ban lost at the next start.
        Path file = Paths.get(Fail2banManager.PERMABAN_FILE);
        Path tmp = TemporaryFiles.file(file.getParent(), ".permaban-", ".tmp");
        try {
            Files.writeString(tmp, content.toString(), java.nio.charset.StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(tmp, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
            } catch (Exception ignored) {}
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
