package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.Product;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Which pf.conf is the one the panel wrote, and which has been changed by somebody since: the fingerprints of the last
 * ones it wrote, of their rules only (comments and spaces do not count). Until 28/12/2026 a file with the panel's first
 * line was the panel's as long as every rule looked like one of its own, and it wrote it again at every start: a
 * "pass in proto tcp to port { 25, 587 }" added by hand, or a port added to the panel's own list, was lost without a word.
 *
 * <p>And the file for the administrator's own rules, which the panel reads in and never writes. The same class in both panels.
 */
final class PfWritten {

    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(PfWritten.class.getName());

    /** The fingerprints, one for each line, the newest last. */
    static Path file() {
        Path conf = PfConfFile.path();
        // The tests have a pf.conf of their own, and never write the server's files.
        return conf.equals(Path.of("/etc/pf.conf")) ? Path.of("/var/db/" + Product.SLUG + "/pf.conf.written") : conf.resolveSibling("pf.conf.written");
    }

    /** More than one: a pf.conf that pf refuses is put back, and the one before is still the panel's. */
    private static final int KEPT = 5;

    /** The administrator's own rules, named as FreeBSD names rc.conf.local and periodic.conf.local. */
    static Path local = Path.of("/etc/pf.conf.local");

    private static final Pattern PORTS = Pattern.compile("pass in (?:inet6? )?proto tcp to port \\{([0-9, ]*)\\} .*");

    private PfWritten() {}

    /** The rules alone, each with single spaces. Pure. */
    static List<String> rules(String pfConf) {
        List<String> out = new ArrayList<>();
        for (String l : pfConf.split("\n")) {
            String t = l.strip().replaceAll("\\s+", " ");
            if (!t.isEmpty() && !t.startsWith("#")) out.add(t);
        }
        return out;
    }

    static String print(String pfConf) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(String.join("\n", rules(pfConf)).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Whether the panel wrote these rules; null when it never kept what it wrote (a version before 28/12/2026). */
    static Boolean is(String pfConf) {
        List<String> kept = kept();
        return kept.isEmpty() ? null : kept.contains(print(pfConf));
    }

    private static List<String> kept() {
        try {
            return Files.isRegularFile(file()) ? Files.readAllLines(file(), StandardCharsets.UTF_8).stream().map(String::strip).filter(l -> !l.isEmpty()).toList() : List.of();
        } catch (IOException e) {
            return List.of();
        }
    }

    /** Kept before pf.conf is replaced: a stop in the middle leaves the one before, which is still in the list. */
    static void add(String pfConf) throws IOException {
        String print = print(pfConf);
        List<String> kept = new ArrayList<>(kept());
        if (!kept.isEmpty() && kept.getLast().equals(print)) return;
        kept.remove(print);
        kept.add(print);
        write(file(), String.join("\n", kept.subList(Math.max(0, kept.size() - KEPT), kept.size())) + "\n");
    }

    /**
     * For a pf.conf written by a version that kept nothing: whether its lists of open ports are the panel's. Two at most
     * (SSH's, which has 22, and the services'), and no port among the services that the panel does not open. Pure.
     */
    static boolean plausible(String pfConf, Set<Integer> known) {
        int lists = 0;
        for (String rule : rules(pfConf)) {
            Matcher m = PORTS.matcher(rule);
            if (!m.matches()) continue;
            if (++lists > 2) return false;
            List<String> ports = List.of(m.group(1).strip().split("[,\\s]+"));
            if (!ports.contains("22")) for (String p : ports) if (!p.isEmpty() && !known.contains(Integer.parseInt(p))) return false;
        }
        return true;
    }

    /** What pf accepted last of the administrator's own rules: read in instead of theirs while theirs has a mistake. */
    static final String ACCEPTED = "/var/db/" + Product.SLUG + "/pf.conf.local.accepted";

    static Path accepted() {
        Path written = file();
        return written.startsWith("/var/db/" + Product.SLUG) ? Path.of(ACCEPTED) : written.resolveSibling("pf.conf.local.accepted");
    }

    /**
     * pf.conf with the administrator's own rules read in at the end.
     *
     * @param news    their rules are not the ones pf accepted last: to be loaded even when pf.conf stays the same
     * @param refused why pf does not accept them, or ""
     */
    record Whole(String pfConf, boolean news, String refused) {}

    /**
     * The panel's pf.conf with the administrator's own rules, when there are any. pf takes a pf.conf whole or not at all, and
     * FreeBSD starts pf without a rule when it does not (/etc/rc.d/pf, pf_fallback_rules_enable="NO"): one wrong word in
     * their file, and after the next restart of the server everything would get in. So pf is asked first, and a file it
     * refuses is not read in: the last one it accepted is, until theirs is right again.
     */
    static Whole withLocal(String pfConf) throws IOException {
        Path good = accepted();
        if (!localUsable()) return new Whole(pfConf, Files.deleteIfExists(good), "");
        byte[] now = Files.readAllBytes(local);
        String refused = PfConfFile.refused(reading(pfConf, local));
        if (refused.isEmpty()) {
            boolean news = !Files.isRegularFile(good) || !java.util.Arrays.equals(Files.readAllBytes(good), now);
            if (news) write(good, new String(now, StandardCharsets.UTF_8));
            return new Whole(reading(pfConf, local), news, "");
        }
        boolean before = Files.isRegularFile(good) && PfConfFile.refused(reading(pfConf, good)).isEmpty();
        LOGGER.info("[PfWritten] " + local + " is not read in, pf refuses it: " + refused + (before ? ". The rules it had before stay" : ""));
        return new Whole(before ? reading(pfConf, good) : pfConf, false, refused);
    }

    /** Why pf refuses the administrator's own rules, or "": for the installation's check, which changes nothing. */
    static String localRefused(String pfConf) {
        return localUsable() ? PfConfFile.refused(reading(pfConf, local)) : "";
    }

    private static String reading(String pfConf, Path rules) {
        return pfConf + "\n# Your own rules: this line reads them in, and the panel never writes " + local + ".\n" + include(rules) + "\n";
    }

    static String include(Path rules) { return "include \"" + rules + "\""; }

    /** pf.conf as it is, without the line that reads the administrator's own rules in. Pure. */
    static String withoutLocal(String pfConf) {
        StringBuilder out = new StringBuilder();
        for (String l : pfConf.split("\n")) if (!l.strip().equals(include(local)) && !l.strip().equals(include(accepted()))) out.append(l).append('\n');
        return out.toString();
    }

    /** Root's, and nobody else can write it: whoever writes it decides what the firewall lets in. */
    static boolean localUsable() {
        try {
            PosixFileAttributes a = Files.readAttributes(local, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.isRegularFile() && a.owner().getName().equals(owner) && !a.permissions().contains(PosixFilePermission.GROUP_WRITE)
                    && !a.permissions().contains(PosixFilePermission.OTHERS_WRITE);
        } catch (IOException e) {
            return false;
        }
    }

    /** Root's alone, and never half written. */
    private static void write(Path kept, String text) throws IOException {
        org.daemoxcp.mail.util.WholeFile.writePrivate(kept, text);
    }

    /** Whose it must be; the tests, which are not always root, put their own. */
    static String owner = "root";
}
