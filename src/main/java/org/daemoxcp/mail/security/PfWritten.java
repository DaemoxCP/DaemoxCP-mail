package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.Product;
import org.daemoxcp.mail.util.FileText;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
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

    /**
     * The one before and the one that takes its place, until pf has accepted it ({@link #settle}): then the last alone. An older one of the
     * panel's, put back by somebody, is somebody's choice (29/12/2026; until then the last five were the panel's).
     */
    private static final int KEPT = 2;

    /** The panel's last drawing, whole, without what somebody wrote in its comments ({@link #withComments}). */
    private static Path drawing() { return file().resolveSibling("pf.conf.written.text"); }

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
            return Files.isRegularFile(file()) ? FileText.lines(file()).stream().map(String::strip).filter(l -> !l.isEmpty()).toList() : List.of();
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

    /** pf took it: of the panel's texts only this one counts from now on. Somebody else's text is not noted. */
    static void settle(String pfConf) throws IOException {
        if (Boolean.TRUE.equals(is(pfConf)) && kept().size() > 1) write(file(), print(pfConf) + "\n");
    }

    /** What the panel drew, before somebody's comments were put in it again. */
    static void drew(String pfConf) throws IOException {
        if (!Files.isRegularFile(drawing()) || !FileText.read(drawing()).equals(pfConf)) write(drawing(), pfConf);
    }

    /** The panel has written a pf.conf on this server before: one that is not there now was taken away. */
    static boolean wroteOne() { return !kept().isEmpty(); }

    /** What it wrote was taken back, and there was none before. */
    static void forget() throws IOException {
        Files.deleteIfExists(file());
        Files.deleteIfExists(drawing());
    }

    /**
     * The panel's new text with the comments somebody wrote in the one that is there, each above the line it was above, and
     * without the panel's own comments they took away. The same text when the panel never kept a drawing.
     */
    static String withComments(String drawn, String current) throws IOException {
        return Files.isRegularFile(drawing()) ? withComments(drawn, FileText.read(drawing()), current) : drawn;
    }

    /** As above. Pure. */
    static String withComments(String drawn, String before, String current) {
        Set<String> had = comments(before), has = comments(current);
        // Each line of the panel's by its shape (the ports in it change) and by how many like it come before.
        java.util.Map<String, List<String>> above = new java.util.HashMap<>();
        java.util.Map<String, Integer> seen = new java.util.HashMap<>();
        List<String> theirs = new ArrayList<>();
        for (String l : current.split("\n")) {
            if (l.isBlank()) continue;
            if (l.strip().startsWith("#") && !had.contains(l.strip())) theirs.add(l);
            else {
                String at = shape(l), nth = at + "\n" + seen.merge(at, 1, Integer::sum);
                if (!theirs.isEmpty()) above.put(nth, List.copyOf(theirs));
                theirs.clear();
            }
        }
        List<String> out = new ArrayList<>();
        seen.clear();
        for (String l : drawn.replaceFirst("\n+$", "").split("\n", -1)) {
            if (!l.isBlank()) {
                String at = shape(l);
                List<String> mine = above.remove(at + "\n" + seen.merge(at, 1, Integer::sum));
                if (mine != null) out.addAll(mine);
                if (l.strip().startsWith("#") && had.contains(l.strip()) && !has.contains(l.strip())) continue;
            }
            out.add(l);
        }
        // The line they were above is not there any more: at the end, in the order they had.
        for (String l : current.split("\n"))
            if (l.strip().startsWith("#") && !had.contains(l.strip()) && !out.contains(l)) out.add(l);
        for (String l : theirs) if (!out.contains(l)) out.add(l);
        return String.join("\n", out) + "\n";
    }

    private static Set<String> comments(String text) {
        return text.lines().map(String::strip).filter(l -> l.startsWith("#")).collect(java.util.stream.Collectors.toSet());
    }

    private static String shape(String line) { return line.strip().replaceAll("\\s+", " ").replaceAll("\\{[^}]*}", "{}"); }

    /** The same lines, but for the spaces and the empty ones. Pure. */
    static boolean same(String a, String b) { return said(a).equals(said(b)); }

    private static List<String> said(String text) { return text.lines().map(l -> l.strip().replaceAll("\\s+", " ")).filter(l -> !l.isEmpty()).toList(); }

    /**
     * For a pf.conf written by a version that kept nothing: whether its lists of open ports are the panel's. Two at most
     * (SSH's, which has 22, and the services'), no port among the services that the panel does not open, and none of those
     * it opens now ({@code open}) taken away. Pure.
     */
    static boolean plausible(String pfConf, Set<Integer> known, Set<Integer> open) {
        Set<Integer> there = new java.util.TreeSet<>();
        for (String rule : rules(pfConf))
            if (rule.startsWith("pass in ")) {
                Matcher all = Pattern.compile("to port (?:\\{([0-9, ]*)}|([0-9]+))").matcher(rule);
                while (all.find())
                    for (String p : (all.group(1) != null ? all.group(1) : all.group(2)).strip().split("[,\\s]+")) if (!p.isEmpty()) there.add(Integer.parseInt(p));
            }
        if (!there.containsAll(open)) return false;
        int lists = 0;
        for (String rule : rules(pfConf)) {
            Matcher m = PORTS.matcher(rule);
            if (!m.matches()) continue;
            // SSH has two lines with the same ports: the panel's own first one does not count, beside its second.
            boolean first = rule.endsWith(PfPolicy.OPEN_BEFORE) && rules(pfConf).contains(rule.replace(PfPolicy.OPEN_BEFORE, " flags S/SA keep state"));
            if (!first && ++lists > 2) return false;
            List<String> ports = List.of(m.group(1).strip().split("[,\\s]+"));
            if (!ports.contains("22")) for (String p : ports) if (!p.isEmpty() && !known.contains(Integer.parseInt(p))) return false;
        }
        return true;
    }

    /** The administrator's own rules as pf accepted them last: what pf.conf reads in. */
    static final String ACCEPTED = "/var/db/" + Product.SLUG + "/pf.conf.local.accepted";

    static Path accepted() {
        Path written = file();
        return written.startsWith("/var/db/" + Product.SLUG) ? Path.of(ACCEPTED) : written.resolveSibling("pf.conf.local.accepted");
    }

    /**
     * pf.conf with the administrator's own rules read in at the end.
     *
     * @param news    their rules are not the ones pf accepted last: to be loaded even when pf.conf stays the same
     * @param refused why they are not read in, or ""
     */
    record Whole(String pfConf, boolean news, String refused) {}

    /**
     * The panel's pf.conf with the administrator's own rules, when there are any. pf takes a pf.conf whole or not at all, and
     * FreeBSD starts pf without a rule when it does not (/etc/rc.d/pf, pf_fallback_rules_enable="NO"): one wrong word in
     * their file, or the file gone, and after the next restart of the server everything would get in. So pf is asked first,
     * and what pf.conf reads in is never their file, which can change at any moment, but a copy of it that pf accepted.
     */
    static Whole withLocal(String pfConf) throws IOException {
        Path good = accepted();
        if (!Files.exists(local, LinkOption.NOFOLLOW_LINKS)) {
            // The copy goes only when the pf.conf that is there does not read it in any more.
            if (!readIn(good)) Files.deleteIfExists(good);
            return new Whole(pfConf, false, "");
        }
        String refused = unusable("en");
        if (refused.isEmpty()) {
            String now = FileText.read(local);
            refused = asked(pfConf, now);
            if (refused.isEmpty()) {
                boolean news = !Files.isRegularFile(good) || !FileText.read(good).equals(now);
                if (news) write(good, now);
                return new Whole(reading(pfConf, good), news, "");
            }
        }
        boolean before = Files.isRegularFile(good) && PfConfFile.refused(reading(pfConf, good)).isEmpty();
        LOGGER.info("[PfWritten] " + local + " is not read in: " + refused + (before ? ". The rules it had before stay" : ""));
        return new Whole(before ? reading(pfConf, good) : pfConf, false, refused);
    }

    /** What pf says of pf.conf with these rules, from a file of root's: the one it was asked about is the one kept. */
    private static String asked(String pfConf, String rules) throws IOException {
        Path asked = accepted().resolveSibling("pf.conf.local.asked");
        try {
            write(asked, rules);
            return PfConfFile.refused(reading(pfConf, asked)).replace(asked.toString(), local.toString());
        } finally {
            Files.deleteIfExists(asked);
        }
    }

    /** Whether the pf.conf that is there reads the copy in. */
    private static boolean readIn(Path good) {
        try {
            Path conf = PfConfFile.path();
            return Files.isRegularFile(conf) && rules(FileText.read(conf)).contains(include(good));
        } catch (IOException e) {
            return true;
        }
    }

    /** Why the administrator's own rules are not read in, or "": for the installation's check, which changes nothing. */
    static String localRefused(String pfConf) throws IOException {
        if (!Files.exists(local, LinkOption.NOFOLLOW_LINKS)) return "";
        String unusable = unusable(I18n.current());
        return unusable.isEmpty() ? asked(pfConf, FileText.read(local)) : unusable;
    }

    private static String reading(String pfConf, Path rules) {
        return pfConf + "\n# Your own rules, from " + local + ": this line reads them in, as pf accepted them last.\n" + include(rules) + "\n";
    }

    static String include(Path rules) { return "include \"" + rules + "\""; }

    /** pf.conf as it is, without the line that reads the administrator's own rules in. Pure. */
    static String withoutLocal(String pfConf) {
        StringBuilder out = new StringBuilder();
        for (String l : pfConf.split("\n")) if (!l.strip().equals(include(local)) && !l.strip().equals(include(accepted()))) out.append(l).append('\n');
        return out.toString();
    }

    /** Why their file cannot be used, or "": it must be root's, and nobody else may write it, since it decides what gets in. */
    private static String unusable(String lang) {
        String is;
        try {
            PosixFileAttributes a = Files.readAttributes(local, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (a.isRegularFile() && a.owner().getName().equals(owner) && !a.permissions().contains(PosixFilePermission.GROUP_WRITE)
                    && !a.permissions().contains(PosixFilePermission.OTHERS_WRITE)) return "";
            is = a.isRegularFile() ? a.owner().getName() + " " + PosixFilePermissions.toString(a.permissions()) : a.isSymbolicLink() ? "link" : "-";
        } catch (IOException e) {
            is = String.valueOf(e.getMessage());
        }
        return I18n.t(lang, "server.installCheck.pfOwnRules.rights", Map.of("file", local.toString(), "is", is));
    }

    /** Root's alone, and never half written. */
    private static void write(Path kept, String text) throws IOException {
        org.daemoxcp.mail.util.WholeFile.writePrivate(kept, text);
    }

    /** Whose it must be; the tests, which are not always root, put their own. */
    static String owner = "root";
}
