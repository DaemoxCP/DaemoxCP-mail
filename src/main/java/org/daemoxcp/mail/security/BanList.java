package org.daemoxcp.mail.security;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The addresses an administrator bans by hand, each for as long as it was asked (28/12/2026): the list and its text.
 *
 * <p>fail2ban keeps no time for one address: its jail has one, and changing it changes that of everybody banned there
 * (measured with fail2ban 1.1.1: {@code set <jail> bantime 20}, a ban, {@code bantime 3600}, and all of them last 3600).
 * So these bans are the panel's own, in a file made to be read, and changed, by hand too:
 *
 * <pre>
 * 203.0.113.5  # until 2026-12-29T10:00:00Z; since 2026-12-28T10:00:00Z; tries the sign-in every night
 * 2001:db8:1:2::/64  # for ever
 * </pre>
 *
 * <p>One address or network on each line, pf reads it as it is (what follows {@code #} is a comment for pf too). A line
 * with the address alone is a ban for ever. An IPv6 address is its whole /64: whoever has one address has them all.
 *
 * <p>Pure: no file, no command, no clock of its own. DaemoxCP Web and DaemoxCP Mail have this same class.
 */
public final class BanList {

    private BanList() {}

    /** A ban by hand lasts from a minute to a year, or for ever ({@code until} null). */
    public static final long SHORTEST = 60, LONGEST = 31_536_000;
    /** The page adds no more than these: longer is a list for the provider's firewall. A longer file is read whole. */
    public static final int MAX = 1000;
    /** A network is at most as wide as this: one mistaken digit must not shut half the internet out. */
    static final int WIDEST_V4 = 16, WIDEST_V6 = 32, ONE_V6 = 64;

    /** One ban: the address or network as pf reads it, since when, until when (null: for ever), the note ("" if none). */
    public record Ban(String address, Instant since, Instant until, String note) {
        public boolean endedAt(Instant now) {
            return until != null && !now.isBefore(until);
        }
    }

    // ---------- an address as somebody writes it ----------

    private static final Pattern IPV4 =
            Pattern.compile("(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}");
    /** An address or a network as a field takes it, and a note: the pages' profiles are made of these (r4). */
    public static final String ADDRESS_PATTERN = "[0-9A-Fa-f:.\\/]+", NOTE_PATTERN = "[A-Za-z0-9._@\\-]+( [A-Za-z0-9._@\\-]+)*";
    public static final int LONGEST_ADDRESS = 43, LONGEST_NOTE = 60;
    private static final Pattern ADDRESS = Pattern.compile(ADDRESS_PATTERN), NOTE = Pattern.compile(NOTE_PATTERN);

    /** What was written, as the list keeps it; or the last part of the refusal's text key, and a hint for it. */
    public record Read(String address, String refused, String hint) {
        public boolean ok() { return refused == null; }
    }

    private static Read no(String why, String hint) {
        return new Read(null, why, hint);
    }

    /**
     * An IPv4 or IPv6 address, or a network with its prefix, in its one form; or why not. A name is never looked up. A
     * network with bits after its prefix is refused with the network's own address, never changed into it (r4).
     */
    public static Read read(String text) {
        if (text == null || text.isEmpty()) return no("empty", "");
        if (text.length() > LONGEST_ADDRESS || !ADDRESS.matcher(text).matches()) return no("address", "");
        int slash = text.indexOf('/');
        String alone = slash < 0 ? text : text.substring(0, slash);
        InetAddress a;
        try {
            a = IPV4.matcher(alone).matches() || alone.contains(":") ? InetAddress.ofLiteral(alone) : null;
        } catch (IllegalArgumentException e) {
            a = null;
        }
        if (a == null || alone.contains(":") && !(a instanceof Inet6Address) && slash >= 0) return no("address", "");
        boolean v6 = a instanceof Inet6Address;
        int all = v6 ? 128 : 32, prefix = v6 ? ONE_V6 : 32;
        byte[] bytes = a.getAddress();
        if (slash >= 0) {
            String written = text.substring(slash + 1);
            if (!written.matches("[0-9]{1,3}")) return no("address", "");
            prefix = Integer.parseInt(written);
            int widest = v6 ? WIDEST_V6 : WIDEST_V4, narrowest = v6 ? ONE_V6 : 32;
            if (prefix < widest || prefix > narrowest) return no("prefix", "/" + widest + " - /" + narrowest);
        }
        byte[] network = network(bytes, prefix);
        String form = text(network, v6) + (prefix == all ? "" : "/" + prefix);
        return slash >= 0 && !java.util.Arrays.equals(network, bytes) ? no("hostBits", form) : new Read(form, null, null);
    }

    private static byte[] network(byte[] address, int prefix) {
        byte[] out = address.clone();
        for (int bit = prefix; bit < out.length * 8; bit++) out[bit / 8] &= (byte) ~(0x80 >>> bit % 8);
        return out;
    }

    /** The short form of an address (RFC 5952 for IPv6: the longest run of zero groups as {@code ::}). */
    private static String text(byte[] b, boolean v6) {
        if (!v6) return (b[0] & 0xff) + "." + (b[1] & 0xff) + "." + (b[2] & 0xff) + "." + (b[3] & 0xff);
        int[] group = new int[8];
        for (int i = 0; i < 8; i++) group[i] = (b[2 * i] & 0xff) << 8 | b[2 * i + 1] & 0xff;
        int from = -1, length = 1;
        for (int i = 0; i < 8; i++) {
            int j = i;
            while (j < 8 && group[j] == 0) j++;
            if (j - i > length) { from = i; length = j - i; }
            i = Math.max(i, j);
        }
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == from) { s.append("::"); i += length - 1; continue; }
            if (!s.isEmpty() && s.charAt(s.length() - 1) != ':') s.append(':');
            s.append(Integer.toHexString(group[i]));
        }
        return s.toString();
    }

    /** A note: letters, digits, single spaces and . _ @ -, at most 60; empty is no note. */
    public static boolean validNote(String note) {
        return note != null && (note.isEmpty() || note.length() <= LONGEST_NOTE && NOTE.matcher(note).matches());
    }

    // ---------- who is covered ----------

    /** A network of the list, its bits ready to be compared at every request. */
    public record Network(byte[] address, int prefix) {
        public boolean covers(InetAddress a) {
            if (a == null) return false;
            byte[] b = a.getAddress();
            return b.length == address.length && java.util.Arrays.equals(BanList.network(b, prefix), address);
        }
    }

    /** What a line of the list, or of fail2ban's, covers; null when it is not an address. */
    public static Network covered(String address) {
        Read r = read(address);
        if (!r.ok()) return null;
        int slash = r.address().indexOf('/');
        byte[] b = InetAddress.ofLiteral(slash < 0 ? r.address() : r.address().substring(0, slash)).getAddress();
        return new Network(b, slash < 0 ? b.length * 8 : Integer.parseInt(r.address().substring(slash + 1)));
    }

    /** Whether two addresses or networks have an address in common. {@code other} may have any prefix. */
    public static boolean meet(String banned, String other) {
        Network b = covered(banned);
        int slash = other.indexOf('/');
        byte[] o;
        int wide;
        try {
            o = InetAddress.ofLiteral(slash < 0 ? other : other.substring(0, slash)).getAddress();
            wide = slash < 0 ? o.length * 8 : prefix(other.substring(slash + 1), o.length * 8);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (b == null || o.length != b.address().length) return false;
        int prefix = Math.min(b.prefix(), wide);
        return java.util.Arrays.equals(network(b.address(), prefix), network(o, prefix));
    }

    /**
     * How wide a network of fail2ban's files is: 24, or 255.255.255.0, which fail2ban takes too. Until 29/12/2026 the second
     * one stopped every ban by hand with an error.
     */
    private static int prefix(String written, int all) {
        if (written.matches("[0-9]{1,3}")) {
            int n = Integer.parseInt(written);
            if (n <= all) return n;
            throw new IllegalArgumentException(written);
        }
        byte[] mask = InetAddress.ofLiteral(written).getAddress();
        int n = 0;
        while (n < mask.length * 8 && (mask[n / 8] & 0x80 >>> n % 8) != 0) n++;
        if (mask.length * 8 != all || !java.util.Arrays.equals(network(mask, n), mask)) throw new IllegalArgumentException(written);
        return n;
    }

    /** Addresses that are nobody's to ban: the machine itself, the link, the ones for many. */
    private static final List<String> NOBODYS = List.of("127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/64", "fe80::/10", "ff00::/8");

    /**
     * Why this address must not be banned, as the last part of the text's key; null when it may. {@code you}: who asks;
     * {@code server}: this machine's own; {@code proxies}: Cloudflare's, behind which everybody comes; {@code never}: the
     * ones the administrator never wants banned.
     */
    public static String mustNot(String address, String you, List<String> server, List<String> proxies, List<String> never) {
        if (any(address, NOBODYS)) return "nobodys";
        if (you != null && meet(address, you)) return "you";
        if (any(address, server)) return "server";
        if (any(address, proxies)) return "proxies";
        return any(address, never) ? "never" : null;
    }

    /** Whether every address of {@code inner} is in {@code outer}. */
    public static boolean within(String inner, String outer) {
        Network i = covered(inner), o = covered(outer);
        return i != null && o != null && meet(inner, outer) && o.prefix() <= i.prefix();
    }

    private static boolean any(String address, List<String> others) {
        return others.stream().anyMatch(o -> meet(address, o));
    }

    // ---------- the file ----------

    private static final Pattern LINE = Pattern.compile("(?s)(\\S+)\\s*(?:#\\s*(.*))?");
    /** Before a line that is no ban, which the panel makes a comment: pf refuses a whole file for one it cannot read. */
    static final String LEFT_OUT = "# not a ban, left out: ";

    /** A line without the spaces pf leaves out too: with any other character around an address pf refuses the file. */
    private static String bare(String line) {
        return line.replaceAll("^\\s+|\\s+$", "");
    }

    private static List<String> lines(String text) {
        return List.of((text == null ? "" : text).split("\n"));
    }

    /** The bans of the file's text, each address once. */
    public static List<Ban> parse(String text) {
        Map<String, Ban> out = new LinkedHashMap<>();
        for (String line : lines(text)) {
            Ban b = ban(line);
            if (b != null) out.putIfAbsent(b.address(), b);
        }
        return new ArrayList<>(out.values());
    }

    private static boolean isStrange(String line) {
        String l = bare(line);
        return !l.isEmpty() && !l.startsWith("#") && ban(line) == null;
    }

    /** The lines that say something and are not a ban nor a comment, {@link #tidy} or not: a hand's mistake, said. */
    public static List<String> strange(String text) {
        return lines(text).stream().filter(l -> isStrange(l) || l.startsWith(LEFT_OUT))
                .map(l -> bare(l.startsWith(LEFT_OUT) ? l.substring(LEFT_OUT.length()) : l)).toList();
    }

    private static Ban ban(String line) {
        String l = bare(line);
        Matcher m = LINE.matcher(l);
        if (l.isEmpty() || l.startsWith("#") || !m.matches()) return null;
        Read r = read(m.group(1));
        if (!r.ok()) return null;
        Instant since = null, until = null;
        String note = "";
        for (String part : (m.group(2) == null ? "" : m.group(2)).split(";")) {
            String p = part.strip();
            if (p.startsWith("until ")) {
                // A date that cannot be read: a ban for ever, never one that ends when nobody said.
                until = instant(p.substring(6));
            } else if (p.startsWith("since ")) since = instant(p.substring(6));
            else if (!p.equals("for ever") && p.matches("[\\x20-\\x7E]{1,100}")) note = p;
        }
        return new Ban(r.address(), since, until, note);
    }

    private static Instant instant(String text) {
        try {
            return Instant.parse(text.strip());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** A ban as a line of the file. */
    static String line(Ban b) {
        return b.address() + "  # " + (b.until() == null ? "for ever" : "until " + b.until())
                + (b.since() == null ? "" : "; since " + b.since()) + (b.note().isEmpty() ? "" : "; " + b.note());
    }

    // ---------- changes: only the lines that change, every other one stays as whoever wrote it left it ----------

    /** A ban from now, for so many seconds; 0 is for ever. */
    public static Ban ban(String address, long seconds, String note, Instant now) {
        Instant since = now.truncatedTo(ChronoUnit.SECONDS);
        return new Ban(address, since, seconds == 0 ? null : since.plus(Duration.ofSeconds(seconds)), note);
    }

    /** What to do with a line and its ban (null: it has none): the line that takes its place, or null for none. */
    private interface Change { String of(String line, Ban ban); }

    private static String changed(String text, Change change) {
        if (text == null || text.isEmpty()) return "";
        List<String> out = new ArrayList<>();
        boolean ended = text.endsWith("\n");
        for (String line : (ended ? text.substring(0, text.length() - 1) : text).split("\n", -1)) {
            String now = change.of(line, ban(line));
            if (now != null) out.add(now);
        }
        return out.isEmpty() ? "" : String.join("\n", out) + (ended ? "\n" : "");
    }

    /** The text with this ban: in the place of the one its address had, or at the end. An empty text starts with {@code head}. */
    public static String with(String text, String head, Ban ban) {
        boolean[] there = {false};
        String out = changed(text == null || text.isEmpty() ? head : text, (line, b) -> {
            if (b == null || !b.address().equals(ban.address())) return line;
            if (there[0]) return null;
            there[0] = true;
            return line(ban);
        });
        return there[0] ? out : out + (out.isEmpty() || out.endsWith("\n") ? "" : "\n") + line(ban) + "\n";
    }

    /** The text without the ban of this address. */
    public static String without(String text, String address) {
        return changed(text, (line, b) -> b != null && b.address().equals(address) ? null : line);
    }

    /**
     * The text as it must be at this moment: the bans that ended taken away, a line that is no ban made a comment, an
     * address in the one form the list has. An IPv6 address alone stands for its /64, and pf, which reads the file by
     * itself at the machine's start, takes a line for what it says.
     */
    public static String tidy(String text, Instant now) {
        return changed(text, (line, b) -> {
            if (b != null) return b.endedAt(now) ? null : line.replaceFirst("[^\\s#]+", Matcher.quoteReplacement(b.address()));
            if (!isStrange(line)) return line;
            String kept = bare(line).replaceAll("[^\\x20-\\x7E]", "?");
            return LEFT_OUT + (kept.length() > 100 ? kept.substring(0, 100) : kept);
        });
    }

    /** The bans still on. */
    public static List<Ban> on(List<Ban> bans, Instant now) {
        return bans.stream().filter(b -> !b.endedAt(now)).toList();
    }
}
