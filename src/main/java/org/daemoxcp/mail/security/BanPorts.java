package org.daemoxcp.mail.security;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.daemoxcp.mail.system.JailSection;

/**
 * Which TCP ports a ban closes: every one, or every one but SSH's (29/12/2026). The choice is kept where fail2ban reads
 * it, in the action of a jail; here is how that line is read and written, and which open connections a ban ends.
 * DaemoxCP Mail and DaemoxCP Web have the same class.
 */
public final class BanPorts {

    private BanPorts() {}

    /** The two ways fail2ban's pf action says "every port". */
    public static final String EVERY = "actiontype=<allports>", EVERY_BY_NUMBER = "port=\"0:65535\"";
    private static final Pattern PF_LINE = Pattern.compile("pf\\[(.*)]");
    private static final Pattern PORTS = Pattern.compile("(?:^|,)\\s*port\\s*=\\s*\"?([^\"\\]]*)\"?");
    /** More open ports than these are not "all but SSH": the line was written for something else. */
    private static final int FEW = 10;

    /** pf's line of a jail's action; null without one, or with more than one. */
    public static String pfLine(String jailFile, String jail) {
        if (jailFile == null) return null;
        List<String> action = JailSection.value(jailFile, jail, "action");
        if (action == null) return null;
        List<String> pf = action.stream().filter(l -> PF_LINE.matcher(l).matches()).toList();
        return pf.size() == 1 ? pf.getFirst() : null;
    }

    /** pf's line for a jail that closes every port but these; {@code every}: how it says all of them, when there are none. */
    public static String written(String jail, String every, SortedSet<Integer> open) {
        return "pf[name=" + jail + ", " + (open.isEmpty() ? every : "port=\"" + allBut(open) + "\"") + "]";
    }

    /** The ports a pf line closes; null for all of them, or when it does not say. */
    private static SortedSet<Integer> closes(String pfLine) {
        if (pfLine == null || pfLine.contains("<allports>")) return null;
        Matcher m = PORTS.matcher(pfLine.substring(3, pfLine.length() - 1));
        if (!m.find()) return null;
        SortedSet<Integer> out = new TreeSet<>();
        for (String part : m.group(1).split("[\\s,]+")) {
            if (part.equalsIgnoreCase("ssh")) out.add(22);
            if (!part.matches("[0-9]{1,5}(:[0-9]{1,5})?")) continue;
            String[] ends = part.split(":");
            for (int p = Integer.parseInt(ends[0]); p <= Math.min(65535, Integer.parseInt(ends[ends.length - 1])); p++) out.add(p);
        }
        return out;
    }

    /** The ports a ban leaves as they are: the ones the line leaves out when they are few, otherwise sshd's if it does. */
    public static SortedSet<Integer> leftOpen(String pfLine, SortedSet<Integer> ssh) {
        SortedSet<Integer> closed = closes(pfLine), out = new TreeSet<>();
        if (closed == null) return out;
        for (int p = 1; p <= 65535 && out.size() <= FEW; p++) if (!closed.contains(p)) out.add(p);
        if (out.size() <= FEW) return out;
        out = new TreeSet<>(ssh);
        out.removeAll(closed);
        return out;
    }

    /** What the bans of a new installation leave open: SSH, on the ports sshd uses, or on 22 while they are not known. */
    public static SortedSet<Integer> leftOpenAtFirst(SortedSet<Integer> ssh) { return ssh.isEmpty() ? new TreeSet<>(List.of(22)) : ssh; }

    /** Every port but these, as pf and fail2ban write them: {@code 1:21,23:65535}. */
    public static String allBut(SortedSet<Integer> ports) {
        List<String> out = new ArrayList<>();
        int from = 1;
        for (int p : ports) {
            if (p > from) out.add(p - 1 == from ? "" + from : from + ":" + (p - 1));
            from = p + 1;
        }
        if (from <= 65535) out.add(from == 65535 ? "65535" : from + ":65535");
        return String.join(",", out);
    }

    /** What the choice is: "closed" to SSH too, "open", or "other" for a line somebody wrote for something else. */
    public static String choice(String jail, String pfLine, SortedSet<Integer> ssh) {
        if (pfLine == null) return "other";
        String line = pfLine.replace(" ", "");
        for (String every : List.of(EVERY, EVERY_BY_NUMBER)) if (line.equals(written(jail, every, new TreeSet<>()).replace(" ", ""))) return "closed";
        SortedSet<Integer> open = leftOpen(pfLine, ssh);
        return !open.isEmpty() && line.equals(written(jail, EVERY, open).replace(" ", "")) ? "open" : "other";
    }

    /**
     * pf's rules that refuse a table's addresses ({@code block}: "block in quick", or with "drop"), whatever they ask for but
     * these ports, which stay as the rest of pf's rules say.
     */
    public static List<String> rules(String block, String table, SortedSet<Integer> open) {
        String from = " from <" + table + ">";
        return open.isEmpty() ? List.of(block + from)
                : List.of(block + " proto tcp" + from + " to any port { " + allBut(open).replace(",", ", ") + " }",
                block + " proto { udp, icmp, icmp6 }" + from);
    }

    private static final Pattern END = Pattern.compile("([0-9a-fA-F:.]+?)(?::([0-9]{1,5})|\\[([0-9]{1,5})])");

    /** The numbers of the states (pfctl -ss -vv) that come from the banned addresses and are not on these ports. Pure. */
    public static List<String> states(String said, BanList.Network banned, SortedSet<Integer> open) {
        List<String> out = new ArrayList<>();
        boolean its = false;
        for (String line : said.split("\n")) {
            if (!line.isEmpty() && !Character.isWhitespace(line.charAt(0))) {
                // all tcp 192.0.2.1:443 <- 203.0.113.5:50012   ESTABLISHED:ESTABLISHED
                its = false;
                String[] f = line.trim().split("\\s+");
                int arrow = Arrays.asList(f).indexOf("<-");
                if (arrow < 3 || arrow + 1 >= f.length) continue;
                Matcher here = END.matcher(f[2]), there = END.matcher(f[arrow + 1]);
                InetAddress from = address(there.matches() ? there.group(1) : f[arrow + 1]);
                int port = here.matches() ? Integer.parseInt(here.group(2) != null ? here.group(2) : here.group(3)) : -1;
                its = banned != null && from != null && banned.covers(from) && !open.contains(port);
            } else if (its && line.strip().startsWith("id: ")) {
                String id = line.strip().substring(4).split("\\s+")[0];
                if (id.matches("[0-9a-f]{1,16}")) out.add(id);
                its = false;
            }
        }
        return out;
    }

    private static InetAddress address(String literal) {
        try {
            return InetAddress.ofLiteral(literal);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
