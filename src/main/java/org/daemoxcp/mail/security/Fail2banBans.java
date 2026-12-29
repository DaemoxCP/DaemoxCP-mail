package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.regex.*;

/**
 * Who is banned: the addresses each jail holds now and the ones banned by hand ({@link AddressBans}), since when and
 * until when; the latest bans and unbans read from fail2ban's log; an address banned by hand for as long as one
 * chooses, and let in again.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4m). Made with it, which it holds in manager; it
 * holds this in bans.
 */
public final class Fail2banBans {

    private static final java.util.logging.Logger LOGGER =
            java.util.logging.Logger.getLogger(Fail2banBans.class.getName());

    private final Fail2banManager manager;

    Fail2banBans(Fail2banManager manager) {
        this.manager = manager;
    }

    private static final String FAIL2BAN_LOG = "/var/log/fail2ban.log";

    /** One banned address: by which jail ("" for a ban by hand), since when, until when (null: for ever), the note. */
    public record Banned(String address, String jail, Instant since, Instant until, String note) {}

    /** Everybody banned now, and the jails that did not give their list: what is not read is never "nobody". */
    public record All(List<Banned> bans, List<String> notRead) {}

    private static final Pattern WITH_TIME = Pattern.compile(
            "(\\S+)\\s+(\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d) \\+ (-?\\d{1,18}) = .*");
    private static final DateTimeFormatter LOCAL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** A jail's list ({@code get <jail> banip --with-time}, in the server's own time); null when a line is not understood. */
    static List<Banned> list(String jail, String said, ZoneId zone) {
        List<Banned> out = new ArrayList<>();
        for (String line : said.split("\n")) {
            if (line.isBlank()) continue;
            Matcher m = WITH_TIME.matcher(line.strip());
            if (!m.matches()) return null;
            Instant since = LocalDateTime.parse(m.group(2), LOCAL).atZone(zone).toInstant();
            long lasts = Long.parseLong(m.group(3));
            out.add(new Banned(m.group(1), jail, since, lasts < 0 ? null : since.plusSeconds(lasts), ""));
        }
        return out;
    }

    /** Everybody banned now: by hand, and by each jail, with the times. */
    public All banned() {
        List<Banned> out = new ArrayList<>();
        for (BanList.Ban b : AddressBans.list()) out.add(new Banned(b.address(), "", b.since(), b.until(), b.note()));
        List<String> notRead = new ArrayList<>();
        Fail2banManager.Fail2banStatus status = manager.getJailList();
        if (status.running && status.error != null) notRead.add("fail2ban");
        record Read(String jail, List<Banned> bans) {}
        for (Read r : Fail2banManager.perJail(status.activeJails, jail -> new Read(jail, ofJail(jail)))) {
            if (r.bans() == null) notRead.add(r.jail());
            else out.addAll(r.bans());
        }
        return new All(out, notRead);
    }

    private List<Banned> ofJail(String jail) {
        try {
            return list(jail, manager.client("get", jail, "banip", "--with-time"), ZoneId.systemDefault());
        } catch (Exception e) {
            LOGGER.warning("The banned addresses of " + jail + " could not be read: " + e.getMessage());
            return null;
        }
    }

    /**
     * The latest bans and unbans of fail2ban's log, newest first: {@link #recentBans}.
     */
    public List<Fail2banManager.BanEvent> getRecentBans(int limit) {
        return recentBans(Paths.get(FAIL2BAN_LOG), limit);
    }

    /**
     * The endings of a copy: newsyslog leaves .0 as it is and compresses the others (bzip2 with the panel's line, gzip,
     * xz or zstd with someone else's). zgrep reads them all: FreeBSD's zcat, which it runs, decompresses the four and
     * passes a file as it is through (measured on the VM).
     */
    private static final String[] ENDINGS = { "", ".bz2", ".gz", ".xz", ".zst" };
    /** How many copies are looked at, at most: newsyslog keeps 7 of the panel's ({@link Fail2banLog#KEEP}). */
    static final int MAX_COPIES = 30;

    /**
     * The latest {@code limit} bans and unbans of a log and, when it holds fewer, of its copies, newest first: .0,
     * then .1 and on, each as newsyslog left it (as it is, or compressed), until there are enough or a copy is
     * missing or a link. Right after newsyslog rotates the log ({@link Fail2banLog}) the log holds next to nothing.
     * Until 16/12/2026 only .0 was read after it: when the log rotated had fewer bans than the page shows, the ones
     * before them, in the copy now compressed, were gone from the page (12 of 20 on the VM).
     */
    List<Fail2banManager.BanEvent> recentBans(Path log, int limit) {
        List<Fail2banManager.BanEvent> events = recentBansIn(log, "grep", limit);
        for (int n = 0; events.size() < limit && n < MAX_COPIES; n++) {
            Path copy = null;
            for (String ending : ENDINGS) {
                Path p = log.resolveSibling(log.getFileName() + "." + n + ending);
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    copy = p;
                    break;
                }
            }
            if (copy == null) break;
            events.addAll(recentBansIn(copy, "zgrep", limit - events.size()));
        }
        return events;
    }

    /**
     * The latest {@code limit} bans and unbans of a fail2ban log, newest first, every jail of them.
     *
     * <p>Until 16/12/2026 the jail's name was read with {@code \[(\w+)\]}, which has no hyphen: postfix-auth,
     * roundcube-auth, daemoxcp-mail-auth and the public jail never appeared, and on the production server nearly
     * every ban is theirs. And only the last 500 lines of the log were looked at: there, with a line for each
     * failure fail2ban finds, they held 6 of the 1,161 bans and unbans of the current log. The whole current log is
     * read now, by grep (its lines of bans only; zgrep for a copy, compressed or not), without a shell.
     * "Restore Ban", a ban put back when fail2ban starts, is not a new event and is left out.
     */
    List<Fail2banManager.BanEvent> recentBansIn(Path log, String grep, int limit) {
        List<Fail2banManager.BanEvent> events = new ArrayList<>();
        if (limit <= 0 || !Files.isRegularFile(log)) return events;
        // 2026-11-18 22:38:11,320 fail2ban.actions        [2823]: NOTICE  [postfix-auth] Ban 203.0.113.5
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(manager.commandLimit,
                grep, "-E", "NOTICE +\\[[A-Za-z0-9_-]+\\] +(Ban|Unban) ", log.toString());
        if (r.timedOut() || r.exitCode() > 1) {
            LOGGER.warning("The ban events of " + log + " could not be read: exit " + r.exitCode()
                    + (r.timedOut() ? ", timed out" : ""));
            return events;
        }
        Pattern pattern = Pattern.compile(
                "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\S*\\s.*?NOTICE +\\[([A-Za-z0-9_-]{1,64})\\] +(Ban|Unban) +([0-9.]+|[0-9A-Fa-f:]+)\\s*$");
        String[] lines = r.output().split("\n");
        for (int i = lines.length - 1; i >= 0 && events.size() < limit; i--) {
            Matcher matcher = pattern.matcher(lines[i]);
            if (matcher.find()) {
                events.add(new Fail2banManager.BanEvent(parseDateTime(matcher.group(1)), matcher.group(3).toLowerCase(),
                        matcher.group(2), matcher.group(4).toLowerCase()));
            }
        }
        return events;
    }

    // ---------- by hand ----------

    /**
     * The addresses no jail bans, whatever they do: nobody bans them by hand either. Of its files, so with fail2ban stopped
     * too, and of the jails at work. Not read is not "none": then nobody is banned.
     */
    private List<String> never() {
        if (!manager.isInstalled()) return List.of();
        org.daemoxcp.mail.util.Shell.Result dump = Fail2banJailSettings.client.apply(List.of("-d"));
        if (!dump.success()) throw refused("neverNotRead", Map.of());
        List<String> out = new ArrayList<>(org.daemoxcp.mail.system.JailDump.neverBanned(dump.output()));
        for (List<String> of : Fail2banManager.perJail(manager.getJailList().activeJails, manager.settings::getIgnoreIps)) out.addAll(of);
        return out;
    }

    /**
     * An address, or a network, banned for so many seconds (0: for ever), with a note or an empty one. The bans it had
     * from the jails give way: the time chosen is the one that counts, and a ban by hand closes every service. {@code you}:
     * who asks; {@code server}: this machine's own addresses. The address as the list keeps it.
     */
    public String ban(String address, long seconds, String note, String you, Collection<String> server) throws IOException {
        BanList.Read r = BanList.read(address);
        if (!r.ok()) throw refused("address." + r.refused(), Map.of("hint", r.hint()));
        if (seconds != 0 && (seconds < BanList.SHORTEST || seconds > BanList.LONGEST)) throw refused("lasts", Map.of());
        if (!BanList.validNote(note)) throw refused("note", Map.of());
        List<String> proxies = new ArrayList<>(CloudflareRanges.v4());
        proxies.addAll(CloudflareRanges.v6());
        String why = BanList.mustNot(r.address(), you, List.copyOf(server), proxies, never());
        if (why != null) throw refused("not." + why, Map.of("address", r.address()));
        String full = AddressBans.add(r.address(), seconds, note);
        if (full != null) throw refused("full", Map.of("most", BanList.MAX));
        for (Banned b : banned().bans())
            if (!b.jail().isEmpty() && BanList.meet(r.address(), b.address()))
                Fail2banClient.run(manager.commandLimit, "set", b.jail(), "unbanip", b.address());
        return r.address();
    }

    /**
     * Every ban of an address that is banned now ended, by hand and of every jail. The bans of the networks it is in,
     * left: they still keep it out, and the page says so.
     */
    public List<String> unban(String address) throws IOException {
        if (banned().bans().stream().noneMatch(b -> b.address().equals(address))) throw refused("notBanned", Map.of());
        AddressBans.remove(address);
        if (manager.isInstalled() && manager.isRunning()) Fail2banClient.run(manager.commandLimit, "unban", address);
        return banned().bans().stream().map(Banned::address).filter(b -> BanList.meet(b, address)).distinct().toList();
    }

    private static org.daemoxcp.mail.util.ShownException.Argument refused(String key, Map<String, ?> values) {
        return org.daemoxcp.mail.util.ShownException.Argument.of("server.guard." + key, values);
    }

    private LocalDateTime parseDateTime(String dateStr) {
        try {
            DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
            return LocalDateTime.parse(dateStr, formatter);
        } catch (Exception e) {
            return null;
        }
    }
}
