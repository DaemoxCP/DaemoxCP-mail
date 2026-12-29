package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.DnsSetup.Check;
import org.daemoxcp.mail.system.DnsSetup.State;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a mail server's DNS has around it, for {@link DnsSetup} (29/12/2026). The lists of the addresses that send spam refuse
 * the public DNS services, which ask for too many people: with one of those chosen, the names of the lists alone are asked
 * of each list's own servers (measured: Spamhaus answers 127.0.0.2, and the rest goes encrypted to the service).
 */
public final class Followers {

    private static final Logger LOGGER = Logger.getLogger(Followers.class.getName());

    static final Path STATE = Path.of("/var/db/daemoxcp-mail");
    static final String CONF = "daemoxcp-mail.conf";

    /** The lists of a server whose spam filter is not installed yet, or does not say. */
    static final List<String> LISTS = List.of("zen.spamhaus.org", "dbl.spamhaus.org", "multi.surbl.org", "multi.uribl.com", "list.dnswl.org", "dwl.dnswl.org");
    /** The address every list of Spamhaus's has, to be tried with. */
    static final String TRIED = "2.0.0.127.zen.spamhaus.org";

    /** A DNS name, as it may be written in the resolver's configuration: it comes from outside. */
    private static final Pattern NAME = Pattern.compile("(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}");
    private static final Pattern LIST = Pattern.compile("(?m)^\\s*\"?rbl\"?\\s*[=:]\\s*\"([^\"]+)\"");
    private static final Pattern STUB = Pattern.compile("stub-zone:\\n\\tname: \"([^\"]+)\"\\n(?:\\tstub-host: \\S+\\n)+");

    private static final Path RSPAMD_PID = Path.of("/var/run/rspamd/rspamd.pid");

    private static boolean answered;
    /** The servers of resolv.conf when they were last looked at. */
    private static List<String> seen;
    private static Instant refreshed = Instant.EPOCH;

    private Followers() {}

    static void put(Path file, String text) throws IOException {
        boolean made = !Files.exists(file);
        WholeFile.write(file, text);
        if (made) Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
    }

    /** Before a change: did the lists answer? */
    static void begin() { answered = lists(1) == Lists.ANSWER; }

    static void follow() { }

    /**
     * What reads the clock for its work: in a new time zone it starts again. Postfix and Rspamd too, or fail2ban, last
     * because it reads their logs, would find each wrong sign-in hours old, and ban nobody. Postfix without closing anything:
     * its processes end what they are doing, and the next ones have the new zone.
     */
    static List<TimeSetup.Reader> readers() {
        return java.util.stream.Stream.of("syslogd", "cron", "postfix", "dovecot", "rspamd", "nginx", "fail2ban")
                .map(s -> new TimeSetup.Reader(s, s, s.equals("postfix") ? "onereload" : "onerestart")).toList();
    }

    /** The lists' own servers, when the rest is asked of somebody else. */
    static String more(DnsChoice c) { return c.servers().isEmpty() ? "" : stubs(servers(asked())); }

    /** The lists the spam filter asks. */
    private static Set<String> asked() {
        Set<String> out = new LinkedHashSet<>(LISTS);
        if (Files.isExecutable(Path.of(RspamdController.RSPAMADM)))
            out.addAll(named(DnsSetup.runner.run(Duration.ofSeconds(30), RspamdController.RSPAMADM, "configdump", "rbl").output()));
        return out;
    }

    static List<String> named(String configdump) {
        List<String> out = new ArrayList<>();
        Matcher m = LIST.matcher(configdump);
        while (m.find()) if (NAME.matcher(m.group(1)).matches()) out.add(m.group(1));
        return out;
    }

    /** Each list's zone with the names of its servers, as the DNS says them now. Asked at the same time: a list may not answer. */
    private static Map<String, List<String>> servers(Set<String> lists) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        lists.parallelStream().map(Followers::zone).filter(Objects::nonNull).toList().forEach(e -> out.putIfAbsent(e.getKey(), e.getValue()));
        return out;
    }

    /** The zone a list is in: itself, or the nearest name above it that has servers of its own; never a whole "org". */
    private static Map.Entry<String, List<String>> zone(String list) {
        for (String z = list; z.indexOf('.') > 0; z = z.substring(z.indexOf('.') + 1)) {
            List<String> n = servers(z, DnsSetup.runner.run(Duration.ofSeconds(15), "/usr/bin/drill", "@127.0.0.1", z, "NS").output());
            if (!n.isEmpty()) return Map.entry(z, n);
        }
        return null;
    }

    /** The names of the servers of a zone in drill's answer, in order. Pure. */
    static List<String> servers(String zone, String drill) {
        List<String> out = new ArrayList<>();
        for (String l : drill.split("\n")) {
            String[] w = l.toLowerCase(java.util.Locale.ROOT).split("\\s+");
            if (w.length < 5 || !w[0].equals(zone + ".") || !w[3].equals("ns")) continue;
            String n = w[4].replaceFirst("\\.$", "");
            if (NAME.matcher(n).matches() && !out.contains(n)) out.add(n);
        }
        out.sort(null);
        return out;
    }

    static String stubs(Map<String, List<String>> servers) {
        StringBuilder b = new StringBuilder();
        servers.forEach((zone, names) -> {
            b.append("stub-zone:\n\tname: \"").append(zone).append("\"\n");
            names.forEach(n -> b.append("\tstub-host: ").append(n).append(".\n"));
        });
        return b.isEmpty() ? "" : LISTS_HEAD + " (" + mark(b.toString()) + ").\n" + b;
    }

    /** The first line of this part of the resolver's file, with the mark of what the panel wrote under it: other lines there are somebody's. */
    static final String LISTS_HEAD = "# The lists of spam refuse the public DNS services: each is asked of its own servers, kept up to date by the panel";

    private static String mark(String lines) { return HandEdits.print(lines).substring(0, 8); }

    /**
     * The resolver's file with these servers in the place of those of the lists, and the rest as it is. Null when that part was
     * changed by hand, or taken away: it stays so. Pure.
     */
    static String withLists(String is, Map<String, List<String>> asked) {
        int from = is.indexOf(LISTS_HEAD);
        if (from < 0) return null;
        int body = is.indexOf('\n', from) + 1, end = body;
        Map<String, List<String>> servers = new LinkedHashMap<>();
        Matcher m = STUB.matcher(is);
        while (m.find()) if (body > 0 && m.start() == end) {
            servers.put(m.group(1), m.group().lines().skip(2).map(l -> l.strip().substring(11).replaceFirst("\\.$", "")).toList());
            end = m.end();
        }
        if (body == 0 || !is.substring(from, body).contains("(" + mark(is.substring(body, end)) + ")")) return null;
        servers.putAll(asked);
        return is.substring(0, from) + stubs(servers) + is.substring(end);
    }

    enum Lists { ANSWER, REFUSE, SILENT }

    /** What Spamhaus says of the address that is always listed: 127.0.0.x, or 127.255.255.x to whom it refuses. */
    static Lists lists(String drill) {
        Lists seen = Lists.SILENT;
        for (String l : drill.split("\n")) {
            String[] w = l.split("\\s+");
            if (w.length < 5 || !w[3].equals("A")) continue;
            if (w[4].startsWith("127.255.255.")) return Lists.REFUSE;
            if (w[4].startsWith("127.0.0.")) seen = Lists.ANSWER;
        }
        return seen;
    }

    private static Lists lists(int tries) {
        Lists l = Lists.SILENT;
        for (int i = 0; i < tries && l == Lists.SILENT; i++) l = lists(DnsSetup.runner.run(DnsSetup.ANSWER, "/usr/bin/drill", TRIED, "A").output());
        return l;
    }

    static void look(DnsChoice want, boolean own, List<Check> out) {
        // Asked through somebody else they rarely answer, and that is no fault of the change: not waited for as long.
        Lists l = lists(own ? 6 : 2);
        if (l == Lists.ANSWER) out.add(new Check(State.OK, I18n.tr("dns.look.lists")));
        // Asked directly they are known to be refused: said, and left to whoever chose. And no worse than before is no fault of the change.
        else out.add(new Check(own && answered ? State.BAD : State.NOTE, I18n.tr(l == Lists.REFUSE ? "dns.look.lists.refused" : "dns.look.lists.silent")));
        if (!own) out.add(new Check(State.NOTE, I18n.tr("dns.look.dane")));
    }

    /** The jails with packages of their own: none here. */
    static List<String> packageJails() { return List.of(); }

    /**
     * At the panel's start: a change cut halfway is undone; then, every minute, Rspamd is brought after a change that was not
     * made here (the terminal menu, the network, a hand), and once a day the lists' servers are looked at again.
     */
    public static void start() {
        DnsSetup.undoCut();
        TimeSetup.finishCut();
        seen = DnsChoice.named(DnsSetup.read(DnsSetup.resolvConf));
        ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "dns-watch");
            t.setDaemon(true);
            return t;
        });
        s.scheduleWithFixedDelay(Followers::watch, 60, 60, TimeUnit.SECONDS);
    }

    private static void watch() {
        try {
            // A change made in the menu, its window closed halfway: not left so until the panel's next start.
            DnsSetup.undoCut();
            TimeSetup.finishCut();
            List<String> now = DnsChoice.named(DnsSetup.read(DnsSetup.resolvConf));
            if (!now.equals(seen) && !DnsSetup.busy()) {
                seen = now;
                // Restarted since: by whoever changed them.
                if (Files.exists(RSPAMD_PID) && Files.getLastModifiedTime(RSPAMD_PID).compareTo(Files.getLastModifiedTime(DnsSetup.resolvConf)) < 0) {
                    LOGGER.info("[Dns] the server's DNS is another one (" + String.join(", ", now) + "): Rspamd is restarted, it reads it at its start");
                    changed();
                }
            }
            if (Duration.between(refreshed, Instant.now()).toHours() < 24) return;
            refreshed = Instant.now();
            refresh();
        } catch (Throwable t) {
            LOGGER.warning("[Dns] not looked at: " + t);
        }
    }

    /** Rspamd reads the servers at its start; Postfix checks the other mail servers' certificates (DANE) only with a resolver here. */
    static void changed() {
        HandPlaces.tend("dane");
        if (!Shell.run(Duration.ofSeconds(15), "/usr/sbin/service", "rspamd", "status").success()) return;
        try {
            if (!RspamdUser.restart()) LOGGER.warning("[Dns] Rspamd does not analyse messages after its restart for the new DNS");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * The lists' servers as they are now, for a resolver that asks somebody else. A list
     * that did not answer keeps the servers it had.
     */
    static void refresh() {
        DnsChoice c = DnsSetup.now();
        if (c.servers().isEmpty() || DnsSetup.direct()) return;
        String is = DnsSetup.ownConf();
        if (!is.contains(DnsSetup.MARK)) return;
        Map<String, List<String>> servers = servers(asked());
        String next = withLists(is, servers);
        if (next == null) LOGGER.info("[Dns] the servers of the lists of spam in " + CONF + " were changed by hand: left as they are");
        if (next == null || next.equals(is)) return;
        String why = DnsSetup.replaceOwnConf(next, is);
        if (why == null) LOGGER.info("[Dns] DONE: the servers of the lists of spam brought up to date (" + servers.size() + " lists)");
        else LOGGER.warning("[Dns] the servers of the lists of spam were not brought up to date: " + why);
    }
}
