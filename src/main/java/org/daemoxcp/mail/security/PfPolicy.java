package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * pf lets in only what is needed (decided by the owner on 2026-11-08).
 *
 * <p>The pf.conf the panel used to write was "minimal": a {@code pass} that let everything in, and
 * blocked only the addresses of fail2ban, of the permaban table and of the panel's rules (countries,
 * lists). Every port opened by mistake, or by a service nobody uses, was reachable by
 * anyone: on the production server ManageSieve (4190) and ntpd as a server (123/udp), which nobody uses from outside.
 *
 * <p>Now only the list below gets in, the rest is dropped; outgoing, everything passes but the provider's metadata
 * service, for root only, and mail over IPv6 when it is chosen so:
 * <ul>
 *   <li>SSH: the ports sshd listens on now, and port 22 in any case, open to everyone as before. SSH is not
 *       touched, and an open session goes on in both cases measured on 29/12/2026: pf turned on under it ("flags any": until
 *       1.0.9 plain "keep state" made state only from a connection's first packet, and froze the session of whoever turned pf on
 *       from the server's terminal), and its address banned (its state goes on: without one a ban that closes SSH too would
 *       cut the administrator's own session). "sloppy", because of a session pf did not see begin it does not know the
 *       window; tcp.opening, because pf takes it for one still beginning, and would forget it after 30 seconds of silence (measured on
 *       30/12/2026: banned after 45 idle, it was cut); "max", because that line makes a state of any packet. A session that begins
 *       after pf has a line of its own, the last.
 *       The blocks that concern it (fail2ban, permaban, the panel's lists) stay the same;</li>
 *   <li>mail: 25, 465, 587, 143, 993. For the client ports the panel's country rules
 *       (anchor panel-fw) come first and they decide, as before;</li>
 *   <li>the web: 80 (the HTTP challenge of the certificates, AcmeUser) and 443 (MTA-STS, autoconfig), the webmail
 *       and the panel on their ports;</li>
 *   <li>what the machine loses the network without: essential ICMP, ICMPv6 (IPv6 neighbours and routers),
 *       the DHCP replies (the production server gets its IPv4 address with DHCP).</li>
 * </ul>
 * POP3 (110, 995) gets in only if the administrator has switched it on in the Settings (Pop3). Closed, among
 * those that were listening on the production server: POP3 (off until chosen), ManageSieve from outside
 * (Roundcube uses it from the machine itself, and the loopback is not filtered), ntpd as a server.
 *
 * <p>The panel's port only from Cloudflare (26/11/2026, the owner's decision, as in DaemoxCP Web): when the panel's name
 * ({@code panel_host}) goes through Cloudflare's proxy (it resolves only to Cloudflare's addresses), pf lets the panel's
 * port in only from Cloudflare's addresses, the table {@code <cloudflare>} that {@link CloudflareRanges} keeps up to
 * date. Then whoever knows the server's address cannot reach the panel straight, skipping Cloudflare and its rules. Where
 * the name does not go through Cloudflare nothing changes, so no panel is shut out of reach. The addresses of the
 * panel's own allow list (anchor panel-fw) still get in everywhere, as they always did. The choice is in
 * {@link #FROM_FILE}; to let every address in, from the server's terminal, as root, in the panel's folder:
 * {@code java -jar daemoxcp-mail.jar --panel-port everyone} (and {@code cloudflare} to turn it on again).
 *
 * <p>Only a pf.conf of the panel is transformed, recognised by its first line and made only of lines
 * the panel writes. One with someone else's rules stays as it is, and the log says so. Before loading:
 * a copy, the syntax test; after: the rules in the kernel are checked, and if SSH does not turn out
 * open it goes back to the copy.
 */
public final class PfPolicy {

    private static final Logger LOGGER = Logger.getLogger(PfPolicy.class.getName());


    /** The first line of the pf.conf written from here. */
    static final String HEADER = "# /etc/pf.conf, written by " + org.daemoxcp.mail.system.Product.NAME
            + ": only what is needed gets in.";
    /**
     * The same line with the product's previous name (until 2026-11-17): the file is already the one written from here,
     * and at the first startup only the first line changes.
     */
    static final String PREVIOUS_HEADER = "# /etc/pf.conf, scritto dal pannello mail: entra solo quello che serve.";
    /** The first lines of the pf.conf files the panel used to write (the installation, the page button). */
    static final List<String> OLD_HEADERS = List.of(
            "# /etc/pf.conf, written by the " + org.daemoxcp.mail.system.Product.NAME + " installation.",
            "# /etc/pf.conf, scritto dall'installazione di " + org.daemoxcp.mail.system.Product.NAME + ".",
            "# /etc/pf.conf, scritto dall'installazione del pannello mail.",
            "# /etc/pf.conf — generato automaticamente dal mail panel",
            "# /etc/pf.conf, generated by the mail panel");

    /** The rules the panel used to write in pf.conf (installation, Fail2banAutoSetup, PfFirewallManager). */
    static final Set<String> PANEL_RULES = panelRules();

    /** The panel's rules, with the list of permanent bans where it is now and where it used to be ("dataFolders"). */
    private static Set<String> panelRules() {
        java.util.Set<String> r = new java.util.LinkedHashSet<>(List.of("set skip on lo", "anchor \"f2b/*\"", "pass",
                "block in quick from <permaban>", "anchor \"panel-fw\"",
                "table <permaban> persist file \"/var/db/daemoxcp-mail/permaban.list\""));
        for (String[] p : org.daemoxcp.mail.system.LegacyNames.pairs("dataFolders"))
            r.add("table <permaban> persist file \"" + p[0] + "/permaban.list\"");
        return Set.copyOf(r);
    }
    private static final Pattern TABLE_LIMIT = Pattern.compile("set\\s+limit\\s+table-entries\\s+(\\d{1,10})");
    /**
     * The provider's metadata service (169.254.169.254, Hetzner Cloud like the other big providers) for root only.
     * It also holds the configuration the server was born with: on the production server, on 2026-11-18, Hetzner's
     * carried a root password in clear text, and any program on the machine could read it (www, the web part of the
     * panel, Roundcube...). Root needs it (ServerAddresses reads the assigned IPv6 from there), the others do not.
     *
     * <p>pf.conf(5), FreeBSD 15: "user" applies to the machine's TCP and UDP sockets, for an outgoing connection it is
     * whoever opened it; forwarded packets ("unknown") are caught only by a rule that names unknown. "return": whoever
     * is blocked gets a refusal at once instead of waiting. Since 29/12/2026 also at the IPv6 address some providers use
     * (AWS: fd00:ec2::254), as DaemoxCP Web does; Hetzner's link-local one did not answer on a real server.
     */
    static final String METADATA_RULE = "block return out quick proto { tcp, udp } to { 169.254.169.254, fd00:ec2::254 } user != 0";
    /** The same rule until 1.0.9, IPv4 only: recognised as the panel's, and rewritten. */
    static final String METADATA_RULE_IPV4 = "block return out quick proto { tcp, udp } to 169.254.169.254 user != 0";

    /** Mail that does not go out over IPv6 (IPv4 only): Postfix can send over both, pf decides the family. */
    static final String SMTP_OUT6_RULE = "block return out inet6 proto tcp to port 25";

    /** pf's table of Cloudflare's addresses, and the rule of the panel's port that uses it (with the family before "proto"). */
    static final String TABLE = "<" + CloudflareRanges.PF_TABLE + ">";
    static final String FROM_CLOUDFLARE = " proto tcp from " + TABLE + " to port ";

    /** The beginnings of the rules this class writes: in a file with its HEADER they are recognised and rewritten. */
    private static final List<String> POLICY_PREFIXES = List.of("block in all", "pass out all keep state", METADATA_RULE, METADATA_RULE_IPV4,
            "pass in inet proto icmp ", "pass in inet6 proto icmp6", "pass in inet proto udp from port 67 to port 68",
            "pass in proto tcp to port {", "pass in inet proto tcp to port {", "pass in inet6 proto tcp to port {",
            "block return in inet proto tcp to port {", "block return in inet6 proto tcp to port {", SMTP_OUT6_RULE,
            "include \"" + PfWritten.ACCEPTED + "\"", "table " + TABLE + " persist file ", "pass in" + FROM_CLOUDFLARE, "pass in inet" + FROM_CLOUDFLARE,
            "pass in inet6" + FROM_CLOUDFLARE);

    /** The ports a ban by hand leaves open, SSH's or none: a variable only for the tests. */
    static java.util.function.Supplier<SortedSet<Integer>> bansLeaveOpen = SshAndBans::leftOpen;

    /**
     * Where the panel's port is let in from: the word {@link #EVERYONE} or {@link #CLOUDFLARE} (the default, also when the
     * file is missing). A root file and not a setting in the database: the way back from the terminal must work with the
     * database down too, and the web part, which reads the database, must not be able to change it.
     */
    static Path FROM_FILE = Path.of("/var/db/" + org.daemoxcp.mail.system.Product.SLUG, "panel-port-from");
    public static final String CLOUDFLARE = "cloudflare", EVERYONE = "everyone";


    /** Mail and the web: always. */
    static final SortedSet<Integer> FIXED = new TreeSet<>(List.of(25, 80, 143, 443, 465, 587, 993));

    private PfPolicy() {}

    /** The incoming TCP ports: those of sshd (with 22) separately, the others together. */
    record Ports(SortedSet<Integer> ssh, SortedSet<Integer> services) {
        Ports {
            ssh = new TreeSet<>(ssh);
            ssh.add(22);
            services = new TreeSet<>(services);
            services.addAll(FIXED);
            services.removeAll(ssh);
        }
    }

    private static String list(SortedSet<Integer> ports) {
        StringBuilder b = new StringBuilder("{ ");
        for (int p : ports) b.append(b.length() > 2 ? ", " : "").append(p);
        return b.append(" }").toString();
    }

    /** The panel's pf.conf. tableLimit: the value of "set limit table-entries" to keep, or null. */
    static String render(Ports p, String tableLimit) {
        return render(p, tableLimit, "");
    }

    /** As below, with mail free to go out over IPv6. */
    static String render(Ports p, String tableLimit, String family) {
        return render(p, tableLimit, family, false);
    }

    /**
     * As above, with the services' family: family is "", "inet " or "inet6 " (IpFamily.pfKeyword). It applies to mail,
     * the web, the webmail and the panel; SSH stays without a family, always (the rule on SSH is not changed by the panel).
     *
     * The services always listen on IPv4 and on IPv6 (universal configurations, IpFamily): only pf decides the family.
     * On the closed family pf answers "no" at once (block return) instead of keeping silent: whoever tries to deliver
     * over IPv6 to the mail name, which also has the AAAA, falls back to IPv4 in an instant, without waiting for a
     * timeout. smtpOut6Blocked: mail does not go out over IPv6 (IPv4 only).
     */
    static String render(Ports p, String tableLimit, String family, boolean smtpOut6Blocked) {
        return render(p, tableLimit, family, smtpOut6Blocked, -1);
    }

    /**
     * As above, with the panel's port only from Cloudflare: {@code cloudflareOnly} is that port (it leaves the list open to
     * everyone and gets a rule of its own from the table), or -1. Pure.
     */
    static String render(Ports p, String tableLimit, String family, boolean smtpOut6Blocked, int cloudflareOnly) {
        String fam = family == null ? "" : family;
        SortedSet<Integer> open = new TreeSet<>(p.services());
        if (cloudflareOnly > 0) open.remove(cloudflareOnly);
        StringBuilder b = new StringBuilder();
        b.append(HEADER).append('\n');
        b.append("#\n");
        b.append("# Incoming, only the list at the bottom passes, the rest is dropped; outgoing, everything passes but the\n");
        b.append("# provider's metadata").append(smtpOut6Blocked ? " and mail over IPv6" : "").append(", refused below.\n");
        b.append("# Before the list, the blocks: fail2ban, the permaban table, the panel's rules (countries,\n");
        b.append("# lists), which decide at once (quick). The panel keeps this file\n");
        b.append("# up to date from its configuration (PfPolicy). Your own rules go in ").append(PfWritten.local).append(", which it\n");
        b.append("# reads in at the end of this one and never writes. A rule changed here makes this file yours: from then on\n");
        b.append("# the panel does not touch it, and says so in the log and in the installation's check.\n\n");
        if (tableLimit != null) b.append("# The country tables are big.\nset limit table-entries ").append(tableLimit).append("\n\n");
        b.append("# The loopback is not filtered.\nset skip on lo\n\n");
        b.append("# fail2ban's blocks (block in quick, from the pf action of its jails).\nanchor \"f2b/*\"\n\n");
        SortedSet<Integer> left = bansLeaveOpen.get();
        b.append(left.isEmpty() ? "# The panel's permanent blocks.\n" : "# The addresses banned by hand: everything but SSH, as chosen on the Fail2ban page.\n");
        b.append("table <permaban> persist file \"/var/db/daemoxcp-mail/permaban.list\"\n").append(String.join("\n", SshAndBans.rules(left))).append("\n\n");
        if (cloudflareOnly > 0) {
            b.append("# Cloudflare's addresses, kept up to date by the panel from cloudflare.com/ips-v4 and ips-v6.\n");
            b.append("table ").append(TABLE).append(" persist file \"").append(CloudflareRanges.TABLE_FILE).append("\"\n\n");
        }
        b.append("# The panel's rules: address lists and countries (PfFirewallManager).\nanchor \"panel-fw\"\n\n");
        b.append("# The rest: incoming, only what is needed.\n");
        b.append("block in all\n");
        b.append("pass out all keep state\n\n");
        b.append("# The provider's metadata service for root only: it holds the configuration the server was\n");
        b.append("# created with, root password included. Other users get a refusal at once.\n");
        b.append(METADATA_RULE).append("\n\n");
        b.append("# Without these the machine loses the network: essential ICMP, IPv6 (neighbours, routers), DHCP replies.\n");
        b.append("pass in inet proto icmp icmp-type { echoreq, unreach, timex, paramprob }\n");
        b.append("pass in inet6 proto icmp6\n");
        b.append("pass in inet proto udp from port 67 to port 68\n\n");
        b.append("# SSH: sshd's ports, open to everyone as before. The first line is for a session open already when this file is loaded: pf\n");
        b.append("# did not see how it began (flags any, sloppy), and it goes on, also idle for a day (tcp.opening) and when its\n");
        b.append("# address is banned (keep state). At most 1000 of them, or packets of no connection would fill pf's memory. The second line\n");
        b.append("# is for all the others.\n");
        b.append("pass in proto tcp to port ").append(list(p.ssh())).append(OPEN_BEFORE).append("\n");
        b.append("pass in proto tcp to port ").append(list(p.ssh())).append(" flags S/SA keep state\n\n");
        b.append("# Mail, web (the certificates' HTTP challenge, MTA-STS), webmail, panel.\n");
        b.append("pass in ").append(fam).append("proto tcp to port ").append(list(open)).append(" keep state\n");
        if (cloudflareOnly > 0) {
            b.append("\n# The panel: its name goes through Cloudflare's proxy, so only Cloudflare's addresses reach its port.\n");
            b.append("# To let every address in (from the server's terminal, as root, in the panel's folder):\n");
            b.append("#   java -jar ").append(org.daemoxcp.mail.system.Product.SLUG).append(".jar --panel-port everyone\n");
            b.append("pass in").append(fam.isEmpty() ? "" : " " + fam.trim()).append(FROM_CLOUDFLARE)
                    .append(list(new TreeSet<>(List.of(cloudflareOnly)))).append(" keep state\n");
        }
        String refusal = closedRefusal(p, family, false);
        if (refusal != null) {
            b.append("\n# The closed family: a refusal at once, not silence (whoever tries moves to the other without waiting).\n");
            b.append(refusal).append('\n');
        }
        if (smtpOut6Blocked) {
            b.append("\n# Mail does not go out over IPv6: Postfix tries IPv6, gets a refusal at once and sends over IPv4.\n");
            b.append(SMTP_OUT6_RULE).append('\n');
        }
        return b.toString();
    }

    /**
     * The family the choice closes: "inet6 " with "inet " (IPv4 only, or mail in IPv6 outgoing only), "inet "
     *  with "inet6 " (IPv6 only), null if both get in. Pure.
     */
    static String closedFamily(String family) {
        return "inet ".equals(family) ? "inet6 " : "inet6 ".equals(family) ? "inet " : null;
    }

    /**
     * The immediate refusal of the closed family on the services' ports, or null if the choice closes none. quick for
     * the panel-fw anchor (PfFirewallManager): the anchor is evaluated before these rules, and its quick rules (the
     * allowed ones, the countries) decided on their own, without looking at the family. Seen on the production server
     * on 19 November, with mail in IPv6 outgoing only: on the mail programs' ports IPv6 ended up in the country block,
     * silently instead of the "no"; and with the country lists renewed (IPv6 too) it would have got in. Pure.
     */
    static String closedRefusal(Ports p, String family, boolean quick) {
        String closed = closedFamily(family);
        if (closed == null) return null;
        return "block return in " + (quick ? "quick " : "") + closed + "proto tcp to port " + list(p.services());
    }

    /** The same refusal, quick, for the current choice and ports: the first rule of the panel-fw anchor. */
    static String closedRefusalForAnchor() {
        return closedRefusal(currentPorts(), org.daemoxcp.mail.system.IpFamily.pfKeyword(), true);
    }

    /** Whose the server's pf.conf is: nobody's (there is none), the panel's, or somebody else's, which the panel leaves alone. */
    public enum Whose { NOBODYS, PANELS, OTHERS }

    /** The file pf reads, when it is not the panel's: somebody keeps their rules elsewhere (pf_rules in rc.conf). Null otherwise. */
    public static String theirFile() {
        return PfConfFile.path().equals(Path.of("/etc/pf.conf")) ? org.daemoxcp.mail.system.InTheWay.otherRules() : null;
    }

    public static Whose whose() {
        if (theirFile() != null) return Whose.OTHERS;
        Path conf = PfConfFile.path();
        try {
            if (!Files.isRegularFile(conf)) return Fail2banAutoSetup.pfEnabled() || org.daemoxcp.mail.system.InTheWay.ipfw() ? Whose.OTHERS : Whose.NOBODYS;
            return panels(FileText.read(conf)) ? Whose.PANELS : Whose.OTHERS;
        } catch (java.io.IOException e) {
            return Whose.OTHERS;
        }
    }

    /** This pf.conf is the panel's: only rules it writes. */
    static boolean panels(String pfConf) {
        if (transform(pfConf, new Ports(new TreeSet<>(), new TreeSet<>())) == null) return false;
        // The files of the installation and of the earlier versions are already compared rule by rule.
        String first = pfConf.lines().filter(l -> !l.isBlank()).findFirst().orElse("").strip();
        if (!org.daemoxcp.mail.system.EnglishComments.english(first).equals(HEADER) && !first.equals(PREVIOUS_HEADER)) return true;
        Boolean wrote = PfWritten.is(pfConf);
        if (wrote != null) return wrote;
        SortedSet<Integer> known = new TreeSet<>(FIXED);
        known.addAll(List.of(110, 995));
        addPort(known, configValue("panel_port"));
        if (org.daemoxcp.mail.Main.dbManager != null) addPort(known, org.daemoxcp.mail.Main.dbManager.getRoundcubePort());
        SortedSet<Integer> open = new TreeSet<>(currentPorts().services());
        return PfWritten.plausible(pfConf, known, open);
    }

    /** The ports the panel's pf.conf lets in now, for a sentence of the terminal menu: "22, 25, 80". */
    public static String portsLetIn() {
        return String.join(", ", numbers().stream().map(String::valueOf).toList());
    }

    private static SortedSet<Integer> numbers() {
        Ports p = currentPorts();
        SortedSet<Integer> all = new TreeSet<>(p.ssh());
        all.addAll(p.services());
        return all;
    }

    /** What answers the network now on other ports, and no longer once pf is on: "3000 (node), 5432 (postgres)"; or empty. */
    public static String closes() {
        return String.join(", ", org.daemoxcp.mail.system.InTheWay.closed(numbers()));
    }

    /**
     * The new pf.conf, or null if this is not a pf.conf of the panel: the first line is a different one, or
     * there is a rule the panel does not write. The other comments do not count (they are rewritten).
     */
    static String transform(String current, Ports p) {
        return transform(current, p, "");
    }

    /** As above, with the services' family (IpFamily.pfKeyword). */
    static String transform(String current, Ports p, String family) {
        return transform(current, p, family, false);
    }

    /** As above, and with mail not going out over IPv6 (IpFamily.pfBlocksSmtpOut6). */
    static String transform(String current, Ports p, String family, boolean smtpOut6Blocked) {
        return transform(current, p, family, smtpOut6Blocked, -1);
    }

    /** As above, with the panel's port only from Cloudflare when {@code cloudflareOnly} is a port. Pure. */
    static String transform(String current, Ports p, String family, boolean smtpOut6Blocked, int cloudflareOnly) {
        if (current == null) return null;
        String first = current.lines().filter(l -> !l.isBlank()).findFirst().orElse("").trim();
        // The first line written in Italian by the earlier versions counts as the current one (EnglishComments).
        String firstEnglish = org.daemoxcp.mail.system.EnglishComments.english(first);
        boolean ours = firstEnglish.equals(HEADER) || first.equals(PREVIOUS_HEADER);
        if (!ours && !OLD_HEADERS.contains(first) && !OLD_HEADERS.contains(firstEnglish)) return null;
        String tableLimit = null;
        for (String line : current.split("\n")) {
            String t = line.trim().replaceAll("\\s+", " ");
            if (t.isEmpty() || t.startsWith("#")) continue;
            Matcher m = TABLE_LIMIT.matcher(t);
            if (m.matches()) {
                tableLimit = m.group(1);
                continue;
            }
            if (PANEL_RULES.contains(t) || SshAndBans.rule(t)) continue;
            if (ours && POLICY_PREFIXES.stream().anyMatch(t::startsWith)) continue;
            return null;
        }
        return render(p, tableLimit, family, smtpOut6Blocked, cloudflareOnly);
    }

    /** The panel's pf.conf with the current ports (the button that creates a missing pf.conf). */
    public static String renderNow() throws java.io.IOException {
        int cloudflareOnly = cloudflareOnlyPort();
        if (cloudflareOnly > 0) CloudflareRanges.writeTableAtBoot();
        return PfWritten.withLocal(render(currentPorts(), null, org.daemoxcp.mail.system.IpFamily.pfKeyword(),
                org.daemoxcp.mail.system.IpFamily.pfBlocksSmtpOut6(), cloudflareOnly)).pfConf();
    }

    /** The TCP ports sshd listens on now, from the output of sockstat -46l -P tcp. */
    static SortedSet<Integer> sshPorts(String sockstat) {
        SortedSet<Integer> out = new TreeSet<>();
        if (sockstat == null) return out;
        for (String line : sockstat.split("\n")) {
            String[] f = line.trim().split("\\s+");
            if (f.length < 6 || !f[1].equals("sshd")) continue;
            String local = f[5];
            int colon = local.lastIndexOf(':');
            if (colon < 0) continue;
            try {
                int port = Integer.parseInt(local.substring(colon + 1));
                if (port > 0 && port < 65536) out.add(port);
            } catch (NumberFormatException ignored) {
                // not a port
            }
        }
        return out;
    }

    /** The current ports: sshd from sockstat, the panel and the webmail from the configuration, POP3 if it is on. */
    static Ports currentPorts() {
        SortedSet<Integer> ssh = sshPorts(Shell.run(Duration.ofSeconds(15), "sockstat", "-46l", "-P", "tcp").output());
        SortedSet<Integer> services = new TreeSet<>();
        addPort(services, configValue("panel_port"));
        if (org.daemoxcp.mail.Main.dbManager != null) addPort(services, org.daemoxcp.mail.Main.dbManager.getRoundcubePort());
        if (org.daemoxcp.mail.system.Pop3.wanted()) services.addAll(List.of(110, 995));
        return new Ports(ssh, services);
    }

    /** The end of SSH's first line: a session open already when the rules are loaded goes on. */
    static final String OPEN_BEFORE = " flags any keep state (max 1000, sloppy, tcp.opening 86400)";

    /** pf has just been turned on, or has begun to close: what was open before is closed, with somebody's own rules only on the panel's port. */
    public static void closeWhatWasOpen() {
        SortedSet<Integer> panel = new TreeSet<>();
        addPort(panel, configValue("panel_port"));
        if (whose() == Whose.PANELS) PfTurnedOn.closeWhatWasOpen(0);
        else if (!panel.isEmpty()) PfTurnedOn.closeWhatWasOpen(panel.first());
    }

    private static String configValue(String column) {
        if (org.daemoxcp.mail.Main.dbManager == null) return null;
        try (java.sql.ResultSet r = org.daemoxcp.mail.Main.dbManager.get_data_config()) {
            return r != null && r.next() ? r.getString(column) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static void addPort(SortedSet<Integer> ports, String value) {
        if (value == null || !value.trim().matches("[0-9]{1,5}")) return;
        int p = Integer.parseInt(value.trim());
        if (p > 0 && p < 65536) ports.add(p);
    }

    /** The TCP ports the rules in the kernel let in, from the output of pfctl -sr (numbers or names). */
    static boolean letsIn(String rules, int port) {
        if (rules == null) return false;
        for (String line : rules.split("\n")) {
            String t = line.trim();
            if (!t.startsWith("pass in") || !t.contains("proto tcp")) continue;
            Matcher m = Pattern.compile("port = (\\S+)").matcher(t);
            while (m.find()) {
                String v = m.group(1);
                if (v.equals(String.valueOf(port)) || (port == 22 && v.equals("ssh"))) return true;
            }
            Matcher set = Pattern.compile("port \\{([^}]*)\\}").matcher(t);
            while (set.find()) {
                for (String v : set.group(1).trim().split("[\\s,]+"))
                    if (v.equals(String.valueOf(port)) || (port == 22 && v.equals("ssh"))) return true;
            }
        }
        return false;
    }

    /**
     * At root part startup, and when a port changes (the webmail): the panel's pf.conf with
     * the current ports. On the second startup, if nothing has changed, it does nothing.
     */
    public static synchronized void ensureAtBoot() {
        // Cloudflare's list in pf's table file and in the web part's copy, pf or not: TrustedProxy uses it too.
        boolean tableChanged = CloudflareRanges.writeTableAtBoot();
        try {
            Path conf = PfConfFile.path();
            String theirs = theirFile();     // looked at first: with their own file there may be no /etc/pf.conf at all
            if (theirs == null && !Files.isRegularFile(conf) || !Files.isExecutable(Path.of(PfConfFile.pfctl))) return;
            if ("1".equals(Shell.run(Duration.ofSeconds(10), "sysctl", "-n", "security.jail.jailed").outputTrim())) return;
            if (!Shell.run(Duration.ofSeconds(15), PfConfFile.pfctl, "-s", "info").output().contains("Status: Enabled")) return;
            if (theirs != null) {
                LOGGER.info("[PfPolicy] pf reads its rules from " + theirs + " (pf_rules in rc.conf): left as it is");
                return;
            }
            String current = FileText.read(conf);
            Ports ports = currentPorts();
            int cloudflareOnly = cloudflareOnlyPort();
            // The list changed while the panel was off: the table pf holds is the old one (found on DaemoxCP Web's VM).
            if (tableChanged && cloudflareOnly > 0) {
                String r = CloudflareRanges.reloadPfTable();
                if (!r.isEmpty()) LOGGER.info("[PfPolicy] Cloudflare's addresses changed while the panel was off" + r);
            }
            String next = transform(current, ports, org.daemoxcp.mail.system.IpFamily.pfKeyword(), org.daemoxcp.mail.system.IpFamily.pfBlocksSmtpOut6(),
                    cloudflareOnly);
            PfWritten.Whole own = next == null ? null : PfWritten.withLocal(next);
            if (own != null) next = own.pfConf();
            // The same rules the panel would write now are the panel's, whoever wrote them.
            if (next == null || !panels(current) && !PfWritten.rules(next).equals(PfWritten.rules(current))) {
                LOGGER.info("[PfPolicy] /etc/pf.conf has rules the panel does not write: left as it is, every port it lets in stays open");
                return;
            }
            PfWritten.add(current);
            PfWritten.settle(current);
            String drawn = next;
            next = PfWritten.withComments(drawn, current);
            PfWritten.drew(drawn);
            // The same file, and pf without it: its own rules changed, or a start of the server at which pf refused it.
            if (PfWritten.same(next, current)) {
                next = current;
                if (!own.news() && PfConfFile.inForce()) {
                    dropUnusedTable(current);
                    return;
                }
            }
            apply(conf, current, next, ports, cloudflareOnly);
        } catch (Exception e) {
            LOGGER.warning("[PfPolicy] not applied: " + e.getMessage());
        }
    }

    private static void apply(Path conf, String current, String next, Ports ports, int cloudflareOnly) throws Exception {
        PfConfFile.Replaced replaced = PfConfFile.replace(next);
        if (!replaced.done()) {
            LOGGER.warning("[PfPolicy] the new pf.conf was refused by pfctl, nothing changed: " + replaced.refused());
            return;
        }
        Path backup = replaced.backup();
        boolean closed = PfConfFile.inForce();
        Shell.Result load = Shell.run(Duration.ofSeconds(30), PfConfFile.pfctl, "-f", PfConfFile.path().toString());
        String rules = Shell.run(Duration.ofSeconds(15), PfConfFile.pfctl, "-sr").output();
        boolean sshOpen = load.success() && ports.ssh().stream().allMatch(p -> letsIn(rules, p));
        // With the panel's port only from Cloudflare, the table must hold the list: an empty one would shut the panel out.
        int inTable = cloudflareOnly > 0 ? tableSize() : -1;
        boolean table = cloudflareOnly <= 0 || inTable >= CloudflareRanges.MIN_CREDIBLE;
        if (!sshOpen || !rules.contains("block drop in all") || !table) {
            PfConfFile.putBack(current);
            Shell.run(Duration.ofSeconds(30), PfConfFile.pfctl, "-f", PfConfFile.path().toString());
            LOGGER.warning("[PfPolicy] after loading, " + (table ? "SSH or the policy did not show in pf's rules"
                    : "pf's table of Cloudflare's addresses had " + inTable + " ranges") + ": back to the previous pf.conf ("
                    + (load.success() ? "rules checked" : load.outputTrim()) + ")");
            return;
        }
        PfWritten.settle(next);
        dropUnusedTable(next);
        SortedSet<Integer> open = new TreeSet<>(ports.services());
        if (cloudflareOnly > 0) open.remove(cloudflareOnly);
        LOGGER.info("[PfPolicy] DONE: pf lets in only SSH " + list(ports.ssh()) + ", " + list(open)
                + (cloudflareOnly > 0 ? ", the panel's port " + cloudflareOnly + " only from Cloudflare's addresses [" + inTable + " ranges]" : "")
                + ", essential ICMP, IPv6 neighbours and DHCP replies; the rest is dropped. The previous pf.conf is " + backup);
        // Until now everything passed, also what pf had not seen begin (the installation turns it on with rules that close nothing).
        if (!closed) closeWhatWasOpen();
    }

    /**
     * Back to everyone, the table goes too: declared persist, pf keeps it in the kernel after a ruleset without it,
     * full and unused, until it is killed (measured on the VM: "cloudflare" still listed by pfctl -s Tables after
     * --panel-port everyone). Only when the panel's pf.conf, just loaded, no longer names it.
     */
    private static void dropUnusedTable(String loaded) {
        if (loaded.contains(TABLE) || tableSize() < 0) return;
        Shell.Result kill = Shell.run(Duration.ofSeconds(15), PfConfFile.pfctl, "-t", CloudflareRanges.PF_TABLE, "-T", "kill");
        if (!kill.success()) LOGGER.warning("[PfPolicy] pf's table of Cloudflare's addresses, no longer used, not removed: " + kill.outputTrim());
    }

    /** The number of ranges in pf's table of Cloudflare's addresses, or -1 if pf does not have it. */
    static int tableSize() {
        Shell.Result r = Shell.run(Duration.ofSeconds(15), PfConfFile.pfctl, "-t", CloudflareRanges.PF_TABLE, "-T", "show");
        return r.success() ? (int) r.output().lines().filter(l -> !l.isBlank()).count() : -1;
    }

    /*
     * ===================================================================
     * The panel's port: only from Cloudflare, or from everyone
     * ===================================================================
     */

    /** Where the panel's port is let in from, by {@link #FROM_FILE}: {@link #CLOUDFLARE} unless it says everyone. */
    public static String panelFrom() {
        try {
            if (Files.isRegularFile(FROM_FILE) && EVERYONE.equals(Files.readString(FROM_FILE, StandardCharsets.UTF_8).trim())) return EVERYONE;
        } catch (Exception ignored) {
            // unreadable: the default
        }
        return CLOUDFLARE;
    }

    /** The panel's name and port, from its configuration, or empty and -1. */
    static String panelHost() {
        String v = configValue("panel_host");
        return v == null ? "" : v.trim();
    }

    static int panelPort() {
        String v = configValue("panel_port");
        if (v == null || !v.trim().matches("[0-9]{1,5}")) return -1;
        int p = Integer.parseInt(v.trim());
        return p > 0 && p < 65536 ? p : -1;
    }

    /**
     * The panel's port when only Cloudflare's addresses may reach it (the choice and the name say so), otherwise -1. If
     * the name cannot be resolved now (the DNS does not answer, often right after a reboot), pf keeps what it has: a
     * moment without DNS must not open the panel to everyone, nor close it.
     */
    static int cloudflareOnlyPort() {
        int port = panelPort();
        if (port <= 0 || EVERYONE.equals(panelFrom())) return -1;
        Boolean via = CloudflareRanges.throughCloudflare(panelHost());
        if (via == null) return ruleInPf() ? port : -1;
        return via ? port : -1;
    }

    /** True if /etc/pf.conf has the rule of the panel's port from Cloudflare's table. */
    static boolean ruleInPf() {
        try {
            Path conf = PfConfFile.path();
            return Files.isRegularFile(conf) && FileText.read(conf).contains(FROM_CLOUDFLARE + "{");
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Every hour, from CloudflareRanges' scheduler: if the name started or stopped going through Cloudflare's proxy (or
     * the DNS did not answer at boot), pf is written again. Quiet when nothing changes.
     */
    static void follow() {
        try {
            int port = cloudflareOnlyPort();
            if (ruleInPf() == port > 0) return;
            // A pf.conf with rules of someone else stays as it is, and is not said again every hour.
            String current = FileText.read(PfConfFile.path());
            if (!panels(current)) return;
            ensureAtBoot();
        } catch (Exception e) {
            // no pf.conf, or unreadable: nothing to follow
        }
    }

    /**
     * What the page and the terminal say about the panel's port: the choice, the name and whether it goes through
     * Cloudflare now, and whether pf.conf has the rule.
     */
    public static org.json.JSONObject panelPortStatus() {
        String host = panelHost();
        Boolean via = CloudflareRanges.throughCloudflare(host);
        return new org.json.JSONObject().put("success", true).put("port", panelPort()).put("from", panelFrom())
                .put("name", host).put("viaCloudflare", Boolean.TRUE.equals(via)).put("resolved", via != null)
                .put("cloudflareOnly", ruleInPf());
    }

    /** The choice changed (the page, the terminal), and pf written again with it at once. */
    public static synchronized org.json.JSONObject setPanelFrom(String value) {
        String error = saveFrom(value);
        if (error != null) return new org.json.JSONObject().put("success", false).put("error", error);
        ensureAtBoot();
        return panelPortStatus();
    }

    /**
     * Only the choice, in {@link #FROM_FILE}: null if saved, otherwise why not. The terminal uses it alone when MySQL is
     * down: without it the ports and the family pf needs are not known, and the panel writes pf when it starts.
     */
    public static String saveFrom(String value) {
        if (!CLOUDFLARE.equals(value) && !EVERYONE.equals(value)) return org.daemoxcp.mail.i18n.I18n.tr("console.panelPort.usage");
        try {
            Files.createDirectories(FROM_FILE.getParent());
            Path tmp = FROM_FILE.resolveSibling("." + FROM_FILE.getFileName() + ".tmp");
            Files.writeString(tmp, value + "\n", StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-r--r--"));
            } catch (UnsupportedOperationException ignored) {
                // not a POSIX file system (a test on another system)
            }
            Files.move(tmp, FROM_FILE, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            return null;
        } catch (Exception e) {
            return org.daemoxcp.mail.i18n.I18n.tr("cfi.panelPort.notSaved", java.util.Map.of("file", String.valueOf(FROM_FILE),
                    "e", org.daemoxcp.mail.util.ErrorText.detail("PfPolicy", e)));
        }
    }

    /** The rules the panel would write now, whoever's the pf.conf in place is (--pf-rules). Nothing changes. */
    public static String rulesNow() {
        return render(currentPorts(), null, org.daemoxcp.mail.system.IpFamily.pfKeyword(), org.daemoxcp.mail.system.IpFamily.pfBlocksSmtpOut6(), cloudflareOnlyPort());
    }

    /** Why pf refuses pf.conf as it is now, or "" (no pf.conf, or a server whose firewall is ipfw alone, too): for the installation's check. */
    public static String refusedNow() {
        try {
            Path conf = PfConfFile.path();
            return theirFile() == null && Files.isRegularFile(conf) && (Fail2banAutoSetup.pfEnabled() || !org.daemoxcp.mail.system.InTheWay.ipfw()) ? PfConfFile.refused(FileText.read(conf)) : "";
        } catch (Exception e) {
            return "";
        }
    }

    /** Why pf refuses the administrator's own rules (PfWritten), which are then left out, or "". */
    public static String ownRulesRefused() {
        try {
            return Files.isRegularFile(PfConfFile.path()) ? PfWritten.localRefused(PfWritten.withoutLocal(FileText.read(PfConfFile.path()))) : "";
        } catch (Exception e) {
            return "";
        }
    }
}
