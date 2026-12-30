package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.security.Fail2banAutoSetup;
import org.daemoxcp.mail.security.Fail2banClient;
import org.daemoxcp.mail.security.MailCertificate;
import org.daemoxcp.mail.security.PemTls;
import org.daemoxcp.mail.security.ZoneDns;
import org.daemoxcp.mail.security.PfPolicy;
import org.daemoxcp.mail.security.ProviderFirewall;
import org.daemoxcp.mail.security.ReverseDns;
import org.daemoxcp.mail.security.RunAs;
import org.daemoxcp.mail.security.WebmailCertificate;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The installation looked at from its beginning to its end, in the order of the README: the server, the panel's name and
 * certificate, Cloudflare, the port, the mail name and the webmail's, the services, the sign-in, the start at boot. For
 * everything that is not as it should be it says what was found and what to do, in plain words. It changes nothing.
 *
 * <p>Asked for by the owner (23/12/2026): the installation must help to repair what went wrong, while it is being done
 * and afterwards. It runs from the terminal ({@code java -jar daemoxcp-mail.jar --check}, and the menu), where it is
 * needed when the panel does not open, and from the Diagnostics page (install-check.js). The same in DaemoxCP Web.
 *
 * <p>{@link #judge} is pure: the facts are read by {@link #read}, so that every mistake can be tested without making it.
 */
public final class InstallCheck {

    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(InstallCheck.class.getName());

    /** The command's flag. */
    public static final String FLAG = "--check";

    /** The free space under which an installation is not started, and the one under which it is said. In MB. */
    static final long SPACE_NEEDED = 3 * 1024, SPACE_LOW = 6 * 1024;
    /** The memory under which it is said: a server sold with 4 GB shows a little less (README, Requirements). In MB. */
    static final long MEMORY_LOW = 3500;
    /** The oldest FreeBSD the panel is for (README, Requirements). */
    static final int MAJOR = 15, MINOR = 1;
    /** The jail that watches the panel's own sign-in. */
    private static final String GUARD = "daemoxcp-mail-auth";

    private InstallCheck() {}

    /** One thing looked at: what it is, how it is, what was found, what to do (empty when there is nothing to do). */
    public record Item(String id, OutsideCheck.State state, String title, String text, String fix) {
        public JSONObject json() {
            return new JSONObject().put("id", id).put("state", state.name().toLowerCase(Locale.ROOT)).put("title", title)
                    .put("text", text).put("fix", fix);
        }
    }

    /** A service of the mail server: its rc.d name, its own name, whether it runs. */
    record Service(String rc, String name, boolean runs, String missing) {}

    /** What was read. A Boolean that is null was not known. */
    static final class Facts {
        String release = "", machine = "";
        boolean root = true;
        /** The base system installed as packages (pkgbase): freebsd-update, and the panel with it, does not update it. */
        boolean packagedBase;
        Boolean zfs = true, proc = true, procAtBoot = true, clock = true, dns = true;
        /** The ports it needs that somebody else's program holds: "443 (httpd)". */
        List<String> portsTaken = List.of();
        /** The links the panel does not write through (LinkKept). */
        List<String> links = List.of();
        /** Who has the numbers of the mail's user (MailUser): "user postgres (5000)". */
        List<String> mailUser = List.of();
        /** In MB; below zero when not known. */
        long freeMb = -1, memoryMb = -1;
        /** The panel's folder, when only root can enter it. */
        String folder = "";
        String host = "";
        int port = 2096;
        boolean certificate;
        List<String> certificateErrors = List.of();
        boolean selfSigned, onlyForTheProxy;
        Boolean throughCloudflare;
        /** Who listens on the panel's port: the user, or empty; and whether it is the panel. */
        String listener = "";
        boolean panelListens;
        OutsideCheck.Result outside;
        boolean pf;
        boolean onlyFromCloudflare, everyoneByChoice;
        /** pf's rules are somebody's own, which the panel leaves alone; the lines of the bans they do not have. */
        boolean pfYours;
        /** The file pf reads: /etc/pf.conf, unless rc.conf names another one. */
        String pfFile = "/etc/pf.conf";
        /** The server's firewall is ipfw, FreeBSD's other one: pf is not turned on beside it. */
        boolean ipfw;
        /** Why pf refuses /etc/pf.conf as it is now, or "": it would start without a rule with the server. */
        String pfRefused = "";
        /** Why pf refuses the administrator's own rules, which are then left out, or "". */
        String ownRulesRefused = "";
        List<String> banLines = List.of();
        /** The mail name, where the DNS says it is, and the server's own public addresses. */
        String mail = "";
        Boolean mailThroughCloudflare;
        List<String> mailLeadsTo = List.of(), addresses = List.of();
        /** The addresses whose reverse DNS is not the mail name; what each says is a key of server.rdns. */
        Map<String, String> reverseWrong = Map.of();
        /** OutboundSmtp: open, blocked, unknown; empty when not asked. */
        String port25 = "";
        List<String> mailCertificateErrors = List.of();
        boolean mailSelfSigned;
        String webmail = "";
        int webmailPort = 8443;
        Boolean webmailThroughCloudflare;
        /** The webmail's own certificate given, and what is wrong with the one it uses. */
        boolean webmailCertificate;
        List<String> webmailCertificateErrors = List.of();
        boolean webmailSelfSigned, webmailOnlyForTheProxy;
        List<String> webmailLeadsTo = List.of();
        boolean installed;
        List<Service> services = List.of();
        /** Running now, but not at the next start of the server: the name people know, what to write after sysrc. */
        Map<String, String> notAtBoot = new java.util.LinkedHashMap<>();
        /** ProviderFirewall: never, changed, current, unknown; empty when not asked. */
        String provider = "";
        Boolean guarded;
        /** MySQL answers; an administrator with a passkey; one at all. */
        boolean accounts, passkey, administrator;
        boolean serviceWritten, serviceOn;
        /** As they are in the panel's configuration: the certificates' texts, and the paths of the webmail's own. */
        private String panelPem = "", panelChain = "", webmailPem = "", webmailKey = "";
    }

    // ===================== The judgement =====================

    /** Everything looked at, in the order of the installation. Pure (the texts are in the language of the thread). */
    static List<Item> judge(Facts f) {
        List<Item> out = new ArrayList<>();
        server(f, out);
        name(f, out);
        certificate(f, out);
        reached(f, out);
        mail(f, out);
        webmail(f, out);
        services(f, out);
        access(f, out);
        return out;
    }

    private static void server(Facts f, List<Item> out) {
        if (!f.root) out.add(wrong("root", Map.of()));
        Map<String, String> system = Map.of("release", f.release.isEmpty() ? "?" : f.release, "machine", f.machine.isEmpty() ? "?" : f.machine,
                "needed", MAJOR + "." + MINOR);
        Boolean good = supported(f.release);
        out.add(good == null ? unknown("system", system) : good ? ok("system", system) : wrong("system", system));
        if (f.packagedBase) out.add(look("packagedBase", Map.of()));
        if (f.zfs != null && !f.zfs) out.add(look("zfs", Map.of()));
        if (!f.folder.isEmpty()) out.add(wrong("folder", Map.of("folder", f.folder)));
        if (f.proc != null && !f.proc) out.add(wrong("proc", Map.of()));
        else if (f.procAtBoot != null && !f.procAtBoot) out.add(look("procAtBoot", Map.of()));
        if (f.clock != null && !f.clock) out.add(look("clock", Map.of()));
        if (f.dns != null && !f.dns) out.add(wrong("dns", Map.of()));
        if (!f.links.isEmpty()) out.add(wrong("link", Map.of("list", String.join(", ", f.links))));
        if (!f.portsTaken.isEmpty()) out.add(wrong("portsTaken", Map.of("list", String.join(", ", f.portsTaken))));
        if (!f.mailUser.isEmpty()) out.add(wrong("mailUser", Map.of("list", String.join(", ", f.mailUser))));
        if (f.freeMb >= 0) {
            Map<String, String> v = Map.of("free", gigabytes(f.freeMb), "needed", gigabytes(SPACE_NEEDED));
            out.add(f.freeMb < SPACE_NEEDED ? wrong("space", v) : f.freeMb < SPACE_LOW ? look("space", v) : ok("space", v));
        }
        if (f.memoryMb >= 0 && f.memoryMb < MEMORY_LOW) out.add(look("memory", Map.of("memory", gigabytes(f.memoryMb))));
    }

    private static void name(Facts f, List<Item> out) {
        Map<String, String> v = Map.of("name", f.host.isEmpty() ? "-" : f.host);
        String panel = f.host.toLowerCase(Locale.ROOT);
        if (!PemTls.dnsName(f.host)) out.add(wrong("name", v));
        else if (panel.equals(f.mail)) out.add(wrong("nameOfMail", v));
        else if (panel.equals(f.webmail)) out.add(look("nameOfWebmail", v));
        else out.add(ok("name", v));
    }

    /** A certificate is made for a name: without one, what to do is the name first. */
    private static Item named(Facts f, Item i) {
        return PemTls.dnsName(f.host) ? i : new Item(i.id(), i.state(), i.title(), i.text(), I18n.tr("server.installCheck.certificate.nameFirst"));
    }

    private static void certificate(Facts f, List<Item> out) {
        Map<String, String> v = Map.of("name", f.host.isEmpty() ? "-" : f.host);
        if (!f.certificate) out.add(named(f, look("certificateNone", v)));
        else if (!f.certificateErrors.isEmpty())
            out.add(new Item("certificate", OutsideCheck.State.WRONG, I18n.tr("server.installCheck.certificate"),
                    String.join(" ", f.certificateErrors), I18n.tr("server.installCheck.certificate.fix", v)));
        else if (f.selfSigned) out.add(named(f, look("certificateOwn", v)));
        else out.add(f.onlyForTheProxy && Boolean.FALSE.equals(f.throughCloudflare) ? look("certificateProxy", v) : ok("certificate", v));
    }

    /** The port on the server, then the panel as a stranger finds it, then pf. */
    private static void reached(Facts f, List<Item> out) {
        Map<String, String> v = Map.of("port", String.valueOf(f.port), "who", f.listener, "service", Product.ID, "log", PanelRcScript.LOG, "file", f.pfFile);
        if (f.panelListens) out.add(ok("port", v));
        else if (f.listener.isEmpty()) out.add(look("portOff", v));
        else out.add(wrong("portTaken", v));
        // Asked only when there is something to answer: with the panel off, Cloudflare's error would say the same thing twice.
        if (f.outside != null)
            out.add(new Item("outside", f.outside.state(), I18n.tr("server.installCheck.outside"), f.outside.text(), f.outside.fix()));
        // Before the mail server is installed pf is off, and it is right so.
        if (!f.pfRefused.isEmpty()) out.add(wrong("pfRefused", Map.of("why", f.pfRefused)));
        if (!f.ownRulesRefused.isEmpty()) out.add(look("pfOwnRules", Map.of("why", f.ownRulesRefused, "service", Product.ID)));
        if (!f.pf) { if (f.installed) out.add(look(f.ipfw ? "ipfw" : "pfOff", v)); }
        else if (f.pfYours) out.add(look("pfYours", v));
        else if (f.onlyFromCloudflare) out.add(ok("pf", v));
        else if (f.everyoneByChoice) out.add(look("pfEveryone", v));
        // Without the proxy the rule does not apply: "outside" (or the name) has said it already.
        // With the panel off nothing answers there, and "port" has said how to start it: the start closes the port.
        else if (f.panelListens && Boolean.TRUE.equals(f.throughCloudflare)) out.add(look("pfNotYet", v));
        if (f.pf && f.installed && !f.banLines.isEmpty()) out.add(look("pfBans", Map.of("lines", "\n  " + String.join("\n  ", f.banLines))));
        // With the panel running and its list never confirmed: what the provider's firewall lets in is not known.
        if (f.installed && f.provider.equals("never")) out.add(look("providerNever", v));
        else if (f.installed && f.provider.equals("changed")) out.add(look("providerChanged", v));
    }

    private static Map<String, String> mailWords(Facts f) {
        return Map.of("name", f.mail.isEmpty() ? "-" : f.mail, "addresses",
                f.addresses.isEmpty() ? I18n.tr("server.outside.thisServer") : String.join(", ", f.addresses),
                "found", f.mailLeadsTo.isEmpty() ? "-" : String.join(", ", f.mailLeadsTo));
    }

    /** The mail name by itself: straight to this server, not through Cloudflare's proxy. */
    private static Item mailName(Facts f, Map<String, String> v) {
        if (!PemTls.dnsName(f.mail)) return look("mailNone", v);
        if (f.mailThroughCloudflare == null) return wrong("mailNotFound", v);
        if (f.mailThroughCloudflare) return wrong("mailProxied", v);
        if (f.addresses.isEmpty()) return look("mailNotCompared", v);
        return f.mailLeadsTo.stream().noneMatch(f.addresses::contains) ? wrong("mailElsewhere", v) : ok("mail", v);
    }

    /** What the DNS says about a mail name before the installation, and what to do; null when it is right. */
    public static String mailNameProblem(String name) {
        Facts f = new Facts();
        f.mail = name;
        f.addresses = OutsideCheck.ownAddresses();
        f.mailThroughCloudflare = ZoneDns.throughCloudflare(name);
        f.mailLeadsTo = OutsideCheck.leadsTo(name);
        Item i = mailName(f, mailWords(f));
        return i.state() == OutsideCheck.State.OK ? null : i.text() + "\n\n" + i.fix();
    }

    /** The mail name: straight to this server, back from its addresses, and a way out for the mail. */
    private static void mail(Facts f, List<Item> out) {
        Map<String, String> v = mailWords(f);
        out.add(mailName(f, v));
        if (PemTls.dnsName(f.mail)) for (Map.Entry<String, String> e : f.reverseWrong.entrySet())
            out.add(wrong("reverse", Map.of("name", f.mail, "address", e.getKey(), "why", I18n.tr(e.getValue()))));
        if (PemTls.dnsName(f.mail) && f.reverseWrong.isEmpty() && !f.addresses.isEmpty()) out.add(ok("reverse", v));
        switch (f.port25) {
            case "open" -> out.add(ok("port25", v));
            case "blocked" -> out.add(wrong("port25", v));
            case "unknown" -> out.add(unknown("port25Unknown", v));
            default -> { }
        }
        if (!f.installed || !PemTls.dnsName(f.mail)) return;
        if (!f.mailCertificateErrors.isEmpty())
            out.add(new Item("mailCertificate", OutsideCheck.State.WRONG, I18n.tr("server.installCheck.mailCertificate"),
                    String.join(" ", f.mailCertificateErrors), I18n.tr("server.installCheck.mailCertificate.fix", v)));
        else out.add(f.mailSelfSigned ? look("mailCertificateOwn", v) : ok("mailCertificate", v));
    }

    private static void webmail(Facts f, List<Item> out) {
        Map<String, String> v = Map.of("name", f.webmail.isEmpty() ? "-" : f.webmail, "port", String.valueOf(f.webmailPort), "ports", OutsideCheck.ports(),
                "addresses", f.addresses.isEmpty() ? I18n.tr("server.outside.thisServer") : String.join(", ", f.addresses),
                "found", String.join(", ", f.webmailLeadsTo));
        if (!PemTls.dnsName(f.webmail) || f.webmail.equals(InstallNames.DEFAULT_WEBMAIL)) {
            out.add(look("webmailNone", v));
            return;
        }
        if (f.webmail.equals(f.mail)) out.add(wrong("webmailOfMail", v));
        else if (f.webmailThroughCloudflare == null) out.add(wrong("webmailNotFound", v));
        // The mail's name shows the server's address to everyone: the webmail's straight to it hides nothing less.
        else if (!f.webmailThroughCloudflare) out.add(OutsideCheck.elsewhere(f.webmailLeadsTo, f.addresses) ? wrong("webmailElsewhere", v) : ok("webmailDirect", v));
        else out.add(OutsideCheck.HTTPS_PORTS.contains(f.webmailPort) ? ok("webmail", v) : wrong("webmailPort", v));
        // Where it is changed: before the installation from the menu, afterwards from the panel.
        String fix = I18n.tr(f.installed ? "server.installCheck.webmailCertificateInstalled.fix" : "server.installCheck.webmailCertificate.fix", v);
        if (!f.webmailCertificateErrors.isEmpty())
            out.add(new Item("webmailCertificate", OutsideCheck.State.WRONG, I18n.tr("server.installCheck.webmailCertificate"),
                    String.join(" ", f.webmailCertificateErrors), fix));
        else if (!f.webmailCertificate && !f.certificate || f.webmailSelfSigned)
            out.add(new Item("webmailCertificateOwn", OutsideCheck.State.LOOK, I18n.tr("server.installCheck.webmailCertificate"),
                    I18n.tr("server.installCheck.webmailCertificateOwn.text", v), fix));
        else if (f.webmailOnlyForTheProxy && Boolean.FALSE.equals(f.webmailThroughCloudflare))
            out.add(new Item("webmailCertificateProxy", OutsideCheck.State.LOOK, I18n.tr("server.installCheck.webmailCertificate"),
                    I18n.tr("server.installCheck.certificateProxy.text", v), fix));
        else out.add(ok("webmailCertificate", v));
    }

    private static void services(Facts f, List<Item> out) {
        if (!f.installed) {
            out.add(look("servicesNone", Map.of()));
            return;
        }
        List<String> run = f.services.stream().filter(Service::runs).map(Service::name).toList();
        if (!run.isEmpty()) out.add(ok("services", Map.of("names", String.join(", ", run))));
        for (Service s : f.services) if (!s.runs()) {
            Map<String, String> v = Map.of("name", s.name(), "service", s.rc(), "enable", AtBoot.first(s.missing()));
            out.add(new Item("service-" + s.rc(), OutsideCheck.State.WRONG, s.name(), I18n.tr("server.installCheck.service.text", v),
                    I18n.tr(s.rc().equals("mysql-server") ? "server.installCheck.serviceMysql.fix" : "server.installCheck.service.fix", v)));
        }
        if (f.guarded != null) out.add(f.guarded ? ok("fail2ban", Map.of()) : look("fail2ban", Map.of()));
    }

    private static void access(Facts f, List<Item> out) {
        Map<String, String> v = Map.of("service", Product.ID);
        // Before the installation there is no database, and no administrator: "servicesNone" has said the step to do.
        if (f.installed)
            out.add(!f.accounts ? unknown("signInUnknown", v) : f.passkey ? ok("signIn", v) : f.administrator ? look("signInEmail", v) : look("signInNone", v));
        out.add(!f.serviceWritten ? look("bootNone", v) : f.serviceOn ? ok("boot", v) : look("bootOff", v));
        if (!f.notAtBoot.isEmpty()) out.add(look("bootOthers", Map.of("names", String.join(", ", f.notAtBoot.keySet()), "values", String.join(" ", f.notAtBoot.values()))));
        // The whole panel as root: its web part could not be separated, and the log says why.
        if (f.panelListens && f.installed && f.listener.equals("root")) out.add(look("separation", Map.of("log", PanelRcScript.LOG, "service", Product.ID)));
    }

    /** FreeBSD 15.1 or later: true, false, or null when the release is not read. Pure. */
    static Boolean supported(String release) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d{1,3})\\.(\\d{1,3})-.*").matcher(release == null ? "" : release);
        if (!m.matches()) return null;
        int major = Integer.parseInt(m.group(1)), minor = Integer.parseInt(m.group(2));
        return major > MAJOR || major == MAJOR && minor >= MINOR;
    }

    /** One decimal below ten, none above, in the language's own digits. Pure. */
    static String gigabytes(long mb) {
        double gb = mb / 1024.0;
        return String.format(Locale.forLanguageTag(I18n.current()), gb < 10 ? "%.1f GB" : "%.0f GB", gb);
    }

    private static Item ok(String id, Map<String, String> v) { return item(id, OutsideCheck.State.OK, v); }
    private static Item look(String id, Map<String, String> v) { return item(id, OutsideCheck.State.LOOK, v); }
    private static Item wrong(String id, Map<String, String> v) { return item(id, OutsideCheck.State.WRONG, v); }
    private static Item unknown(String id, Map<String, String> v) { return item(id, OutsideCheck.State.UNKNOWN, v); }

    /** What the same thing is called in each of its cases: its title is one. */
    private static final Map<String, String> TITLES = Map.ofEntries(Map.entry("nameOfMail", "name"), Map.entry("nameOfWebmail", "name"),
            Map.entry("certificateNone", "certificate"), Map.entry("certificateOwn", "certificate"), Map.entry("certificateProxy", "certificate"),
            Map.entry("portOff", "port"), Map.entry("portTaken", "port"), Map.entry("procAtBoot", "proc"),
            Map.entry("pfOff", "pf"), Map.entry("ipfw", "pf"), Map.entry("pfRefused", "pf"), Map.entry("pfOwnRules", "pf"), Map.entry("pfYours", "pf"), Map.entry("pfBans", "pf"), Map.entry("pfEveryone", "pf"), Map.entry("pfNotYet", "pf"),
            Map.entry("providerNever", "provider"), Map.entry("providerChanged", "provider"),
            Map.entry("mailNone", "mail"), Map.entry("mailNotFound", "mail"), Map.entry("mailProxied", "mail"),
            Map.entry("mailNotCompared", "mail"), Map.entry("mailElsewhere", "mail"),
            Map.entry("port25Unknown", "port25"), Map.entry("mailCertificateOwn", "mailCertificate"),
            Map.entry("webmailNone", "webmail"), Map.entry("webmailOfMail", "webmail"), Map.entry("webmailNotFound", "webmail"),
            Map.entry("webmailDirect", "webmail"), Map.entry("webmailElsewhere", "webmail"), Map.entry("webmailPort", "webmail"),
            Map.entry("servicesNone", "services"), Map.entry("signInUnknown", "signIn"),
            Map.entry("signInEmail", "signIn"), Map.entry("signInNone", "signIn"),
            Map.entry("bootNone", "boot"), Map.entry("bootOff", "boot"), Map.entry("bootOthers", "boot"));

    /** The texts: the title "server.installCheck.<title>", then "<id>.ok", or "<id>.text" and "<id>.fix". */
    private static Item item(String id, OutsideCheck.State state, Map<String, String> v) {
        String k = "server.installCheck." + id;
        boolean good = state == OutsideCheck.State.OK;
        return new Item(id, state, I18n.tr("server.installCheck." + TITLES.getOrDefault(id, id)),
                I18n.tr(k + (good ? ".ok" : ".text"), v), good ? "" : I18n.tr(k + ".fix", v));
    }

    // ===================== Before an installation =====================

    /**
     * What stops an installation from the menu before it touches anything, one line each; empty when it can start. Until
     * 23/12/2026 without network or space it stopped halfway, with pkg's own words. {@code say}: what takes long, before it.
     */
    public static List<String> beforeInstalling(java.util.function.Consumer<String> say) {
        Facts f = new Facts();
        readServer(f);
        List<String> stops = stops(f);
        // Only on a server that is somebody else's until now: on the panel's its packages are protected, and stay.
        if (stops.isEmpty() && !InstallQuestion.ours()) {
            say.accept("Downloading the packages, to see whether one that is on this server already would be removed for them...");
            List<String> gone = InTheWay.removed(org.daemoxcp.mail.scripts.FullMailServerScript.packages(),
                    p -> p.startsWith("postfix") || p.startsWith("dovecot"));
            if (!gone.isEmpty()) stops.add(I18n.tr("console.setup.removes", Map.of("list", String.join(" ", gone))) + " " + I18n.tr("console.setup.removes.fix", Map.of("list", String.join(" ", gone))));
        }
        return stops;
    }

    /** After an installation from the menu: what of the mail server's services is not as it must be, a line each. */
    public static List<String> afterInstalling() {
        Facts f = new Facts();
        f.installed = true;
        readServices(f);
        List<Item> items = new ArrayList<>();
        services(f, items);
        List<String> out = new ArrayList<>();
        for (Item i : items) if (i.state() == OutsideCheck.State.WRONG || i.state() == OutsideCheck.State.LOOK) out.add(i.text() + " " + i.fix());
        return out;
    }

    /** The items of the server that stop an installation: what was found, and what to do. Pure. */
    static List<String> stops(Facts f) {
        List<Item> server = new ArrayList<>();
        server(f, server);
        List<String> out = new ArrayList<>();
        for (Item i : server) if (i.state() == OutsideCheck.State.WRONG) out.add(i.text() + " " + i.fix());
        return out;
    }

    // ===================== The facts =====================

    static Facts read() {
        Facts f = new Facts();
        readServer(f);
        readConfiguration(f);
        // Each asks for something else, and some wait for an answer that may not come: together, not one after the other.
        together(() -> readPanel(f), () -> readMail(f), () -> readWebmail(f), () -> readServices(f), () -> readAccess(f),
                () -> f.port25 = OutboundSmtp.check().optString("state", "unknown"),
                () -> { if (f.installed) f.provider = ProviderFirewall.state().optString("state", "unknown"); });
        return f;
    }

    /** All of them at the same time; one that fails leaves its facts as they were, and is said in the log. */
    private static void together(Runnable... readers) {
        List<Thread> threads = new ArrayList<>();
        for (Runnable r : readers) threads.add(Thread.ofVirtual().start(() -> {
            try {
                r.run();
            } catch (RuntimeException e) {
                LOGGER.log(java.util.logging.Level.WARNING, "A part of the installation could not be read", e);
            }
        }));
        try {
            for (Thread t : threads) t.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static Shell.Result run(int seconds, String... cmd) {
        return Shell.run(Duration.ofSeconds(seconds), cmd);
    }

    private static void readServer(Facts f) {
        f.root = "root".equals(System.getProperty("user.name"));
        f.release = run(10, "/bin/freebsd-version", "-u").outputTrim();
        f.machine = run(10, "/usr/bin/uname", "-p").outputTrim();
        f.packagedBase = packagedBase();
        f.zfs = run(15, "/sbin/zfs", "list", "-H", "-o", "name", "/").success();
        // The web part runs with a user of its own: any user must be able to enter the folder (README, step 5).
        String jar = PanelSeparation.jarPath();
        if (f.root && jar != null && !run(15, RunAs.line("nobody", "nobody", "/bin/test", "-x", String.valueOf(Path.of(jar).getParent()))).success())
            f.folder = String.valueOf(Path.of(jar).getParent());
        Shell.Result mounts = run(10, "/sbin/mount", "-p");
        if (mounts.success()) f.proc = mounts.output().lines().anyMatch(l -> l.matches("\\S+\\s+/proc\\s.*"));
        try {
            f.procAtBoot = FileText.read(Path.of("/etc/fstab")).lines().anyMatch(l -> l.matches("\\s*[^#\\s]\\S*\\s+/proc\\s.*"));
        } catch (Exception e) {
            f.procAtBoot = null;
        }
        f.clock = run(15, "/usr/sbin/service", "ntpd", "onestatus").success();
        f.dns = resolves("pkg.freebsd.org") || resolves("www.freebsd.org");
        f.links = org.daemoxcp.mail.util.LinkKept.refused();
        f.portsTaken = InTheWay.ports(portsNeeded());
        f.mailUser = MailUser.inTheWay();
        try {
            f.freeMb = Files.getFileStore(Path.of("/")).getUsableSpace() >> 20;
        } catch (Exception e) {
            f.freeMb = -1;
        }
        try {
            f.memoryMb = Long.parseLong(run(10, "/sbin/sysctl", "-n", "hw.physmem").outputTrim()) >> 20;
        } catch (NumberFormatException e) {
            f.memoryMb = -1;
        }
    }

    /** The mail server's ports, with FreeBSD's sendmail that the installation turns off. */
    private static List<InTheWay.Need> portsNeeded() {
        java.util.Set<Integer> web = new java.util.TreeSet<>(List.of(443));
        try {
            web.add(Integer.parseInt(Main.dbManager.getRoundcubePort().trim()));
        } catch (RuntimeException e) {
            web.add(8443);
        }
        return List.of(new InTheWay.Need(java.util.Set.of(25, 465, 587), java.util.Set.of("master", "sendmail")),
                new InTheWay.Need(java.util.Set.of(143, 993), java.util.Set.of("dovecot")),
                new InTheWay.Need(java.util.Set.of(3306), java.util.Set.of("mysqld")), new InTheWay.Need(web, java.util.Set.of("nginx")));
    }

    /** What to say before an installation starts on a base system made of packages; null on the others. */
    public static String packagedBaseWarning() {
        return packagedBase() ? I18n.tr("server.installCheck.packagedBase.text") + "\n\n" + I18n.tr("server.installCheck.packagedBase.fix") : null;
    }

    /** The base system installed as packages: what FreeBSD 15.2's installer calls "Packages" (25/12/2026). */
    static boolean packagedBase() {
        // Without a package installed yet there is no pkg either: /usr/sbin/pkg would ask to install itself.
        if (!Files.isExecutable(Path.of("/usr/local/sbin/pkg"))) return false;
        Shell.Result r = run(60, "/usr/local/sbin/pkg", "query", "%n");
        return r.success() && r.output().lines().anyMatch(l -> l.startsWith("FreeBSD-"));
    }

    /** Whether the server's own resolver works. */
    private static boolean resolves(String name) {
        try {
            return java.net.InetAddress.getAllByName(name).length > 0;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

    /** What the panel keeps by itself, in SQLite: it is there also when MySQL is not. */
    private static void readConfiguration(Facts f) {
        try (ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) {
                f.host = text(r.getString("panel_host"));
                f.panelPem = text(r.getString("panel_ssl_cert"));
                f.panelChain = text(r.getString("panel_ssl_chain"));
                f.mail = text(r.getString("mail_hostname")).toLowerCase(Locale.ROOT);
                f.webmail = text(r.getString("roundcube_domain")).toLowerCase(Locale.ROOT);
                f.webmailPem = text(r.getString("roundcube_ssl_cert"));
                f.webmailKey = text(r.getString("roundcube_ssl_key"));
                f.installed = ReinstallJob.mailServerHere(r.getInt("postfix_installed") == 1);
                f.port = number(r.getString("panel_port"), 2096);
                f.webmailPort = number(r.getString("roundcube_port"), 8443);
            }
        } catch (Exception e) {
            LOGGER.log(java.util.logging.Level.WARNING, "The panel's configuration could not be read", e);
        }
        f.addresses = OutsideCheck.ownAddresses();
    }

    private static int number(String s, int otherwise) {
        return text(s).matches("[0-9]{1,5}") ? Integer.parseInt(text(s)) : otherwise;
    }

    private static void readPanel(Facts f) {
        String key = text(Main.dbManager.panelTlsKey());
        f.certificate = !f.panelPem.isEmpty() && !key.isEmpty();
        if (f.certificate) {
            PemTls.Check c = PemTls.check("panel", f.host, f.panelPem, key, f.panelChain, Instant.now());
            f.certificateErrors = c.errors();
            PemTls.Issuer by = PemTls.issuer(f.panelPem);
            f.selfSigned = by == PemTls.Issuer.ITSELF;
            f.onlyForTheProxy = by == PemTls.Issuer.CLOUDFLARE_PROXY;
        }
        if (PemTls.dnsName(f.host)) f.throughCloudflare = ZoneDns.throughCloudflare(f.host);
        String who = PanelSeparation.listener(f.port);
        f.listener = who == null ? "" : who;
        // The panel: its web part's user, or root when the menu runs it as one process (then a TLS server answers).
        f.panelListens = who != null && (who.equals(PanelSeparation.USER) || who.equals("root")) && PanelSeparation.answers(f.port);
        f.pf = Fail2banAutoSetup.pfEnabled();
        f.pfYours = PfPolicy.whose() == PfPolicy.Whose.OTHERS;
        f.ipfw = InTheWay.ipfw();
        f.pfFile = InTheWay.rulesFile();
        f.pfRefused = PfPolicy.refusedNow();
        f.ownRulesRefused = f.pfYours ? "" : PfPolicy.ownRulesRefused();
        f.banLines = Fail2banAutoSetup.missingBanLines();
        JSONObject port = PfPolicy.panelPortStatus();
        f.onlyFromCloudflare = port.optBoolean("cloudflareOnly");
        f.everyoneByChoice = PfPolicy.EVERYONE.equals(port.optString("from"));
        // A name that is missing is said once, by the name's own item.
        if (PemTls.dnsName(f.host) && (f.panelListens || !Boolean.TRUE.equals(f.throughCloudflare)))
            f.outside = OutsideCheck.check(f.host, f.port);
    }

    private static void readMail(Facts f) {
        if (!PemTls.dnsName(f.mail)) return;
        f.mailThroughCloudflare = ZoneDns.throughCloudflare(f.mail);
        f.mailLeadsTo = OutsideCheck.leadsTo(f.mail);
        Map<String, String> wrong = new java.util.LinkedHashMap<>();
        for (String a : f.addresses) {
            ReverseDns.Check c = ReverseDns.check(a, f.mail);
            // The name that does not come back is said by the mail name's own item.
            if (!c.ok() && !"server.rdns.notBack".equals(c.reason())) wrong.put(a, c.reason());
        }
        f.reverseWrong = wrong;
        if (!f.installed) return;
        try {
            String pem = Files.readString(MailCertificate.fullchain());
            f.mailCertificateErrors = PemTls.certificateErrors("mail", f.mail, pem, Instant.now());
            f.mailSelfSigned = PemTls.issuer(pem) == PemTls.Issuer.ITSELF;
        } catch (java.io.IOException e) {
            f.mailCertificateErrors = List.of(I18n.tr("console.tls.unreadable"));
        }
    }

    private static void readWebmail(Facts f) {
        if (!PemTls.dnsName(f.webmail) || f.webmail.equals(InstallNames.DEFAULT_WEBMAIL)) return;
        f.webmailThroughCloudflare = ZoneDns.throughCloudflare(f.webmail);
        if (Boolean.FALSE.equals(f.webmailThroughCloudflare)) f.webmailLeadsTo = OutsideCheck.leadsTo(f.webmail);
        // Once installed, the one nginx uses: until 26/12/2026 a webmail that had started with the panel's, or with the mail
        // server's, was looked at with the panel's of now.
        String[] inUse = f.installed ? NginxMain.webmailCertificate() : new String[]{"", ""};
        if (!inUse[0].isEmpty() && !inUse[1].isEmpty()) {
            f.webmailPem = inUse[0];
            f.webmailKey = inUse[1];
        }
        f.webmailCertificate = !f.webmailPem.isEmpty() && !f.webmailKey.isEmpty();
        try {
            // Without its own, the webmail takes the panel's if it covers its name too; otherwise the installation makes one.
            String cert = f.webmailCertificate ? PemTls.readFile(Path.of(f.webmailPem)) : f.panelPem;
            String key = f.webmailCertificate ? PemTls.readFile(Path.of(f.webmailKey)) : text(Main.dbManager.panelTlsKey());
            if (cert.isEmpty() || key.isEmpty()) return;
            if (!f.webmailCertificate && !WebmailCertificate.covers(f.webmail, cert, key)) {
                f.webmailSelfSigned = true;
                return;
            }
            f.webmailCertificateErrors = PemTls.check("webmail", f.webmail, cert, key, Instant.now()).errors();
            PemTls.Issuer by = PemTls.issuer(cert);
            f.webmailSelfSigned = by == PemTls.Issuer.ITSELF;
            f.webmailOnlyForTheProxy = by == PemTls.Issuer.CLOUDFLARE_PROXY;
        } catch (java.io.IOException e) {
            f.webmailCertificateErrors = List.of(e.getMessage());
        }
    }

    /** The mail server's services: the rc.d script and the name people know. */
    private static final String[][] SERVICES = {{"mysql-server", "MySQL"}, {"postfix", "Postfix"}, {"dovecot", "Dovecot"},
            {"rspamd", "Rspamd"}, {"clamav_clamd", "ClamAV"}, {"redis", "Redis"}, {"nginx", "nginx"}, {"php_fpm", "PHP-FPM"}};

    private static void readServices(Facts f) {
        if (!f.installed) return;
        List<Service> all = new ArrayList<>();
        // "status" refuses a service that is not enabled, also when it runs: "onestatus" says that it does.
        for (String[] s : SERVICES)
            all.add(new Service(s[0], s[1], ServiceChecks.runsOrStarts(s[0]) || run(20, "/usr/sbin/service", s[0], "onestatus").success(),
                    AtBoot.missing(s[0])));
        f.services = all;
        f.guarded = Fail2banClient.run(Duration.ofSeconds(20), "status", GUARD).success();
        for (Service s : all) if (s.runs()) atBoot(f, s.name(), s.missing());
        if (Fail2banAutoSetup.pfEnabled()) atBoot(f, "pf", AtBoot.missing("pf"));     // asked here: f.pf is read by another thread
        if (f.guarded) atBoot(f, "fail2ban", AtBoot.missing("fail2ban"));
    }

    private static void atBoot(Facts f, String name, String missing) {
        if (missing != null) f.notAtBoot.put(name, missing);
    }

    private static void readAccess(Facts f) {
        JSONObject boot = PanelBootStart.autoStart();
        f.serviceWritten = boot.optBoolean("installed");
        f.serviceOn = boot.optBoolean("enabled");
        if (!f.installed || Main.mailDatabase == null || !Main.mysqlAvailable) return;
        List<AuthStore.Admin> admins = AuthStore.admins();
        f.accounts = true;
        f.administrator = !admins.isEmpty();
        f.passkey = admins.stream().anyMatch(a -> !AuthStore.passkeysOf(a.id()).isEmpty());
    }

    private static String text(String s) {
        return s == null ? "" : s.trim();
    }

    // ===================== The answers =====================

    /** For the Diagnostics page. */
    public static JSONObject report() {
        List<Item> items = judge(read());
        JSONArray a = new JSONArray();
        for (Item i : items) a.put(i.json());
        return new JSONObject().put("success", true).put("items", a).put("wrong", count(items, OutsideCheck.State.WRONG))
                .put("look", count(items, OutsideCheck.State.LOOK)).put("summary", summary(items));
    }

    static int count(List<Item> items, OutsideCheck.State state) {
        return (int) items.stream().filter(i -> i.state() == state).count();
    }

    /** For the terminal menu's page. */
    public static List<Item> all() { return judge(read()); }

    /** One sentence for all of it. Pure. */
    public static String summary(List<Item> items) {
        int wrong = count(items, OutsideCheck.State.WRONG), look = count(items, OutsideCheck.State.LOOK);
        if (wrong == 0 && look == 0) return I18n.tr("server.installCheck.allGood");
        if (wrong == 0) return I18n.trn("server.installCheck.toLook", look, Map.of("n", String.valueOf(look)));
        return I18n.trn("server.installCheck.toFix", wrong, Map.of("n", String.valueOf(wrong)));
    }

    /** The terminal's text: one line for each thing, and under what is not right what to do. Pure. */
    static String print(List<Item> items, int width) {
        StringBuilder b = new StringBuilder();
        int marks = 0;
        for (OutsideCheck.State s : OutsideCheck.State.values()) marks = Math.max(marks, mark(s).length());
        String gap = " ".repeat(marks + 5);
        for (Item i : items) {
            String m = mark(i.state());
            b.append(" [").append(m).append(' ').append(" ".repeat(marks - m.length())).append("] ");
            b.append(indented(i.title() + ": " + i.text(), gap, width)).append('\n');
            if (!i.fix().isEmpty()) b.append(gap).append(indented("-> " + i.fix(), gap + "   ", width)).append('\n');
        }
        return b.append('\n').append(' ').append(summary(items)).append('\n').toString();
    }

    private static String mark(OutsideCheck.State s) {
        return I18n.tr("server.installCheck.state." + s.name().toLowerCase(Locale.ROOT));
    }

    /** The text wrapped to the width, every line after the first with the margin in front. */
    private static String indented(String text, String margin, int width) {
        return org.daemoxcp.mail.gui.Welcome.wrap(text, Math.max(30, width - margin.length())).replace("\n", "\n" + margin);
    }

    /** The command: everything printed; 0 when nothing is wrong, 1 when something is. */
    public static int console(java.io.PrintStream out, int width) {
        out.println(I18n.tr("console.check.reading"));
        List<Item> items = judge(read());
        out.println();
        out.print(print(items, width));
        out.flush();
        return count(items, OutsideCheck.State.WRONG) == 0 ? 0 : 1;
    }
}
