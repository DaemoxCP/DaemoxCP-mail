package org.daemoxcp.mail.security;

import org.daemoxcp.mail.system.HandEdits;
import org.daemoxcp.mail.system.HandEdits.Place;

import java.nio.file.Path;
import java.util.List;

/**
 * What the panel looks after in fail2ban's configuration, in the firewall page's rules, in the DKIM file and in the rotation of
 * the logs: where it is, what the panel wants there and how it writes it ({@link HandEdits}). Those of the rest of the server
 * are in {@code system.HandPlaces}, which lists these too.
 */
public final class BanPlaces {

    /** The last version of the panel that wrote these again at every start, the same as today. */
    private static final String BEFORE = "1.0.9";

    private BanPlaces() {}

    static Place loginFilter() {
        return Place.whole("ban-login-filter", Path.of(Fail2banAutoSetup.FILTER_FILE), () -> installed() ? Fail2banAutoSetup.filterContent() : null,
                Fail2banAutoSetup::writeFilterIfMissing).since(BEFORE);
    }

    static Place loginJail() {
        Path file = Path.of(Fail2banAutoSetup.JAIL_LOCAL);
        return Place.part("ban-login-jail", file, () -> has(file, Fail2banAutoSetup.JAIL_MARKER),
                () -> installed() ? Fail2banAutoSetup.JAIL_MARKER : null, Fail2banAutoSetup::appendJailIfMissing).since(BEFORE);
    }

    /** The jails of the mail's services: taken away by hand, they stay away. Their numbers are the administrator's and are not looked at. */
    static Place mailJails() {
        Path file = Path.of(Fail2banAutoSetup.MAIL_JAILS);
        return Place.part("ban-mail-jails", file, () -> jails(HandEdits.text(file)),
                () -> installed() && Fail2banAutoSetup.mailStackPresent() ? allJails() : null,
                Fail2banAutoSetup::writeMailJails).since(BEFORE);
    }

    static String allJails() { return jails("[" + String.join("]\n[", Fail2banJailSetup.JAILS) + "]"); }

    static String jails(String text) {
        return text == null ? null : text.lines().map(String::strip).filter(l -> Fail2banJailSetup.JAILS.contains(l.replaceAll("^\\[|\\]$", "")) && l.startsWith("["))
                .distinct().sorted().collect(java.util.stream.Collectors.joining("\n"));
    }

    static Place loginLog() {
        return Place.whole("log-panel", Path.of(Fail2banAutoSetup.NEWSYSLOG_CONF), () -> Fail2banAutoSetup.newsyslogText(Fail2banAutoSetup.logOwner()),
                Fail2banAutoSetup::writeNewsyslogIfMissing).since(BEFORE);
    }

    static Place backend() {
        Path file = Path.of(Fail2banAutoSetup.BACKEND_FILE);
        return Place.whole("ban-backend", file, () -> installed() ? Fail2banAutoSetup.backendText() : null, () -> Fail2banAutoSetup.writeBackendFile(file)).since(BEFORE);
    }

    static Place loginBackend() {
        Path file = Path.of(Fail2banAutoSetup.JAIL_LOCAL);
        return Place.change("ban-login-backend", file, t -> t == null ? null : Fail2banAutoSetup.withoutOldAutoBackend(t),
                () -> Fail2banAutoSetup.dropOldAutoBackend(file)).since(BEFORE);
    }

    static Place webmailPorts() {
        Path file = Path.of(Fail2banAutoSetup.MAIL_JAILS);
        return Place.change("ban-webmail-ports", file, t -> t == null ? null : Fail2banJailSetup.withWebmailPorts(t, Fail2banJailSetup.webmailPort()),
                () -> Fail2banJailSetup.refreshWebmailPorts(file, Fail2banJailSetup.webmailPort())).since(BEFORE);
    }

    static List<Place> postfixLevels() {
        return List.of(postfixLevel(1, Path.of(Fail2banAutoSetup.MAIL_JAILS)), postfixLevel(2, Path.of(Fail2banAutoSetup.JAIL_LOCAL)));
    }

    private static Place postfixLevel(int n, Path file) {
        return Place.change("ban-postfix-level-" + n, file, t -> t == null ? null : Fail2banJailSetup.withPostfixLevel(t),
                () -> Fail2banJailSetup.refreshPostfixLevel(List.of(file), new Fail2banManager())).since(BEFORE);
    }

    static Place webmailFilter() {
        Path folder = Path.of(Fail2banAutoSetup.FILTER_DIR);
        return Place.whole("ban-webmail-filter", folder.resolve(Fail2banWebFilters.WEBMAIL_NAME), () -> installed() ? Fail2banWebFilters.webmailFilter() : null,
                () -> Fail2banWebFilters.refresh(folder)).since(BEFORE);
    }

    static Place visitors() {
        return Place.whole("ban-visitors", BannedVisitors.script, BannedVisitors::scriptText, BannedVisitors::ensureQuietly).since(BEFORE);
    }

    static Place connections() {
        return Place.whole("ban-connections", Fail2banOpenConnections.script, () -> Fail2banOpenConnections.installed() ? Fail2banOpenConnections.scriptText() : null,
                quietly("ban-connections", Fail2banOpenConnections::ensureScript)).since(BEFORE);
    }

    static Place action() {
        return Place.whole("ban-action", Fail2banOpenConnections.actionLocal, () -> Fail2banOpenConnections.installed() ? Fail2banOpenConnections.actionText() : null,
                quietly("ban-action", Fail2banOpenConnections::ensureAction)).since(BEFORE);
    }

    static Place banLog() {
        return Place.whole("log-fail2ban", Fail2banLog.conf, Fail2banLog::wanted, Fail2banLog::ensureQuietly).since(BEFORE);
    }

    static Place acmeLog() {
        return Place.whole("log-acme", AcmeLog.conf, AcmeLog::wanted, AcmeLog::ensureQuietly).since(BEFORE);
    }

    static Place nginxLogs() {
        return Place.whole("log-nginx", NginxLogs.conf, NginxLogs::wanted, NginxLogs::ensureQuietly).since(BEFORE);
    }

    /** At a start: the signing configuration. */
    public static void tendDkim() { HandEdits.tend(DkimManager.place()); }

    static void tendAcmeLog() { HandEdits.tend(acmeLog()); }

    /** At a start, once nginx's own file is as it should be. */
    public static void tendNginxLogs() { HandEdits.tend(nginxLogs()); }

    /** All of them, as they are to be looked at now. */
    public static List<Place> all() {
        List<Place> out = new java.util.ArrayList<>(List.of(loginFilter(), loginJail(), mailJails(), loginLog(), backend(), loginBackend(), webmailPorts()));
        out.addAll(postfixLevels());
        out.addAll(List.of(webmailFilter(), visitors(), connections(), action(), banLog(), acmeLog(), nginxLogs(), DkimManager.place(), PfFirewallManager.place()));
        return out;
    }

    private static boolean installed() { return Fail2banAutoSetup.installed(); }

    private static String has(Path file, String line) throws java.io.IOException {
        String t = HandEdits.text(file);
        return t == null ? null : t.lines().anyMatch(l -> l.strip().equals(line)) ? line : "";
    }

    private static Runnable quietly(String id, HandEdits.Step step) {
        return () -> {
            try {
                step.run();
            } catch (Exception e) {
                java.util.logging.Logger.getLogger(BanPlaces.class.getName()).log(org.daemoxcp.mail.util.LinkTarget.level(e), "[BanPlaces] " + id + " not written: " + e.getMessage());
            }
        };
    }
}
