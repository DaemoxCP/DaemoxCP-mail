package org.daemoxcp.mail;

import java.io.*;
import java.sql.ResultSet;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.scripts.MailInstallDatabase;
import org.daemoxcp.mail.scripts.PackageInstall;
import org.daemoxcp.mail.security.PanelCertificate;
import org.daemoxcp.mail.security.WebmailCertificate;
import org.daemoxcp.mail.system.InstallCheck;
import org.daemoxcp.mail.system.InstallLocks;
import org.daemoxcp.mail.system.ReinstallJob;
import org.daemoxcp.mail.system.SetupState;
import org.daemoxcp.mail.util.LastLine;

/**
 * The mail server's installation: started by the terminal menu as a process of its own (ReinstallJob), which writes how
 * far it is (SetupState); on its turn, with the packages unlocked and the way back made; the first administrator made and
 * the services looked at in the end.
 *
 * <p>Split out of {@link Main} (CLASS-SPLIT.md, stage 4a).
 */
public final class ServerInstallation {

    private ServerInstallation() {}

    // ===================== The parts, for the menu =====================

    static final String BASE = "base", PACKAGES = "packages", DATABASE = "database", POSTFIX = "postfix", DOVECOT = "dovecot", FILTERS = "filters",
            WEBMAIL = "webmail", SERVICES = "services", PANEL = "panel", CHECK = "check";
    static final List<String> PARTS = List.of(BASE, PACKAGES, DATABASE, POSTFIX, DOVECOT, FILTERS, WEBMAIL, SERVICES, PANEL, CHECK);
    /** The part each phase of the script belongs to, from the first. */
    private static final List<String> PHASES = List.of(PACKAGES, PACKAGES, DATABASE, DATABASE, DATABASE, POSTFIX, DOVECOT, FILTERS, WEBMAIL, SERVICES);

    /** The part of a line of the script that says a phase begins, or null. Pure. */
    static String partOf(String line) {
        // The download is part of the base: until phase 1 nothing on the server is changed.
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\[PHASE ([0-9]{1,2})/10]").matcher(line);
        if (!m.find()) return null;
        int n = Integer.parseInt(m.group(1));
        return n < 1 || n > PHASES.size() ? null : PHASES.get(n - 1);
    }

    /**
     * The installation started as a process of its own; null when it is at work, otherwise why it did not start. Public for
     * the test driver (tests/org/daemoxcp/mail/system/MenuReinstall.java).
     */
    public static String start(String host) {
        try {
            if (SetupState.running() || ReinstallJob.isRunning()) return null;
            SetupState.begin(PARTS);
            ReinstallJob.launch(host, I18n.current());
            // At work once it holds the lock. A part it has already ended counts too.
            for (int i = 0; i < 900; i++) {
                if (SetupState.takenUp()) return null;
                Thread.sleep(100);
            }
            return I18n.tr("console.setup.notStarted", Map.of("log", ReinstallJob.log()));
        } catch (IOException e) {
            return String.valueOf(e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return String.valueOf(e);
        }
    }

    /** Only the last look, after something was put right by hand: the installation itself is done. Null: it was made. */
    static String checkAgain() {
        try {
            if (!SetupState.take()) return null;
            try {
                check();
            } finally {
                SetupState.letGo();
            }
            return null;
        } catch (IOException e) {
            return String.valueOf(e.getMessage());
        }
    }

    // ===================== The job =====================

    /**
     * Why the installation stopped, in the console's language: for the menu's page. Written by the job alone, which is a
     * process of its own.
     */
    private static String reason = "";

    /** Why the script stops before it touches the server, read from what it writes: each case has words and a remedy of its own. */
    static final class Stop {
        /** The text's key, its remedy's ends with ".fix"; empty: the script's own words say it. */
        String why = "";
        /** pkg's last complaint, or MySQL's first; and the command that puts that MySQL's databases aside. */
        String last = "", aside = "";

        void read(String line) {
            if (line.contains(PackageInstall.DOWNLOAD)) why = "console.setup.download";
            else if (line.contains(PackageInstall.DOWNLOADED)) { why = ""; last = ""; }
            else if (line.contains(MailInstallDatabase.OTHERS)) why = "console.setup.mysqlOthers";
            else if (line.contains(MailInstallDatabase.BROKEN)) why = "console.setup.mysqlBroken";
            else if (line.contains(MailInstallDatabase.ASIDE)) aside = line.substring(line.indexOf(MailInstallDatabase.ASIDE) + MailInstallDatabase.ASIDE.length()).strip();
            else if (why.equals("console.setup.download") && line.startsWith("pkg: ") || why.equals("console.setup.mysqlBroken") && last.isEmpty()) last = LastLine.in(line, 300);
        }
    }

    /** What to do about it, where it is not "put right what is said above". */
    private static String remedy = "";

    private static String again() { return I18n.tr("console.setup.fix.again", Map.of("log", ReinstallJob.log())); }

    /** Main --reinstall: what stops it looked at first, the installation, the services looked at. True when it is installed. */
    static boolean job(String host) throws IOException {
        if (!SetupState.take()) {
            System.err.println(I18n.tr("console.setup.already"));
            return false;
        }
        // Started without the menu, there is nothing written for it yet: its page is the same.
        SetupState.Run r = SetupState.read();
        if (r == null || r.parts().stream().anyMatch(x -> x.state() != SetupState.State.WAITING)) SetupState.begin(PARTS);
        SetupState.at(BASE);
        // What would stop it halfway, before anything is touched (23/12/2026).
        List<String> stops = InstallCheck.beforeInstalling(System.out::println);
        if (!stops.isEmpty()) {
            stops.forEach(System.out::println);
            SetupState.over(String.join("\n", stops), again());
            return false;
        }
        if (!runInstallation(host)) {
            // No network any more, or no space: said better by a look at the server than by the script's last words.
            stops = InstallCheck.beforeInstalling(System.out::println);
            SetupState.over(!stops.isEmpty() ? String.join("\n", stops) : reason.isEmpty() ? I18n.tr("server.reinstall.notStarted") : reason,
                    stops.isEmpty() && !remedy.isEmpty() ? remedy : again());
            return false;
        }
        check();
        return true;
    }

    private static void check() throws IOException {
        SetupState.at(CHECK);
        org.daemoxcp.mail.system.HandPlaces.installed();   // from here on, what is different was changed by somebody
        List<String> wrong = InstallCheck.afterInstalling();
        wrong.forEach(System.out::println);
        if (wrong.isEmpty()) {
            SetupState.over(null, null);
            ConsoleCommands.forgetChosenAdministrator();
        } else SetupState.over(String.join("\n", wrong), again());
    }

    /** The menu's page follows the job; without a page nothing changes for the installation. */
    private static void at(String part) {
        try {
            SetupState.at(part);
        } catch (IOException e) {
            System.out.println("How far the installation is could not be written: " + e.getMessage());
        }
    }

    /**
     * The full installation. Public for the test driver (tests/org/daemoxcp/mail/system/MenuReinstall.java), which in
     * this way tests exactly this code.
     *
     * On the package turn, with the locked packages unlocked first and re-locked
     * at the end (InstallLocks). The turn and the unlock come BEFORE any change:
     * before the name, the service flags and above all the new MySQL password, which,
     * saved without an installation, would leave the panel with a password MySQL does not know.
     *
     * @return true if the script exited with 0
     */
    public static boolean runInstallation(String mailHostname) {
        InstallLocks.Start start;
        // The way back (finding 156): a boot environment made with the turn taken and BEFORE the
        // unlock, that is, with the server as it is now, locked packages included. The script deletes
        // the configurations, empties /var/vmail and recreates the MySQL tables: without it, going back
        // from a reinstallation gone wrong was not possible. If the system has boot environments and
        // this one cannot be created, the installation does not start (the rule of package jobs).
        org.daemoxcp.mail.system.PackageWayBack.Prepared[] wayBack = {null};
        java.util.function.Consumer<String> wayBackLog =
                line -> { if (!line.isEmpty()) System.out.println(Main.ANSI_CYAN + "[WAY BACK] " + line + Main.ANSI_RESET); };
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            start = InstallLocks.prepare(org.daemoxcp.mail.i18n.I18n.tr("server.reinstall.turn"), () -> {
                try {
                    // The space before the way back: with less than 1 GB free it stops here, and
                    // otherwise it says how much the way back will keep occupied (finding 170).
                    String noSpace = org.daemoxcp.mail.system.PackageWayBack.reinstallSpace(wayBackLog);
                    if (noSpace != null) return noSpace;
                    wayBack[0] = org.daemoxcp.mail.system.PackageWayBack.beforeInstallation(wayBackLog);
                    return null;
                } catch (IllegalStateException e) {
                    return e.getMessage();
                }
            });
        }
        finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
        if (start.refusal() != null) {
            reason = start.refusal();
            System.out.println(Main.ANSI_RED + "[STOPPED] " + start.refusal() + Main.ANSI_RESET);
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try { System.out.println(Main.ANSI_RED + org.daemoxcp.mail.i18n.I18n.tr("server.reinstall.notStarted") + Main.ANSI_RESET); }
            finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
            System.out.flush();
            return false;
        }
        if (!start.report().isEmpty()) System.out.println(Main.ANSI_YELLOW + "[LOCKS] " + start.report() + Main.ANSI_RESET);
        boolean success = false;
        java.util.concurrent.atomic.AtomicBoolean systemTouched = new java.util.concurrent.atomic.AtomicBoolean(false);
        try {
            success = installOnTurn(mailHostname, systemTouched);
        } finally {
            String back;
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try { back = InstallLocks.finish(start.held()); }
            finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
            if (!back.isEmpty()) {
                boolean allBack = !org.daemoxcp.mail.system.PackageQueue.statePresent();
                System.out.println((allBack ? Main.ANSI_GREEN : Main.ANSI_RED) + "[LOCKS] " + back + Main.ANSI_RESET);
            }
            // The notice of an installation stopped halfway is about a server that is not here any more.
            if (success && org.daemoxcp.mail.system.PackageRecovery.notice().optBoolean("reinstall")) org.daemoxcp.mail.system.PackageRecovery.dismiss();
            // After re-locking: the boot environment stays if the script began changing
            // the system, and is removed if it stopped before.
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try { org.daemoxcp.mail.system.PackageWayBack.afterInstallation(wayBackLog, wayBack[0], systemTouched.get()); }
            catch (RuntimeException e) { System.out.println(Main.ANSI_YELLOW + "[WAY BACK] " + e.getMessage() + Main.ANSI_RESET); }
            finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
            System.out.flush();
        }
        return success;
    }

    /** The body of the installation, with the turn already taken and the packages already unlocked. */
    private static boolean installOnTurn(String mailHostname) {
        return installOnTurn(mailHostname, new java.util.concurrent.atomic.AtomicBoolean(false));
    }

    /**
     * @param systemTouched becomes true when the script reaches phase 1, that is, starts
     *        stopping services and deleting configurations. Before that point the script only checks
     *        (turn, parameters, Roundcube, locked packages) and changes nothing.
     */
    private static boolean installOnTurn(String mailHostname, java.util.concurrent.atomic.AtomicBoolean systemTouched) {
        // Save hostname
        Main.dbManager.setMailHostname(mailHostname);

        // Read MySQL config (the password from the panel secrets file)
        String mysqlHost = "127.0.0.1";
        String mysqlPort = "3306";
        String mysqlUser = org.daemoxcp.mail.system.Product.ID;
        String mysqlPassword = "";
        String mysqlDatabase = org.daemoxcp.mail.system.Product.ID;

        try (ResultSet result = Main.dbManager.get_data_config()) {
            if (result.next()) {
                mysqlHost = result.getString("mysql_host");
                mysqlPort = result.getString("mysql_port");
                mysqlUser = result.getString("mysql_user");
                mysqlPassword = Main.dbManager.mysqlPassword();
                mysqlDatabase = result.getString("mysql_database");
            }
        } catch (Exception e) {
            System.out.println(Main.ANSI_YELLOW + "[WARNING] Could not read MySQL config: " + e.getMessage() + Main.ANSI_RESET);
        }

        // A new password at every installation, but PENDING: the panel's stays the
        // old one until MySQL knows the new one. Before, it was written at once as the panel's
        // password, and every exit of the script before phase 3 (Roundcube not configured, a
        // missing parameter, the turn, a locked package, pkg) left the panel with a
        // password MySQL refused (finding 156). The decision is after the script, below.
        org.daemoxcp.mail.system.PendingDbPassword.Store passwordStore =
                org.daemoxcp.mail.system.PendingDbPassword.panelStore(Main.dbManager);
        org.daemoxcp.mail.system.PendingDbPassword.Probe mysqlProbe =
                org.daemoxcp.mail.system.PendingDbPassword.mysqlProbe(mysqlHost, mysqlPort, mysqlUser);
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            org.daemoxcp.mail.system.PendingDbPassword.Prepared prepared =
                    org.daemoxcp.mail.system.PendingDbPassword.prepare(passwordStore, mysqlProbe, mysqlUser);
            mysqlPassword = prepared.password();
            if (!prepared.note().isEmpty()) System.out.println(Main.ANSI_YELLOW + "[MYSQL] " + prepared.note() + Main.ANSI_RESET);
            System.out.println(Main.ANSI_GREEN + "[AUTO] " + org.daemoxcp.mail.i18n.I18n.tr("server.dbPassword.aside") + Main.ANSI_RESET);
        } catch (RuntimeException e) {
            reason = org.daemoxcp.mail.i18n.I18n.tr("server.dbPassword.cannotAside", java.util.Map.of("err", String.valueOf(e.getMessage())));
            System.out.println(Main.ANSI_RED + "[STOPPED] " + reason + Main.ANSI_RESET);
            System.out.flush();
            return false;
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }

        // The MySQL root password. That one is NOT regenerated at every installation: it is
        // generated the first time and then it stays, because if MySQL is already there root already uses it
        // (a reinstallation of the panel is not a reinstallation of the database). Before, it
        // did not exist at all and root got in with nothing: the script ran "mysql -u root"
        // and, if that failed, "mysql -u root --password=".
        String mysqlRootPassword = org.daemoxcp.mail.security.PanelSecrets.ensureMysqlRootPassword();
        System.out.println(Main.ANSI_GREEN + "[AUTO] MySQL root password ready in the panel secrets file" + Main.ANSI_RESET);

        // The password of the webmail's MySQL user (roundcube): like root's, it is generated
        // only once, because the boot migration reads it back from there (RoundcubeDbUser).
        String roundcubeDbPassword = org.daemoxcp.mail.security.PanelSecrets.ensureRoundcubeDbPassword();

        // Read Roundcube configuration
        String roundcubeDomain = Main.dbManager.getRoundcubeDomain();
        String roundcubePort = Main.dbManager.getRoundcubePort();
        String roundcubeSslCert = Main.dbManager.getRoundcubeSslCert();
        String roundcubeSslKey = Main.dbManager.getRoundcubeSslKey();
        String roundcubeSslChain = Main.dbManager.getRoundcubeSslChain();

        // The webmail without a certificate of its own, or with the one an earlier installation made: the panel's if it
        // covers the webmail's name too, otherwise one made here for that name (WebmailCertificate). In the
        // configuration too: a change of the webmail's name from the panel starts from the certificate in use.
        if (WebmailCertificate.none(roundcubeSslCert, roundcubeSslKey)) {
            try (ResultSet config = Main.dbManager.get_data_config()) {
                boolean there = config.next();
                WebmailCertificate.First first = WebmailCertificate.first(roundcubeDomain, there ? config.getString("panel_ssl_cert") : null,
                        Main.dbManager.panelTlsKey(), there ? config.getString("panel_ssl_chain") : null);
                if (first == WebmailCertificate.First.NONE) {
                    System.out.println(Main.ANSI_YELLOW + "[SSL] no certificate could be made for the webmail: it uses the mail server's" + Main.ANSI_RESET);
                } else {
                    roundcubeSslCert = WebmailCertificate.fullchain().toString();
                    roundcubeSslKey = WebmailCertificate.key().toString();
                    roundcubeSslChain = "";
                    Main.dbManager.updateRoundcubeConfig(roundcubeDomain, roundcubePort, roundcubeSslCert, roundcubeSslKey, roundcubeSslChain);
                    System.out.println(Main.ANSI_GREEN + (first == WebmailCertificate.First.PANELS
                            ? "[SSL] The webmail uses the panel's certificate, which covers its name too"
                            : "[SSL] A self-signed certificate made for the webmail's name") + Main.ANSI_RESET);
                }
            } catch (Exception e) {
                System.out.println(Main.ANSI_YELLOW + "[SSL] The webmail's certificate could not be prepared: " + e.getMessage() + Main.ANSI_RESET);
            }
        }

        // Execute the unified mail server installation script. The passwords travel
        // in the environment and not among the arguments: anyone can read an argument with "ps".
        // DAEMOXCP_MAIL_PACKAGE_TURN tells the script that the package turn is held by this
        // process, its parent: without it, the script would take the turn itself with lockf, would
        // find it taken by us and would stop. The script does not take our word for it: it checks
        // that the lock is taken and that this pid is inside (FullMailServerScript).
        Deque<String> last = new ArrayDeque<>();
        Stop stop = new Stop();
        boolean success = Main.executeScript("./install_scripts/install_mail_server.sh",
                "Complete Mail Server Installation",
                java.util.Map.of("MYSQL_PASSWORD", mysqlPassword,
                                 "MYSQL_ROOT_PASSWORD", mysqlRootPassword,
                                 "ROUNDCUBE_DB_PASSWORD", roundcubeDbPassword,
                                 "DAEMOXCP_MAIL_PACKAGE_TURN", String.valueOf(ProcessHandle.current().pid())),
                line -> {
                    if (line.contains("[PHASE 1/10]")) {
                        systemTouched.set(true);
                        // From here the services are not installed any more: before it the panel still has those of before.
                        Main.dbManager.resetAllServices();
                    }
                    stop.read(line);
                    String part = partOf(line);
                    if (part != null) at(part);
                    String words = LastLine.in(line, 400);
                    if (words.isEmpty()) return;
                    last.addLast(words);
                    if (last.size() > 3) last.removeFirst();
                },
                mysqlHost, mysqlPort, mysqlUser, mysqlDatabase, mailHostname.trim(),
                roundcubeDomain, roundcubePort, roundcubeSslCert, roundcubeSslKey, roundcubeSslChain);

        if (success) at(PANEL);
        else if (!stop.why.isEmpty() && !systemTouched.get()) {
            Map<String, String> v = Map.of("last", stop.last, "aside", stop.aside, "log", String.valueOf(ReinstallJob.log()));
            reason = I18n.tr(stop.why, v).trim();
            remedy = I18n.tr(stop.why + ".fix", v);
        } else reason = org.daemoxcp.mail.i18n.I18n.tr("console.setup.script", java.util.Map.of("last", String.join("\n", last)));

        // Which password MySQL knows now: MySQL says it, not the exit code. A script
        // that failed after phase 3 has already given MySQL (and Postfix and Dovecot) the new password;
        // one stopped before has not. The package turn is still ours (runInstallation).
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            org.daemoxcp.mail.system.PendingDbPassword.Result decided =
                    org.daemoxcp.mail.system.PendingDbPassword.settle(passwordStore, mysqlProbe, mysqlUser);
            if (decided.outcome() == org.daemoxcp.mail.system.PendingDbPassword.Outcome.NEW_ADOPTED) {
                // The rest of the MySQL configuration (host, port, user, database) in SQLite.
                Main.dbManager.update_mysql_config(mysqlHost, mysqlPort, mysqlUser, mysqlPassword, mysqlDatabase);
                // A new password the webmail has never had: nothing to change at startup (finding 232).
                org.daemoxcp.mail.system.PanelDbPassword.markFreshFromInstallation();
            }
            boolean good = decided.outcome() == org.daemoxcp.mail.system.PendingDbPassword.Outcome.NEW_ADOPTED
                    || decided.outcome() == org.daemoxcp.mail.system.PendingDbPassword.Outcome.OLD_KEPT
                    || decided.outcome() == org.daemoxcp.mail.system.PendingDbPassword.Outcome.COPY_ADOPTED;
            if (!decided.message().isEmpty())
                System.out.println((good ? Main.ANSI_GREEN : Main.ANSI_YELLOW) + "[MYSQL] " + decided.message() + Main.ANSI_RESET);
        } catch (RuntimeException e) {
            System.out.println(Main.ANSI_YELLOW + "[MYSQL] " + org.daemoxcp.mail.i18n.I18n.tr("server.dbPassword.settleFailed",
                    java.util.Map.of("err", String.valueOf(e.getMessage()))) + Main.ANSI_RESET);
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
        System.out.flush();

        // The scripts write the panel's user into Postfix's maps and Dovecot's connection: we switch
        // at once to their own users (MailDbUsers), which read only the columns they use. If something does not
        // add up the files stay as the script wrote them, and the next panel start tries again.
        // First the panel's tables, complete (finding 248): the installation creates only the mail ones, and the
        // others (access, passkeys, columns added later like mailboxes.receive_enabled) arrived only at the first
        // start of the web server or with --create-admin. Without them, MailDbUsers below did not find
        // receive_enabled and left Postfix and Dovecot on the panel's user until startup, and the first
        // administrator could not be made.
        String administrator = "";
        if (success) {
            String notConnected = Main.connectFromConfig();
            if (notConnected != null) {
                System.out.println(Main.ANSI_YELLOW + "[PANEL] the panel's tables are completed at the first start: " + notConnected + Main.ANSI_RESET);
            } else {
                try {
                    Main.mailDatabase.schema.createSchema();
                    Main.mailDatabase.schema.ensureColumnUpgrades();
                    administrator = ConsoleCommands.makeChosenAdministrator();
                } catch (Exception e) {
                    System.out.println(Main.ANSI_YELLOW + "[PANEL] the panel's tables are completed at the first start: " + e.getMessage() + Main.ANSI_RESET);
                }
            }
        }
        if (success) org.daemoxcp.mail.system.MailDbUsers.ensureAfterInstall(mysqlHost, mysqlPort, mysqlUser, mysqlDatabase);

        if (success) {
            // The mailboxes start from zero: no readable copy of their passwords, unless somebody chose it before
            org.daemoxcp.mail.security.PasswordCopies.newInstallation();

            // Mark all services as installed
            Main.dbManager.setServiceInstalled("postfix", true);
            Main.dbManager.setServiceInstalled("dovecot", true);
            Main.dbManager.setServiceInstalled("rspamd", true);
            Main.dbManager.setServiceInstalled("clamav", true);

            // The panel's accounts go away with the tables (the script recreates them empty). The menu asks for the first
            // administrator before the installation, which makes them; without one, whoever installed must know that the
            // web panel lets nobody in until there is one.
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try {
                System.out.println(administrator.isEmpty() ? Main.ANSI_YELLOW + "[PANEL] " + org.daemoxcp.mail.i18n.I18n.tr("server.reinstall.accountsDeleted") + Main.ANSI_RESET
                        : Main.ANSI_GREEN + "[PANEL] " + administrator + Main.ANSI_RESET);
            } finally {
                org.daemoxcp.mail.i18n.I18n.clearCurrent();
            }

            // A certificate of the panel's own ONLY if none is configured: the ones given with option 2 stay
            try {
                // Check if user already has certificates configured
                boolean hasCertConfigured = false;
                try (ResultSet configResult = Main.dbManager.get_data_config()) {
                    if (configResult.next()) {
                        String existingCert = configResult.getString("panel_ssl_cert");
                        if (existingCert != null && !existingCert.trim().isEmpty()
                            && existingCert.contains("-----BEGIN CERTIFICATE-----")) {
                            hasCertConfigured = true;
                            System.out.println(Main.ANSI_GREEN + "[KEEP] Existing SSL certificate preserved (not overwritten)" + Main.ANSI_RESET);
                        }
                    }
                }

                // The name, port and prefix written with
                // option 2 stay (finding 244): before, they always became 0.0.0.0, 2096 and daemoxcp-mail-.
                String keptHost = "", keptPort = "", keptPrefix = "";
                try (ResultSet configResult = Main.dbManager.get_data_config()) {
                    if (configResult.next()) {
                        keptHost = String.valueOf(configResult.getString("panel_host")).trim();
                        keptPort = String.valueOf(configResult.getString("panel_port")).trim();
                        keptPrefix = String.valueOf(configResult.getString("panel_sessions_prefix")).trim();
                    }
                }
                if (!hasCertConfigured) {
                    // One of its own, for its own name (PanelCertificate). Without it the panel's start makes one.
                    PanelCertificate.Pair own = PanelCertificate.generate(keptHost);
                    boolean kept = Main.dbManager.update_panel_config(
                            org.daemoxcp.mail.security.PemTls.dnsName(keptHost) ? keptHost : "0.0.0.0",
                            keptPort.matches("[0-9]{1,5}") ? keptPort : "2096",
                            own == null ? "" : own.certificate(),
                            own == null ? "" : own.key(),
                            "",          // chain (empty for self-signed)
                            keptPrefix.matches("[a-zA-Z0-9_-]{1,20}") ? keptPrefix : org.daemoxcp.mail.system.Product.SLUG + "-"
                    );
                    if (own != null && kept) {
                        System.out.println(Main.ANSI_GREEN + "[AUTO] The panel has made itself a certificate" + Main.ANSI_RESET);
                        System.out.println(Main.ANSI_YELLOW + "The browser warns about it, because nobody signed it: give the panel a real"
                                + " certificate (for example the Cloudflare Origin Certificate) with menu option 2." + Main.ANSI_RESET);
                    } else {
                        System.out.println(Main.ANSI_YELLOW + "[PANEL] no certificate yet: the panel makes itself one when it starts" + Main.ANSI_RESET);
                    }
                }
            } catch (Exception e) {
                System.out.println(Main.ANSI_YELLOW + "[WARNING] The panel's certificate could not be prepared: " + e.getMessage() + Main.ANSI_RESET);
            }

            // The installation ends with the server already closed (install from the README, 2026-11-20). The script
            // leaves a minimal pf.conf that lets everything through, and MySQL listening on every interface, X protocol
            // too (33060): until today only the panel's first start closed them, and whoever installed without starting
            // it, or started it hours later, stayed open. The same two closures as the first start, with the same code:
            // afterwards, the start finds nothing to do. They read the panel and webmail ports from the configuration
            // just written above. MySQL first, because it restarts it; then pf. Between them, as at a start, fail2ban's jails:
            // until 28/12/2026 a server installed and not yet started had fail2ban running with none, and nobody stopped who
            // tried passwords on the mail.
            org.daemoxcp.mail.system.MysqlListen.ensureAtBoot();
            org.daemoxcp.mail.security.Fail2banAutoSetup.run();
            org.daemoxcp.mail.security.PfPolicy.ensureAtBoot();

            System.out.println(Main.ANSI_GREEN + "Mail server installed successfully!" + Main.ANSI_RESET);
            System.out.flush();
        }
        return success;
    }
}
