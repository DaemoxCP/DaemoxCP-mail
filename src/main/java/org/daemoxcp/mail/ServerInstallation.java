package org.daemoxcp.mail;

import com.googlecode.lanterna.gui2.*;
import com.googlecode.lanterna.gui2.dialogs.MessageDialogButton;
import com.googlecode.lanterna.screen.Screen;
import java.io.*;
import java.sql.ResultSet;
import org.daemoxcp.mail.gui.Welcome;
import org.daemoxcp.mail.scripts.*;
import org.daemoxcp.mail.system.InstallLocks;

/**
 * The mail server's installation from the menu and from a full reinstallation (ReinstallJob): the scripts written
 * again, the panel's name asked, the installation on its turn with the packages unlocked, what the menu says when
 * the last one did not finish, and the way back to the server as it was before it.
 *
 * <p>Split out of {@link Main} (CLASS-SPLIT.md, stage 4a).
 */
public final class ServerInstallation {

    private ServerInstallation() {}

    static void generateInstallScripts(MultiWindowTextGUI gui) {
        // The scripts are rewritten at every start (InstallScripts.refreshAtStartup, before the menu): here
        // they are rewritten again and something is said only if they are NOT written. Before, written only "if
        // missing", the window appeared the first time; written always, two windows would appear
        // to close at every opening of the menu (finding 172).
        SetTimeOnSystemScript timezoneScript = new SetTimeOnSystemScript();
        timezoneScript.write_file();
        if (!timezoneScript.written)
            new Welcome(org.daemoxcp.mail.i18n.I18n.tr("console.attention"), org.daemoxcp.mail.i18n.I18n.tr("console.cannotWriteScript", java.util.Map.of("script", "install_scripts/setup_timezone_and_dns.sh"))).show(gui);

        FullMailServerScript mailServerScript = new FullMailServerScript();
        mailServerScript.write_file();
        if (!mailServerScript.written)
            new Welcome(org.daemoxcp.mail.i18n.I18n.tr("console.attention"), org.daemoxcp.mail.i18n.I18n.tr("console.cannotWriteScript", java.util.Map.of("script", "install_scripts/install_mail_server.sh"))).show(gui);
    }

    /**
     * The text for the menu if the last full reinstallation did not finish: interrupted (the notice from
     * PackageRecovery knows it) or failed after it began changing the system (ReinstallJob). ""
     * if there is nothing to say.
     */
    static String reinstallAttention() {
        boolean interrupted = org.daemoxcp.mail.system.PackageRecovery.notice().optBoolean("reinstall");
        String failedLog = org.daemoxcp.mail.system.ReinstallJob.lastFailedAfterChanges();
        if (!interrupted && failedLog.isEmpty()) return "";
        String wayBack = org.daemoxcp.mail.system.ReinstallReturn.latest();
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            return org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.menuAttention", java.util.Map.of(
                    "log", failedLog.isEmpty() ? "-" : failedLog,
                    "wayBack", wayBack.isEmpty() ? org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.none") : wayBack));
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
    }

    /**
     * Menu option 6: goes back to the server as it was before the last reinstallation, with the mail that
     * arrived afterwards merged in (ReinstallReturn). Then asks whether to restart now: the moment is chosen by
     * whoever is at the terminal.
     */
    static void goBackFromMenu(Screen screen, MultiWindowTextGUI gui) {
        String name = org.daemoxcp.mail.system.ReinstallReturn.latest();
        if (name.isEmpty()) {
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try { new Welcome(org.daemoxcp.mail.i18n.I18n.tr("console.menu.backTitle"), org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.none")).show(gui); }
            finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
            return;
        }
        try { screen.stopScreen(); } catch (IOException e) { throw new RuntimeException(e); }
        org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
        try {
            System.out.println(Main.ANSI_CYAN + "[WAY BACK] " + name + Main.ANSI_RESET);
            JSONObjectHolder.last = org.daemoxcp.mail.system.ReinstallReturn.goBack(name,
                    line -> System.out.println(Main.ANSI_CYAN + "[WAY BACK] " + line + Main.ANSI_RESET));
            org.json.JSONObject r = JSONObjectHolder.last;
            if (!r.optBoolean("success")) {
                System.out.println(Main.ANSI_RED + "[STOPPED] " + r.optString("error") + Main.ANSI_RESET);
            } else {
                System.out.println(Main.ANSI_GREEN + r.optString("note") + Main.ANSI_RESET);
                if (!Main.nonInteractive) {
                    System.out.print(org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.askReboot") + " ");
                    System.out.flush();
                    String answer = new BufferedReader(new InputStreamReader(System.in)).readLine();
                    if (answer != null && answer.trim().equalsIgnoreCase("yes")) {
                        System.out.println(org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.rebooting"));
                        System.out.flush();
                        org.daemoxcp.mail.util.Shell.runShell(java.time.Duration.ofSeconds(30), "shutdown -r now");
                    } else {
                        System.out.println(org.daemoxcp.mail.i18n.I18n.tr("server.wayBack.rebootLater"));
                    }
                }
            }
        } catch (IOException e) {
            System.out.println(Main.ANSI_RED + e.getMessage() + Main.ANSI_RESET);
        } finally {
            org.daemoxcp.mail.i18n.I18n.clearCurrent();
        }
        System.out.flush();
        Main.waitForEnter();
        try { screen.startScreen(); } catch (IOException e) { throw new RuntimeException(e); }
    }

    /** The outcome of the last return requested from the menu (the tests read it). */
    static final class JSONObjectHolder { static volatile org.json.JSONObject last; }

    /** The panel name saved with option 2, "" if there is none. */
    private static String savedPanelHost() {
        try (ResultSet r = Main.dbManager.get_data_config()) {
            if (r.next()) {
                String h = r.getString("panel_host");
                return h == null ? "" : h.trim();
            }
        } catch (Exception ignored) {
            // no configuration: no name
        }
        return "";
    }

    /**
     * Install/Reinstall the complete mail server
     */
    static void installMailServer(Screen screen, MultiWindowTextGUI gui) {
        // Always ask for hostname (pre-fill with saved value if exists)
        String savedHostname = Main.dbManager.getMailHostname();
        String defaultValue = (savedHostname != null && !savedHostname.trim().isEmpty())
                ? savedHostname : "mail.example.com";

        String mailHostname = Main.showTextInputDialogWithDefault(gui, org.daemoxcp.mail.i18n.I18n.tr("console.install.hostTitle"),
                org.daemoxcp.mail.i18n.I18n.tr("console.install.hostAsk"), defaultValue);

        if (mailHostname == null || mailHostname.trim().isEmpty()) {
            Welcome cancelled = new Welcome(org.daemoxcp.mail.i18n.I18n.tr("console.install.cancelledTitle"), org.daemoxcp.mail.i18n.I18n.tr("console.install.cancelled"));
            cancelled.show(gui);
            return;
        }

        // The three names before starting (finding 244): the webmail no longer the example one, mail and web on
        // different names (mail stays outside Cloudflare's proxy). The warnings let you choose.
        org.daemoxcp.mail.system.InstallNames.Result names = org.daemoxcp.mail.system.InstallNames.check(
                mailHostname.trim(), Main.dbManager.getRoundcubeDomain(), savedPanelHost());
        if (!names.problems().isEmpty()) {
            new com.googlecode.lanterna.gui2.dialogs.MessageDialogBuilder().setTitle(org.daemoxcp.mail.i18n.I18n.tr("console.install.beforeTitle"))
                    .setText(org.daemoxcp.mail.i18n.I18n.tr("console.install.notStarting") + "\n\n- " + String.join("\n- ", names.problems()))
                    .addButton(MessageDialogButton.OK).build().showDialog(gui);
            return;
        }
        if (!names.warnings().isEmpty()) {
            MessageDialogButton go = new com.googlecode.lanterna.gui2.dialogs.MessageDialogBuilder().setTitle(org.daemoxcp.mail.i18n.I18n.tr("console.install.beforeTitle"))
                    .setText("- " + String.join("\n- ", names.warnings()) + "\n\n" + org.daemoxcp.mail.i18n.I18n.tr("console.install.anyway"))
                    .addButton(MessageDialogButton.Cancel).addButton(MessageDialogButton.OK).build().showDialog(gui);
            if (go != MessageDialogButton.OK) return;
        }

        try {
            screen.stopScreen();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }

        // Detached from the menu (ReinstallJob): the menu launches it and follows it. If this terminal
        // closes, the reinstallation goes on by itself to the end.
        org.daemoxcp.mail.system.ReinstallJob.runFromMenu(mailHostname.trim(), System.out);

        // A single wait, at the end: after re-locking the packages, not before. With the wait
        // inside executeScript, whoever closed the terminal in front of "Press ENTER" killed the
        // process with the packages still unlocked (only the next start re-locked them).
        Main.waitForEnter();

        try {
            screen.startScreen();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * The full installation, without the name window: it is what the menu option does
     * after the name has been written. Public for the test driver
     * (tests/org/daemoxcp/mail/system/MenuReinstall.java), which in this way tests exactly this code.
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

        // Reset all service flags in SQLite (fresh install/reinstall)
        System.out.println(Main.ANSI_YELLOW + "[RESET] Resetting service flags for fresh installation..." + Main.ANSI_RESET);
        Main.dbManager.resetAllServices();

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
            System.out.println(Main.ANSI_RED + "[STOPPED] " + org.daemoxcp.mail.i18n.I18n.tr("server.dbPassword.cannotAside",
                    java.util.Map.of("err", String.valueOf(e.getMessage()))) + Main.ANSI_RESET);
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

        // If Roundcube SSL is not configured, use Panel's SSL certificates
        if ((roundcubeSslCert == null || roundcubeSslCert.isEmpty()) &&
            (roundcubeSslKey == null || roundcubeSslKey.isEmpty())) {
            try {
                // Read panel's SSL certificates from database
                try (java.sql.ResultSet configResult = Main.dbManager.get_data_config()) {
                    if (configResult.next()) {
                        String panelCert = configResult.getString("panel_ssl_cert");
                        String panelKey = Main.dbManager.panelTlsKey();
                        String panelChain = null;
                        try {
                            panelChain = configResult.getString("panel_ssl_chain");
                        } catch (Exception ignored) {}

                        if (panelCert != null && !panelCert.isEmpty() &&
                            panelKey != null && !panelKey.isEmpty() &&
                            panelCert.contains("-----BEGIN CERTIFICATE-----")) {

                            // Save panel certificates to files for nginx
                            String panelSslDir = "/usr/local/etc/ssl/panel";
                            java.nio.file.Files.createDirectories(java.nio.file.Paths.get(panelSslDir));

                            String panelCertPath = panelSslDir + "/fullchain.pem";
                            String panelKeyPath = panelSslDir + "/privkey.pem";
                            String panelChainPath = panelSslDir + "/chain.pem";

                            java.nio.file.Files.writeString(java.nio.file.Paths.get(panelCertPath), panelCert);
                            // The key goes to a temporary file, which Java creates 600 whatever the umask, renamed over
                            // the target. Written in place and then chmod-ed, a new key was 644 (readable by every
                            // user) until the chmod, and stayed so if the chmod failed, since its exit was not read
                            java.nio.file.Path keyFile = java.nio.file.Paths.get(panelKeyPath);
                            java.nio.file.Path keyTmp = java.nio.file.Files.createTempFile(keyFile.getParent(), ".privkey.", ".new");
                            try {
                                java.nio.file.Files.writeString(keyTmp, panelKey);
                                java.nio.file.Files.move(keyTmp, keyFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                            } finally {
                                java.nio.file.Files.deleteIfExists(keyTmp);
                            }

                            // Use panel's certificate paths for Roundcube
                            roundcubeSslCert = panelCertPath;
                            roundcubeSslKey = panelKeyPath;

                            if (panelChain != null && !panelChain.isEmpty()) {
                                java.nio.file.Files.writeString(java.nio.file.Paths.get(panelChainPath), panelChain);
                                roundcubeSslChain = panelChainPath;
                            }

                            System.out.println(Main.ANSI_GREEN + "[SSL] Using Panel SSL certificates for Roundcube" + Main.ANSI_RESET);
                        }
                    }
                }
            } catch (Exception e) {
                System.out.println(Main.ANSI_YELLOW + "[SSL] Could not load Panel certificates: " + e.getMessage() + Main.ANSI_RESET);
            }
        }

        // Execute the unified mail server installation script. The passwords travel
        // in the environment and not among the arguments: anyone can read an argument with "ps".
        // Without waiting for a key at the end: installMailServer does it, after re-locking.
        // DAEMOXCP_MAIL_PACKAGE_TURN tells the script that the package turn is held by this
        // process, its parent: without it, the script would take the turn itself with lockf, would
        // find it taken by us and would stop. The script does not take our word for it: it checks
        // that the lock is taken and that this pid is inside (FullMailServerScript).
        boolean success = Main.executeScript("./install_scripts/install_mail_server.sh",
                "Complete Mail Server Installation",
                java.util.Map.of("MYSQL_PASSWORD", mysqlPassword,
                                 "MYSQL_ROOT_PASSWORD", mysqlRootPassword,
                                 "ROUNDCUBE_DB_PASSWORD", roundcubeDbPassword,
                                 "DAEMOXCP_MAIL_PACKAGE_TURN", String.valueOf(ProcessHandle.current().pid())),
                false,
                line -> { if (line.contains("[PHASE 1/10]")) systemTouched.set(true); },
                mysqlHost, mysqlPort, mysqlUser, mysqlDatabase, mailHostname.trim(),
                roundcubeDomain, roundcubePort, roundcubeSslCert, roundcubeSslKey, roundcubeSslChain);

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
        // receive_enabled and left Postfix and Dovecot on the panel's user until startup, and menu option 5
        // stopped.
        if (success) {
            String notConnected = Main.connectFromConfig();
            if (notConnected != null) {
                System.out.println(Main.ANSI_YELLOW + "[PANEL] the panel's tables are completed at the first start: " + notConnected + Main.ANSI_RESET);
            } else {
                try {
                    Main.mailDatabase.schema.createSchema();
                    Main.mailDatabase.schema.ensureColumnUpgrades();
                } catch (Exception e) {
                    System.out.println(Main.ANSI_YELLOW + "[PANEL] the panel's tables are completed at the first start: " + e.getMessage() + Main.ANSI_RESET);
                }
            }
        }
        if (success) org.daemoxcp.mail.system.MailDbUsers.ensureAfterInstall(mysqlHost, mysqlPort, mysqlUser, mysqlDatabase);

        if (success) {
            // Mark all services as installed
            Main.dbManager.setServiceInstalled("postfix", true);
            Main.dbManager.setServiceInstalled("dovecot", true);
            Main.dbManager.setServiceInstalled("rspamd", true);
            Main.dbManager.setServiceInstalled("clamav", true);

            // The panel's accounts go away with the tables (the script recreates them empty): whoever
            // reinstalled must know that the web panel lets nobody in until they create the
            // first administrator from the console.
            org.daemoxcp.mail.i18n.I18n.setCurrent(Main.consoleLanguage);
            try {
                System.out.println(Main.ANSI_YELLOW + "[PANEL] " + org.daemoxcp.mail.i18n.I18n.tr("server.reinstall.accountsDeleted") + Main.ANSI_RESET);
            } finally {
                org.daemoxcp.mail.i18n.I18n.clearCurrent();
            }

            // Auto-load the generated self-signed certificate ONLY if no certificate is configured
            // This prevents overwriting user-configured Cloudflare certificates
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

                // Only load self-signed if no certificate is configured. The name, port and prefix written with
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
                    String certPath = "/usr/local/etc/ssl/mail/fullchain.pem";
                    String keyPath = "/usr/local/etc/ssl/mail/privkey.pem";

                    java.io.File certFile = new java.io.File(certPath);
                    java.io.File keyFile = new java.io.File(keyPath);

                    if (certFile.exists() && keyFile.exists()) {
                        String certContent = new String(java.nio.file.Files.readAllBytes(certFile.toPath()));
                        String keyContent = new String(java.nio.file.Files.readAllBytes(keyFile.toPath()));

                        // Update panel config with the self-signed cert so web panel can start
                        Main.dbManager.update_panel_config(
                            org.daemoxcp.mail.security.PemTls.dnsName(keptHost) ? keptHost : "0.0.0.0",
                            keptPort.matches("[0-9]{1,5}") ? keptPort : "2096",
                            certContent,
                            keyContent,
                            "",          // chain (empty for self-signed)
                            keptPrefix.matches("[a-zA-Z0-9_-]{1,20}") ? keptPrefix : org.daemoxcp.mail.system.Product.SLUG + "-"
                        );
                        System.out.println(Main.ANSI_GREEN + "[AUTO] Self-signed certificate loaded into panel configuration" + Main.ANSI_RESET);
                        System.out.println(Main.ANSI_YELLOW + "The panel uses the mail server's self-signed certificate for now:"
                                + " set the panel's own certificate (for example the Cloudflare Origin Certificate) with"
                                + " menu option 2." + Main.ANSI_RESET);
                    }
                }
            } catch (Exception e) {
                System.out.println(Main.ANSI_YELLOW + "[WARNING] Could not auto-load certificate: " + e.getMessage() + Main.ANSI_RESET);
            }

            // The installation ends with the server already closed (install from the README, 2026-11-20). The script
            // leaves a minimal pf.conf that lets everything through, and MySQL listening on every interface, X protocol
            // too (33060): until today only the panel's first start closed them, and whoever installed without starting
            // it, or started it hours later, stayed open. The same two closures as the first start, with the same code:
            // afterwards, the start finds nothing to do. They read the panel and webmail ports from the configuration
            // just written above. MySQL first, because it restarts it; then pf.
            org.daemoxcp.mail.system.MysqlListen.ensureAtBoot();
            org.daemoxcp.mail.security.PfPolicy.ensureAtBoot();

            System.out.println(Main.ANSI_GREEN + "Mail server installed successfully!" + Main.ANSI_RESET);
            System.out.flush();
        }
        return success;
    }
}
