package org.daemoxcp.mail;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.gui2.*;

import org.daemoxcp.mail.content.PanelContent;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.scripts.*;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.webserver.SSLMailServer;
import org.daemoxcp.mail.webserver.WebSessions;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.ResultSet;

/**
 * The entry point of DaemoxCP Mail, the control panel of a mail server made of FreeBSD's own packages: Postfix, Dovecot,
 * Rspamd with ClamAV and Redis, MySQL, nginx with PHP and Roundcube for the webmail. What each of them does, and where
 * its configuration is, is in the package's description ({@code package-info.java}).
 *
 * Main keeps what every part shares: the databases, the sessions, MySQL's and the setup's flags, the console's
 * language, the scripts the menu runs and their dialogs, main() with its menu, and the connection from the
 * configuration. The parts are classes of their own (CLASS-SPLIT.md stage 4a): {@link ServerInstallation} (the
 * installation and its way back), {@link RootPartStart} (the service's start), {@link WebPartMain} (the web part's
 * process) and {@link ConsoleCommands} (what the terminal does without the web).
 *
 * @author Pietro Giuseppe D'Amico
 */
public class Main {

    // External commands start with fork(), not with jspawnhelper. With the default mechanism
    // every command goes through jspawnhelper, which checks that it is the same version as the
    // JVM in memory: as soon as pkg updates the JDK under the running panel, every launch fails
    // ("Failed to exec spawn helper") and the panel can no longer read anything until it is
    // restarted. Tested on FreeBSD 15.1 with openjdk25 25.0.2 -> 25.0.4: with FORK the commands
    // keep starting. The property is read only once, at the first process launched:
    // that is why it is here, before anything else.
    static {
        if (System.getProperty("jdk.lang.Process.launchMechanism") == null)
            System.setProperty("jdk.lang.Process.launchMechanism", "FORK");
    }

    public static dataBaseManager dbManager;         // SQLite for panel config
    public static MailDatabase mailDatabase;         // MySQL for mail data
    public static WebSessions sessions = new WebSessions();

    // Status flags for SSLMailServer compatibility
    public static boolean mysqlAvailable = false;
    /** No active administrator: the panel waits for one to be created from the console (--create-admin). */
    public static volatile boolean setupRequired = true;

    // ANSI color codes
    // The colors only at a terminal. The service's output goes to panel.log, where an escape code is noise around the
    // text: until 16/12/2026 every start of the service wrote four colored lines there. The text says everything on its
    // own (r9), the color is never the only carrier.
    static final String ANSI_RESET = hasTerminal() ? "\u001B[0m" : "";
    static final String ANSI_RED = hasTerminal() ? "\u001B[31m" : "";
    static final String ANSI_GREEN = hasTerminal() ? "\u001B[32m" : "";
    static final String ANSI_YELLOW = hasTerminal() ? "\u001B[33m" : "";
    static final String ANSI_CYAN = hasTerminal() ? "\u001B[36m" : "";

    public static void createDirectoryIfNotExists(String directoryPath) throws IOException {
        Path path = Paths.get(directoryPath);
        if (!Files.exists(path)) {
            Files.createDirectories(path);
        }
    }

    public static String showTextInputDialogWithDefault(MultiWindowTextGUI gui, String title, String description, String defaultValue) {
        final String[] result = {null};

        BasicWindow window = new BasicWindow(title);
        Panel panel = new Panel();
        panel.setLayoutManager(new GridLayout(2));

        if (description != null && !description.isEmpty()) {
            panel.addComponent(new Label(description));
            panel.addComponent(new EmptySpace());
        }

        // Enter in the field counts as OK. In Lanterna, Enter in a one-line field moves the focus to the next
        // component, which here is Cancel: whoever typed the value and pressed Enter twice, as in any form, cancelled
        // what they had typed (install from the README, 2026-11-20). Cancel stays the first button.
        TextBox textBox = new TextBox(new TerminalSize(40, 1)) {
            @Override
            public Result handleKeyStroke(com.googlecode.lanterna.input.KeyStroke key) {
                if (key.getKeyType() == com.googlecode.lanterna.input.KeyType.Enter) {
                    result[0] = getText();
                    window.close();
                    return Result.HANDLED;
                }
                return super.handleKeyStroke(key);
            }
        };
        if (defaultValue != null && !defaultValue.isEmpty()) {
            textBox.setText(defaultValue);
        }
        panel.addComponent(new Label(org.daemoxcp.mail.i18n.I18n.tr("console.input")));
        panel.addComponent(textBox);

        // Cancel first = pre-selected (safety)
        panel.addComponent(new Button(org.daemoxcp.mail.i18n.I18n.tr("console.cancel"), () -> {
            result[0] = null;
            window.close();
        }));
        panel.addComponent(new Button(org.daemoxcp.mail.i18n.I18n.tr("console.ok"), () -> {
            result[0] = textBox.getText();
            window.close();
        }));

        window.setComponent(panel);
        window.setCloseWindowWithEscape(true);
        gui.addWindowAndWait(window);

        return result[0];
    }

    /**
     * Runs a script of the panel, its lines written as they come; each one also goes through {@code onLine} (if it is not
     * null). The secrets reach the script through the <em>environment</em>, and with them the arguments are not printed.
     *
     * <p>Two roads led the database password out, and both are closed here.
     *
     * <p>The first: {@code "Arguments: " + String.join(" ", args)} wrote them to standard
     * output. Started by the service, that standard output is a <em>file</em>: the password
     * ended up on disk in clear text, and stayed there. Now it says how many arguments there
     * are, not which.
     *
     * <p>The second, worse: a command-line argument can be read by <em>anyone</em>
     * with {@code ps}, for the whole duration of the installation, which is minutes. The
     * environment of a process, instead, on FreeBSD is visible only to its owner or root
     * ({@code procstat -e}). It is not a safe, but it is the difference between "every user
     * of the machine" and "root".
     */
    public static boolean executeScript(String scriptPath, String scriptName, java.util.Map<String, String> secrets,
                                        java.util.function.Consumer<String> onLine, String... args) {
        System.out.println();
        System.out.println(ANSI_CYAN + "═══════════════════════════════════════════════════════════════" + ANSI_RESET);
        System.out.println(ANSI_CYAN + "  Executing: " + scriptName + ANSI_RESET);
        System.out.println(ANSI_CYAN + "  Script: " + scriptPath + ANSI_RESET);
        if (args.length > 0) {
            System.out.println(ANSI_CYAN + "  Arguments: "
                    + (secrets.isEmpty() ? String.join(" ", args)
                                         : args.length + " (hidden: this call carries a secret)")
                    + ANSI_RESET);
        }
        System.out.println(ANSI_CYAN + "═══════════════════════════════════════════════════════════════" + ANSI_RESET);
        System.out.println();

        File scriptFile = new File(scriptPath);
        if (!scriptFile.exists()) {
            System.out.println(ANSI_RED + "[ERROR] Script file not found: " + scriptPath + ANSI_RESET);
            return false;
        }

        if (!scriptFile.canExecute()) {
            scriptFile.setExecutable(true);
        }

        try {
            String[] command = new String[2 + args.length];
            command[0] = "sh";
            command[1] = scriptPath;
            System.arraycopy(args, 0, command, 2, args.length);

            // Built here, not with Shell.run: an installation script runs for minutes with its lines shown as they come,
            // and it has no time limit on purpose (a slow mirror is not a fault)
            ProcessBuilder processBuilder = new ProcessBuilder(command);
            org.daemoxcp.mail.util.Shell.applyPath(processBuilder);
            processBuilder.environment().putAll(secrets);
            // The panel launches it, having just written it from its jar: the version check
            // the script does when launched by hand is not needed here (InstallScripts).
            processBuilder.environment().put(org.daemoxcp.mail.scripts.InstallScripts.FROM_PANEL, "1");
            processBuilder.redirectErrorStream(true);
            // The child's stdin is /dev/null, always. ProcessBuilder's default is a pipe
            // whose write end the JVM keeps open and never writes to: a script that reads
            // receives neither data nor EOF, and stays stuck forever. Measured on the VM:
            // a script with "read x" hangs executeScript in all three conditions -- the
            // panel's stdin on an open pipe, on /dev/null, and on a real pty with ENTER
            // ready.
            // With /dev/null the read returns EOF: the script no longer stops and its exit
            // code reaches the caller. Beware, whoever adds a script that reads: EOF is
            // not an error, so "read x" goes on with an EMPTY value. Whoever reads must
            // check the result of the read, otherwise it goes on with nothing.
            processBuilder.redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null")));
            processBuilder.directory(new File(System.getProperty("user.dir")));

            Process process = processBuilder.start();

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    System.out.println(line);
                    System.out.flush();
                    if (onLine != null) onLine.accept(line);
                }
            }

            int exitCode = process.waitFor();

            System.out.println();
            System.out.println("═══════════════════════════════════════════════════════════════");

            if (exitCode == 0) {
                System.out.println(ANSI_GREEN + "  [SUCCESS] " + scriptName + " completed successfully!" + ANSI_RESET);
            } else {
                System.out.println(ANSI_RED + "  [FAILED] " + scriptName + " failed! Exit code: " + exitCode + ANSI_RESET);
            }

            System.out.println("═══════════════════════════════════════════════════════════════");
            System.out.println();
            System.out.flush();

            return exitCode == 0;

        } catch (Exception e) {
            System.out.println(ANSI_RED + "[ERROR] Failed to execute script: " + e.getMessage() + ANSI_RESET);
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException, IOException {
        // The log lines in English in every process, whatever the terminal's language (EnglishLogFormat).
        org.daemoxcp.mail.util.EnglishLogFormat.install();
        // The web part of the separated panel: the root part starts it with
        // daemon(8) and the daemoxcp_mail user (PanelSeparation). None of what follows: migrations, scripts,
        // content and SQLite writes are the root's job, and it has already done them.
        for (String a : args) {
            if ("--web-part".equals(a)) {
                System.exit(WebPartMain.startWebPart() ? 0 : 1);
                return;
            }
        }
        // Opened from the wrong folder, or the menu without being root: said now, before a file is written (PanelFolder).
        int openedWrong = ConsoleCommands.openedWrong(args);
        if (openedWrong != 0) { System.exit(openedWrong); return; }

        String directoryPath = "./database/";
        try {
            createDirectoryIfNotExists(directoryPath);
        } catch (IOException e) {
            // Silent
        }
        directoryPath = "./install_scripts/";
        try {
            createDirectoryIfNotExists(directoryPath);
        } catch (IOException e) {
            // Silent
        }

        // Generate all panel HTML content
        org.daemoxcp.mail.system.PathMigration.run();
        // The product name (DaemoxCP Mail, 2026-11-17) on a server installed before: folders, system user,
        // service, jar, jail. Only the service or the menu, as root, and before anyone reads those names.
        boolean renameApplies = org.daemoxcp.mail.system.ProductRename.applies(args);
        if (renameApplies) org.daemoxcp.mail.system.ProductRename.atServiceStart();
        // The comments that earlier versions wrote in Italian in the server's files, into English (2026-11-22):
        // after the product name, and before the repairs that recognise their blocks by the comment.
        if (renameApplies) org.daemoxcp.mail.system.EnglishComments.atBoot();
        // The start script written by the panel refers to the files that PathMigration has just renamed.
        org.daemoxcp.mail.system.RcScriptRepair.ensureAtBoot();
        // The root-only secrets (the MySQL root password and that of Roundcube's MySQL user) leave the
        // panel's file and go into root's: the web part, which runs as the daemoxcp_mail user, must not be
        // able to read them. Only as root; at the second start there is
        // nothing to move.
        if ("root".equals(System.getProperty("user.name"))) {
            java.util.logging.Logger log = java.util.logging.Logger.getLogger(Main.class.getName());
            try {
                java.util.List<String> moved = org.daemoxcp.mail.security.PanelSecrets.splitRootSecrets();
                if (!moved.isEmpty())
                    log.info("[RootSecrets] DONE: " + String.join(", ", moved) + " moved to "
                            + org.daemoxcp.mail.security.PanelSecrets.location(org.daemoxcp.mail.security.PanelSecrets.MYSQL_ROOT_PASSWORD) + ", readable only by root");
            } catch (RuntimeException e) {
                log.warning("[RootSecrets] the root-only secrets could not be moved out of the panel secrets file: "
                        + e.getMessage());
            }
        }
        PanelContent.generateAllContent();

        // If a package maintenance did not get to the end (panel killed, crash,
        // restart halfway), the packages were left UNLOCKED and nobody would notice
        // until a later update takes away a piece of the mail stack.
        // The recovery must happen here, at startup, before the panel is usable again.
        try {
            String restore = org.daemoxcp.mail.system.LockRecovery.restoreLocksAfterCrash();
            if (!restore.isEmpty()) System.out.println(restore);
        } catch (Exception e) {
            System.out.println("Restoring package locks failed: " + e.getMessage());
        }

        // Initialize database BEFORE screen to avoid warnings during GUI
        dbManager = new dataBaseManager();
        // First the table, then the columns: on a new server the reverse order left the configuration without
        // roundcube_ssl_chain until the second start (dataBaseManager.prepareAtStartup).
        dbManager.prepareAtStartup();
        // The database and the MySQL users with the product name, before anyone goes into MySQL. After the table:
        // on a new server it reads the row of default values and has nothing to do.
        if (renameApplies) org.daemoxcp.mail.system.MysqlRename.ensureAtBoot(dbManager);

        // Before anything goes into MySQL: if an installation was interrupted with the
        // new password still pending, or if MySQL refuses the panel's (the servers broken
        // by the previous version, finding 156), MySQL is asked which one it knows. It holds for every
        // process: the --web service, the menu, the console commands. Usually it costs one
        // connection and changes nothing (PendingDbPassword.settleAtStartup).
        try {
            org.daemoxcp.mail.i18n.I18n.setCurrent("en");   // one startup line for every mode, service included: a log
            String decided;
            try { decided = org.daemoxcp.mail.system.PendingDbPassword.settleAtStartup(dbManager).message(); }
            finally { org.daemoxcp.mail.i18n.I18n.clearCurrent(); }
            if (!decided.isEmpty()) System.out.println("[MYSQL] " + decided);
        } catch (Exception e) {
            System.out.println("Checking the panel's MySQL password failed: " + e.getMessage());
        }

        // The installation scripts rewritten by this jar at every start (service, menu, console
        // commands), and those that nobody writes any more set aside: never a script from an earlier
        // version on disk (InstallScripts, finding 169).
        try {
            createDirectoryIfNotExists("./install_scripts/");
            org.daemoxcp.mail.scripts.InstallScripts.refreshAtStartup();
        } catch (Exception e) {
            System.out.println("Writing the install scripts failed: " + e.getMessage());
        }

        // The console language (the on-screen menu and the commands below): --lang, then the panel's, then
        // English. Not for the service (--web): its lines are logs and stay in English.
        if (!java.util.Arrays.asList(args).contains("--web")) chooseConsoleLanguage(args);
        // Then --lang and its value are gone: the commands read their arguments by position
        // (--access-code --lang en took "--lang" as the administrator's name).
        final String[] typed = args;
        args = org.daemoxcp.mail.i18n.ConsoleLanguage.withoutFlag(args);

        // The console commands, for whoever has a shell on the server (from the panel's folder):
        //   java -jar daemoxcp-mail.jar --create-admin <name> <email>   the first administrator
        //   java -jar daemoxcp-mail.jar --access-code [name]            a one-time access code
        //   java -jar daemoxcp-mail.jar --ip-family both|ipv4|ipv6|ipv6out   IPv4, IPv6, both, or IPv6 outbound (root)
        //   java -jar daemoxcp-mail.jar --panel-port everyone|cloudflare   the panel's port open to all, or only from Cloudflare (root)
        //   java -jar daemoxcp-mail.jar --check                         the whole installation looked at (root)
        //   java -jar daemoxcp-mail.jar --empty-folders junk|trash|both all|<mailbox>...   emergency emptying (root)
        // The first administrator is not created from the web panel: whoever reached the page
        // first would become administrator.
        for (int i = 0; i < args.length; i++) {
            if ("--create-admin".equals(args[i])) {
                if (i + 2 >= args.length) {
                    System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.usage", java.util.Map.of("cmd", "java -jar daemoxcp-mail.jar --create-admin <name> <email>")));
                    System.exit(2);
                }
                String notConnected = connectFromConfig();
                if (notConnected != null) {
                    System.err.println(notConnected);
                    System.exit(2);
                }
                System.exit(ConsoleCommands.createFirstAdmin(args[i + 1], args[i + 2], System.out, System.err));
            }
            if ("--access-code".equals(args[i])) {
                System.exit(ConsoleCommands.printAccessCode(i + 1 < args.length ? args[i + 1] : null));
            }
            if ("--ip-family".equals(args[i])) {
                System.exit(ConsoleCommands.setIpFamily(i + 1 < args.length ? args[i + 1] : null));
            }
            // The panel's port only from Cloudflare, off (everyone) or on (cloudflare): see setPanelPort.
            if ("--panel-port".equals(args[i])) {
                System.exit(ConsoleCommands.setPanelPort(i + 1 < args.length ? args[i + 1] : null));
            }
            // The firewall rules the panel would write now, for who keeps a pf.conf of their own: see ConsoleCommands.pfRules.
            if ("--pf-rules".equals(args[i])) System.exit(ConsoleCommands.pfRules());
            // The installation looked at from beginning to end: see ConsoleCommands.check.
            if (org.daemoxcp.mail.system.InstallCheck.FLAG.equals(args[i])) System.exit(ConsoleCommands.check());
            if ("--addresses".equals(args[i])) {
                System.exit(ConsoleCommands.addresses(i + 1 < args.length ? args[i + 1] : null));
            }
            if ("--empty-folders".equals(args[i])) {
                System.exit(ConsoleCommands.emptyFolders(java.util.Arrays.copyOfRange(args, i + 1, args.length)));
            }
            // The full reinstallation detached from the menu (ReinstallJob): the menu option launches
            // it with daemon(8), in a session of its own, and follows it. Whoever closes the terminal
            // or kills the menu no longer stops it halfway (finding 163). The outcome goes to the given file.
            if ("--reinstall".equals(args[i])) {
                nonInteractive = true;
                String host = i + 1 < args.length ? args[i + 1].trim() : "";
                Path exitFile = i + 2 < args.length ? Path.of(args[i + 2]) : null;
                if (!org.daemoxcp.mail.system.ReinstallJob.validHostname(host)) {
                    System.err.println(org.daemoxcp.mail.i18n.I18n.tr("console.usage", java.util.Map.of("cmd", "java -jar daemoxcp-mail.jar --reinstall <mail hostname> [result file]")));
                    if (exitFile != null) org.daemoxcp.mail.system.ReinstallJob.writeExit(exitFile, false);
                    System.exit(2);
                }
                // The script is ALWAYS rewritten from this jar, right before running it: launched by hand
                // after a jar update, a "only if missing" would use the old one (finding 169).
                createDirectoryIfNotExists("./install_scripts/");
                new FullMailServerScript().write_file();
                // The menu shows this process's output: the log lines go to menu.log, beside the installation's own log.
                org.daemoxcp.mail.util.MenuLog.start(org.daemoxcp.mail.system.ReinstallJob.menuLog());
                boolean ok = false;
                try {
                    ok = ServerInstallation.job(host);
                } finally {
                    if (exitFile != null) org.daemoxcp.mail.system.ReinstallJob.writeExit(exitFile, ok);
                }
                System.out.flush();
                System.exit(ok ? 0 : 1);
            }
        }

        // Web-only mode: no on-screen menu.
        //
        // It is needed because the panel must be able to come back up ON ITS OWN after it shut down to
        // update its own JVM. The on-screen interface (Lanterna) demands a terminal,
        // and a detached script does not have one: without this mode the process would restart
        // and die at once, leaving the web panel unreachable.
        // The web server on its own has never needed the terminal: it only uses System.out.
        boolean webOnly = false;
        for (String a1 : args) if ("--web".equals(a1)) webOnly = true;
        if (webOnly) {
            // --web is the service: no key to press, whatever the terminal says.
            nonInteractive = true;
            System.out.println("Starting in web-only mode: no on-screen menu.");
            System.out.println("To see the menu again: stop this process and start it again without --web.");
            // If the server does not start the process must exit non-zero: with exit 0 whoever
            // restarted the panel believes it is back up, while it is actually down.
            System.exit(RootPartStart.startWebServer() ? 0 : 1);
            return;
        }

        ConsoleCommands.menu(typed);
    }

    /**
     * True when there is nobody who can press a key: start from rc.d, from cron, from a
     * runner, or an `ssh host 'java ...'` without -t. The menu needs a terminal, and says so without one.
     *
     * The terminal decides it, not the command line: Console.isTerminal() is true only if
     * stdin AND stdout are a tty, so even a `| tail` turns it off. --web forces it anyway,
     * because it means "be the service" even if whoever launches it has a terminal in front of them.
     */
    static boolean nonInteractive = !hasTerminal();

    private static boolean hasTerminal() {
        java.io.Console console = System.console();
        return console != null && console.isTerminal();
    }

    /**
     * The panel without an administrator notices as soon as one is created from the console: at the first
     * request afterwards, it prepares the access tables and shows the login page.
     */
    public static synchronized void refreshSetupState() {
        if (!setupRequired || !mysqlAvailable || mailDatabase == null || !mailDatabase.hasAdminUser()) return;
        // The web part migrates nothing: the access tables are set up by the root, the only one that writes them (A).
        if (WebPartMain.webPart) {
            setupRequired = false;
            return;
        }
        try {
            org.daemoxcp.mail.security.AuthStore.migrate();
            setupRequired = false;
        } catch (Exception e) {
            System.out.println(ANSI_RED + "Login tables not ready: " + e.getMessage() + ANSI_RESET);
        }
    }

    /**
     * The connection to MySQL with the configuration data, for the console and menu commands.
     * Null if it succeeds, otherwise the reason (to show to whoever asked for it).
     */
    static String connectFromConfig() {
        MailDatabase db;
        try (ResultSet result = dbManager.get_data_config()) {
            if (!result.next())
                return org.daemoxcp.mail.i18n.I18n.tr("console.notConfigured");
            db = configuredMailDatabase(result);
        } catch (Exception e) {
            return org.daemoxcp.mail.i18n.I18n.tr("console.configUnreadable", java.util.Map.of("e", String.valueOf(e.getMessage())));
        }
        // One that does not answer is nobody's database: whoever asks for a setting finds none, not half of one.
        mysqlAvailable = db.connect();
        if (!mysqlAvailable) return org.daemoxcp.mail.i18n.I18n.tr("console.mysqlDown");
        mailDatabase = db;
        return null;
    }

    /** For the check of the installation, which also looks at the administrators: before the installation there are none. */
    static void connectIfInstalled() {
        if (!org.daemoxcp.mail.system.ReinstallJob.mailServerHere(dbManager.isServiceInstalled("postfix"))) return;
        // An installation beside the menu gives MySQL another password: the connection of before is of no use then.
        if (mysqlAvailable) mailDatabase.getConnection();
        if (!mysqlAvailable || !mailDatabase.isConnected()) connectFromConfig();
    }

    /** The console language: chooseConsoleLanguage picks it, once, at startup. */
    static String consoleLanguage = "en";

    /**
     * True if the language comes from --lang, from the menu or from the terminal: then a command for an administrator
     * does not change it.
     */
    static boolean consoleLanguageAsked = false;

    /**
     * The console language (on-screen menu and command-line commands), in ConsoleLanguage's order: --lang xx, the
     * one chosen in the menu, the terminal's language (LC_ALL, LC_MESSAGES, LANG), the panel's language (of the first
     * active administrator who has chosen one), English (also on a server not yet installed, or with MySQL stopped). The language of an
     * administrator for their own commands is set by useAdminLanguage. It becomes the process language (I18n), so every
     * console text follows it without passing it around.
     */
    static void chooseConsoleLanguage(String[] args) {
        java.util.List<String> languages = org.daemoxcp.mail.i18n.I18n.LANGUAGES;
        String flag = org.daemoxcp.mail.i18n.ConsoleLanguage.fromFlag(args, languages,
                v -> System.err.println("--lang " + v + ": the panel has " + String.join(", ", languages)));
        String chosen = org.daemoxcp.mail.system.MenuChoices.get(org.daemoxcp.mail.system.MenuChoices.LANGUAGE);
        String terminal = flag != null ? null : languages.contains(chosen) ? chosen : org.daemoxcp.mail.i18n.ConsoleLanguage.fromTerminal(System.getenv(), languages);
        consoleLanguageAsked = flag != null || terminal != null;
        String panel = consoleLanguageAsked ? null : savedPanelLanguage();
        useConsoleLanguage(org.daemoxcp.mail.i18n.ConsoleLanguage.choose(flag, terminal, null, panel));
    }

    static void useConsoleLanguage(String lang) {
        consoleLanguage = lang;
        org.daemoxcp.mail.i18n.I18n.setProcessLanguage(consoleLanguage);
        // The buttons of Lanterna's windows too (OK, Cancel, Yes, No): it picks them from the default language.
        java.util.Locale.setDefault(java.util.Locale.forLanguageTag(consoleLanguage));
    }

    /** The panel language read from MySQL with a single connection, closed at once; null if it cannot be read. */
    static String savedPanelLanguage() {
        try (ResultSet result = dbManager.get_data_config()) {
            if (!result.next()) return null;
            MailDatabase db = configuredMailDatabase(result);
            if (!db.connect()) return null;
            try { return db.getPanelLanguage(); } finally { db.close(); }
        } catch (Exception e) {
            return null;
        }
    }

    /** A MailDatabase with the panel's configuration (the SQLite row), not yet connected. */
    static MailDatabase configuredMailDatabase(ResultSet result) throws java.sql.SQLException {
        MailDatabase db = new MailDatabase();
        db.setPasswordSource(dbManager::mysqlPassword);   // reads the password again at every reconnection
        db.setCredentials(result.getString("mysql_user"), dbManager.mysqlPassword());
        db.setHost(result.getString("mysql_host"));
        db.setPort(Integer.parseInt(result.getString("mysql_port")));
        db.setDatabase(result.getString("mysql_database"));
        return db;
    }
}
