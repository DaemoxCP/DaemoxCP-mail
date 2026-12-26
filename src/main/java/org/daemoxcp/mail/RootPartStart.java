package org.daemoxcp.mail;

import java.io.*;
import java.sql.ResultSet;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.webserver.SSLMailServer;

/**
 * The panel's start as the service, in the root part: one panel at a time, the repairs of every start, the
 * database, the web part started apart when the separation applies (and why not when it does not), the web server,
 * and how to get in when no administrator can.
 *
 * <p>Split out of {@link Main} (CLASS-SPLIT.md, stage 4a).
 */
final class RootPartStart {

    private RootPartStart() {}

    /**
     * The panel has a certificate and its key. When it was given none (or half of the pair, which is of no use) it makes
     * itself one, as the menu says when option 2 is saved without: self-signed, for its own name (PanelCertificate).
     * Until 26/12/2026 the start stopped here. False, and why, when there is none to start with.
     */
    static boolean certificateReady() {
        String host, port, prefix;
        try (ResultSet r = Main.dbManager.get_data_config()) {
            // No configuration at all: the start below says it.
            if (!r.next()) return true;
            String certificate = r.getString("panel_ssl_cert"), key = Main.dbManager.panelTlsKey();
            if (certificate != null && !certificate.isBlank() && key != null && !key.isBlank()) return true;
            host = r.getString("panel_host");
            port = r.getString("panel_port");
            prefix = r.getString("panel_sessions_prefix");
        } catch (java.sql.SQLException e) {
            System.out.println(Main.ANSI_RED + "ERROR: the panel's configuration cannot be read: " + e.getMessage() + Main.ANSI_RESET);
            return false;
        }
        org.daemoxcp.mail.security.PanelCertificate.Pair own = org.daemoxcp.mail.security.PanelCertificate.generate(host);
        if (own == null || !Main.dbManager.update_panel_config(host, port, own.certificate(), own.key(), "", prefix)) {
            System.out.println(Main.ANSI_RED + "ERROR: the panel has no certificate, and "
                    + (own == null ? "openssl could not make one." : "the one it has made could not be saved.") + Main.ANSI_RESET);
            System.out.println(Main.ANSI_YELLOW + "Give it one with menu option 2, then start it again." + Main.ANSI_RESET);
            return false;
        }
        System.out.println(Main.ANSI_GREEN + "The panel had no certificate and has made itself one: the browser warns about it, because nobody"
                + " signed it. Give it a real one with menu option 2." + Main.ANSI_RESET);
        return true;
    }

    /**
     * Starts the panel's server and keeps listening.
     *
     * @return true if the server started, false on every configuration error and if the
     *         port was taken. The non-interactive caller makes it its own exit
     *         code: without a terminal nobody reads the red message on screen.
     *         On the success path it does not return: either it keeps listening, or it waits for ENTER.
     */
    static boolean startWebServer() {
        // One panel at a time (PanelInstanceLock): before any repair at startup and before taking the
        // place of the web part, which, if a panel is already running, belongs to it.
        String running = org.daemoxcp.mail.system.PanelInstanceLock.acquire(java.time.Duration.ofSeconds(30));
        if (running != null) {
            System.out.println();
            System.out.println(Main.ANSI_YELLOW + org.daemoxcp.mail.system.Product.NAME + " is ALREADY RUNNING (pid " + running
                    + "): nothing was started, and the running panel was not touched." + Main.ANSI_RESET);
            System.out.println("If it was started from the menu, press Enter in that terminal; if it is the service: "
                    + "service " + org.daemoxcp.mail.system.PanelRcScript.NAME + " stop");
            Main.waitForEnter();
            return false;
        }
        org.daemoxcp.mail.system.StartedMark.clear();
        if (!certificateReady()) {
            Main.waitForEnter();
            return false;
        }
        try (ResultSet result = Main.dbManager.get_data_config()) {
            if (result.next()) {
                String certContent = result.getString("panel_ssl_cert");
                String keyContent = Main.dbManager.panelTlsKey();
                int port = Integer.parseInt(result.getString("panel_port"));
                String host = result.getString("panel_host");

                if (!certContent.contains("-----BEGIN CERTIFICATE-----")) {
                    System.out.println(Main.ANSI_RED + "ERROR: Invalid SSL Certificate format!" + Main.ANSI_RESET);
                    Main.waitForEnter();
                    return false;
                }

                if (!keyContent.contains("-----BEGIN PRIVATE KEY-----") &&
                    !keyContent.contains("-----BEGIN RSA PRIVATE KEY-----") &&
                    !keyContent.contains("-----BEGIN EC PRIVATE KEY-----")) {
                    System.out.println(Main.ANSI_RED + "ERROR: Invalid SSL Private Key format!" + Main.ANSI_RESET);
                    Main.waitForEnter();
                    return false;
                }

                // From now on the panel looks at the request's Host, and with a wildcard
                // address that name does not exist: localhost and the addresses of
                // this machine are accepted. It is the normal state after installation, which writes
                // 0.0.0.0, so it is said at startup instead of leaving it to be discovered by whoever
                // opens the panel with a name and gets refused.
                if (org.daemoxcp.mail.webserver.HostCheck.isWildcardHost(host)) {
                    System.out.println(Main.ANSI_YELLOW + "The panel address is " + host
                            + " (listen everywhere), so it answers to localhost and to this"
                            + " machine's own addresses "
                            + org.daemoxcp.mail.webserver.HostCheck.localAddresses() + "." + Main.ANSI_RESET);
                    System.out.println(Main.ANSI_YELLOW + "To reach it by name — and the passkeys need"
                            + " a name — write it in 'Edit Panel Configuration'." + Main.ANSI_RESET);
                }

                // Connect to MySQL for mail data
                String mysqlHost = result.getString("mysql_host");
                String mysqlPort = result.getString("mysql_port");
                String mysqlUser = result.getString("mysql_user");
                String mysqlPassword = Main.dbManager.mysqlPassword();
                String mysqlDatabase = result.getString("mysql_database");
                // Once the values are read, the SQLite read is closed HERE and not at the end of the try: on
                // the good path this method does not return (it keeps listening), and the open ResultSet
                // kept the read, that is, the SHARED lock on the file, for the whole life of the service.
                // Every write by another process from the same folder (the menu, the console)
                // ended in SQLITE_BUSY: measured on the clone on 2026-11-06 (findings 156 and 160).
                result.close();

                Main.mailDatabase = new MailDatabase();

                Main.mailDatabase.setPasswordSource(Main.dbManager::mysqlPassword);   // reads the password again at every reconnection
                Main.mailDatabase.setCredentials(mysqlUser, mysqlPassword);
                Main.mailDatabase.setHost(mysqlHost);
                Main.mailDatabase.setPort(Integer.parseInt(mysqlPort));
                Main.mailDatabase.setDatabase(mysqlDatabase);

                if (Main.mailDatabase.connect()) {
                    Main.mysqlAvailable = true;
                    // The tables of passwordless access, before the server answers.
                    try {
                        if (Main.mailDatabase.hasAdminUser()) {
                            org.daemoxcp.mail.security.AuthStore.migrate();
                            warnIfNoLogin();
                        }
                    } catch (Exception e) {
                        System.out.println(Main.ANSI_RED + "Login tables not ready: " + e.getMessage() + Main.ANSI_RESET);
                    }
                    Main.setupRequired = !Main.mailDatabase.hasAdminUser();
                    if (Main.setupRequired)
                        System.out.println(Main.ANSI_YELLOW + "No administrator yet. Create the first one from the console:\n"
                                + "  java -jar daemoxcp-mail.jar --create-admin <name> <email>" + Main.ANSI_RESET);
                    System.out.println(Main.ANSI_GREEN + "Connected to MySQL database" + Main.ANSI_RESET);
                } else {
                    System.out.println(Main.ANSI_YELLOW + "[WARNING] Could not connect to MySQL database" + Main.ANSI_RESET);
                    System.out.println(Main.ANSI_YELLOW + "Some features will be unavailable" + Main.ANSI_RESET);
                }

                // A port already taken almost always means one thing only: the panel is
                // already running. Since it can restart on its own after the JVM update,
                // it happens that someone launches it believing it is down -- and a Java stack
                // trace is not an answer to "what happened?". Here it says who holds the port.
                // The separated panel: the web part with the daemoxcp_mail user on the port, this root part
                // with no ports. If a condition is missing it stays as today, and says so (PanelSeparation).
                SSLMailServer.Mode mode = SSLMailServer.Mode.LEGACY;
                String notSeparated = org.daemoxcp.mail.system.PanelSeparation.prepare(port, Main.setupRequired, Main.mysqlAvailable);
                if (notSeparated == null) mode = SSLMailServer.Mode.ROOT_PART;
                else separationNotApplied(notSeparated);
                SSLMailServer server;
                try {
                    server = new SSLMailServer(port, certContent, keyContent, mode);
                    if (mode == SSLMailServer.Mode.ROOT_PART) {
                        // Before starting the web part: its MySQL user, which can only call its procedures
                        // (0.8.2). If it is not ready the web part logs in as before, and says so.
                        String webDb = org.daemoxcp.mail.database.WebDbAccess.ensure(Main.mailDatabase);
                        if (webDb != null)
                            System.out.println(Main.ANSI_YELLOW + "[WebDbAccess] the web part keeps the panel's MySQL user: " + webDb + Main.ANSI_RESET);
                        final SSLMailServer root = server;
                        root.closePreviousSessions();
                        String failed = org.daemoxcp.mail.system.PanelSeparation.startWebPart(port, root.partsRelay::serveForwarded);
                        if (failed != null) {
                            separationNotApplied(failed);
                            server.becomeLegacy();
                        }
                    }
                } catch (java.net.BindException be) {
                    System.out.println();
                    System.out.println(Main.ANSI_YELLOW + "Port " + port + " is already in use: "
                            + "the panel is most likely ALREADY RUNNING." + Main.ANSI_RESET);
                    String who = "";
                    try {
                        who = org.daemoxcp.mail.util.Shell.runShellWith(java.time.Duration.ofSeconds(20),
                                "sockstat -46l -p \"$1\" 2>/dev/null | grep -v '^USER'", String.valueOf(port)).outputTrim();
                    } catch (Exception ignored) { }
                    if (!who.isEmpty()) {
                        System.out.println("Who is using it:");
                        System.out.println(who);
                        System.out.println();
                        System.out.println("To stop it:  kill <PID>    (the PID is the third column)");
                    }
                    System.out.println("Or open it in the browser: https://" + host + ":" + port);
                    System.out.println();
                    System.out.println(Main.ANSI_YELLOW + "Nothing was started: the running panel "
                            + "was not touched." + Main.ANSI_RESET);
                    Main.waitForEnter();
                    return false;
                }
                server.start();
                // The watchdog of package jobs that died halfway while the service is running
                // (UpdateManager.startInterruptionWatch): before, only the startup took care of it.
                org.daemoxcp.mail.system.LockRecovery.startInterruptionWatch();
                // The panel's logs set aside while it runs, past 10 MB, and not only at the next start
                // (PanelLogRotation): here, by the panel that the service starts, and not by every SSLMailServer that a
                // test builds.
                org.daemoxcp.mail.system.PanelLogRotation.start();

                // The lock rule: the mail stack packages stay locked,
                // except those unlocked on purpose by an administrator.
                try {
                    String policy = org.daemoxcp.mail.system.PackageLocks.applyLockPolicy();
                    if (!policy.isEmpty()) System.out.println(policy);
                } catch (Exception e) {
                    System.out.println("Applying the package lock rule failed: " + e.getMessage());
                }

                if (server.mode() == SSLMailServer.Mode.ROOT_PART)
                    System.out.println(Main.ANSI_GREEN + org.daemoxcp.mail.system.Product.NAME + " started: the web part answers on port " + port + " as "
                            + org.daemoxcp.mail.system.PanelSeparation.USER + ", this root part on no port" + Main.ANSI_RESET);
                else
                    System.out.println(Main.ANSI_GREEN + org.daemoxcp.mail.system.Product.NAME + " server started on port " + port + Main.ANSI_RESET);
                org.daemoxcp.mail.system.StartedMark.write();
                System.out.println(Main.ANSI_GREEN + "Open your browser: https://" + host + ":" + port + Main.ANSI_RESET);
                System.out.println();
                System.out.println("Press ENTER to stop the server.");
                System.out.flush();

                // Handle Ctrl+C properly
                final SSLMailServer finalServer = server;
                Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    System.out.println();
                    System.out.println(Main.ANSI_YELLOW + "Shutting down server..." + Main.ANSI_RESET);
                    org.daemoxcp.mail.system.StartedMark.clear();
                    // First the web part, which without the root would no longer serve the APIs.
                    org.daemoxcp.mail.system.PanelSeparation.stop();
                    finalServer.stop();
                }));

                if (Main.nonInteractive) {
                    // Without a terminal stdin is not read, in either of the two forms it
                    // takes: closed, readLine() returns null at once and the server would shut down
                    // an instant after starting; an open pipe, it never returns. Here we
                    // stay still until a signal arrives, and the shutdown hook takes care of that.
                    System.out.println("Listening. To stop it: kill " + ProcessHandle.current().pid());
                    System.out.flush();
                    try { new java.util.concurrent.CountDownLatch(1).await(); }
                    catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                    return true;
                }

                // Wait for ENTER to stop (blocks until input)
                BufferedReader consoleReader = new BufferedReader(new InputStreamReader(System.in));
                consoleReader.readLine();

                System.out.println(Main.ANSI_YELLOW + "Stopping server..." + Main.ANSI_RESET);
                server.stop();
                System.out.println(Main.ANSI_GREEN + "Server stopped. Goodbye!" + Main.ANSI_RESET);
                System.exit(0);
                return true;
            }
        } catch (Exception e) {
            System.out.println(Main.ANSI_RED + "ERROR: " + e.getMessage() + Main.ANSI_RESET);
            e.printStackTrace();
            Main.waitForEnter();
        }
        // No configuration row in the table, or an exception: the server did not start.
        return false;
    }

    /**
     * The separation does not happen: a warning in the log, except when it is a choice (turned off by hand) or it is
     * not the service (the menu, which runs as root with a terminal in front).
     */
    private static void separationNotApplied(String why) {
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(Main.class.getName());
        String text = "[PanelSeparation] NOT_APPLIED: " + why + "; the panel serves everything as root, as before";
        // Expected states, not faults: turned off by hand, installation not finished, the menu without root.
        boolean expected = why.startsWith("switched off") || why.startsWith("the first installation")
                || why.startsWith("the panel is not running as root");
        if (expected || !Main.nonInteractive) log.info(text);
        else log.warning(text);
    }

    /** At startup: if no administrator can get in, how to do it. */
    static void warnIfNoLogin() {
        boolean someoneCanLogIn = org.daemoxcp.mail.security.AuthStore.admins().stream().anyMatch(a -> a.active()
                && (a.hasEmail() || !org.daemoxcp.mail.security.AuthStore.passkeysOf(a.id()).isEmpty()));
        if (!someoneCanLogIn)
            System.out.println(Main.ANSI_YELLOW + "No administrator has a login email or a passkey yet. Get a one-time code with:\n"
                    + "  java -jar daemoxcp-mail.jar --access-code" + Main.ANSI_RESET);
    }
}
