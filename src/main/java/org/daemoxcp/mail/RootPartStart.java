package org.daemoxcp.mail;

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
     *         On the success path it does not return: it keeps listening.
     */
    static boolean startWebServer() {
        // One panel at a time (PanelInstanceLock): before any repair at startup and before taking the
        // place of the web part, which, if a panel is already running, belongs to it.
        String running = org.daemoxcp.mail.system.PanelInstanceLock.acquire(java.time.Duration.ofSeconds(30));
        if (running != null) {
            System.out.println();
            System.out.println(Main.ANSI_YELLOW + org.daemoxcp.mail.system.Product.NAME + " is ALREADY RUNNING (pid " + running
                    + "): nothing was started, and the running panel was not touched." + Main.ANSI_RESET);
            System.out.println("To stop it: service " + org.daemoxcp.mail.system.PanelRcScript.NAME + " stop");
            return false;
        }
        org.daemoxcp.mail.system.StartedMark.clear();
        if (!certificateReady()) return false;
        try (ResultSet result = Main.dbManager.get_data_config()) {
            if (result.next()) {
                String certContent = result.getString("panel_ssl_cert");
                String keyContent = Main.dbManager.panelTlsKey();
                int port = Integer.parseInt(result.getString("panel_port"));
                String host = result.getString("panel_host");

                if (!certContent.contains("-----BEGIN CERTIFICATE-----")) {
                    System.out.println(Main.ANSI_RED + "ERROR: Invalid SSL Certificate format!" + Main.ANSI_RESET);
                    return false;
                }

                if (!keyContent.contains("-----BEGIN PRIVATE KEY-----") &&
                    !keyContent.contains("-----BEGIN RSA PRIVATE KEY-----") &&
                    !keyContent.contains("-----BEGIN EC PRIVATE KEY-----")) {
                    System.out.println(Main.ANSI_RED + "ERROR: Invalid SSL Private Key format!" + Main.ANSI_RESET);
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

                // At the server's boot MySQL may need a moment more than the panel.
                org.daemoxcp.mail.system.DatabaseBack.await(Main.mailDatabase);
                if (Main.mailDatabase.connect()) {
                    Main.mysqlAvailable = true;
                    // The tables of passwordless access, before the server answers. All the panel's ones when there is no
                    // administrator yet: the web part's own MySQL user (WebDbAccess) needs them there.
                    try {
                        boolean someone = Main.mailDatabase.hasAdminUser();
                        if (!someone) Main.mailDatabase.schema.createSchema();
                        org.daemoxcp.mail.security.AuthStore.migrate();
                        if (someone) warnIfNoLogin();
                    } catch (Exception e) {
                        System.out.println(Main.ANSI_RED + "Login tables not ready: " + e.getMessage() + Main.ANSI_RESET);
                    }
                    Main.setupRequired = !Main.mailDatabase.hasAdminUser();
                    if (Main.setupRequired)
                        System.out.println(Main.ANSI_YELLOW + "No administrator yet. Create the first one from the console:\n"
                                + "  java -jar daemoxcp-mail.jar --create-admin <name> <email>" + Main.ANSI_RESET);
                    System.out.println(Main.ANSI_GREEN + "Connected to MySQL database" + Main.ANSI_RESET);
                } else {
                    System.out.println(Main.ANSI_YELLOW + "[WARNING] MySQL does not answer: the panel's pages say so, and it starts again by itself as soon as MySQL is back"
                            + Main.ANSI_RESET);
                }

                SSLMailServer server = serve(port, certContent, keyContent);
                if (server == null) return false;
                server.start();
                // The watchdog of package jobs that died halfway while the service is running
                // (UpdateManager.startInterruptionWatch): before, only the startup took care of it.
                org.daemoxcp.mail.system.LockRecovery.startInterruptionWatch();
                // The panel's logs set aside while it runs, past 10 MB, and not only at the next start
                // (PanelLogRotation): here, by the panel that the service starts, and not by every SSLMailServer that a
                // test builds.
                org.daemoxcp.mail.system.PanelLogRotation.start();

                // The lock rule: the mail stack packages stay locked,
                // except those unlocked on purpose by an administrator: MySQL has their names (once it is back, the panel starts again).
                try {
                    String policy = Main.mysqlAvailable ? org.daemoxcp.mail.system.PackageLocks.applyLockPolicy() : "";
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
                org.daemoxcp.mail.system.HandPlaces.started();
                if (!Main.mysqlAvailable) org.daemoxcp.mail.system.DatabaseBack.watch(Main.mailDatabase);
                System.out.println(Main.ANSI_GREEN + "Open your browser: https://" + host + ":" + port + Main.ANSI_RESET);
                System.out.println();

                // Handle Ctrl+C properly
                final SSLMailServer finalServer = server;
                org.daemoxcp.mail.util.AtStop.run(() -> {
                    System.out.println();
                    System.out.println(Main.ANSI_YELLOW + "Shutting down server..." + Main.ANSI_RESET);
                    org.daemoxcp.mail.system.StartedMark.clear();
                    // First the web part, which without the root would no longer serve the APIs.
                    org.daemoxcp.mail.system.PanelSeparation.stop();
                    finalServer.stop();
                });

                // Here it stays until a signal arrives, and the shutdown hook takes care of that. stdin is not
                // read, in either of the two forms it takes without a terminal: closed, readLine() returns null
                // at once and the server would shut down an instant after starting; an open pipe, it never returns.
                System.out.println("Listening. To stop it: kill " + ProcessHandle.current().pid());
                System.out.flush();
                try { new java.util.concurrent.CountDownLatch(1).await(); }
                catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                return true;
            }
        } catch (Exception e) {
            System.out.println(Main.ANSI_RED + "ERROR: " + e.getMessage() + Main.ANSI_RESET);
            e.printStackTrace();
        }
        // No configuration row in the table, or an exception: the server did not start.
        return false;
    }

    /** How many times the start tries to run the web part as its own user before it stops, ten seconds apart... */
    static final int SEPARATION_ATTEMPTS = 6;
    /** ...and none after this long: a web part that does not answer is waited for a minute and a half each time. */
    static final java.time.Duration SEPARATION_PATIENCE = java.time.Duration.ofMinutes(2);

    /**
     * The panel ready to answer: the web part on its port as the user daemoxcp_mail, this part, root's, on none
     * (PanelSeparation). When that cannot be done it is tried again for a while (a port still held by the process of
     * before, a slow machine), and then the panel does not start: null, with the reason in the log. Never the pages as root,
     * as until 28/12/2026 when MySQL did not answer, there was no administrator yet or the web part did not start: a fault
     * before the sign-in would be root on the whole server. The terminal menu works as always. One process only where an
     * administrator asked for it (-Ddaemoxcp.mail.separation=off), or where it is not root's.
     */
    private static SSLMailServer serve(int port, String certificate, String key) throws Exception {
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(Main.class.getName());
        long end = System.nanoTime() + SEPARATION_PATIENCE.toNanos();
        SSLMailServer root = null;
        String why = null;
        for (int attempt = 1; attempt <= SEPARATION_ATTEMPTS && (attempt == 1 || System.nanoTime() < end); attempt++) {
            if (attempt > 1) Thread.sleep(10_000);
            why = org.daemoxcp.mail.system.PanelSeparation.prepare(port);
            if (org.daemoxcp.mail.system.PanelSeparation.oneProcess()) {
                log.info("[PanelSeparation] NOT_APPLIED: " + why + "; one process serves the pages too");
                return new SSLMailServer(port, certificate, key, SSLMailServer.Mode.LEGACY);
            }
            if (why == null) {
                if (root == null) {
                    root = new SSLMailServer(port, certificate, key, SSLMailServer.Mode.ROOT_PART);
                    // Before starting the web part: its MySQL user, which can only call its procedures (0.8.2). If it is not
                    // ready the web part logs in as before, and says so. Without MySQL there is nothing to look at.
                    String webDb = Main.mysqlAvailable ? org.daemoxcp.mail.database.WebDbAccess.ensure(Main.mailDatabase) : null;
                    if (webDb != null)
                        System.out.println(Main.ANSI_YELLOW + "[WebDbAccess] the web part keeps the panel's MySQL user: " + webDb + Main.ANSI_RESET);
                    root.closePreviousSessions();
                }
                why = org.daemoxcp.mail.system.PanelSeparation.startWebPart(port, root.partsRelay::serveForwarded);
                if (why == null) return root;
            }
            log.warning("[PanelSeparation] attempt " + attempt + ": " + why);
        }
        log.severe("[PanelSeparation] NOT STARTED: the panel does not serve port " + port + " as root: " + why + ". Put it right and run: service "
                + org.daemoxcp.mail.system.PanelRcScript.NAME + " restart. The terminal menu works as always.");
        System.out.println(Main.ANSI_RED + org.daemoxcp.mail.system.Product.NAME + " NOT STARTED: " + why + Main.ANSI_RESET);
        // A port already taken almost always means one thing only: another program, or another panel, has it. Who.
        String who = org.daemoxcp.mail.util.Shell.runShellWith(java.time.Duration.ofSeconds(20),
                "sockstat -46l -p \"$1\" 2>/dev/null | grep -v '^USER'", String.valueOf(port)).outputTrim();
        if (!who.isEmpty()) {
            System.out.println("Who is using port " + port + ":");
            System.out.println(who);
        }
        return null;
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
