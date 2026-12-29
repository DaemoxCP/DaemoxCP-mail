package org.daemoxcp.mail;

import java.sql.ResultSet;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.sqli.dataBaseManager;
import org.daemoxcp.mail.webserver.SSLMailServer;
import org.daemoxcp.mail.webserver.PartsRelay;

/**
 * The web part's process (--web-part): the pages and the routes, without root, talking to the root part for what
 * needs it.
 *
 * <p>Split out of {@link Main} (CLASS-SPLIT.md, stage 4a).
 */
final class WebPartMain {

    private WebPartMain() {}


    /** True in the web part of the separated panel (--web-part). */
    static volatile boolean webPart = false;

    /**
     * The web part of the separated panel, with the daemoxcp_mail user: the panel's port, the filters, the access,
     * the pages and the public routes; the APIs of whoever has logged in are passed to the root part
     * (SSLMailServer in WEB_PART mode). SQLite read-only: only root writes the configuration.
     *
     * @return false if it did not start: daemon(8) restarts it, and if it does not answer within
     *         PanelSeparation.ANSWER_SECONDS the root part stops it, tries again and then does not start (RootPartStart)
     */
    static boolean startWebPart() {
        Main.nonInteractive = true;
        webPart = true;
        // From here the web part runs no system commands, except its own few (Shell.webPartOnly), and in the
        // database it runs only the statements on its list (CatalogGuard).
        org.daemoxcp.mail.util.Shell.webPartOnly();
        org.daemoxcp.mail.database.CatalogGuard.webPartOnly();
        if ("root".equals(System.getProperty("user.name"))) {
            System.err.println("--web-part is the panel's web part: the root part starts it as the user "
                    + org.daemoxcp.mail.system.PanelSeparation.USER + ", never as root.");
            return false;
        }
        try {
            Main.dbManager = dataBaseManager.readOnly();
            String certContent, keyContent, host, mysqlHost, mysqlPort, mysqlUser, mysqlDatabase;
            int port;
            try (ResultSet result = Main.dbManager.get_data_config()) {
                if (result == null || !result.next()) {
                    System.err.println("Web part: no panel configuration in SQLite");
                    return false;
                }
                certContent = result.getString("panel_ssl_cert");
                port = Integer.parseInt(result.getString("panel_port"));
                host = result.getString("panel_host");
                mysqlHost = result.getString("mysql_host");
                mysqlPort = result.getString("mysql_port");
                mysqlUser = result.getString("mysql_user");
                mysqlDatabase = result.getString("mysql_database");
            }
            keyContent = Main.dbManager.panelTlsKey();
            if (certContent == null || certContent.isBlank() || keyContent == null || keyContent.isBlank()) {
                System.err.println("Web part: the panel's TLS certificate or key is missing");
                return false;
            }
            Main.mailDatabase = new MailDatabase();
            Main.mailDatabase.setHost(mysqlHost);
            Main.mailDatabase.setPort(Integer.parseInt(mysqlPort));
            Main.mailDatabase.setDatabase(mysqlDatabase);
            // Its MySQL user, which can only call the web part's procedures (0.8.2, WebDbAccess), if the root
            // has prepared and tested it; otherwise, as before, the panel's user.
            String webPassword = org.daemoxcp.mail.security.PanelSecrets.text(org.daemoxcp.mail.security.PanelSecrets.MYSQL_WEB_PASSWORD);
            if (!webPassword.isEmpty()) {
                Main.mailDatabase.useRoutines(org.daemoxcp.mail.database.WebDbAccess.WEB_USER, () ->
                        org.daemoxcp.mail.security.PanelSecrets.text(org.daemoxcp.mail.security.PanelSecrets.MYSQL_WEB_PASSWORD));
            } else {
                Main.mailDatabase.setPasswordSource(Main.dbManager::mysqlPassword);
                Main.mailDatabase.setCredentials(mysqlUser, Main.dbManager.mysqlPassword());
            }
            if (Main.mailDatabase.connect()) {
                Main.mysqlAvailable = true;
                Main.setupRequired = !Main.mailDatabase.hasAdminUser();
                System.out.println("Web part: MySQL as " + (Main.mailDatabase.usesRoutines()
                        ? org.daemoxcp.mail.database.WebDbAccess.WEB_USER + ", only the web part's procedures"
                        : mysqlUser + ", the panel's user (the web part's own user is not ready)"));
            } else {
                System.out.println("[WARNING] Web part: could not connect to MySQL");
            }
            // The session key belongs to the root, which creates the sessions (A): without it, the web part would
            // recognise no session, and it does not start (daemon restarts it).
            byte[] sessionKey = PartsRelay.sessionKeyFromRoot(30_000);
            if (sessionKey == null) {
                System.err.println("Web part: the root part did not give the session key");
                return false;
            }
            org.daemoxcp.mail.webserver.WebSessions.adoptRunKey(sessionKey);
            SSLMailServer server = new SSLMailServer(port, certContent, keyContent, SSLMailServer.Mode.WEB_PART);
            server.start();
            org.daemoxcp.mail.system.TimeSetup.follow();
            System.out.println("Web part listening on https://" + host + ":" + port + " as " + System.getProperty("user.name")
                    + " (pid " + ProcessHandle.current().pid() + ")");
            System.out.flush();
            org.daemoxcp.mail.util.AtStop.run(server::stop);
            try { new java.util.concurrent.CountDownLatch(1).await(); }
            catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
            return true;
        } catch (Exception e) {
            System.err.println("Web part: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
}
