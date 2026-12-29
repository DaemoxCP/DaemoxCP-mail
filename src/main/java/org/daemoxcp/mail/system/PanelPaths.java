package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AcmeUser;
import org.daemoxcp.mail.security.Fail2banJailSetup;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the Paths page lists: the files and folders the panel uses, by category, each with whether it is there, its size
 * and its date. On a server with everything installed they are all there (PanelPathsTest): a name that is not is a wrong
 * name, and until 27/12/2026 two of Roundcube's logs were (userlogins and errors, which it writes with .log).
 *
 * Created by Pietro Giuseppe D'Amico.
 */
public final class PanelPaths {

    private PanelPaths() { }

    public static JSONArray categories(Fail2banJailSetup setup) {
        JSONArray categories = new JSONArray();

        // === Roundcube (auto-detect) ===
        JSONArray rcEntries = new JSONArray();
        String rcInstall = setup.detectRoundcubeInstallPath();
        if (rcInstall != null) {
            rcEntries.put(pathEntry(I18n.tr("server.paths.install"), rcInstall, I18n.tr("server.paths.installDesc")));
            rcEntries.put(pathEntry(I18n.tr("server.paths.configFile"), rcInstall + "/config/config.inc.php", I18n.tr("server.paths.configFileDesc")));
            rcEntries.put(pathEntry(I18n.tr("server.paths.logsDir"), rcInstall + "/logs", I18n.tr("server.paths.logsDirDesc")));
            rcEntries.put(pathEntry(I18n.tr("server.paths.loginLog"), setup.getRoundcubeUserloginsPath(), I18n.tr("server.paths.loginLogDesc")));
            rcEntries.put(pathEntry(I18n.tr("server.paths.errorsLog"), rcInstall + "/logs/errors" + setup.roundcubeLogExtension(rcInstall), I18n.tr("server.paths.errorsLogDesc")).put("optional", true));
        } else {
            rcEntries.put(new JSONObject().put("label", I18n.tr("server.paths.rcNotFound"))
                .put("path", I18n.tr("server.paths.rcNotFoundDesc"))
                .put("exists", false));
        }
        categories.put(new JSONObject().put("name", "Roundcube").put("entries", rcEntries));

        // === Fail2ban ===
        JSONArray f2bEntries = new JSONArray();
        f2bEntries.put(pathEntry(I18n.tr("server.paths.f2bClient"), "/usr/local/bin/fail2ban-client", I18n.tr("server.paths.f2bClientDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.jailMain"), "/usr/local/etc/fail2ban/jail.local", I18n.tr("server.paths.jailMainDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.jailMail"), "/usr/local/etc/fail2ban/jail.d/mail.local", I18n.tr("server.paths.jailMailDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.filterDir"), "/usr/local/etc/fail2ban/filter.d", I18n.tr("server.paths.filterDirDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.filterPanel"), "/usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf", I18n.tr("server.paths.filterPanelDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.filterRc"), "/usr/local/etc/fail2ban/filter.d/roundcube-auth.local", I18n.tr("server.paths.filterRcDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.banned"), "/var/db/daemoxcp-mail/banned", I18n.tr("server.paths.bannedDesc")));
        f2bEntries.put(pathEntry(I18n.tr("server.paths.f2bLog"), "/var/log/fail2ban.log", I18n.tr("server.paths.f2bLogDesc")));
        categories.put(new JSONObject().put("name", "Fail2ban").put("entries", f2bEntries));

        // === DaemoxCP Mail ===
        JSONArray panelEntries = new JSONArray();
        panelEntries.put(pathEntry(I18n.tr("server.paths.panelAuthLog"), "/var/log/daemoxcp-mail-auth.log", I18n.tr("server.paths.panelAuthLogDesc")));
        panelEntries.put(pathEntry(I18n.tr("server.paths.newsyslog"), "/usr/local/etc/newsyslog.conf.d/daemoxcp-mail-auth.conf", I18n.tr("server.paths.newsyslogDesc")));
        // The separated panel (PanelSeparation): the web part's log and the root's socket.
        panelEntries.put(pathEntry(I18n.tr("server.paths.panelWebLog"), "/var/db/daemoxcp-mail/panel-web.log", I18n.tr("server.paths.panelWebLogDesc")));
        panelEntries.put(pathEntry(I18n.tr("server.paths.rootSocket"), PanelSeparation.socket().toString(), I18n.tr("server.paths.rootSocketDesc")));
        categories.put(new JSONObject().put("name", I18n.tr("brand.name")).put("entries", panelEntries));

        // === pf (firewall) ===
        JSONArray pfEntries = new JSONArray();
        pfEntries.put(pathEntry(I18n.tr("server.paths.pfConf"), "/etc/pf.conf", I18n.tr("server.paths.pfConfDesc")));
        pfEntries.put(pathEntry(I18n.tr("server.paths.pfctl"), "/sbin/pfctl", I18n.tr("server.paths.pfctlDesc")));
        pfEntries.put(pathEntry(I18n.tr("server.paths.rcConf"), "/etc/rc.conf", I18n.tr("server.paths.rcConfDesc")));
        pfEntries.put(pathEntry(I18n.tr("server.paths.loaderConf"), "/boot/loader.conf", I18n.tr("server.paths.loaderConfDesc")));
        categories.put(new JSONObject().put("name", "pf (firewall)").put("entries", pfEntries));

        // === Mail services ===
        JSONArray mailEntries = new JSONArray();
        mailEntries.put(pathEntry(I18n.tr("server.paths.postfixConf"), "/usr/local/etc/postfix/main.cf", I18n.tr("server.paths.postfixConfDesc")));
        mailEntries.put(pathEntry(I18n.tr("server.paths.postfixMaster"), "/usr/local/etc/postfix/master.cf", I18n.tr("server.paths.postfixMasterDesc")));
        mailEntries.put(pathEntry(I18n.tr("server.paths.dovecotConf"), "/usr/local/etc/dovecot/dovecot.conf", I18n.tr("server.paths.dovecotConfDesc")));
        mailEntries.put(pathEntry(I18n.tr("server.paths.maillog"), "/var/log/maillog", I18n.tr("server.paths.maillogDesc")));
        mailEntries.put(pathEntry(I18n.tr("server.paths.rspamdLog"), "/var/log/rspamd/rspamd.log", I18n.tr("server.paths.rspamdLogDesc")));
        mailEntries.put(pathEntry(I18n.tr("server.paths.rspamdConf"), "/usr/local/etc/rspamd/local.d", I18n.tr("server.paths.rspamdConfDesc")));
        categories.put(new JSONObject().put("name", I18n.tr("server.paths.mailServices")).put("entries", mailEntries));

        // === SSL ===
        JSONArray sslEntries = new JSONArray();
        sslEntries.put(pathEntry(I18n.tr("server.paths.certChain"), "/usr/local/etc/ssl/mail/fullchain.pem", I18n.tr("server.paths.certChainDesc")));
        sslEntries.put(pathEntry(I18n.tr("server.paths.privKey"), "/usr/local/etc/ssl/mail/privkey.pem", I18n.tr("server.paths.privKeyDesc")));
        // Where it really is: in /var/db/acme as acme, in /root/.acme.sh until the migration has moved it. A server that
        // has never used Let's Encrypt has none of the three, and nothing is missing there.
        AcmeUser.Layout acmeAt = AcmeUser.layout();
        if (acmeAt != null) {
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeHome"), acmeAt.home(), I18n.tr("server.paths.acmeHomeDesc")));
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeBin"), acmeAt.script(), I18n.tr("server.paths.acmeBinDesc")));
            sslEntries.put(pathEntry(I18n.tr("server.paths.acmeCerts"), acmeAt.certHome(), I18n.tr("server.paths.acmeCertsDesc")));
        }
        categories.put(new JSONObject().put("name", "SSL/TLS").put("entries", sslEntries));

        // === Web server (nginx) ===
        JSONArray webEntries = new JSONArray();
        webEntries.put(pathEntry(I18n.tr("server.paths.nginxConf"), "/usr/local/etc/nginx/nginx.conf", I18n.tr("server.paths.nginxConfDesc")));
        webEntries.put(pathEntry(I18n.tr("server.paths.nginxRealIp"), NginxRealIp.file.toString(), I18n.tr("server.paths.nginxRealIpDesc")));
        // The panel writes the webmail's block in nginx.conf: a file of its own is an older installation's
        if (Files.exists(Path.of("/usr/local/etc/nginx/sites-enabled/roundcube.conf")))
            webEntries.put(pathEntry(I18n.tr("server.paths.rcVhost"), "/usr/local/etc/nginx/sites-enabled/roundcube.conf", I18n.tr("server.paths.rcVhostDesc")));
        webEntries.put(pathEntry(I18n.tr("server.paths.nginxAccess"), "/var/log/nginx/access.log", I18n.tr("server.paths.nginxAccessDesc")));
        webEntries.put(pathEntry(I18n.tr("server.paths.nginxError"), "/var/log/nginx/error.log", I18n.tr("server.paths.nginxErrorDesc")));
        categories.put(new JSONObject().put("name", "Nginx / Web").put("entries", webEntries));

        // === Database (panel) ===
        // SQLite path of the panel: relative to the execution CWD, usually /home/panel/
        JSONArray dbEntries = new JSONArray();
        String sqliteDbPath = "./database/daemoxcp-mail.db";
        try {
            Path abs = Path.of(sqliteDbPath).toAbsolutePath().normalize();
            sqliteDbPath = abs.toString();
        } catch (Exception ignored) {}
        dbEntries.put(pathEntry(I18n.tr("server.paths.sqlite"), sqliteDbPath, I18n.tr("server.paths.sqliteDesc")));
        dbEntries.put(pathEntry(I18n.tr("server.paths.mycnf"), "/usr/local/etc/mysql/my.cnf", I18n.tr("server.paths.mycnfDesc")));
        dbEntries.put(pathEntry(I18n.tr("server.paths.mysqlData"), "/var/db/mysql", I18n.tr("server.paths.mysqlDataDesc")));
        categories.put(new JSONObject().put("name", "Database").put("entries", dbEntries));
        return categories;
    }

    /** Builds a JSON entry with the metadata of the file/directory. */
    private static JSONObject pathEntry(String label, String path, String description) {
        JSONObject e = new JSONObject();
        e.put("label", label);
        e.put("path", path);
        e.put("description", description);
        try {
            Path p = Path.of(path);
            boolean exists = Files.exists(p);
            e.put("exists", exists);
            if (exists) {
                e.put("is_directory", Files.isDirectory(p));
                e.put("readable", Files.isReadable(p));
                try {
                    java.nio.file.attribute.BasicFileAttributes attrs =
                        Files.readAttributes(p, java.nio.file.attribute.BasicFileAttributes.class);
                    if (!attrs.isDirectory()) {
                        e.put("size", attrs.size());
                    }
                    e.put("modified", attrs.lastModifiedTime().toString());
                } catch (Exception ignored) {}
                try {
                    java.util.Set<java.nio.file.attribute.PosixFilePermission> perms =
                        Files.getPosixFilePermissions(p);
                    e.put("perms", java.nio.file.attribute.PosixFilePermissions.toString(perms));
                } catch (Exception ignored) {}
            }
        } catch (Exception ex) {
            e.put("exists", false);
            e.put("error", ErrorText.forPage("pathEntry", ex));
        }
        return e;
    }
}
