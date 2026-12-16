package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.HttpsServer;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.content.PanelContent;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.integration.SieveGenerator;
import org.daemoxcp.mail.sqli.dataBaseManager;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;

/**
 * The real panel server for sieve-dialogs-browser-test.js (finding 224): the Java handlers, the generated pages, the
 * test MySQL and the REAL SieveGenerator, which writes as root under /var/mail/sieve and has sievec compile the rules.
 * Over HTTPS with the name panel.localhost; a superadmin's session goes to stdout ("SESSION ..."), valid only with the
 * User-Agent "SieveDialogsE2EServer" (WebSessions ties it to the browser).
 *
 * <p>Seeded: the domain sieve-dialog-fields.test, the mailbox alice@ with no filters and one forward,
 * seeded@elsewhere.example, put in the database directly (so that deleting it is tried even if adding one did not
 * work). Whether root writes the rules is the machine's say: with /var/mail without its sticky bit (FreeBSD's 0775)
 * every save is refused (finding 221); with 1775, as the panel leaves it at start, they are written.
 *
 * <p>Usage (as root on the test VM, from an empty folder):
 * <pre>
 *   java -Dmysql.port=... -Dmysql.user=... -Dmysql.password=... -Dmysql.database=... \
 *        -cp "tests:$D/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.SieveDialogsE2EServer PORT
 * </pre>
 * READY on stderr when it listens. At the end: {@code rm -r /var/mail/sieve/sieve-dialog-fields.test}.
 */
public class SieveDialogsE2EServer {

    static final String DOMAIN = "sieve-dialog-fields.test";

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        Path dir = Path.of("").toAbsolutePath();
        // The panel's secrets and the vault's old key in this test folder, unless given: by default PanelSecrets and
        // PasswordVault use /usr/local/etc/daemoxcp-mail, and update_mysql_config and update_panel_config below would
        // overwrite the RUNNING panel's MySQL password and TLS key on the test machine. Measured on 10/11/2026: the
        // VM's panel kept working until its next start, then could not reach MySQL and stopped separating.
        if (System.getProperty("daemoxcp.mail.secrets.dir") == null)
            System.setProperty("daemoxcp.mail.secrets.dir", Files.createDirectories(dir.resolve("secrets")).toString());
        if (System.getProperty("daemoxcp.mail.vault.key") == null)
            System.setProperty("daemoxcp.mail.vault.key", dir.resolve("secrets").resolve("master.key").toString());
        String mysqlPort = System.getProperty("mysql.port");
        String user = System.getProperty("mysql.user", "daemoxcp_mail");
        String password = System.getProperty("mysql.password", "");
        String database = System.getProperty("mysql.database", "daemoxcp_mail_test");

        Files.createDirectories(dir.resolve("database"));
        Main.dbManager = new dataBaseManager();
        if (Main.dbManager.check_tables() < 1) {
            Main.dbManager.create_tables();
            Main.dbManager.insert_data_default();
        }
        Main.dbManager.update_mysql_config("127.0.0.1", mysqlPort, user, password, database);

        MailDatabase db = new MailDatabase();
        db.setCredentials(user, password);
        db.setConnection("127.0.0.1", Integer.parseInt(mysqlPort), database);
        if (!db.connect()) throw new IllegalStateException("MySQL not reachable");
        TestSessions.auditLogTo(db, dir.resolve("audit.log"));
        db.schema.ensureMailboxPasswordVaultColumns();
        Main.mysqlAvailable = true;
        Main.setupRequired = false;

        MailDatabase.Domain dom = db.domainStore.getDomainByName(DOMAIN);
        int domainId = dom != null ? dom.id : db.domainStore.addDomain(DOMAIN, "finding 224");
        MailDatabase.Mailbox alice = db.mailboxStore.getMailboxByEmail("alice@" + DOMAIN);
        int aliceId = alice != null ? alice.id : db.mailboxStore.addMailbox(domainId, "alice@" + DOMAIN, "A-long-test-password-42", "Alice", 100);
        for (MailDatabase.SieveFilter f : db.mailRuleStore.getSieveFilters(aliceId)) db.mailRuleStore.deleteSieveFilter(f.id);
        for (MailDatabase.ForwardingRule r : db.mailRuleStore.getForwardingRules(aliceId)) db.mailRuleStore.deleteForwardingRule(r.id);
        db.mailRuleStore.createForwardingRule(aliceId, "seeded@elsewhere.example", true);

        PanelContent.generateAllContent();
        Process cert = new ProcessBuilder("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=panel.localhost",
                "-addext", "subjectAltName=DNS:panel.localhost", "-keyout", dir.resolve("k.pem").toString(), "-out", dir.resolve("c.pem").toString())
                .redirectErrorStream(true).start();
        cert.getInputStream().readAllBytes();
        if (cert.waitFor() != 0) throw new IllegalStateException("openssl failed");
        // The panel's name: HostCheck accepts only that (and localhost), and the browser comes as panel.localhost.
        Main.dbManager.update_panel_config("panel.localhost", "0", Files.readString(dir.resolve("c.pem")),
                Files.readString(dir.resolve("k.pem")), "", "daemoxcp-mail-");
        SSLMailServer srv = new SSLMailServer(port, Files.readString(dir.resolve("c.pem")), Files.readString(dir.resolve("k.pem")));
        // What initializeManagers (not run here: it also starts the repairs of a real start) gives the server.
        Field g = SSLMailServer.class.getDeclaredField("sieveGenerator");
        g.setAccessible(true);
        g.set(srv, new SieveGenerator());
        Field f = SSLMailServer.class.getDeclaredField("server");
        f.setAccessible(true);
        HttpsServer https = (HttpsServer) f.get(srv);
        https.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        https.start();

        System.out.println("CLOSED " + Main.sessions.beginRun());
        String[] session = TestSessions.open(db, "sieve-dialogs-boss", "SieveDialogsE2EServer");
        System.out.println("SESSION " + session[0]);
        System.out.println("PORT " + port);
        System.out.flush();
        System.err.println("READY");
        Thread.currentThread().join();
    }
}
