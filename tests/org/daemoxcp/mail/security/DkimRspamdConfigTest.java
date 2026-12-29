package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.PreparedStatement;
import java.util.List;

/**
 * rspamd's DKIM signing configuration (DkimManager.updateRspamdConfig), in a folder of the test and with a fake reload,
 * plus the test MySQL. Until 15/12/2026 the file was written in place (rspamd could read half of it, and a link in its
 * place was followed) and given 0644 afterwards; the reload had no time limit and its outcome was not looked at, so a
 * rotation said "Key activated" while rspamd went on signing with the old key.
 *
 * Now the file is written beside it and renamed over it (a link in its place, or a temporary left behind, is replaced,
 * never followed), 0644, with the text rspamdConfigText() gives; a reload that fails or runs out of time makes it say
 * false, and the activation says that rspamd still signs with the old key. The 0644 itself is checked by DkimFallbackTest
 * (this JVM's umask is not the root part's).
 *
 * Usage (on the VM, with the test MySQL):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimRspamdConfigTest
 */
public class DkimRspamdConfigTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String DOMAIN = "dkim-rspamd-config.example";

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("  (skipped: needs the test MySQL, -Dmysql.port=...)");
            System.out.println("\nALL OK");
            return;
        }
        Path dir = Files.createTempDirectory("dkim-rspamd-config");
        org.daemoxcp.mail.system.HandEdits.in(dir);
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        db.schema.ensureDkimRotationHistoryTable();
        int id = db.domainStore.addDomain(DOMAIN, "DkimRspamdConfigTest");
        try {
            db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "CURKEY");
            DkimManager dkim = new DkimManager(db);
            Path conf = dir.resolve("local.d").resolve("dkim_signing.conf");
            Path tmp = conf.resolveSibling(".dkim_signing.conf.tmp");
            dkim.rspamdConfig = conf;
            dkim.keysDir = dir.resolve("keys");
            int[] reloads = {0};
            Shell.Result[] reload = {new Shell.Result(0, "", false, List.of("service", "rspamd", "reload"))};
            dkim.rspamdReload = () -> { reloads[0]++; return reload[0]; };

            System.out.println("== Writing it ==");
            boolean ok = dkim.updateRspamdConfig();
            String text = Files.readString(conf);
            check("written and rspamd reloaded once: true", ok && reloads[0] == 1);
            check("  the text rspamdConfigText() gives, with this domain's selector", text.equals(dkim.rspamdConfigText())
                    && text.contains("    " + DOMAIN + " {\n") && text.contains("selector = \"cur\";"));
            check("  a regular file, no temporary left", Files.isRegularFile(conf, LinkOption.NOFOLLOW_LINKS) && !Files.exists(tmp, LinkOption.NOFOLLOW_LINKS));
            check("  rw-r--r--", "rw-r--r--".equals(PosixFilePermissions.toString(Files.getPosixFilePermissions(conf))));

            Path victim = dir.resolve("victim");
            Files.writeString(victim, "not rspamd's\n");
            Files.delete(conf);
            Files.createSymbolicLink(conf, victim);
            String said = "";
            try {
                dkim.updateRspamdConfig();
            } catch (java.io.IOException e) {
                said = e.getMessage();
            }
            check("a link to a file of the administrator's in its place: left, and said; the file it points at untouched", said.contains(conf.toString())
                    && Files.isSymbolicLink(conf) && Files.readString(victim).equals("not rspamd's\n"));
            Files.delete(conf);
            ok = dkim.updateRspamdConfig();
            check("taken away by hand, then a key asked for: written anew", ok && Files.isRegularFile(conf, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(conf).equals(dkim.rspamdConfigText()));

            Files.createSymbolicLink(tmp, victim);
            ok = dkim.updateRspamdConfig();
            check("a link where the temporary goes: not followed", ok && Files.readString(victim).equals("not rspamd's\n")
                    && !Files.exists(tmp, LinkOption.NOFOLLOW_LINKS));
            Files.writeString(tmp, "half a file");
            ok = dkim.updateRspamdConfig();
            check("a temporary left by a stop halfway: written all the same", ok && Files.readString(conf).equals(dkim.rspamdConfigText()));

            System.out.println("\n== The reload ==");
            reload[0] = new Shell.Result(1, "rspamd not running? (check /var/run/rspamd/rspamd.pid).\n", false, List.of("service"));
            check("rspamd refuses the reload: false (the file is written all the same)", !dkim.updateRspamdConfig()
                    && Files.readString(conf).equals(dkim.rspamdConfigText()));
            reload[0] = new Shell.Result(-1, "", true, List.of("service"));
            check("the reload runs out of time: false", !dkim.updateRspamdConfig());

            System.out.println("\n== Activating a key ==");
            db.dkimStore.setDkimPending(id, "r20261215", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "NEWKEY", "propagated", "manual");
            reload[0] = new Shell.Result(1, "", false, List.of("service"));
            DkimManager.RotationActionResult a = dkim.rotation.activatePending(id, false);
            MailDatabase.Domain d = db.domainStore.getDomain(id);
            check("activated, and it says rspamd still signs with the old key (" + a.message + ")", a.success
                    && a.message.contains("could not be reloaded") && a.message.contains("cur"));
            check("  the new key active in the database, and in the configuration", d != null && "r20261215".equals(d.dkimSelector)
                    && Files.readString(conf).contains("selector = \"r20261215\";"));
            db.dkimStore.clearDkimPrevious(id);
            db.dkimStore.setDkimPending(id, "r20261215-2", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "NEWERKEY", "propagated", "manual");
            reload[0] = new Shell.Result(0, "", false, List.of("service"));
            a = dkim.rotation.activatePending(id, false);
            check("with rspamd reloaded: the usual text (" + a.message + ")", a.success && a.message.startsWith("Key activated.")
                    && !a.message.contains("could not be reloaded"));
        } catch (Exception e) {
            e.printStackTrace();
            check("no exception: " + e, false);
        } finally {
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement("DELETE FROM dkim_rotation_history WHERE domain_id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            db.domainStore.deleteDomain(id);
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
