package org.daemoxcp.mail.security;

import com.sun.net.httpserver.HttpServer;
import org.daemoxcp.mail.database.MailDatabase;
import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * "Delete" on an orphan DKIM record (the DKIM page, orphans_delete): DkimRecordCleanup.deleteDkimRecordById, against a
 * fake Cloudflare API on this machine (nothing real is touched) and the test MySQL. Until 14/12/2026 it looked for the id
 * among the DKIM records it had just read only to refuse the keys in use and the orphans in their grace period: an id
 * it did not find was deleted all the same (the zone's MX, its SPF, a subdomain's key, anything), and so was any id when
 * the zone could not be read, the active key's too, which makes the domain's mail fail DKIM.
 *
 * The zone of the fake: the keys of the domain (cur active, recent deactivated today, old an orphan of long ago), a
 * subdomain's key, the SPF record, and an MX record that the TXT list does not show. Every DELETE it gets is kept.
 *
 * Usage (on the VM, with the test MySQL):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimOrphanDeleteTest
 */
public class DkimOrphanDeleteTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String ZONE = "0123456789abcdef0123456789abcdef";
    static final String DOMAIN = "dkim-orphans-test.example";
    /** "ok", or "refuse": the TXT list answers success false (the zone cannot be read). */
    static volatile String mode = "ok";
    static final List<String> deletes = new CopyOnWriteArrayList<>();

    static JSONObject txt(String id, String name, String content) {
        return new JSONObject().put("id", id).put("type", "TXT").put("name", name).put("content", content).put("ttl", 1);
    }

    /** A test account: the token is never stored, the fake API takes any. */
    static class TestCloudflare extends CloudflareManager {
        TestCloudflare(String base) { super(null, base); }
        @Override public MailDatabase.CloudflareAccount getAccountForDomain(int domainId) {
            MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
            a.id = 0;
            a.label = "test account";
            a.apiToken = "test-token";
            return a;
        }
    }

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("  (skipped: it needs the test MySQL, -Dmysql.port=...)");
            System.out.println("\nALL OK");
            return;
        }

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String method = ex.getRequestMethod(), path = ex.getRequestURI().getPath();
            JSONObject answer;
            if (method.equals("GET") && path.equals("/zones")) {
                answer = new JSONObject().put("success", true).put("result", new JSONArray()
                        .put(new JSONObject().put("id", ZONE).put("name", DOMAIN)));
            } else if (method.equals("GET") && path.equals("/zones/" + ZONE + "/dns_records")) {
                if (mode.equals("refuse")) {
                    answer = new JSONObject().put("success", false).put("errors", new JSONArray()
                            .put(new JSONObject().put("code", 10000).put("message", "Authentication error (test)")));
                } else {
                    answer = new JSONObject().put("success", true).put("result_info", new JSONObject().put("total_pages", 1))
                            .put("result", new JSONArray()
                                    .put(txt("rec-cur", "cur._domainkey." + DOMAIN, "v=DKIM1; k=rsa; p=CUR"))
                                    .put(txt("rec-recent", "recent._domainkey." + DOMAIN, "v=DKIM1; k=rsa; p=RECENT"))
                                    .put(txt("rec-old", "old._domainkey." + DOMAIN, "v=DKIM1; k=rsa; p=OLD"))
                                    .put(txt("rec-sub", "x._domainkey.sub." + DOMAIN, "v=DKIM1; k=rsa; p=SUB"))
                                    .put(txt("rec-spf", DOMAIN, "v=spf1 mx -all")));
                }
            } else if (method.equals("DELETE") && path.startsWith("/zones/" + ZONE + "/dns_records/")) {
                String id = path.substring(("/zones/" + ZONE + "/dns_records/").length());
                deletes.add(id);
                answer = new JSONObject().put("success", true).put("result", new JSONObject().put("id", id));
            } else {
                answer = new JSONObject().put("success", false).put("errors", new JSONArray()
                        .put(new JSONObject().put("code", 7003).put("message", "not in the fake: " + method + " " + path)));
            }
            byte[] b = answer.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();

        Path dir = Files.createTempDirectory("dkim-orphans");
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        // The column of the selector a key replaced (added at the panel's start, as on an installed server)
        db.schema.ensureDkimRotationHistoryTable();
        int id = db.domainStore.addDomain(DOMAIN, "DkimOrphanDeleteTest");
        try {
            db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "CUR");
            // "recent" was the active key until today: its record is in its grace period
            db.dkimStore.logDkimRotationEvent(id, DOMAIN, "key_activated", "cur", "recent", null, "user", null, null,
                    true, "DkimOrphanDeleteTest");
            DkimManager dkim = new DkimManager(db);
            dkim.setCloudflareManager(new TestCloudflare("http://127.0.0.1:" + server.getAddress().getPort()));

            System.out.println("== 1. What the scan lists ==");
            DkimManager.OrphanScanResult scan = dkim.recordCleanup.scanDkimRecords(id);
            StringBuilder seen = new StringBuilder();
            for (DkimManager.DkimRecordEntry e : scan.records)
                seen.append(e.recordId).append(e.isCurrent ? "(active)" : e.inGracePeriod ? "(grace)" : e.isOrphan ? "(orphan)" : "").append(' ');
            check("the domain's three keys, not the subdomain's, not the SPF: " + seen.toString().trim(),
                    scan.success && seen.toString().trim().equals("rec-cur(active) rec-recent(grace) rec-old(orphan)"));

            System.out.println("\n== 2. Only an orphan of this domain is deleted ==");
            for (String[] c : new String[][]{
                    {"rec-mx", "the zone's MX record (not a TXT record at all)"},
                    {"rec-spf", "the domain's SPF record"},
                    {"rec-sub", "a subdomain's DKIM key"},
                    {"no-such-record", "an id the zone does not have"},
                    {"../../zones/other/dns_records/x", "a path in place of an id"}}) {
                deletes.clear();
                DkimManager.RotationActionResult r = dkim.recordCleanup.deleteDkimRecordById(id, c[0]);
                check(c[1] + ": refused, nothing deleted (" + r.message + ")",
                        !r.success && deletes.isEmpty() && r.message.equals(org.daemoxcp.mail.i18n.I18n.tr("server.dkimm.notDkimRecord")));
            }
            deletes.clear();
            DkimManager.RotationActionResult active = dkim.recordCleanup.deleteDkimRecordById(id, "rec-cur");
            check("the active key: refused, nothing deleted", !active.success && deletes.isEmpty() && active.message.contains("'cur'"));
            DkimManager.RotationActionResult grace = dkim.recordCleanup.deleteDkimRecordById(id, "rec-recent");
            check("an orphan in its grace period: refused, nothing deleted", !grace.success && deletes.isEmpty() && grace.message.contains("'recent'"));

            System.out.println("\n== 3. A zone that cannot be read deletes nothing ==");
            mode = "refuse";
            deletes.clear();
            DkimManager.RotationActionResult blind = dkim.recordCleanup.deleteDkimRecordById(id, "rec-cur");
            check("the active key's id with the zone unreadable: refused, nothing deleted (" + blind.message + ")",
                    !blind.success && deletes.isEmpty());
            check("  saying the zone could not be read, not that the record is not a DKIM one",
                    !blind.message.equals(org.daemoxcp.mail.i18n.I18n.tr("server.dkimm.notDkimRecord")));
            blind = dkim.recordCleanup.deleteDkimRecordById(id, "rec-old");
            check("  and so an orphan's", !blind.success && deletes.isEmpty());
            mode = "ok";

            System.out.println("\n== 4. The orphan ==");
            deletes.clear();
            DkimManager.RotationActionResult old = dkim.recordCleanup.deleteDkimRecordById(id, "rec-old");
            check("the old orphan: deleted, and only it " + deletes, old.success && deletes.equals(List.of("rec-old")));
        } catch (Exception e) {
            e.printStackTrace();
            check("no exception: " + e, false);
        } finally {
            server.stop(0);
            // The history of the test domain, with the tests' own connection (not in the panel's catalog)
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement("DELETE FROM dkim_rotation_history WHERE domain_id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            db.domainStore.deleteDomain(id);
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
