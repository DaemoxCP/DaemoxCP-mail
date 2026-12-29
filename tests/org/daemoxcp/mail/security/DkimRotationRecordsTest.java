package org.daemoxcp.mail.security;

import com.sun.net.httpserver.HttpServer;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The DNS records of a DKIM rotation, with a fake Cloudflare API on this machine (nothing real is touched), the test
 * MySQL and the real key folder (as root on the VM). Until 15/12/2026:
 *  - a rotation started again on the day one was cancelled took the same selector, rYYYYMMDD. If its record had stayed
 *    in DNS (published by hand, or not deleted from Cloudflare), the automatic rotation added a second one with the
 *    new key under the same name: two DKIM records under one selector, and the signature fails once it is active;
 *  - a name that already held a record got a second one all the same;
 *  - cancelling (and completing) without the id of the record the panel made deleted the first TXT record on the
 *    name, whatever it held.
 *  - the check that no rotation was in progress was a read before the UPDATE: the schedule and a click together both
 *    passed it, and the second key took the place of the first;
 *  - the database was written before the key file: a file that could not be written left a rotation, or a first key,
 *    in the database without its file (rspamd then cannot load it), and the exception's text reached the page;
 *  - the page took selectors of 63 characters, the columns 50: MySQL's "Data too long" reached the page.
 * Now a selector the domain's history names is never taken again, a name that holds a record is left alone, only the
 * record that holds the dropped key is deleted, the UPDATE takes the rotation only if none is in progress, a key that
 * cannot be written leaves nothing in the database (and a key the database refuses leaves no file), the page reads
 * the panel's text, and the selector rule is as wide as its column.
 *
 * Usage (on the VM, as root, with the test MySQL):
 *   java -De2e.vm=yes -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... \
 *        -Dmysql.database=daemoxcp_mail_test -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimRotationRecordsTest
 */
public class DkimRotationRecordsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String ZONE = "0123456789abcdef0123456789abcdef";
    static final String DOMAIN = "dkim-rotation-test.example";
    /** The zone of the fake: id, name, content of each TXT record. */
    static final List<JSONObject> records = new ArrayList<>();
    static volatile boolean deleteFails = false;
    static int nextId = 1;

    static class TestCloudflare extends CloudflareManager {
        TestCloudflare(String base) { super(null, base); }
        @Override public MailDatabase.CloudflareAccount getAccountForDomain(int domainId) {
            MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
            a.label = "test account";
            a.apiToken = "test-token";
            return a;
        }
    }

    static String name(String selector) { return selector + "._domainkey." + DOMAIN; }

    /** How many records each name of the zone holds. */
    static synchronized Map<String, Integer> perName() {
        Map<String, Integer> m = new TreeMap<>();
        for (JSONObject r : records) m.merge(r.getString("name"), 1, Integer::sum);
        return m;
    }

    static synchronized boolean holds(String name, String content) {
        for (JSONObject r : records) if (r.getString("name").equals(name) && r.getString("content").contains(content)) return true;
        return false;
    }

    static synchronized void put(String name, String content) {
        records.add(new JSONObject().put("id", "rec-" + nextId++).put("type", "TXT").put("name", name).put("content", content));
    }

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        String port = System.getProperty("mysql.port");
        if (port == null || !"yes".equals(System.getProperty("e2e.vm"))) {
            System.out.println("  (skipped: it writes the keys in the real key folder, as root on the VM with the test MySQL:"
                    + " -De2e.vm=yes -Dmysql.port=...)");
            System.out.println("\nALL OK");
            return;
        }

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String method = ex.getRequestMethod(), path = ex.getRequestURI().getPath(), query = ex.getRequestURI().getQuery();
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            JSONObject answer;
            synchronized (DkimRotationRecordsTest.class) {
                if (method.equals("GET") && path.equals("/zones")) {
                    answer = new JSONObject().put("success", true).put("result", new JSONArray()
                            .put(new JSONObject().put("id", ZONE).put("name", DOMAIN)));
                } else if (method.equals("GET") && path.equals("/zones/" + ZONE + "/dns_records")) {
                    String only = null;
                    for (String kv : query == null ? new String[0] : query.split("&"))
                        if (kv.startsWith("name=")) only = java.net.URLDecoder.decode(kv.substring(5), StandardCharsets.UTF_8);
                    JSONArray out = new JSONArray();
                    for (JSONObject r : records) if (only == null || r.getString("name").equals(only)) out.put(r);
                    answer = new JSONObject().put("success", true).put("result", out)
                            .put("result_info", new JSONObject().put("total_pages", 1));
                } else if (method.equals("POST") && path.equals("/zones/" + ZONE + "/dns_records")) {
                    JSONObject r = new JSONObject(body);
                    String id = "rec-" + nextId++;
                    records.add(new JSONObject().put("id", id).put("type", "TXT").put("name", r.getString("name"))
                            .put("content", r.getString("content")));
                    answer = new JSONObject().put("success", true).put("result", new JSONObject().put("id", id));
                } else if (method.equals("DELETE") && path.startsWith("/zones/" + ZONE + "/dns_records/")) {
                    String id = path.substring(path.lastIndexOf('/') + 1);
                    if (deleteFails) {
                        answer = new JSONObject().put("success", false).put("errors", new JSONArray()
                                .put(new JSONObject().put("code", 10000).put("message", "Authentication error (test)")));
                    } else {
                        records.removeIf(r -> r.getString("id").equals(id));
                        answer = new JSONObject().put("success", true).put("result", new JSONObject().put("id", id));
                    }
                } else {
                    answer = new JSONObject().put("success", false).put("errors", new JSONArray()
                            .put(new JSONObject().put("code", 7003).put("message", "not in the fake: " + method + " " + path)));
                }
            }
            byte[] b = answer.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();

        Path dir = Files.createTempDirectory("dkim-rotation");
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        db.schema.ensureDkimRotationHistoryTable();
        int id = db.domainStore.addDomain(DOMAIN, "DkimRotationRecordsTest");
        int bad = db.domainStore.addDomain("bad-" + DOMAIN, "DkimRotationRecordsTest");
        int badNew = db.domainStore.addDomain("badnew-" + DOMAIN, "DkimRotationRecordsTest");
        // The selector of a rotation started today, as DkimManager makes it (the JVM's day)
        String today = "r" + new java.text.SimpleDateFormat("yyyyMMdd").format(new java.util.Date());
        boolean realKeys = Files.exists(Path.of("/usr/local/etc/mail/dkim"), java.nio.file.LinkOption.NOFOLLOW_LINKS);
        try {
            db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "CURKEY");
            put(name("cur"), "\"v=DKIM1; k=rsa; p=CURKEY\"");
            DkimManager dkim = new DkimManager(db);
            dkim.setCloudflareManager(new TestCloudflare("http://127.0.0.1:" + server.getAddress().getPort()));
            // The keys and rspamd's configuration in the test's folder: until 15/12/2026 the keys went to the VM's
            // real /usr/local/etc/mail/dkim, and the folder stayed behind
            dkim.keysDir = dir.resolve("keys");
            dkim.rspamdConfig = dir.resolve("local.d").resolve("dkim_signing.conf");
            dkim.rspamdReload = () -> new org.daemoxcp.mail.util.Shell.Result(0, "", false, java.util.List.of("service"));

            System.out.println("== 1. A rotation cancelled today, its record left in the zone ==");
            DkimManager.RotationStartResult first = dkim.rotation.startRotation(id, true);
            check("started: " + first.pendingSelector + ", its record published", first.success && today.equals(first.pendingSelector)
                    && first.error == null && perName().getOrDefault(name(today), 0) == 1);
            Path key1 = dir.resolve("keys").resolve(DOMAIN + "." + today + ".key");
            check("  its key in the key folder, rspamd's, 600", Files.exists(key1) && "rspamd".equals(Files.getOwner(key1).getName())
                    && "rw-------".equals(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(key1))));
            deleteFails = true;
            // Asked by who reads Italian: the page answers in Italian, and the history, English like the logs, stays English to its end.
            DkimManager.RotationActionResult cancelled = I18n.inLanguage("it", () -> dkim.rotation.cancelRotation(id));
            deleteFails = false;
            check("cancelled; Cloudflare did not delete the record, so it is still there (" + cancelled.message + ")",
                    cancelled.success && perName().getOrDefault(name(today), 0) == 1);
            String kept = "";
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "SELECT message FROM dkim_rotation_history WHERE domain_id = ? ORDER BY id DESC LIMIT 1")) {
                ps.setInt(1, id);
                try (var rs = ps.executeQuery()) { if (rs.next()) kept = rs.getString(1); }
            }
            String note = I18n.inLanguage("en", () -> I18n.tr("server.dkimm.cfRemoveFailed", Map.of("e", ""))).split("\\(")[0];
            String asked = I18n.inLanguage("it", () -> I18n.tr("server.dkimm.cfRemoveFailed", Map.of("e", ""))).split("\\(")[0];
            check("  asked in Italian: the answer in Italian, the history in English to its end (" + kept + ")",
                    cancelled.message.contains(asked) && kept.contains(note) && !kept.contains(asked));
            check("  the key file gone", !Files.exists(dkim.keyFile(DOMAIN, today)));

            System.out.println("\n== 2. Started again the same day ==");
            DkimManager.RotationStartResult second = dkim.rotation.startRotation(id, true);
            check("another selector: " + second.pendingSelector + " (" + today + " is the cancelled one's)",
                    second.success && (today + "-2").equals(second.pendingSelector));
            check("  no name with two records: " + perName(), perName().values().stream().allMatch(n -> n == 1));
            DkimManager.RotationActionResult c2 = dkim.rotation.cancelRotation(id);
            check("cancelled, its record deleted (the id the panel made)", c2.success && !perName().containsKey(name(today + "-2")));

            System.out.println("\n== 3. A name that already holds a record ==");
            put(name(today + "-3"), "\"v=DKIM1; k=rsa; p=SOMEONEELSE\"");
            DkimManager.RotationStartResult third = dkim.rotation.startRotation(id, true);
            check("the selector " + third.pendingSelector + ": its name holds someone else's record, so none is added ("
                    + third.error + ")", third.success && (today + "-3").equals(third.pendingSelector)
                    && perName().get(name(today + "-3")) == 1 && third.error != null && third.error.contains(name(today + "-3")));
            DkimManager.RotationActionResult c3 = dkim.rotation.cancelRotation(id);
            check("cancelled: that record is not the panel's, it stays", c3.success && holds(name(today + "-3"), "p=SOMEONEELSE"));

            System.out.println("\n== 4. A record published by hand ==");
            // A server of before: a cancelled rotation left the id of its record behind (now it is forgotten)
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "UPDATE domains SET dkim_pending_dns_record_id = 'rec-stale' WHERE id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            put(name("stale"), "\"v=DKIM1; k=rsa; p=STALE\"");
            synchronized (DkimRotationRecordsTest.class) { records.get(records.size() - 1).put("id", "rec-stale"); }
            DkimManager.RotationStartResult fourth = dkim.rotation.startRotation(id, false);
            check("a rotation by hand: " + fourth.pendingSelector + ", nothing published by the panel",
                    fourth.success && (today + "-4").equals(fourth.pendingSelector) && !perName().containsKey(name(today + "-4")));
            put(name(today + "-4"), "\"" + fourth.dnsRecordValue + "\"");
            put(name(today + "-4"), "\"v=DKIM1; k=rsa; p=ANOTHERKEY\"");
            DkimManager.RotationActionResult c4 = dkim.rotation.cancelRotation(id);
            check("cancelled: the record with its key deleted, found by name and key; the other one on the name stays",
                    c4.success && perName().get(name(today + "-4")) == 1 && holds(name(today + "-4"), "p=ANOTHERKEY"));
            check("  the active key's record never touched, nor the one of the id left behind",
                    holds(name("cur"), "p=CURKEY") && holds(name("stale"), "p=STALE"));
            check("  no key file of the test domain left in the key folder", !Files.exists(dkim.keyFile(DOMAIN, today + "-2"))
                    && !Files.exists(dkim.keyFile(DOMAIN, today + "-3")) && !Files.exists(dkim.keyFile(DOMAIN, today + "-4")));

            System.out.println("\n== 5. A rotation already taken when the key is ready ==");
            // As when the schedule and a click pass the check together: the state reads empty, the pending key is there
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "UPDATE domains SET dkim_pending_selector = 'ghost', dkim_pending_public_key = 'GHOSTKEY', dkim_rotation_state = NULL WHERE id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            int before = records.size();
            DkimManager.RotationStartResult fifth = dkim.rotation.startRotation(id, true);
            MailDatabase.Domain after5 = db.domainStore.getDomain(id);
            check("refused (" + fifth.error + ")", !fifth.success && fifth.error != null && fifth.error.contains("already in progress"));
            check("  the pending key that was there kept", after5 != null && "ghost".equals(after5.dkimPendingSelector)
                    && "GHOSTKEY".equals(after5.dkimPendingPublicKey));
            check("  no key file written, nothing published", !Files.exists(dkim.keyFile(DOMAIN, today + "-5"))
                    && records.size() == before);
            db.dkimStore.clearDkimPending(id);

            System.out.println("\n== 6. A key that cannot be written ==");
            // A name the key folder refuses (a domain the panel validates never has one): the write throws
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "UPDATE domains SET domain = CONCAT('bad name ', id, '.example') WHERE id IN (?, ?)")) {
                ps.setInt(1, bad);
                ps.setInt(2, badNew);
                ps.executeUpdate();
            }
            db.dkimStore.setDkim(bad, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "BADKEY");
            DkimManager.RotationStartResult sixth = dkim.rotation.startRotation(bad, false);
            MailDatabase.Domain after6 = db.domainStore.getDomain(bad);
            check("the rotation refused (" + sixth.error + ")", !sixth.success);
            check("  and given back: no rotation left in progress", after6 != null && after6.dkimPendingSelector == null
                    && after6.dkimRotationState == null);
            check("  the page reads the panel's text, not the exception's", sixth.error != null
                    && sixth.error.contains("panel log") && !sixth.error.contains("invalid DKIM"));
            DkimManager.DkimResult first6 = dkim.generateDkimKeys(badNew, "bad name " + badNew + ".example", "mail");
            MailDatabase.Domain new6 = db.domainStore.getDomain(badNew);
            check("a first key refused (" + first6.error + ")", !first6.success);
            check("  nothing in the database: the domain does not look signed", new6 != null && !new6.hasDkim
                    && new6.dkimPublicKey == null);
            check("  the page reads the panel's text, not the exception's", first6.error != null
                    && first6.error.contains("panel log") && !first6.error.contains("invalid DKIM"));

            System.out.println("\n== 7. A selector longer than its column ==");
            String fifty = "s".repeat(50), longer = "s".repeat(55);
            check("the page's rule takes 50 characters and refuses 51 (the selector columns are VARCHAR(50))",
                    InputValidator.isValidDkimSelector(fifty) && !InputValidator.isValidDkimSelector("s".repeat(51)));
            int longId = db.domainStore.addDomain("long-" + DOMAIN, "DkimRotationRecordsTest");
            try {
                DkimManager.DkimResult first7 = dkim.generateDkimKeys(longId, "long-" + DOMAIN, longer);
                MailDatabase.Domain long7 = db.domainStore.getDomain(longId);
                check("a first key with a 55-character selector refused by the database (" + first7.error + ")",
                        !first7.success && long7 != null && !long7.hasDkim);
                check("  its key file taken away again", !Files.exists(dkim.keyFile("long-" + DOMAIN, longer)));
                check("  the page reads the panel's text, not MySQL's", first7.error != null
                        && first7.error.contains("panel log") && !first7.error.contains("Data too long"));
            } finally {
                db.domainStore.deleteDomain(longId);
            }
            check("the VM's real keys' folder neither made nor removed", realKeys
                    == Files.exists(Path.of("/usr/local/etc/mail/dkim"), java.nio.file.LinkOption.NOFOLLOW_LINKS));
        } catch (Exception e) {
            e.printStackTrace();
            check("no exception: " + e, false);
        } finally {
            server.stop(0);
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "DELETE FROM dkim_rotation_history WHERE domain_id IN (?, ?, ?)")) {
                ps.setInt(1, id);
                ps.setInt(2, bad);
                ps.setInt(3, badNew);
                ps.executeUpdate();
            }
            db.domainStore.deleteDomain(id);
            db.domainStore.deleteDomain(bad);
            db.domainStore.deleteDomain(badNew);
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
