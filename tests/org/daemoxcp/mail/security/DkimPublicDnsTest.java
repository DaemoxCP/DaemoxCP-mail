package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The two checks of a rotation that ask the public resolvers (1.1.1.1, then 8.8.8.8): that the active key is the one in
 * DNS (DkimDnsCheck.verifyActiveKeyInDns, also behind the all-domains summary) and that the pending key has propagated
 * (checkPropagation, also run by the schedule). A fake dig answers for each resolver; the test MySQL holds the domain.
 *
 * Until 15/12/2026 they ran dig themselves, with no time limit, and:
 *  - the active check took the first p= of the first answer: a name with two records (the old key first) read as "does
 *    not match", and a resolver with an old answer in its cache decided even when the other answered right;
 *  - the propagation check wanted the key only CONTAINED in the answer: a longer key passed;
 *  - a resolver that could not be asked read as "no record" (and went in the history as a failed check).
 * Now one dig (DkimManager.dig: Shell.run with a limit, +time and +tries), the key compared exactly, any resolver that
 * answers it is enough, and when neither can be asked the check says so: not known, nothing in the history, the summary
 * counts the domain as uncertain.
 *
 * Usage (on the VM, with the test MySQL):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimPublicDnsTest
 */
public class DkimPublicDnsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String DOMAIN = "dkim-public-dns.example";
    static final String ACTIVE = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAactivekey";
    static final String PENDING = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApendingkey";
    static final String OLD = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoldkey";

    /** What each resolver answers: the output, and the exit code (0 answered, 9 could not reach a server). */
    static final Map<String, String> out = new HashMap<>();
    static final Map<String, Integer> exit = new HashMap<>();
    static final List<String> asked = new ArrayList<>();

    static String rec(String key) { return "\"v=DKIM1; k=rsa; p=" + key + "\"\n"; }

    static void answers(String cloudflare, String google) {
        out.put("@1.1.1.1", cloudflare == null ? ";; connection timed out; no servers could be reached\n" : cloudflare);
        exit.put("@1.1.1.1", cloudflare == null ? 9 : 0);
        out.put("@8.8.8.8", google == null ? ";; connection timed out; no servers could be reached\n" : google);
        exit.put("@8.8.8.8", google == null ? 9 : 0);
        asked.clear();
    }

    static int historyRows(int id) throws Exception {
        try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                "SELECT COUNT(*) FROM dkim_rotation_history WHERE domain_id = ? AND event_type = 'key_verified'")) {
            ps.setInt(1, id);
            try (var rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        }
    }

    public static void main(String[] args) throws Exception {
        org.daemoxcp.mail.i18n.I18n.setCurrent("en");
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("  (skipped: needs the test MySQL, -Dmysql.port=...)");
            System.out.println("\nALL OK");
            return;
        }
        Path dir = Files.createTempDirectory("dkim-public-dns");
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        db.schema.ensureDkimRotationHistoryTable();
        int id = db.domainStore.addDomain(DOMAIN, "DkimPublicDnsTest");
        try {
            db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", ACTIVE);
            DkimManager dkim = new DkimManager(db);
            dkim.dig = cmd -> {
                asked.add(String.join(" ", cmd));
                String resolver = cmd[1];
                return new Shell.Result(exit.getOrDefault(resolver, 9), out.getOrDefault(resolver, ""), false, List.of(cmd));
            };

            System.out.println("== The active key ==");
            answers(rec(ACTIVE), rec(ACTIVE));
            DkimManager.ActiveKeyVerifyResult v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("both answer the key: it matches, via 1.1.1.1 (" + v.message + ")", v.success && v.match && v.message.contains("1.1.1.1"));
            check("  asked once: dig @1.1.1.1 +short +time=5 +tries=2 TXT cur._domainkey." + DOMAIN,
                    asked.equals(List.of("dig @1.1.1.1 +short +time=5 +tries=2 TXT cur._domainkey." + DOMAIN)));
            answers(rec(OLD), rec(ACTIVE));
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("1.1.1.1 still answers the old key, 8.8.8.8 the new one: it matches, via 8.8.8.8",
                    v.success && v.match && v.message.contains("8.8.8.8"));
            answers(rec(OLD) + rec(ACTIVE), null);
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("two records on the name, the old key first: it matches", v.success && v.match);
            answers(null, rec(ACTIVE));
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("1.1.1.1 cannot be asked, 8.8.8.8 answers the key: it matches", v.success && v.match);
            answers(rec(OLD), rec(OLD));
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("only another key: it does not match, and that key is shown", v.success && !v.match && OLD.equals(v.actualPublicKey));
            answers(rec(ACTIVE + "X"), rec(ACTIVE + "X"));
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("a key that only starts like it: it does not match", v.success && !v.match);
            answers("\"v=spf1 -all\"\n", "");
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("no DKIM record: not found (" + v.message + ")", v.success && !v.match && v.message.contains("not found"));
            int rowsBefore = historyRows(id);
            answers(null, null);
            v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            check("neither can be asked: not known, not \"not found\" (" + v.message + ")", !v.success && !v.match
                    && v.message.contains("could not be asked"));
            check("  nothing in the history for it", historyRows(id) == rowsBefore);
            org.json.JSONObject summary = dkim.dnsCheck.allDomainsSummary();
            String state = null;
            for (Object o : summary.optJSONArray("domains") == null ? new org.json.JSONArray() : summary.getJSONArray("domains"))
                if (DOMAIN.equals(((org.json.JSONObject) o).optString("domain"))) state = ((org.json.JSONObject) o).optString("state");
            check("  the all-domains summary counts it as uncertain (" + state + ")", "uncertain".equals(state));

            System.out.println("\n== The pending key ==");
            db.dkimStore.setDkimPending(id, "r20261215", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", PENDING, "pending_dns", "manual");
            answers(rec(PENDING + "X"), rec(PENDING + "X"));
            DkimManager.PropagationCheckResult p = dkim.rotation.checkPropagation(id);
            check("a key that only starts like it: not propagated (" + p.message + ")", p.success && !p.propagated);
            check("  the state still pending_dns", "pending_dns".equals(db.domainStore.getDomain(id).dkimRotationState));
            answers(null, null);
            p = dkim.rotation.checkPropagation(id);
            check("neither can be asked: not known (" + p.message + ")", !p.success && !p.propagated && p.message.contains("could not be asked"));
            answers(rec(OLD), rec(OLD));
            p = dkim.rotation.checkPropagation(id);
            check("another key on the name: not propagated, and it says the record does not match", p.success && !p.propagated
                    && p.message.contains("does not match"));
            answers("", "");
            p = dkim.rotation.checkPropagation(id);
            check("nothing on the name: not found yet", p.success && !p.propagated && p.message.contains("not found yet"));
            answers(rec(OLD) + rec(PENDING), null);
            p = dkim.rotation.checkPropagation(id);
            check("two records on the name, the pending key second, 8.8.8.8 down: propagated", p.success && p.propagated);
            check("  the state moved to propagated", "propagated".equals(db.domainStore.getDomain(id).dkimRotationState));
            check("  asked: dig @1.1.1.1 +short +time=5 +tries=2 TXT r20261215._domainkey." + DOMAIN,
                    asked.equals(List.of("dig @1.1.1.1 +short +time=5 +tries=2 TXT r20261215._domainkey." + DOMAIN)));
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
