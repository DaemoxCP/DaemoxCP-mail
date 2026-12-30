package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The DKIM rotation scheduler's hourly tick (DkimRotationScheduler.tick), on the test MySQL, as the service runs it:
 * outside a request, where the process language is Italian. Until 15/12/2026 it printed with System.out the texts the
 * rotation steps gave back, so an automatic activation wrote the page's Italian "key ... activated in the panel" into
 * the service's log; and a "key_verified" history entry kept the page's text, in the language of whoever clicked.
 *
 * Now the tick speaks English (what it gets back goes only to the log) and writes with the logger, and the language of
 * the thread is the process's again when it ends; an error out of a step is logged and does not stop the later ticks
 * (a ScheduledExecutorService stops a task that throws, without a word); the history's texts are English, as every
 * other event's.
 *
 * Usage (on the VM, with the test MySQL):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... -Dmysql.database=daemoxcp_mail_test \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimSchedulerTest
 */
public class DkimSchedulerTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String DOMAIN = "dkim-scheduler.example";

    /**
     * The pieces of the Italian texts of the DKIM steps between their values, the ones the English text of the same key
     * does not hold, long enough to mean something. Only the start of each text was too little: the Italian text of
     * server.dkimm.activatedNoReload starts with a six-letter word and then a value.
     */
    static List<String> italianPieces() throws Exception {
        JSONObject it = lang("it"), en = lang("en");
        List<String> out = new ArrayList<>();
        for (String k : it.keySet()) {
            if (!k.startsWith("server.dkimm.")) continue;
            String english = en.optString(k, "");
            for (String piece : it.getString(k).split("\\{[^}]*\\}")) {
                piece = piece.trim();
                if (piece.length() >= 12 && !english.contains(piece)) out.add(piece);
            }
        }
        return out;
    }

    static JSONObject lang(String code) throws Exception {
        try (InputStream in = I18n.class.getResourceAsStream("/lang/" + code + ".json")) {
            return new JSONObject(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    public static void main(String[] args) throws Exception {
        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("  (skipped: needs the test MySQL, -Dmysql.port=...)");
            System.out.println("\nALL OK");
            return;
        }
        Path dir = Files.createTempDirectory("dkim-scheduler");
        org.daemoxcp.mail.system.HandEdits.in(dir);
        System.setProperty("daemoxcp.mail.secrets.dir", dir.resolve("secrets").toString());
        System.setProperty("daemoxcp.mail.vault.key", dir.resolve("master.key").toString());
        MailDatabase db = new MailDatabase();
        db.setCredentials(System.getProperty("mysql.user", "daemoxcp_mail"), System.getProperty("mysql.password", ""));
        db.setConnection("127.0.0.1", Integer.parseInt(port), System.getProperty("mysql.database", "daemoxcp_mail_test"));
        check("connected to the test MySQL", db.connect());
        db.schema.createSchema();
        db.schema.ensureDkimRotationHistoryTable();
        int id = db.domainStore.addDomain(DOMAIN, "DkimSchedulerTest");

        List<String> logged = new ArrayList<>();
        Logger log = Logger.getLogger(DkimRotationScheduler.class.getName());
        Handler keep = new Handler() {
            @Override public void publish(LogRecord r) { logged.add(r.getLevel() + " " + r.getMessage()); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        log.addHandler(keep);
        try {
            db.dkimStore.setDkim(id, "cur", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "CURKEY");
            db.dkimStore.setDkimPending(id, "r20261215", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "NEWKEY", "propagated", "automatic");
            // Propagated a day and an hour ago, with a Cloudflare account: the tick activates it
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "UPDATE domains SET dkim_rotation_started_at = DATE_SUB(NOW(), INTERVAL 25 HOUR), cloudflare_account_id = 999999 WHERE id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            DkimManager dkim = new DkimManager(db);
            dkim.keysDir = dir.resolve("keys");
            dkim.rspamdConfig = dir.resolve("local.d").resolve("dkim_signing.conf");
            dkim.rspamdReload = () -> new Shell.Result(1, "", false, List.of("service", "rspamd", "reload"));
            DkimRotationScheduler scheduler = new DkimRotationScheduler(db, dkim);

            System.out.println("== An automatic activation, outside a request, on an Italian process ==");
            I18n.clearCurrent();
            I18n.setProcessLanguage("it");
            check("the process language is Italian, as in the service", "it".equals(I18n.current()));
            scheduler.tick();
            MailDatabase.Domain d = db.domainStore.getDomain(id);
            check("the pending key activated", d != null && "r20261215".equals(d.dkimSelector));
            String mine = String.join("\n", logged.stream().filter(l -> l.contains(DOMAIN)).toList());
            System.out.println("    " + mine.replace("\n", "\n    "));
            check("the activation logged by the logger, in English, with the reload that failed", mine.startsWith("INFO [DKIM-Rotation] "
                    + DOMAIN + ": auto-activate -> Key r20261215 activated in the panel, but Rspamd could not be reloaded"));
            List<String> italian = italianPieces().stream().filter(s -> String.join("\n", logged).contains(s)).toList();
            check("no Italian text of the DKIM steps in anything the tick logged " + italian, italian.isEmpty());
            check("the thread's language is the process's again", "it".equals(I18n.current()));

            System.out.println("\n== The history ==");
            String notes;
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "SELECT GROUP_CONCAT(message SEPARATOR ' | ') FROM dkim_rotation_history WHERE domain_id = ?")) {
                ps.setInt(1, id);
                var rs = ps.executeQuery();
                notes = rs.next() ? String.valueOf(rs.getString(1)) : "";
            }
            check("the activation's entry, by the scheduler, in English (" + notes + ")", notes.contains("Key promoted: cur → r20261215"));
            I18n.setCurrent("it");
            DkimManager.ActiveKeyVerifyResult v = dkim.dnsCheck.verifyActiveKeyInDns(id);
            I18n.clearCurrent();
            String verified;
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "SELECT message FROM dkim_rotation_history WHERE domain_id = ? AND event_type = 'key_verified' ORDER BY id DESC LIMIT 1")) {
                ps.setInt(1, id);
                var rs = ps.executeQuery();
                verified = rs.next() ? rs.getString(1) : null;
            }
            check("a check made from an Italian page: the page reads Italian (" + v.message + ")", v.message != null
                    && italianPieces().stream().anyMatch(v.message::contains));
            check("  the history English, whatever the answer (" + verified + ")", !v.success ? verified == null
                    : verified != null && (verified.startsWith("Active key found in public DNS (") || verified.startsWith("No DKIM record at ")
                            || verified.startsWith("The record at ")));

            System.out.println("\n== An error out of a step ==");
            // What leaves the task stops every later tick of a ScheduledExecutorService, without a word
            db.dkimStore.clearDkimPrevious(id);
            db.dkimStore.setDkimPending(id, "r20261215-2", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n", "NEWERKEY", "propagated", "automatic");
            try (PreparedStatement ps = org.daemoxcp.mail.TestSql.mysql().prepareStatement(
                    "UPDATE domains SET dkim_rotation_started_at = DATE_SUB(NOW(), INTERVAL 25 HOUR) WHERE id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
            // The step breaks inside the activation, in rspamd's configuration (a method of DkimManager the rotation
            // calls, so the case holds wherever the rotation's code lives)
            DkimManager breaking = new DkimManager(db) {
                @Override public boolean updateRspamdConfig() {
                    throw new AssertionError("a step that breaks");
                }
            };
            breaking.keysDir = dir.resolve("keys");
            breaking.rspamdConfig = dir.resolve("local.d").resolve("dkim_signing.conf");
            logged.clear();
            Throwable out = null;
            try {
                new DkimRotationScheduler(db, breaking).tick();
            } catch (Throwable t) {
                out = t;
            }
            check("the tick does not let it out (" + out + ")", out == null);
            check("  it is logged as an error of the tick", logged.stream().anyMatch(l -> l.startsWith("SEVERE [DKIM-Rotation] Tick error")));
            check("  the thread's language is the process's again", "it".equals(I18n.current()));
        } catch (Exception e) {
            e.printStackTrace();
            check("no exception: " + e, false);
        } finally {
            log.removeHandler(keep);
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
