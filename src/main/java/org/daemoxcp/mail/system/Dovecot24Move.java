package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.scripts.DovecotConfig;
import org.daemoxcp.mail.security.TemporaryFiles;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The move from Dovecot 2.3 to 2.4: the checks before, the plan, the move in a job with the configuration written
 * for 2.4, and the way back to 2.3.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class Dovecot24Move {

    private Dovecot24Move() {}

    /** What the panel's log calls this job (SignedPlans.checkPlanOutcome). */
    static final String WHO = "Dovecot 2.4 move";


    // ===================== switch to Dovecot 2.4 (finding 213) =====================

    /**
     * Where the move keeps the configuration and the 2.3 packages as they were: the road back, one
     * folder per move, root only.
     */
    private static final String DOVECOT24_BACKUP = "/var/db/daemoxcp-mail/dovecot24";

    /**
     * Only for the tests (Dovecot24MoveE2ETest): extra problems after the tests on 2.4, to make the move roll back
     * on the VM with a real fault. Only whoever holds the process sets it: in the running panel it is always
     * null.
     */
    static volatile java.util.function.Supplier<java.util.List<String>> dovecot24ProblemsForTest;

    /** The installed Dovecot packages, by origin (server and Pigeonhole, of 2.3 and of 2.4): {name, version}. */
    static Map<String, String[]> dovecotPackages() {
        return dovecotPackages(UpdateManager.sh("pkg query '%o %n %v' 2>/dev/null", 30));
    }

    /** The same from the lines of "pkg query '%o %n %v'": testable without pkg. */
    static Map<String, String[]> dovecotPackages(String pkgQuery) {
        Map<String, String[]> m = new LinkedHashMap<>();
        for (String line : pkgQuery.split("\n")) {
            String[] c = line.trim().split(" ");
            if (c.length == 3 && c[0].matches("mail/dovecot(24)?(-pigeonhole)?") && UpdateManager.isValidName(c[1]))
                m.put(c[0], new String[]{c[1], c[2]});
        }
        return m;
    }

    /**
     * The 2.4 packages in place of the 2.3 ones: the same flavor, Pigeonhole only if it was there. The panel writes
     * the MySQL connection into the configuration, so the flavor is MySQL or nothing: null for everything else.
     */
    static java.util.List<String> dovecot24Targets(String server23, String sieve23) {
        if (!"dovecot-mysql".equals(server23)) return null;
        java.util.List<String> t = new ArrayList<>(java.util.List.of("dovecot24-mysql"));
        if (sieve23 != null && !sieve23.isEmpty()) {
            if (!"dovecot-pigeonhole-mysql".equals(sieve23)) return null;
            t.add("dovecot24-pigeonhole-mysql");
        }
        return t;
    }

    /** The password of Dovecot's main user (the Roundcube one), or null if there is none. */
    private static String dovecotMasterPassword() {
        try {
            Path p = Paths.get(org.daemoxcp.mail.integration.RoundcubeSsoManager.MASTER_PASSWORD_FILE);
            if (!Files.isRegularFile(p)) return null;
            String pw = FileText.read(p).trim();
            return pw.isEmpty() ? null : pw;
        } catch (Exception e) {
            return null;
        }
    }

    /** The certificate file Dovecot presents (ssl_server_cert_file in 2.4, ssl_cert in 2.3), or null. */
    private static Path dovecotCertificatePath() {
        for (String key : new String[]{"ssl_server_cert_file", "ssl_cert"}) {
            String v = UpdateManager.sh("doveconf -h \"$1\" 2>/dev/null", 20, key).trim();
            if (v.startsWith("<")) v = v.substring(1).trim();
            if (v.matches("/[A-Za-z0-9._/-]{1,255}") && Files.isRegularFile(Paths.get(v))) return Paths.get(v);
        }
        return null;
    }

    /** The MySQL user Dovecot reads the mailboxes with, from its configuration (2.4 or 2.3); "" if it cannot be read. */
    static String dovecotDbUser() {
        try {
            Path auth = Paths.get(UpdateManager.DOVECOT_DIR, "conf.d", "auth-sql.conf.ext"), sql = Paths.get(UpdateManager.DOVECOT_DIR, "dovecot-sql.conf");
            if (Files.isRegularFile(auth)) {
                MailDbUsers.Login l = MailDbUsers.dovecot24Login(FileText.read(auth));
                if (l != null) return l.user();
            }
            if (Files.isRegularFile(sql)) {
                MailDbUsers.Login l = MailDbUsers.dovecot23Login(FileText.read(sql));
                if (l != null) return l.user();
            }
        } catch (Exception ignored) {}
        return "";
    }

    /** The Dovecot authentication socket Postfix uses for sending; null if Postfix does not ask Dovecot. */
    private static Path postfixAuthSocket() {
        if (!"dovecot".equals(UpdateManager.sh("postconf -h smtpd_sasl_type 2>/dev/null", 20).trim())) return null;
        String p = UpdateManager.sh("postconf -h smtpd_sasl_path 2>/dev/null", 20).trim();
        String q = UpdateManager.sh("postconf -h queue_directory 2>/dev/null", 20).trim();
        if (!p.matches("[A-Za-z0-9._/-]{1,200}") || !q.matches("/[A-Za-z0-9._/-]{1,200}")) return null;
        return Paths.get(p.startsWith("/") ? p : q + "/" + p);
    }

    /**
     * The real mail tests, the same before (on 2.3) and after (on 2.4), written to the log one per line: the
     * configuration according to Dovecot, the socket through which Postfix lets senders in, the mailbox according
     * to doveadm, the LMTP delivery stopped before the message, the IMAP login on 993 with the main user (like
     * Roundcube) and the ManageSieve greeting. None of them changes anything (MailProbes).
     */
    private static UpdateManager.MailState mailTests(UpdateManager.Job job, String mailbox, String masterPassword, boolean sieve) {
        LinkedHashMap<String, String> res = new LinkedHashMap<>();
        Shell.Result dc = Shell.runShell(Duration.ofSeconds(30), "doveconf -n 2>&1 >/dev/null");
        res.put("doveconf -n", dc.success() && dc.outputTrim().isEmpty() ? null : firstLineOf(dc.outputTrim()));
        Set<String> listeners = MailProbes.dovecotListeners(UpdateManager.sh("sockstat -46lq -P tcp 2>/dev/null", 20));
        Path auth = postfixAuthSocket();
        if (auth != null) res.put(I18n.tr("server.um.dv24move.tAuth"), MailProbes.authSocket(auth, 10_000));
        if (mailbox != null) {
            String du = UpdateManager.sh("doveadm user \"$1\" 2>&1 | head -5", 60, mailbox);
            res.put("doveadm user " + mailbox, du.contains("uid") && du.contains("home") ? null : firstLineOf(du));
            String transport = UpdateManager.sh("postconf -h virtual_transport 2>/dev/null", 20);
            String[] lmtp = UpdateManager.lmtpTarget(transport);
            Path lmtpUnix = lmtp == null ? UpdateManager.lmtpSocket(transport, UpdateManager.sh("postconf -h queue_directory 2>/dev/null", 20)) : null;
            if (lmtp != null) res.put(I18n.tr("server.um.dv24move.tLmtp", Map.of("mailbox", mailbox)),
                    MailProbes.lmtpRecipient(lmtp[0], Integer.parseInt(lmtp[1]), mailbox, 15_000));
            else if (lmtpUnix != null) res.put(I18n.tr("server.um.dv24move.tLmtp", Map.of("mailbox", mailbox)),
                    MailProbes.lmtpRecipient(lmtpUnix, mailbox, 15_000));
            else job.write("    " + I18n.tr("server.um.dv24move.noLmtp"));
            Path cert = dovecotCertificatePath();
            if (masterPassword != null && cert != null && listeners.stream().anyMatch(l -> l.endsWith(":993"))) {
                String imap;
                try {
                    imap = MailProbes.imapLogin("127.0.0.1", 993, MailProbes.leafCertificate(cert),
                            mailbox + "*" + org.daemoxcp.mail.integration.RoundcubeSsoManager.MASTER_USER, masterPassword, 15_000);
                } catch (Exception e) {
                    imap = cert + ": " + e.getMessage();
                }
                res.put(I18n.tr("server.um.dv24move.tImap", Map.of("mailbox", mailbox)), imap);
            } else job.write("    " + I18n.tr("server.um.dv24move.noImap"));
        }
        // The users of the Dovecot processes (ServiceUsers): on 2.4 one privilege too many is not a fault that
        // shows, but the move must not bring it in.
        java.util.List<String> su = new ArrayList<>();
        for (ServiceUsers.Problem p : ServiceUsers.now().problems()) if (p.service().contains("dovecot")) su.add(p.logText());
        res.put(I18n.tr("server.um.dv24move.tUsers"), su.isEmpty() ? null : String.join("; ", su));
        // POP3, if it is on: the open port is not enough (on 2.4 pop3-login can die at every connection, Pop3).
        if (listeners.stream().anyMatch(l -> l.endsWith(":110")))
            res.put("POP3 110", MailProbes.pop3Greeting("127.0.0.1", 110, 10_000));
        Set<String> ext = null;
        if (sieve) {
            ext = MailProbes.sieveExtensions("127.0.0.1", 4190, 10_000);
            res.put("ManageSieve 4190", ext == null ? I18n.tr("server.um.dv24move.noSieve") : null);
        }
        for (Map.Entry<String, String> e : res.entrySet())
            job.write("    " + (e.getValue() == null ? "ok  " : "NO  ") + e.getKey() + (e.getValue() == null ? "" : ": " + e.getValue()));
        job.write("    " + I18n.tr("server.um.dv24move.listening", Map.of("list", String.join(", ", listeners))));
        if (ext != null) job.write("    " + I18n.tr("server.um.dv24move.sieveExt", Map.of("n", String.valueOf(ext.size()))));
        String worker = UpdateManager.sh("doveconf -h service/auth-worker/user 2>/dev/null", 20).trim();
        job.write("    " + I18n.tr("server.um.dv24move.worker", Map.of("user", worker.isEmpty() ? "root" : worker)));
        return new UpdateManager.MailState(res, listeners, ext, worker);
    }

    private static String firstLineOf(String s) {
        String t = s == null ? "" : s.trim();
        int i = t.indexOf('\n');
        t = i < 0 ? t : t.substring(0, i);
        return t.isEmpty() ? "?" : (t.length() > 300 ? t.substring(0, 300) : t);
    }

    /**
     * Before the move to Dovecot 2.4: what is there, what would replace it, whether the configuration is the
     * panel's, whether the tests can be run, and the exact pkg plan to approve. Changes nothing.
     *
     * 2.4 is a separate package (dovecot24-mysql in the latest branch): nothing moves to it by itself. It does not
     * read the 2.3 configurations, so the move changes packages and configuration together, with the mail stopped,
     * and tests the mail before and after; like the migration to MySQL 8.4.
     */
    public static JSONObject dovecot24Preflight() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean block = false;
        Map<String, String[]> pk = dovecotPackages();
        String[] s23 = pk.get("mail/dovecot"), p23 = pk.get("mail/dovecot-pigeonhole"), s24 = pk.get("mail/dovecot24");
        java.util.List<String> remove = new ArrayList<>();
        java.util.List<String> install = null;
        String label = I18n.tr("server.um.dv24move.cInstalled");
        if (s24 != null) {
            r.put("alreadyDone", true);
            UpdateManager.addCheck(checks, "pkg", label, "ok", I18n.tr("server.um.dv24move.already", Map.of("name", s24[0], "v", s24[1])));
        } else if (s23 == null) {
            block = true;
            UpdateManager.addCheck(checks, "pkg", label, "block", I18n.tr("server.um.dv24move.none"));
        } else {
            remove.add(s23[0]);
            if (p23 != null) remove.add(p23[0]);
            install = dovecot24Targets(s23[0], p23 == null ? "" : p23[0]);
            java.util.List<String> now = new ArrayList<>();
            now.add(s23[0] + " " + s23[1]);
            if (p23 != null) now.add(p23[0] + " " + p23[1]);
            if (install == null) {
                block = true;
                UpdateManager.addCheck(checks, "pkg", label, "block", I18n.tr("server.um.dv24move.flavor", Map.of("list", String.join(", ", now))));
            } else UpdateManager.addCheck(checks, "pkg", label, "ok", I18n.tr("server.um.dv24move.now", Map.of("list", String.join(", ", now))));
        }
        r.put("remove", new JSONArray(remove)).put("install", new JSONArray(install == null ? java.util.List.of() : install));
        if (install == null) return r.put("success", true).put("checks", checks).put("canProceed", false).put("blocked", block);

        // 2.4 in the catalog: the quarterly branch does not have it yet.
        java.util.List<String> offered = new ArrayList<>(), missing = new ArrayList<>();
        for (String n : install) {
            String v = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 30, n).trim();
            if (v.isEmpty()) missing.add(n); else offered.add(n + " " + v);
        }
        if (!missing.isEmpty()) {
            block = true;
            UpdateManager.addCheck(checks, "target", I18n.tr("server.um.dv24move.cTarget"), "block",
                    I18n.tr("server.um.dv24move.notOffered", Map.of("list", String.join(", ", missing))));
        } else UpdateManager.addCheck(checks, "target", I18n.tr("server.um.dv24move.cTarget"), "ok",
                I18n.tr("server.um.dv24move.offered", Map.of("list", String.join(", ", offered))));

        // The configuration is rewritten from scratch: one written by hand would be lost.
        boolean ours = PackageMaintenance.dovecotConfByPanel(UpdateManager.DOVECOT_DIR + "/dovecot.conf");
        if (!ours) block = true;
        UpdateManager.addCheck(checks, "config", I18n.tr("server.um.dv24move.cConfig"), ours ? "ok" : "block",
                I18n.tr(ours ? "server.um.dv24move.configOurs" : "server.um.dv24move.configNotOurs"));

        // Who else uses the 2.3 packages: the move removes them with -f, and they would be left without them.
        java.util.List<String> users = new ArrayList<>();
        for (String n : remove)
            for (String d : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 20, n).split("\n"))
                if (!d.isBlank() && !remove.contains(d.trim()) && !users.contains(d.trim())) users.add(d.trim());
        if (!users.isEmpty()) block = true;
        UpdateManager.addCheck(checks, "dependents", I18n.tr("server.um.dv24move.cDependents"), users.isEmpty() ? "ok" : "block",
                users.isEmpty() ? I18n.tr("server.um.dv24move.noDependents")
                                : I18n.tr("server.um.dv24move.dependents", Map.of("list", String.join(", ", users))));

        boolean running = UpdateManager.ok("service dovecot status", 20);
        if (!running) block = true;
        UpdateManager.addCheck(checks, "running", I18n.tr("server.um.dv24move.cRunning"), running ? "ok" : "block",
                I18n.tr(running ? "server.um.dv24move.running" : "server.um.dv24move.notRunning"));

        boolean pw = !UpdateManager.panelDbPassword().isEmpty();
        if (!pw) block = true;
        UpdateManager.addCheck(checks, "dbpass", I18n.tr("server.um.dv24move.cDbPass"), pw ? "ok" : "block",
                I18n.tr(pw ? "server.um.dv24move.dbPass" : "server.um.dv24move.noDbPass"));

        // The tests: what can be tested before and after.
        String mailbox = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_FIRST_ACTIVE_MAILBOX).trim();
        if (!MailProbes.MAILBOX.matcher(mailbox).matches()) mailbox = "";
        boolean master = dovecotMasterPassword() != null, cert = dovecotCertificatePath() != null;
        r.put("testMailbox", mailbox);
        String tests = mailbox.isEmpty() ? I18n.tr("server.um.dv24move.testsNoMailbox")
                : I18n.tr("server.um.dv24move.tests", Map.of("mailbox", mailbox))
                  + (master && cert ? "" : " " + I18n.tr("server.um.dv24move.testsNoImap"));
        // Also among the things to know before starting: the tests go into a real mailbox (read-only).
        UpdateManager.addCheck(checks, "tests", I18n.tr("server.um.dv24move.cTests"), "review", tests);

        UpdateManager.addCheck(checks, "services", I18n.tr("server.um.x.servicesInvolved"), "review", I18n.tr("server.um.dv24move.downtime"));

        JSONObject plan = dovecot24Plan(remove, install);
        java.util.List<String> family = new ArrayList<>(remove);
        family.addAll(install);
        if (SignedPlans.addPlanChecks(checks, plan, install, family, block)) block = true;
        java.util.List<String> otherMysql = otherMysqlInPlan(plan, PackagePlan.installed().keySet());
        if (!otherMysql.isEmpty()) {
            block = true;
            UpdateManager.addCheck(checks, "mysql", I18n.tr("server.um.dv24move.cMysql"), "block",
                    I18n.tr("server.um.dv24move.otherMysql", Map.of("list", String.join(", ", otherMysql))));
        }
        r.put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""));
        return r.put("success", true).put("checks", checks).put("canProceed", !block).put("blocked", block);
    }

    /**
     * The exact plan: remove the 2.3 packages, then install the 2.4 ones, with what they bring along. The
     * dependencies already installed and locked at the version 2.4 asks for are unlocked for pkg, which would
     * otherwise look for others (PackagePlan.planRemoveThenInstall); they stay as they are and are locked again at
     * the end.
     */
    private static JSONObject dovecot24Plan(java.util.List<String> remove, java.util.List<String> install) {
        Set<String> locked = UpdateManager.lockedNames();
        StringBuilder deps = new StringBuilder();
        for (String n : install) deps.append(UpdateManager.sh("pkg rquery -U '%dn %dv' \"$1\" 2>/dev/null", 30, n)).append('\n');
        java.util.List<String> asTheyAre = dependenciesAsTheyAre(deps.toString(), locked, UpgradeOutcome.versionsOnly(PackagePlan.installed()));
        return SignedPlans.judged(PackagePlan.planRemoveThenInstall(remove, install, asTheyAre, locked, GuidedUpdate::reasonNotToUnlock));
    }

    /**
     * Among the dependencies ("pkg rquery '%dn %dv'", one per line) the ones that are installed, locked, and
     * exactly at the requested version: pkg would use them as they are, if they were not locked. Pure function.
     */
    static java.util.List<String> dependenciesAsTheyAre(String rquery, Set<String> locked, Map<String, String> installed) {
        java.util.List<String> out = new ArrayList<>();
        for (String line : rquery.split("\n")) {
            String[] c = line.trim().split(" ");
            if (c.length == 2 && UpdateManager.isValidName(c[0]) && locked.contains(c[0]) && c[1].equals(installed.get(c[0])) && !out.contains(c[0]))
                out.add(c[0]);
        }
        return out;
    }

    /**
     * The MySQL packages the plan would install next to the one that is there ("mysql267-client 26.7.0"): two
     * MySQL clients, and Postfix and Dovecot that could load the wrong one. Empty if there are none, or if there
     * is no MySQL.
     */
    static java.util.List<String> otherMysqlInPlan(JSONObject plan, Set<String> installedNames) {
        java.util.List<String> out = new ArrayList<>();
        boolean anyMysql = installedNames.stream().anyMatch(n -> n.matches("mysql[0-9]+-(client|server)"));
        JSONArray c = plan == null ? null : plan.optJSONArray("changes");
        for (int i = 0; anyMysql && c != null && i < c.length(); i++) {
            JSONObject x = c.getJSONObject(i);
            String n = x.optString("name");
            if ("install".equals(x.optString("type")) && n.matches("mysql[0-9]+-(client|server)") && !installedNames.contains(n))
                out.add(n + " " + x.optString("to"));
        }
        return out;
    }

    /**
     * @param approvedSignature the signature of the plan that whoever presses has read: the job recomputes the plan
     *                          and starts only if it is the same
     */
    public static JSONObject startDovecot24Move(String approvedSignature) {
        if (!SignedPlans.validSignature(approvedSignature))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.signatureMissing"));
        String id = "dc24-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "dovecot24_move");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.dv24move.job"), "dovecot24-move", () -> runDovecot24Move(j, approvedSignature));
    }

    /**
     * The move to Dovecot 2.4, guided and tested.
     *
     * The mail tests run first, on 2.3: if one already fails now the job stops without touching anything,
     * because afterwards it could not prove anything. Then the copy (configuration and 2.3 packages, rebuilt from
     * the installed ones with pkg create), Dovecot stopped, the packages changed according to the signed plan, the
     * 2.4 configuration written and approved by doveconf, Dovecot started, Dovecot's MySQL user put back
     * (MailDbUsers), and the same tests. If even one fails, or a port changes, or a Sieve extension disappears,
     * 2.3 goes back in place from the copy, and it is tested too. Meanwhile Postfix stays on and keeps the mail in
     * the queue; at the end it delivers it.
     */
    private static void runDovecot24Move(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        final int TOT = 8;
        java.util.List<String> listed = new ArrayList<>();
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        SignedPlans.PlanOutcome outcome = null;
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        String backupDir = "";
        java.util.List<String> remove = new ArrayList<>(), install = new ArrayList<>(), pkgFiles = new ArrayList<>();
        boolean dovecotStopped = false, replaced = false;
        String mailbox = null, masterPassword = null, dbUserBefore = "";
        boolean sieve = false;
        UpdateManager.MailState before = null;
        JSONObject plan = null;
        Path script = null;
        try {
            job.advance(1, TOT);
            job.write("=== " + I18n.tr("server.um.dv24move.title") + " ===");
            job.write("");
            job.write("[1/" + TOT + "] " + I18n.tr("server.um.dv24move.s1"));
            JSONObject pf = dovecot24Preflight();
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = I18n.tr(pf.optBoolean("alreadyDone", false) ? "server.um.dv24move.alreadyStop" : "server.um.dv24move.blockedStop");
                JSONArray ck = pf.optJSONArray("checks");
                for (int i = 0; ck != null && i < ck.length(); i++) {
                    JSONObject c = ck.getJSONObject(i);
                    if (!"ok".equals(c.optString("level")))
                        job.write("  [" + c.optString("level").toUpperCase() + "] " + c.optString("label") + ": " + c.optString("detail"));
                }
                return;
            }
            remove = UpdateManager.jsonArrayToList(pf.optJSONArray("remove"));
            install = UpdateManager.jsonArrayToList(pf.optJSONArray("install"));
            job.write("  " + String.join(" + ", remove) + " -> " + String.join(" + ", install));
            plan = pf.optJSONObject("plan");
            String mismatch = SignedPlans.approvedPlanMismatch(job, plan, pf.optString("signature", null), approvedSignature);
            if (mismatch != null) {
                job.status = "error";
                job.errorMessage = mismatch;
                return;
            }
            final java.util.List<String> rm0 = java.util.List.copyOf(remove), in0 = java.util.List.copyOf(install);
            java.util.List<String> downloads = SignedPlans.planDownloads(plan);
            if (!downloads.isEmpty()) {
                SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg fetch -y -U \"$@\" 2>&1", downloads, plan,
                        () -> dovecot24Plan(rm0, in0));
                if (grown.stop() != null) {
                    job.status = "error";
                    job.errorMessage = grown.stop();
                    return;
                }
                plan = grown.plan();
            }
            SignedPlans.PlanWatch watch = SignedPlans.PlanWatch.take(sideEffects);
            String mb = pf.optString("testMailbox", "");
            mailbox = MailProbes.MAILBOX.matcher(mb).matches() ? mb : null;
            masterPassword = dovecotMasterPassword();
            sieve = install.contains("dovecot24-pigeonhole-mysql");
            dbUserBefore = dovecotDbUser();
            job.write("");
            job.write("  " + I18n.tr("server.um.dv24move.before"));
            before = mailTests(job, mailbox, masterPassword, sieve);
            if (!before.failed().isEmpty()) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.dv24move.beforeFailed", Map.of("list", String.join("; ", before.failed())));
                return;
            }

            job.advance(2, TOT);
            job.write("");
            job.write("[2/" + TOT + "] " + I18n.tr("server.um.dv24move.s2"));
            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date for the copy");
            backupDir = DOVECOT24_BACKUP + "/" + ts;
            if (!UpdateManager.ok("mkdir -p -m 700 \"$1\" && chmod 700 \"$1\" && mkdir -m 700 \"$2\" && mkdir -m 700 \"$2\"/pkg", 30, DOVECOT24_BACKUP, backupDir))
                throw new IllegalStateException("cannot create " + backupDir);
            if (!UpdateManager.ok(CONFIGURATION_KEPT, 120, UpdateManager.DOVECOT_DIR, backupDir, DovecotConfig.writtenNames()) || !UpdateManager.ok("test -f \"$1\"/etc/dovecot.conf", 15, backupDir))
                throw new IllegalStateException("the copy of " + UpdateManager.DOVECOT_DIR + " did not succeed");
            for (String n : remove) {
                String nv = UpdateManager.sh("pkg query %n-%v \"$1\" 2>/dev/null", 20, n).trim();
                String file = backupDir + "/pkg/" + nv + ".pkg";
                if (!nv.matches("[A-Za-z0-9._+-]{1,120}") || UpdateManager.runLoggedWith(job, "pkg create -l fast -o \"$1\"/pkg \"$2\" 2>&1 || pkg create -o \"$1\"/pkg \"$2\" 2>&1", 900, null, null, backupDir, n) != 0
                        || !UpdateManager.ok("test -s \"$1\"", 15, file))
                    throw new IllegalStateException("pkg create " + n + " did not produce " + file);
                pkgFiles.add(file);
            }
            job.write("    " + I18n.tr("server.um.dv24move.copied", Map.of("dir", backupDir, "n", String.valueOf(pkgFiles.size()))));

            job.advance(3, TOT);
            job.write("");
            job.write("[3/" + TOT + "] " + I18n.tr("server.um.dv24move.s3"));
            UpdateManager.ok("service dovecot stop", 60);
            dovecotStopped = true;
            boolean down = false;
            for (int i = 0; i < 30 && !down; i++) {
                down = !UpdateManager.ok("service dovecot status", 10);
                if (!down) try { Thread.sleep(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
            if (!down) throw new IllegalStateException("Dovecot did not stop");
            job.write("    " + I18n.tr("server.um.dv24move.stopped"));

            job.advance(4, TOT);
            job.write("");
            job.write("[4/" + TOT + "] " + I18n.tr("server.um.x.replacingPkgs"));
            listed = SignedPlans.unlockForPlan(job, plan, install);
            int delCode = UpdateManager.runLoggedWith(job, "pkg delete -f -y \"$@\" 2>&1", 300, null, null, remove.toArray(String[]::new));
            replaced = true;
            int insCode = delCode != 0 ? -1 : UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 900, null, null, install.toArray(String[]::new));
            if (insCode == 4) {
                job.write(I18n.tr("server.um.runGuidedUpdate.10"));
                insCode = UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 900, null, null, install.toArray(String[]::new));
            }
            outcome = SignedPlans.checkPlanOutcome(job, watch, plan, WHO, true);
            if (delCode != 0) throw new IllegalStateException("pkg delete exited with code " + delCode);
            for (String n : install)
                if (insCode != 0 || !UpdateManager.ok("pkg info -e \"$1\"", 20, n)) throw org.daemoxcp.mail.util.ShownException.of("server.um.dv24move.notInstalled", Map.of("n", n));
            if (outcome.mapsProblem() != null) throw org.daemoxcp.mail.util.ShownException.translated(outcome.mapsProblem());

            job.advance(5, TOT);
            job.write("");
            job.write("[5/" + TOT + "] " + I18n.tr("server.um.dv24move.s5"));
            script = TemporaryFiles.file(TemporaryFiles.system(), "dovecot24-config-", ".sh");
            Files.setPosixFilePermissions(script, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
            Files.writeString(script, "#!/bin/sh\nset -e\n" + DovecotConfig.fromPanelConfig().scriptFragment() + "\n");
            // The password from the ENVIRONMENT, as in the regeneration: not in the text of the script nor on the
            // command line.
            Map<String, String> env = new LinkedHashMap<>();
            env.put("DB_PASS", UpdateManager.panelDbPassword());
            if (UpdateManager.runLoggedWith(job, "sh \"$1\"", 300, null, env, script.toString()) != 0)
                throw org.daemoxcp.mail.util.ShownException.of("server.um.dv24move.configRefused");

            job.advance(6, TOT);
            job.write("");
            job.write("[6/" + TOT + "] " + I18n.tr("server.um.dv24move.s6"));
            if (!startDovecot(job)) throw org.daemoxcp.mail.util.ShownException.of("server.um.dv24move.notStarted");
            dovecotStopped = false;
            // The written configuration reads with the panel's user: it goes back to Dovecot's own, as after the
            // regeneration (MailDbUsers), before the tests, so that what is tested is what remains.
            MailDbUsers.ensureAtBoot();
            // POP3 as the administrator chose it: the written configuration has only IMAP (Pop3). And the panel's other lines,
            // in files this move has just written anew: nobody's by hand.
            HandPlaces.again("pop3", "mail-group", "auth-worker", "sockets", "managesieve", "special-folders", "learn", "quota", "quota-check");
            // And Postfix on the LMTP socket of the written configuration (finding 234), before the tests.
            String lmtp = LmtpSocket.alignPostfix();
            if (!lmtp.isEmpty()) job.write("    " + lmtp);
            // The panel's Sieve rules compiled by the 2.4 Pigeonhole: the 2.3 compiled ones are no longer valid, and
            // Dovecot would recompile them at every message with two errors in the maillog (finding 241).
            SieveBinaries.Result sieveBinaries = SieveBinaries.refreshNow();
            job.write("    " + I18n.tr("server.um.dv24move.sieveBinaries", Map.of("done", String.valueOf(sieveBinaries.recompiled()),
                    "same", String.valueOf(sieveBinaries.unchanged()))));
            String dbUserAfter = dovecotDbUser();
            job.write("    " + I18n.tr("server.um.dv24move.dbUser", Map.of("before", dbUserBefore.isEmpty() ? "?" : dbUserBefore,
                    "after", dbUserAfter.isEmpty() ? "?" : dbUserAfter)));

            job.advance(7, TOT);
            job.write("");
            job.write("[7/" + TOT + "] " + I18n.tr("server.um.dv24move.s7"));
            UpdateManager.MailState after = mailTests(job, mailbox, masterPassword, sieve);
            java.util.List<String> problems = UpdateManager.mailStateProblems(before, after);
            if (!dbUserBefore.isEmpty() && !dbUserBefore.equals(dbUserAfter))
                problems.add(I18n.tr("server.um.dv24move.dbUserChanged", Map.of("before", dbUserBefore, "after", dbUserAfter)));
            if (!sieveBinaries.failed().isEmpty())
                problems.add(I18n.tr("server.um.dv24move.sieveBinariesFailed", Map.of("n", String.valueOf(sieveBinaries.failed().size()))));
            sideEffects.checkListening(job);
            problems.addAll(sideEffects.problems());
            problems.addAll(SignedPlans.planProblems(outcome));
            java.util.function.Supplier<java.util.List<String>> forTest = dovecot24ProblemsForTest;
            if (forTest != null) problems.addAll(forTest.get());
            if (!problems.isEmpty()) throw new IllegalStateException(String.join(" ", problems));
            // The database password in a file nobody reads any more: the copy of the move is enough to go back.
            UpdateManager.ok("rm -f \"$1\"/dovecot-sql.conf.pre-2.4", 15, UpdateManager.DOVECOT_DIR);
            UpdateManager.ok("postqueue -f", 60);
            job.write("    " + I18n.tr("server.um.dv24move.queueFlushed"));

            job.advance(8, TOT);
            job.write("");
            job.write("[8/" + TOT + "] " + I18n.tr("server.um.dv24move.s8"));
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            String version = UpdateManager.sh("pkg query %v \"$1\" 2>/dev/null", 20, install.get(0)).trim();
            if (fallen) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.dv24move.fallen", Map.of("dir", backupDir));
            } else {
                job.status = "completed";
                job.outcome = I18n.tr("server.um.dv24move.done", Map.of("v", version));
                job.write("");
                job.write(job.outcome);
                job.write(I18n.tr("server.um.dv24move.copyKept", Map.of("dir", backupDir)));
            }
        } catch (Exception e) {
            job.status = "error";
            String why = String.valueOf(e.getMessage());
            job.write("");
            job.write(I18n.tr("server.um.startMtaStsActivation.1", Map.of("message", why)));
            if (replaced) {
                boolean back = dovecot23Back(job, backupDir, pkgFiles, install, plan, mailbox, masterPassword, sieve, before);
                job.errorMessage = I18n.tr(back ? "server.um.dv24move.rolledBack" : "server.um.dv24move.notRolledBack",
                        Map.of("why", why, "dir", backupDir.isEmpty() ? "-" : backupDir));
            } else {
                job.errorMessage = why;
                if (dovecotStopped) {
                    job.write(I18n.tr("server.um.dv24move.restart23"));
                    job.write("    dovecot: " + (startDovecot(job) ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26")));
                }
            }
            if (outcome != null && !outcome.outsidePlan().isEmpty()) job.errorMessage += " " + SignedPlans.divergenceMessage(outcome.outsidePlan());
        } finally {
            if (script != null) try { Files.deleteIfExists(script); } catch (Exception ignored) {}
            // Every package on the list installed now gets locked: 2.4 if it stayed, 2.3 if it came back.
            if (!listed.isEmpty() && !SignedPlans.relockListed(job, listed).isEmpty() && "completed".equals(job.status)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runGuidedUpdate.42");
            }
            job.finish();
        }
    }

    /** Starts Dovecot and waits for it to answer, up to 30 seconds. */
    private static boolean startDovecot(UpdateManager.Job job) {
        UpdateManager.ok("service dovecot start", 120);
        for (int i = 0; i < 30; i++) {
            if (UpdateManager.ok("service dovecot status", 10)) {
                job.write("    dovecot: " + I18n.tr("server.um.x.running"));
                return true;
            }
            try { Thread.sleep(1000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }
        return false;
    }

    /** $1 Dovecot's folder, $2 the move's, $3 what the panel writes in the first: its copy. */
    static final String CONFIGURATION_KEPT = DovecotConfig.FOLDER_COPY + "DOVECOT_WRITES=$3; dovecot_keep \"$1\" \"$2\"/etc";

    /** $1 the move's folder, $2 Dovecot's, $3 what the panel writes in it: the 2.4 configuration kept to be read, the one of before put back, links and what is behind them. */
    static final String CONFIGURATION_BACK = DovecotConfig.FOLDER_COPY
            + "DOVECOT_WRITES=$3; rm -rf \"$1\"/etc-2.4-refused \"$1\"/etc-2.4-refused.linked; dovecot_keep \"$2\" \"$1\"/etc-2.4-refused; dovecot_put_back \"$1\"/etc \"$2\"";

    /**
     * Puts 2.3 back as it was, from the copy of the move: out with the 2.4 packages and what the plan brought only
     * for them, in with the 2.3 ones rebuilt by pkg create, the previous configuration, Dovecot started, and again
     * the tests of before. The 2.4 configuration stays in the copy (etc-2.4-refused), to be read.
     *
     * @return true if 2.3 came back and passes the tests of before
     */
    private static boolean dovecot23Back(UpdateManager.Job job, String backupDir, java.util.List<String> pkgFiles, java.util.List<String> install,
                                         JSONObject plan, String mailbox, String masterPassword, boolean sieve, UpdateManager.MailState before) {
        job.write("");
        job.write(I18n.tr("server.um.dv24move.backTitle", Map.of("dir", backupDir.isEmpty() ? "-" : backupDir)));
        if (backupDir.isEmpty() || pkgFiles.isEmpty()) {
            job.write("    " + I18n.tr("server.um.dv24move.noCopy"));
            return false;
        }
        try {
            UpdateManager.ok("service dovecot stop", 60);
            java.util.List<String> present = new ArrayList<>();
            for (String n : install) if (UpdateManager.ok("pkg info -e \"$1\"", 15, n)) present.add(n);
            if (!present.isEmpty() && UpdateManager.runLoggedWith(job, "pkg delete -f -y \"$@\" 2>&1", 300, null, null, present.toArray(String[]::new)) != 0)
                return false;
            // The dependencies the plan installed for 2.4 and that nobody uses any more.
            JSONArray changes = plan == null ? null : plan.optJSONArray("changes");
            for (int i = 0; changes != null && i < changes.length(); i++) {
                JSONObject c = changes.getJSONObject(i);
                String n = c.optString("name");
                if (!"install".equals(c.optString("type")) || install.contains(n) || !UpdateManager.isValidName(n) || !UpdateManager.ok("pkg info -e \"$1\"", 15, n)) continue;
                if (UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 20, n).isBlank()) UpdateManager.runLoggedWith(job, "pkg delete -y \"$1\" 2>&1", 300, null, null, n);
            }
            for (String f : pkgFiles)
                if (UpdateManager.runLoggedWith(job, "pkg add \"$1\" 2>&1", 300, null, null, f) != 0) return false;
            if (!UpdateManager.ok(CONFIGURATION_BACK, 120, backupDir, UpdateManager.DOVECOT_DIR, DovecotConfig.writtenNames())) return false;
            job.write("    " + I18n.tr("server.um.dv24move.configBack"));
            if (!startDovecot(job)) return false;
            // The panel's rules compiled again by 2.3, if 2.4 had already recompiled them (finding 241).
            SieveBinaries.Result sieveBinaries = SieveBinaries.refreshNow();
            job.write("    " + I18n.tr("server.um.dv24move.sieveBinaries", Map.of("done", String.valueOf(sieveBinaries.recompiled()),
                    "same", String.valueOf(sieveBinaries.unchanged()))));
            if (!sieveBinaries.failed().isEmpty()) job.write("    " + I18n.tr("server.um.x.sieveNotCompiled", Map.of("n", String.valueOf(sieveBinaries.failed().size()))));
            job.write("    " + I18n.tr("server.um.dv24move.testsAgain"));
            UpdateManager.MailState again = mailTests(job, mailbox, masterPassword, sieve);
            UpdateManager.ok("postqueue -f", 60);
            java.util.List<String> p = before == null ? again.failed() : UpdateManager.mailStateProblems(before, again);
            if (!p.isEmpty()) job.write("    " + String.join(" ", p));
            return p.isEmpty();
        } catch (Exception e) {
            job.write("    " + e.getMessage());
            return false;
        }
    }

    /**
     * The preview of the configuration that the panel would write on a Dovecot 2.4.
     *
     * It is there so that it can be read NOW, while the repository does not have 2.4 yet and there
     * is no hurry. A template seen for the first time on the day the
     * package arrives is a template that gets read in a rush.
     *
     * It writes nothing: it takes the same files the script would write, fills in the
     * real values from the database and hides the password.
     */
    public static JSONObject dovecot24Preview() {
        JSONObject r = new JSONObject().put("success", true);
        try {
            DovecotConfig c = DovecotConfig.fromPanelConfig();
            // Every flavor, of 2.3 and of 2.4: like the script (DovecotConfig).
            boolean pigeonhole = !UpdateManager.sh("pkg query -g %n 'dovecot-pigeonhole*' 'dovecot24-pigeonhole*' 2>/dev/null", 15).isBlank();
            JSONArray file = new JSONArray();
            for (var f : DovecotConfig.file24()) {
                String text = f.content()
                        .replace("${DB_USER}", c.getDbUser())
                        .replace("${DB_NAME}", c.getDbName())
                        .replace("${DB_PASS}", "«" + I18n.tr("server.um.x.dbPassHidden") + "»")
                        .replace("${SIEVE_PROTO}", pigeonhole ? " sieve" : "");
                file.put(new JSONObject().put("path", "/usr/local/etc/dovecot/" + f.path())
                        .put("content", text));
            }
            JSONArray ver = new JSONArray();
            for (String[] v : DovecotConfig.checks24())
                ver.put(new JSONObject().put("state", v[0]).put("setting", v[1]).put("note", v[2]));
            return r.put("file", file).put("checks", ver)
                    .put("dbName", c.getDbName()).put("dbUser", c.getDbUser())
                    .put("pigeonhole", pigeonhole)
                    .put("installedVersion", UpdateManager.sh("pkg query -e '%o = \"mail/dovecot\" || %o = \"mail/dovecot24\"' %v 2>/dev/null | head -1", 20))
                    .put("caveat", I18n.tr("server.um.dovecot24Preview.1"));
        } catch (Exception e) {
            return new JSONObject().put("success", false)
                    .put("error", I18n.tr("server.um.dovecot24Preview.2", java.util.Map.of("message", ErrorText.detail("dovecot24Preview", e))));
        }
    }
}
