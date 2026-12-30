package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Map;
import java.util.logging.Level;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.TemporaryFiles;
import org.daemoxcp.mail.util.FileText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The move from MySQL 8.0 to 8.4: the checks before, the move in a job with its copies and the way back.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class Mysql84Move {

    private Mysql84Move() {}


    /** The packages that the migration installs. */
    static final java.util.List<String> MYSQL84_PACKAGES = java.util.List.of("mysql84-server", "mysql84-client");

    /**
     * The mail packages tied to the MySQL client: Postfix and Dovecot in the MySQL flavor, which for Dovecot
     * changes name with the version (dovecot-mysql for 2.3, dovecot24-mysql for 2.4). After the client is
     * replaced, the ones that were there before must still be there: on the VM after a clean install
     * (Dovecot 2.4), on 2026-11-21, the migration looked only for dovecot-mysql, reported it as "MISSING"
     * and ended with an error on a mail system that worked.
     */
    static final java.util.List<String> MAIL_MYSQL_PACKAGES = java.util.List.of("postfix-mysql", "dovecot-mysql", "dovecot24-mysql");

    private static final String MYSQL84_BACKUP = "/var/db/daemoxcp-mail/mysql84";

    /**
     * The panel connects as the application user, not as root: it might not have the
     * permission to read mysql.user. The difference is decisive -- "no account uses
     * mysql_native_password" and "I could not look" produce the same emptiness but
     * mean the opposite, and taking the second for the first means migrating convinced
     * that there is nobody to save.
     */
    private static boolean canReadMysqlUsers() {
        if (!UpdateManager.mysqlRootOut(org.daemoxcp.mail.database.SqlCatalog.UM_CAN_READ_ACCOUNTS).trim().isEmpty()) return true;
        return !UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_CAN_READ_ACCOUNTS).trim().isEmpty();
    }

    /** The read of mysql.user, with the account that manages to do it. */
    private static String usersWithNativePlugin() {
        String q = org.daemoxcp.mail.database.SqlCatalog.UM_NATIVE_PASSWORD_ACCOUNTS;
        String r = UpdateManager.mysqlRootOut(q);
        return r.isEmpty() ? UpdateManager.mysqlOut(q) : r;
    }

    /**
     * Which authentication plugins are in use, with how many accounts each.
     *
     * Saying "nobody uses mysql_native_password" is proving an absence, and an absence is
     * easily mistaken for a silent error. Listing the plugins present is a positive proof:
     * if the sum of the accounts adds up and the names are the expected ones, the read really
     * took place. It also serves to see sha256_password, which is deprecated too.
     */
    private static JSONArray pluginInUse() {
        String q = org.daemoxcp.mail.database.SqlCatalog.UM_AUTH_PLUGINS;
        String out = UpdateManager.mysqlRootOut(q);
        if (out.isEmpty()) out = UpdateManager.mysqlOut(q);
        JSONArray arr = new JSONArray();
        for (String line : out.split("\n")) {
            String t = line.trim();
            int sp = t.lastIndexOf(' ');
            if (sp <= 0) continue;
            arr.put(new JSONObject().put("plugin", t.substring(0, sp).trim())
                    .put("accounts", (int) UpdateManager.number(t.substring(sp + 1))));
        }
        return arr;
    }

    /** The plugins found, in readable form. */
    private static String describePlugin(JSONArray a) {
        if (a.length() == 0) return I18n.tr("server.um.describePlugin.1");
        StringBuilder sb = new StringBuilder();
        int tot = 0;
        for (int i = 0; i < a.length(); i++) {
            JSONObject o = a.getJSONObject(i);
            if (sb.length() > 0) sb.append(", ");
            sb.append(o.getString("plugin")).append(' ').append(o.getInt("accounts"));
            tot += o.getInt("accounts");
        }
        return I18n.tr("server.um.describePlugin.2", java.util.Map.of("sb", String.valueOf(sb), "tot", String.valueOf(tot)));
    }

    // ===================== MySQL 8.0 -> 8.4 migration =====================

    /**
     * Preliminary checks for the switch to MySQL 8.4, all READ-ONLY.
     *
     * On this machine the migration has an obstacle that did not exist on the web panel:
     * Postfix and Dovecot read the virtual mailboxes from the database through the LIBRARY of
     * mysql80-client. If the packages that the repository provides are built against 8.0,
     * replacing that library would leave them without it, and the mail server would not start again.
     * It is not something to find out halfway through the migration: pkg is asked beforehand.
     */
    public static JSONObject mysql84Preflight() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean block = false;

        // --- 1. Where we start from ---
        String srvPkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-server$' | head -1", 20);
        String cliPkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-client$' | head -1", 20);
        r.put("srvPkg", srvPkg).put("cliPkg", cliPkg);
        if (srvPkg.isEmpty()) {
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.mysql84Preflight.1"), "block",
                    I18n.tr("server.um.mysql84Preflight.2"));
            block = true;
        } else if (srvPkg.startsWith("mysql84")) {
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.mysql84Preflight.1"), "ok",
                    I18n.tr("server.um.mysql84Preflight.3", java.util.Map.of("srvPkg", String.valueOf(srvPkg))));
            r.put("alreadyDone", true);
        } else {
            String v = UpdateManager.sh("pkg query %v \"$1\"", 20, srvPkg);
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.mysql84Preflight.1"), "ok",
                    I18n.tr("server.um.mysql84Preflight.4", java.util.Map.of("srvPkg", String.valueOf(srvPkg), "v", String.valueOf(v), "cliPkg", String.valueOf(cliPkg))));
        }

        // --- 2. The target exists ---
        String srv84 = UpdateManager.sh("pkg rquery -U %v mysql84-server 2>/dev/null", 30);
        String cli84 = UpdateManager.sh("pkg rquery -U %v mysql84-client 2>/dev/null", 30);
        r.put("target", srv84);
        if (srv84.isEmpty() || cli84.isEmpty()) {
            UpdateManager.addCheck(checks, "target", I18n.tr("server.um.mysql84Preflight.5"), "block",
                    I18n.tr("server.um.mysql84Preflight.6"));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "target", I18n.tr("server.um.mysql84Preflight.5"), "ok",
                    I18n.tr("server.um.x.my84Avail", java.util.Map.of("s", String.valueOf(srv84), "c", String.valueOf(cli84))));
        }

        // --- 3. THE CRITICAL POINT: who uses the client library, and what it requires from the repository ---
        JSONArray dependents = new JSONArray();
        boolean conflict = false;
        if (!cliPkg.isEmpty()) {
            for (String line : UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 30, cliPkg).split("\n")) {
                String d = line.trim();
                if (!UpdateManager.isValidName(d) || d.equals(srvPkg)) continue;
                // What the repository version of this dependent requires: if it still names
                // mysql80-client, 8.4 does not satisfy it and the package must be rebuilt.
                String deps = UpdateManager.sh("pkg rquery -U %dn \"$1\" 2>/dev/null", 30, d);
                boolean wants80 = deps.contains(cliPkg);
                boolean wants84 = deps.contains("mysql84-client");
                if (wants80 && !wants84) conflict = true;
                dependents.put(new JSONObject().put("name", d)
                        .put("requires", wants84 ? "mysql84-client" : (wants80 ? cliPkg : I18n.tr("server.um.mysql84Preflight.7")))
                        .put("compatible", !wants80 || wants84));
            }
        }
        r.put("dependents", dependents).put("libraryConflict", conflict);
        if (conflict) {
            UpdateManager.addCheck(checks, "library", I18n.tr("server.um.mysql84Preflight.8"), "block",
                    I18n.tr("server.um.mysql84Preflight.9", java.util.Map.of("cliPkg", String.valueOf(cliPkg))));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "library", I18n.tr("server.um.mysql84Preflight.8"),
                    dependents.length() == 0 ? "ok" : "review",
                    dependents.length() == 0
                        ? I18n.tr("server.um.mysql84Preflight.10", java.util.Map.of("cliPkg", String.valueOf(cliPkg)))
                        : I18n.tr("server.um.mysql84Preflight.11", java.util.Map.of("length", String.valueOf(dependents.length()))));
        }

        // --- 4. Is the running process the one from the package? ---
        boolean su = UpdateManager.ok("service mysql-server status", 15);
        String runVer = su ? UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.MAIL_SERVER_VERSION) : "";
        if (!su) {
            UpdateManager.addCheck(checks, "running", I18n.tr("server.um.x.mysqlRunning"), "block",
                    I18n.tr("server.um.mysql84Preflight.12"));
            block = true;
        } else if (runVer.isEmpty()) {
            UpdateManager.addCheck(checks, "running", I18n.tr("server.um.x.mysqlRunning"), "block",
                    I18n.tr("server.um.mysql84Preflight.13"));
            block = true;
        } else {
            String pkgVer = UpdateManager.sh("pkg query %v \"$1\"", 20, srvPkg).split("[_,]")[0];
            boolean matches = pkgVer.isEmpty() || runVer.startsWith(pkgVer);
            UpdateManager.addCheck(checks, "running", I18n.tr("server.um.x.mysqlRunning"), matches ? "ok" : "block",
                    matches ? I18n.tr("server.um.mysql84Preflight.14", java.util.Map.of("runVer", String.valueOf(runVer)))
                             : I18n.tr("server.um.mysql84Preflight.15", java.util.Map.of("runVer", String.valueOf(runVer), "pkgVer", String.valueOf(pkgVer))));
            if (!matches) block = true;
            r.put("runningVersion", runVer);
        }

        // --- 5. my.cnf: options removed in 8.4 ---
        JSONObject cm = CompatibilityChecks.mysqlCompatibility();
        JSONArray issues = cm.optJSONArray("issues");
        if (issues != null && issues.length() > 0) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < issues.length(); i++) sb.append(issues.getJSONObject(i).getString("option")).append(' ');
            UpdateManager.addCheck(checks, "mycnf", I18n.tr("server.um.mysql84Preflight.16"), "block",
                    I18n.tr("server.um.mysql84Preflight.17", java.util.Map.of("p", String.valueOf(sb.toString().trim()))));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "mycnf", I18n.tr("server.um.mysql84Preflight.16"), "ok",
                    I18n.tr("server.um.mysql84Preflight.18"));
        }

        // --- 6. Accounts with the plugin that 8.4 no longer enables ---
        JSONArray nativeOnes = new JSONArray();
        boolean readable = su && !runVer.isEmpty() && canReadMysqlUsers();
        if (readable) {
            for (String l : usersWithNativePlugin().split("\n")) {
                if (!l.trim().isEmpty()) nativeOnes.put(l.trim());
            }
        }
        r.put("nativePasswordUsers", nativeOnes).put("userTableReadable", readable);
        if (readable) r.put("authPlugins", pluginInUse());
        if (!readable) {
            UpdateManager.addCheck(checks, "auth", I18n.tr("server.um.mysql84Preflight.19"), "block",
                    I18n.tr("server.um.mysql84Preflight.20"));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "auth", I18n.tr("server.um.mysql84Preflight.19"), nativeOnes.length() > 0 ? "review" : "ok",
                    nativeOnes.length() == 0
                        ? I18n.tr("server.um.mysql84Preflight.21", java.util.Map.of("p", String.valueOf(describePlugin(pluginInUse()))))
                        : I18n.tr("server.um.x.nativeUsers", java.util.Map.of("n", String.valueOf(nativeOnes.length()), "list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(nativeOnes))))));
        }

        // --- 7. Space for the cold copy ---
        String dataDir = UpdateManager.sh("grep -E '^[[:space:]]*datadir[[:space:]]*=' /usr/local/etc/mysql/my.cnf 2>/dev/null | tail -1 | cut -d= -f2 | tr -d ' '", 15);
        if (dataDir.isEmpty()) dataDir = "/var/db/mysql";
        long dirKb = UpdateManager.number(UpdateManager.sh("du -sk \"$1\" 2>/dev/null | awk '{print $1}'", 120, dataDir));
        long freeKb = UpdateManager.number(UpdateManager.sh("df -k /var/db 2>/dev/null | tail -1 | awk '{print $4}'", 20));
        long needed = (long) (dirKb * 1.15) + 512L * 1024L;
        r.put("dataDir", dataDir).put("dataDirMb", dirKb / 1024).put("freeMb", freeKb / 1024);
        if (dirKb <= 0 || freeKb < needed) {
            UpdateManager.addCheck(checks, "space", I18n.tr("server.um.mysql84Preflight.22"), "block",
                    I18n.tr("server.um.mysql84Preflight.23", java.util.Map.of("p", String.valueOf((needed / 1024)), "p2", String.valueOf((freeKb / 1024)))));
            block = true;
        } else {
            UpdateManager.addCheck(checks, "space", I18n.tr("server.um.mysql84Preflight.22"), "ok",
                    I18n.tr("server.um.x.dataDirSpace", java.util.Map.of("dir", String.valueOf(dataDir), "mb", String.valueOf((dirKb / 1024)), "free", String.valueOf((freeKb / 1024)))));
        }

        // --- 8. Inventory, to compare again at the end of the migration ---
        long schemes = 0, tables = 0, mailboxes = 0;
        if (su && !runVer.isEmpty()) {
            schemes = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_SCHEMATA));
            tables = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_USER_TABLES));
            mailboxes = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_MAILBOXES));
        }
        r.put("schemaCount", schemes).put("tableCount", tables).put("mailboxCount", mailboxes);
        UpdateManager.addCheck(checks, "inventory", I18n.tr("server.um.mysql84Preflight.24"), schemes > 0 ? "ok" : "review",
                schemes > 0 ? I18n.tr("server.um.mysql84Preflight.25", java.util.Map.of("schemas", String.valueOf(schemes), "tables", String.valueOf(tables), "mailboxes", String.valueOf(mailboxes)))
                           : I18n.tr("server.um.mysql84Preflight.26"));

        // --- 9. What stops, and for how long ---
        UpdateManager.addCheck(checks, "services", I18n.tr("server.um.x.servicesInvolved"), "review",
                I18n.tr("server.um.mysql84Preflight.27"));

        // --- 10. The EXACT plan, as in the guided update ---
        // On a copy of the pkg database the current server and client are forgotten (the job
        // removes them with pkg delete -f) and pkg is asked what it would do installing 8.4: what
        // it will really do, dependencies included. It is signed and approved.
        if (!r.optBoolean("alreadyDone", false) && UpdateManager.isValidName(srvPkg) && UpdateManager.isValidName(cliPkg)) {
            JSONObject plan = mysql84Plan(srvPkg, cliPkg);
            if (SignedPlans.addPlanChecks(checks, plan, MYSQL84_PACKAGES,
                    java.util.List.of(srvPkg, cliPkg, MYSQL84_PACKAGES.get(0), MYSQL84_PACKAGES.get(1)), block)) block = true;
            r.put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""));
        }

        r.put("success", true).put("checks", checks)
         .put("canProceed", !block && !r.optBoolean("alreadyDone", false)).put("blocked", block);
        return r;
    }

    /** The exact plan of the migration: remove the current server and client, then install 8.4. */
    private static JSONObject mysql84Plan(String srvPkg, String cliPkg) {
        return SignedPlans.judged(PackagePlan.planRemoveThenInstall(java.util.List.of(srvPkg, cliPkg), MYSQL84_PACKAGES,
                UpdateManager.lockedNames(), GuidedUpdate::reasonNotToUnlock));
    }

    /** Inserts a directive right after [mysqld], if it is not already there. Atomic write. */
    private static boolean addMysqldDirective(String line) {
        try {
            java.nio.file.Path f = org.daemoxcp.mail.util.LinkTarget.of(Paths.get("/usr/local/etc/mysql/my.cnf"));
            java.util.List<String> lines = FileText.lines(f);
            String key = line.split("=")[0].trim();
            for (String r : lines) if (!r.trim().startsWith("#") && r.trim().startsWith(key)) return true;
            java.util.List<String> fresh = new ArrayList<>();
            boolean put = false;
            for (String r : lines) {
                fresh.add(r);
                if (!put && r.trim().equalsIgnoreCase("[mysqld]")) {
                    fresh.add("# added by the panel: in 8.4 mysql_native_password is not active by default");
                    fresh.add(line);
                    put = true;
                }
            }
            if (!put) return false;
            // The new copy next to my.cnf, under a name nobody can guess, then moved over it in one step. Until
            // 16/12/2026 it was written by root at the fixed /tmp/my.cnf.daemoxcp-mail-84: anyone on the server could
            // make that name first, as a link to another file, and root would have written over that file.
            java.nio.file.Path tmp = TemporaryFiles.file(f.getParent(), ".my.cnf.", ".tmp");
            try {
                Files.write(tmp, fresh);
                Files.setPosixFilePermissions(tmp, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
                Files.move(tmp, f, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                return true;
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (Exception e) {
            UpdateManager.LOGGER.log(Level.WARNING, "Could not add " + line + " to my.cnf", e);
            return false;
        }
    }

    /** Files and logical bytes of a tree: measured with stat, NEVER with du. */
    private static long[] measure(String dir) {
        long file = UpdateManager.number(UpdateManager.sh("find \"$1\" -type f 2>/dev/null | wc -l", 120, dir));
        long logicalBytes = UpdateManager.number(UpdateManager.sh("find \"$1\" -type f -exec stat -f %z {} + 2>/dev/null | awk '{s+=$1} END {print s+0}'", 120, dir));
        return new long[]{file, logicalBytes};
    }

    /**
     * @param approvedSignature the signature of the plan that whoever presses has read: the job recomputes the
     *                          plan and starts only if it is the same (see startGuidedUpdate)
     */
    public static JSONObject startMysql84Migration(String approvedSignature) {
        if (!SignedPlans.validSignature(approvedSignature))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.signatureMissing"));
        String id = "my84-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "mysql84_migration");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.x.jobMy84"), "mysql84-migration",
                () -> runMigration84(j, approvedSignature));
    }

    /**
     * Migration to MySQL 8.4.
     *
     * Compared with the same operation on the web panel there are two differences that come
     * from the nature of this machine: Postfix and Dovecot read the mailboxes from the database
     * through the client library, so they are stopped BEFORE and checked again AFTER; and the
     * final check is not satisfied with "the service is running" but asks Postfix and
     * Dovecot to actually resolve a mailbox. A service that is up but no longer reads the
     * users is the worst way of looking fine.
     */
    private static void runMigration84(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        final int TOT = 12;
        // The on-disk list of this job, to lock again in the finally: empty until it is written.
        java.util.List<String> listed = new ArrayList<>();
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        SignedPlans.PlanOutcome outcome = null;
        String backupDir = "", dataDir = "/var/db/mysql", srvPkg = "", cliPkg = "";
        boolean mysqlStopped = false, replacedPackages = false, reachedEnd = false;
        boolean postfixWasActive = false, dovecotWasActive = false;
        // The state of the services BEFORE: without this, "not running now" would be taken for
        // "gone down now" even for a service that had never started.
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        long schemesBefore = 0, tablesBefore = 0, mailboxesBefore = 0;
        String testMailbox = "";
        try {
            job.advance(1, TOT);
            job.write("=== " + I18n.tr("server.um.x.jobMy84Title") + " ===");
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.1", java.util.Map.of("total", String.valueOf(TOT))));
            JSONObject pf = mysql84Preflight();
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = pf.optBoolean("alreadyDone", false)
                        ? I18n.tr("server.um.runMigration84.2") : I18n.tr("server.um.runMigration84.3");
                JSONArray ck = pf.optJSONArray("checks");
                for (int i = 0; ck != null && i < ck.length(); i++) {
                    JSONObject c = ck.getJSONObject(i);
                    if (!"ok".equals(c.optString("level")))
                        job.write("  [" + c.optString("level").toUpperCase() + "] " + c.optString("label")
                                + ": " + c.optString("detail"));
                }
                job.write(I18n.tr("server.um.runMigration84.4"));
                return;
            }
            srvPkg = pf.optString("srvPkg", "");
            cliPkg = pf.optString("cliPkg", "");
            dataDir = pf.optString("dataDir", "/var/db/mysql");
            schemesBefore = pf.optLong("schemaCount", 0);
            tablesBefore = pf.optLong("tableCount", 0);
            mailboxesBefore = pf.optLong("mailboxCount", 0);
            testMailbox = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_FIRST_ACTIVE_MAILBOX).trim();
            job.write("  " + srvPkg + " + " + cliPkg + " -> mysql84-server + mysql84-client");
            // The plan that was read is carried out, or nothing is: before stopping the mail.
            JSONObject plan = pf.optJSONObject("plan");
            String mismatch = SignedPlans.approvedPlanMismatch(job, plan, pf.optString("signature", null), approvedSignature);
            if (mismatch != null) {
                job.status = "error";
                job.errorMessage = mismatch;
                return;
            }
            // The packages the plan installs are downloaded and the plan is computed again: until they
            // are in the cache pkg does not see the file conflicts (see fetchAndRecheck). All with the
            // mail still in service: a plan that has grown stops here, without having touched anything.
            final String srv0 = srvPkg, cli0 = cliPkg;
            java.util.List<String> downloads = SignedPlans.planDownloads(plan);
            if (!downloads.isEmpty()) {
                SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg fetch -y -U \"$@\" 2>&1", downloads, plan,
                        () -> mysql84Plan(srv0, cli0));
                if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
                plan = grown.plan();
            }
            // The inventory, the configuration and the addresses listening now, with everything in
            // service: it is what the end is compared against.
            SignedPlans.PlanWatch watch = SignedPlans.PlanWatch.take(sideEffects);
            // The mail packages tied to the MySQL client that are there now: the ones step 6 looks for later.
            java.util.List<String> mailMysqlBefore = new ArrayList<>();
            for (String d : MAIL_MYSQL_PACKAGES) if (UpdateManager.ok("pkg info -e \"$1\"", 20, d)) mailMysqlBefore.add(d);
            job.write(I18n.tr("server.um.runMigration84.5", java.util.Map.of("schemasBefore", String.valueOf(schemesBefore), "tablesBefore", String.valueOf(tablesBefore), "mailboxesBefore", String.valueOf(mailboxesBefore))));
            job.write("  " + (testMailbox.isEmpty()
                    ? I18n.tr("server.um.x.testBoxNone")
                    : I18n.tr("server.um.x.testBox", java.util.Map.of("mailbox", String.valueOf(testMailbox)))));

            job.advance(2, TOT);
            job.write("");
            job.write("[2/" + TOT + "] " + I18n.tr("server.um.x.stopPfDc"));
            postfixWasActive = UpdateManager.ok("service postfix status", 20);
            dovecotWasActive = UpdateManager.ok("service dovecot status", 20);
            if (postfixWasActive) { UpdateManager.ok("service postfix stop", 60); job.write(I18n.tr("server.um.runMigration84.6")); }
            else job.write(I18n.tr("server.um.runMigration84.7"));
            if (dovecotWasActive) { UpdateManager.ok("service dovecot stop", 60); job.write(I18n.tr("server.um.runMigration84.8")); }
            else job.write(I18n.tr("server.um.runMigration84.9"));

            job.advance(3, TOT);
            job.write("");
            job.write("[3/" + TOT + "] " + I18n.tr("server.um.x.stopMysql"));
            UpdateManager.ok("service mysql-server stop", 120);
            boolean down = false;
            for (int i = 0; i < 120; i++) {
                if (!UpdateManager.ok("service mysql-server status", 10) && !UpdateManager.ok("pgrep -qj none -x mysqld", 10)) { down = true; break; }
                try { Thread.sleep(1000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            }
            if (!down) throw new IllegalStateException("MySQL did not stop: a copy taken while the server is running could not be restored");
            mysqlStopped = true;
            job.write("    " + I18n.tr("server.um.x.stoppedConfirmed"));

            job.advance(4, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.10", java.util.Map.of("total", String.valueOf(TOT))));
            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date for the copy");
            backupDir = MYSQL84_BACKUP + "/" + ts;
            if (!UpdateManager.ok("mkdir -p \"$1\"/pkg", 30, backupDir)) throw new IllegalStateException("cannot create " + backupDir);
            UpdateManager.ok("cp -p /usr/local/etc/mysql/my.cnf \"$1\"/my.cnf", 30, backupDir);
            UpdateManager.ok("printf '%s\\n%s\\n' \"$1\" \"$2\" > \"$3\"/packages.txt", 20, srvPkg, cliPkg, backupDir);
            job.write(I18n.tr("server.um.runMigration84.11"));
            UpdateManager.ok("pkg fetch -y -o \"$1\"/pkg \"$2\" \"$3\" >/dev/null 2>&1", 600, backupDir, srvPkg, cliPkg);
            job.write("    " + I18n.tr("server.um.x.pkgsKept", java.util.Map.of("n", String.valueOf(UpdateManager.number(UpdateManager.sh("find \"$1\"/pkg -name '*.pkg' | wc -l", 30, backupDir))))));

            long[] before = measure(dataDir);
            job.write("    " + I18n.tr("server.um.x.copying", java.util.Map.of("dir", String.valueOf(dataDir), "n", String.valueOf(before[0]), "mb", String.valueOf((before[1] / 1024 / 1024)))));
            String cpOut = UpdateManager.sh("cp -Rp \"$1\" \"$2\"/datadir 2>&1; echo EXIT=$?", 1800, dataDir, backupDir);
            int cpCode = -1;
            for (String l : cpOut.split("\n")) {
                if (l.startsWith("EXIT=")) { cpCode = (int) UpdateManager.number(l); continue; }
                if (!l.trim().isEmpty()) job.write("      cp: " + l);
            }
            if (cpCode != 0) throw new IllegalStateException("cp exited with code " + cpCode);
            UpdateManager.ok("sync", 120);
            long[] after = measure(backupDir + "/datadir");
            if (after[0] != before[0] || after[1] != before[1]) {
                throw new IllegalStateException("the copy does not match: " + after[0] + " files / " + after[1]
                        + " bytes against " + before[0] + " / " + before[1]);
            }
            if (!UpdateManager.ok("test -f \"$1\"/datadir/ibdata1", 15, backupDir)) {
                throw new IllegalStateException("ibdata1 is missing from the copy: it is not a data folder that can be restored");
            }
            UpdateManager.ok("printf '%s\\n%s\\n' \"$1\" \"$2\" > \"$3\"/manifest.txt", 20, String.valueOf(before[0]),
                    String.valueOf(before[1]), backupDir);
            job.write(I18n.tr("server.um.runMigration84.12", java.util.Map.of("p", String.valueOf(after[0]), "p2", String.valueOf((after[1] / 1024 / 1024)))));
            job.write(I18n.tr("server.um.runMigration84.13", java.util.Map.of("backupDir", String.valueOf(backupDir))));

            job.advance(5, TOT);
            job.write("");
            job.write("[5/" + TOT + "] " + I18n.tr("server.um.x.replacingPkgs"));
            // The locks the plan removes (current server and client, and the dependencies the
            // plan upgrades), with the on-disk list first: the list also includes 8.4, which is
            // locked at the end. The finally locks again what is there, even if the job stops halfway.
            listed = SignedPlans.unlockForPlan(job, plan, MYSQL84_PACKAGES);
            int delCode = UpdateManager.runLoggedWith(job, "pkg delete -f -y \"$1\" \"$2\" 2>&1", 300, null, null, srvPkg, cliPkg);
            replacedPackages = true;
            // -U: the same catalog the plan was computed on.
            int insCode = delCode != 0 ? -1 : UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 900, null, null, MYSQL84_PACKAGES.toArray(String[]::new));
            if (insCode == 4) {
                job.write(I18n.tr("server.um.runGuidedUpdate.10"));
                insCode = UpdateManager.runLoggedWith(job, "pkg install -y -U \"$@\" 2>&1", 900, null, null, MYSQL84_PACKAGES.toArray(String[]::new));
            }
            // The comparison with the plan before deciding whether to stop: a pkg that ended badly is
            // exactly the case in which the machine may have been left halfway. The services restart
            // further down.
            outcome = SignedPlans.checkPlanOutcome(job, watch, plan, "MySQL 8.4 migration", true);
            if (delCode != 0) throw new IllegalStateException("pkg delete exited with code " + delCode
                    + ": the data is intact, the copy is in " + backupDir);
            if (insCode != 0 || !UpdateManager.ok("pkg info -e mysql84-server", 20) || !UpdateManager.ok("pkg info -e mysql84-client", 20)) {
                throw new IllegalStateException("the 8.4 installation did not succeed: the data is intact, the copy is in " + backupDir);
            }
            if (outcome.mapsProblem() != null) throw org.daemoxcp.mail.util.ShownException.translated(outcome.mapsProblem());

            job.advance(6, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.14", java.util.Map.of("total", String.valueOf(TOT))));
            boolean lost = false;
            for (String d : mailMysqlBefore) {
                boolean c = UpdateManager.ok("pkg info -e \"$1\"", 20, d);
                job.write("    " + d + ": " + (c ? I18n.tr("server.um.x.present") : I18n.tr("server.um.x.missing")));
                if (!c) lost = true;
            }
            if (lost) job.write(I18n.tr("server.um.runMigration84.15"));

            job.advance(7, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.16", java.util.Map.of("total", String.valueOf(TOT))));
            if (UpdateManager.ok("test -f \"$1\"/my.cnf", 15, backupDir)) {
                UpdateManager.ok("cp -p \"$1\"/my.cnf /usr/local/etc/mysql/my.cnf", 30, backupDir);
                UpdateManager.ok("chmod 644 /usr/local/etc/mysql/my.cnf", 15);
                job.write("    " + I18n.tr("server.um.x.mycnfRestored"));
            }
            JSONArray nativeOnes = pf.optJSONArray("nativePasswordUsers");
            if (nativeOnes != null && nativeOnes.length() > 0) {
                job.write("    " + I18n.tr("server.um.x.nativeAdd", java.util.Map.of("n", String.valueOf(nativeOnes.length()))));
                // In Java line by line, NOT with sed: BSD sed does not interpret \n in the
                // replacement and would insert the letter "n" instead of a line break, producing
                // a malformed my.cnf precisely in the step meant to keep any account from
                // being locked out. On this machine the branch does not trigger, but a defect
                // that cannot be seen today is just a defect that is waiting.
                job.write("    " + (addMysqldDirective("mysql-native-password=ON")
                        ? I18n.tr("server.um.runMigration84.17") : I18n.tr("server.um.runMigration84.18")));
            }

            job.advance(8, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.19", java.util.Map.of("total", String.valueOf(TOT))));
            String bin = UpdateManager.sh("which mysqld 2>/dev/null", 15);
            if (bin.isEmpty()) bin = "/usr/local/libexec/mysqld";
            // The path reaches the mysql user's shell as its own "$1" too, never inside its command's text.
            String val = UpdateManager.sh("su -m mysql -c '\"$1\" --validate-config' sh \"$1\" 2>&1", 120, bin);
            if (!val.isEmpty()) {
                for (String l : val.split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
                if (val.toLowerCase().matches("(?s).*(error|unknown variable|aborting).*")) {
                    throw new IllegalStateException("mysqld 8.4 does not accept my.cnf: the data was not touched, "
                            + "the copy is in " + backupDir);
                }
            } else job.write("    " + I18n.tr("server.um.x.acceptedClean"));

            job.advance(9, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.21", java.util.Map.of("total", String.valueOf(TOT))));
            UpdateManager.ok("service mysql-server start", 120);
            String newVer = "";
            for (int i = 0; i < 200; i++) {
                newVer = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.MAIL_SERVER_VERSION).trim();
                if (!newVer.isEmpty()) break;
                try { Thread.sleep(3000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                if (i % 5 == 4) job.write(I18n.tr("server.um.runMigration84.22", java.util.Map.of("p", String.valueOf(((i + 1) * 3)))));
            }
            if (newVer.isEmpty()) throw new IllegalStateException("MySQL 8.4 does not answer: the copy is in " + backupDir);
            mysqlStopped = false;
            job.write("    VERSION() = " + newVer);
            if (!newVer.startsWith("8.4")) throw new IllegalStateException("the running version is " + newVer + ", not an 8.4");

            job.advance(10, TOT);
            job.write("");
            job.write("[10/" + TOT + "] " + I18n.tr("server.um.x.inventory"));
            long sd = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_SCHEMATA));
            long td = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_USER_TABLES));
            long cd = UpdateManager.number(UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_MAILBOXES));
            job.write(I18n.tr("server.um.runMigration84.23", java.util.Map.of("schemasBefore", String.valueOf(schemesBefore), "schemasAfter", String.valueOf(sd), "tablesBefore", String.valueOf(tablesBefore), "tablesAfter2", String.valueOf(td), "mailboxesBefore", String.valueOf(mailboxesBefore), "mailboxesAfter", String.valueOf(cd))));
            boolean inventoryOk = sd >= schemesBefore && td >= tablesBefore && cd >= mailboxesBefore;
            if (!inventoryOk) job.write(I18n.tr("server.um.runMigration84.24", java.util.Map.of("backupDir", String.valueOf(backupDir))));
            else job.write("    " + I18n.tr("server.um.x.inventoryIntact"));

            job.advance(11, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.25", java.util.Map.of("total", String.valueOf(TOT))));
            boolean l1 = UpdateManager.ok("pkg lock -y mysql84-server", 30), l2 = UpdateManager.ok("pkg lock -y mysql84-client", 30);
            job.write("    " + I18n.tr("server.um.x.protect84", java.util.Map.of("s", String.valueOf(l1 ? "ok" : I18n.tr("server.um.x.failedF")), "c", String.valueOf(l2 ? "ok" : I18n.tr("server.um.x.failedF")))));
            if (postfixWasActive) { UpdateManager.ok("service postfix start", 120); job.write("    postfix: " + (UpdateManager.ok("service postfix status", 20) ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26"))); }
            if (dovecotWasActive) { UpdateManager.ok("service dovecot start", 120); job.write("    dovecot: " + (UpdateManager.ok("service dovecot status", 20) ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26"))); }

            job.advance(12, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.27", java.util.Map.of("total", String.valueOf(TOT))));
            // "The service is running" is not enough: after replacing the client library the
            // point is whether Postfix and Dovecot CAN STILL query the database.
            boolean testOk = true;
            // The address ends up inside a command: only what really is an address is
            // accepted. It comes from the database and not from outside, but the validation
            // costs one line and the Dovecot job already had it: treating the same thing
            // twice in two different ways is how an oversight survives.
            if (!testMailbox.isEmpty()
                    && !testMailbox.matches("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}")) {
                job.write(I18n.tr("server.um.runMigration84.28"));
                testMailbox = "";
            }
            if (testMailbox.isEmpty()) {
                job.write(I18n.tr("server.um.runMigration84.29"));
            } else {
                // THIS is the test that counts: postmap queries MySQL through the client
                // library that was just replaced. If it works, the replacement held.
                String mapFile = "/usr/local/etc/postfix/mysql-virtual-mailboxes.cf";
                if (UpdateManager.ok("test -f \"$1\"", 15, mapFile)) {
                    String q = UpdateManager.sh("postmap -q \"$1\" mysql:\"$2\" 2>&1", 60, testMailbox, mapFile);
                    // Looking only for the word "error" was wrong: postmap writes "fatal:",
                    // and the check declared a failure successful while printing the
                    // proof of it. All the forms are recognized, and above all the
                    // answer is required to BE a result: an address, not a message.
                    String ql = q.toLowerCase();
                    boolean pOk = !q.trim().isEmpty()
                            && !ql.contains("error") && !ql.contains("fatal")
                            && !ql.contains("warning") && !ql.contains("not found")
                            && !ql.contains("dlopen") && !ql.contains("unsupported")
                            && !ql.startsWith("postmap:");
                    job.write("    " + (pOk
                            ? I18n.tr("server.um.x.pfQueryYes", java.util.Map.of("mailbox", String.valueOf(testMailbox), "r", String.valueOf(q.trim())))
                            : I18n.tr("server.um.x.pfQueryNo", java.util.Map.of("mailbox", String.valueOf(testMailbox), "r", String.valueOf(q.trim())))));
                    if (!pOk) testOk = false;
                } else {
                    job.write(I18n.tr("server.um.runMigration84.30", java.util.Map.of("mapFile", String.valueOf(mapFile))));
                    testOk = false;
                }

                // This one, instead, proves less than it seems, and that must be said: the
                // userdb here is "static", so doveadm answers without querying the database.
                // It shows that Dovecot is alive and resolves users, not that its SQL passdb
                // works.
                String du = UpdateManager.sh("doveadm user \"$1\" 2>&1 | head -5", 60, testMailbox);
                boolean dOk = du.toLowerCase().contains("uid") || du.toLowerCase().contains("home");
                job.write("    " + (dOk
                        ? I18n.tr("server.um.x.dcResolveYes", java.util.Map.of("mailbox", String.valueOf(testMailbox)))
                        : I18n.tr("server.um.x.dcResolveNo", java.util.Map.of("mailbox", String.valueOf(testMailbox), "r", String.valueOf(du.trim())))));
                if (!dOk) testOk = false;

                // Dovecot's SQL path is tested like this: the same query that is in its
                // dovecot-sql.conf, run with the same credentials.
                String lines = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_ACTIVE_MAILBOX_COUNT, testMailbox).trim();
                boolean sOk = "1".equals(lines);
                job.write("    " + (sOk
                        ? I18n.tr("server.um.x.dcAuthYes", java.util.Map.of("mailbox", String.valueOf(testMailbox)))
                        : I18n.tr("server.um.x.dcAuthNo", java.util.Map.of("mailbox", String.valueOf(testMailbox), "lines", String.valueOf(lines)))));
                if (!sOk) testOk = false;
            }

            job.write("");
            job.write(I18n.tr("server.um.runMigration84.31"));
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            sideEffects.checkListening(job);
            java.util.List<String> problems = SignedPlans.planProblems(outcome);
            problems.addAll(sideEffects.problems());

            reachedEnd = true;
            if (!inventoryOk || !testOk || fallen || lost || !l1 || !l2 || !problems.isEmpty()) {
                job.status = "error";
                problems.add(I18n.tr("server.um.runMigration84.32", java.util.Map.of("backupDir", String.valueOf(backupDir))));
                job.errorMessage = String.join(" ", problems);
            } else {
                job.status = "completed";
                job.write("");
                job.write(I18n.tr("server.um.runMigration84.33", java.util.Map.of("newVer", String.valueOf(newVer))));
                job.write(I18n.tr("server.um.runMigration84.34", java.util.Map.of("backupDir", String.valueOf(backupDir))));
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("Mysql84Move", e);
            for (String p : sideEffects.problems()) job.errorMessage += " " + p;
            if (outcome != null && !outcome.outsidePlan().isEmpty()) job.errorMessage += " " + SignedPlans.divergenceMessage(outcome.outsidePlan());
            job.write("");
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            // Every package on the list that is installed now gets locked: 8.4 if it arrived,
            // 8.0 if the job stopped before removing it, the unlocked dependencies.
            if (!listed.isEmpty() && !SignedPlans.relockListed(job, listed).isEmpty() && "completed".equals(job.status)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runGuidedUpdate.42");
            }
            if (!reachedEnd) {
                if (mysqlStopped && !replacedPackages) {
                    job.write("");
                    job.write(I18n.tr("server.um.runMigration84.35"));
                    UpdateManager.ok("service mysql-server start", 120);
                    if (postfixWasActive) UpdateManager.ok("service postfix start", 120);
                    if (dovecotWasActive) UpdateManager.ok("service dovecot start", 120);
                } else if (replacedPackages) {
                    job.write("");
                    job.write(I18n.tr("server.um.runMigration84.36"));
                    if (!backupDir.isEmpty()) job.write(I18n.tr("server.um.runMigration84.37", java.util.Map.of("backupDir", String.valueOf(backupDir))));
                }
            }
            job.finish();
        }
    }
}
