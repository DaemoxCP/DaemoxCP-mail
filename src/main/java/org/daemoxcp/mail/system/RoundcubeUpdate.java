package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The webmail's update: the checks before, the copy of its database, the web server's folder moved where it must
 * be, and the steps of the job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class RoundcubeUpdate {

    private RoundcubeUpdate() {}


    /**
     * The ways of copying, from the least privileged to the most powerful. Third column: with which user.
     * One list for both the test copy (testCopy) and the real one (rcDump).
     *
     * --no-tablespaces: without it, the MySQL 8 mysqldump reads the tablespace information and to
     *   do so requires PROCESS, which an application user does not have and must not have.
     * --set-gtid-purged=OFF: if the server has GTIDs enabled, mysqldump in AUTO mode (the
     *   default) wants to record which GTIDs are already applied, and to get them consistent it
     *   runs FLUSH TABLES + FLUSH TABLES WITH READ LOCK, which require RELOAD. No options file
     *   is involved: mysqldump decides it by looking at the server. For a copy to be put back
     *   on the same server that information is not needed, so it is turned off.
     * --skip-lock-all-tables --skip-flush-logs: the other two roads that lead to the same
     *   FLUSH. Turning them off explicitly is the only way to know what is being run.
     * --no-defaults: ignores every options file. It must come first on the command line.
     * root on the socket: last resort, and it always works because root has all the privileges.
     *   It is last on purpose: a copy is made with the minimum necessary, not the maximum possible.
     */
    private static final String[][] COPY_MODES = {
        {"--single-transaction --no-tablespaces --skip-lock-all-tables --skip-flush-logs "
         + "--set-gtid-purged=OFF --routines --triggers", "server.um.dumpMode.full", "app"},
        {"--single-transaction --no-tablespaces --skip-lock-all-tables --skip-flush-logs "
         + "--set-gtid-purged=OFF", "server.um.dumpMode.noRoutines", "app"},
        {"--no-defaults --single-transaction --no-tablespaces --skip-lock-all-tables "
         + "--skip-flush-logs --set-gtid-purged=OFF", "server.um.dumpMode.noDefaults", "app"},
        {"--single-transaction --no-tablespaces --set-gtid-purged=OFF --routines --triggers",
         "server.um.dumpMode.root", "root"},
    };

    /**
     * Credentials of the webmail database, read from config.inc.php.
     *
     * They are not guessed: the authoritative ones are what Roundcube really uses, that is the DSN
     * in its configuration -- roundcube, its own user, after RoundcubeDbUser; the panel's one
     * on servers where the migration has not succeeded yet. The reading is done in Java
     * and not with a chain of grep and sed: nothing to protect in a shell, and the password
     * never goes through a command line. It is the same as RoundcubeDbUser.activeDsn (commented
     * lines excluded, the last assignment wins): the database copy and the migration
     * must see the same connection.
     */
    static JSONObject dsnRoundcube() {
        JSONObject r = new JSONObject().put("ok", false);
        try {
            java.nio.file.Path f = Paths.get(UpdateManager.RC_DIR + "/config/config.inc.php");
            if (!Files.exists(f)) return r.put("error", I18n.tr("server.um.dsnRoundcube.1", java.util.Map.of("rcDir", String.valueOf(UpdateManager.RC_DIR))));
            RoundcubeDbUser.Dsn d = RoundcubeDbUser.activeDsn(Files.readString(f, StandardCharsets.UTF_8));
            if (d == null) return r.put("error", I18n.tr("server.um.dsnRoundcube.2"));
            return new JSONObject().put("ok", true).put("driver", d.driver()).put("user", d.user())
                    .put("pass", d.password()).put("host", d.host()).put("db", d.db());
        } catch (Exception e) {
            return r.put("error", org.daemoxcp.mail.util.ErrorText.detail("RoundcubeUpdate", e));
        }
    }

    /** A catalog query on the webmail database, with the credentials Roundcube itself uses (JDBC). */
    private static String rcQuery(String sql, Object... params) {
        JSONObject d = dsnRoundcube();
        if (!d.optBoolean("ok")) return "";
        String u = d.getString("user"), h = d.getString("host"), db = d.getString("db");
        if (!u.matches("[A-Za-z0-9_]{1,64}") || !db.matches("[A-Za-z0-9_]{1,64}")
                || !h.matches("[A-Za-z0-9._-]{1,128}(:[0-9]{1,5})?")) return "";
        String host = h.contains(":") ? h.substring(0, h.indexOf(':')) : h;
        String port = h.contains(":") ? h.substring(h.indexOf(':') + 1) : "3306";
        return UpdateManager.jdbcRows(host, port, db, u, d.getString("pass"), sql, params);
    }

    /**
     * The "root ...roundcube" lines in the nginx configurations, with the exact position.
     *
     * From 1.7 Roundcube requires the web server to point to the public_html subfolder:
     * all the rest of the installation stops being servable, and that is intended -- it is a
     * protection. But on this server nginx points to the root of the application (the panel
     * itself writes it that way in five places), so after the upgrade the webmail
     * would stop working. It must be found BEFORE, not discovered after.
     */
    static JSONArray nginxRoundcubeRoots() {
        JSONArray outside = new JSONArray();
        String out = UpdateManager.sh("grep -rn '^[[:space:]]*root[[:space:]].*roundcube' "
                + "/usr/local/etc/nginx/ 2>/dev/null", 60);
        for (String line : out.split("\n")) {
            Matcher m = Pattern.compile("^([^:]+):([0-9]+):\\s*root\\s+([^;]+);").matcher(line.trim());
            if (!m.find()) continue;
            String path = m.group(3).trim();
            outside.put(new JSONObject().put("file", m.group(1)).put("line", Integer.parseInt(m.group(2)))
                    .put("root", path)
                    .put("already", path.endsWith("/public_html") || path.endsWith("/public_html/")));
        }
        return outside;
    }

    /** True if the version is 1.7 or later, that is if it requires the public_html root. */
    static boolean wantsPublicHtml(String version) {
        Matcher m = Pattern.compile("^([0-9]+)\\.([0-9]+)").matcher(version == null ? "" : version);
        if (!m.find()) return false;
        int ma = Integer.parseInt(m.group(1)), mi = Integer.parseInt(m.group(2));
        return ma > 1 || (ma == 1 && mi >= 7);
    }

    /**
     * Preliminary checks for the Roundcube major version jump. Read-only, apart from the test copy of the
     * schema (testCopy), removed at once.
     *
     * The delicate point is not the package but the database SCHEMA: 1.7 changes it, and
     * until bin/updatedb.sh is run the webmail does not work. And the schema upgrade
     * cannot be undone, so a copy of the database taken beforehand is needed.
     */
    public static JSONObject roundcubePreflight() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();
        boolean block = false;

        String pkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^roundcube' | head -1", 20);
        String ver = pkg.isEmpty() ? "" : UpdateManager.sh("pkg query %v \"$1\"", 20, pkg);
        String available = pkg.isEmpty() ? "" : UpdateManager.sh("pkg rquery -U %v \"$1\"", 30, pkg);
        r.put("pkg", pkg).put("current", ver).put("available", available);
        if (pkg.isEmpty()) {
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.roundcubePreflight.1"), "block", I18n.tr("server.um.roundcubePreflight.2"));
            block = true;
        } else if (available.isEmpty() || available.equals(ver)) {
            // It is not an obstacle to solve: there is nothing to do. Calling it a "block"
            // and then writing "resolve the red lines" sets the user looking for a fault that
            // does not exist -- and it is the opposite of what the line means to say.
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.roundcubePreflight.1"), "ok",
                    available.isEmpty()
                        ? I18n.tr("server.um.roundcubePreflight.3", java.util.Map.of("pkg", String.valueOf(pkg), "ver", String.valueOf(ver)))
                        : I18n.tr("server.um.x.jvLatest", java.util.Map.of("pkg", String.valueOf(pkg), "cur", String.valueOf(ver))));
            r.put("already", !available.isEmpty()).put("unknown", available.isEmpty());
            block = true;
        } else {
            UpdateManager.addCheck(checks, "pkg", I18n.tr("server.um.roundcubePreflight.1"), "ok", pkg + " " + ver + " -> " + available);
        }

        // The PHP family required by the new version must be the installed one.
        String phpInst = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^php[0-9]+$' | head -1", 20);
        Matcher mp = Pattern.compile("roundcube-php([0-9]+)").matcher(pkg);
        String phpRc = mp.find() ? "php" + mp.group(1) : "";
        boolean phpOk = phpRc.isEmpty() || phpRc.equals(phpInst);
        UpdateManager.addCheck(checks, "php", I18n.tr("server.um.roundcubePreflight.4"), phpOk ? "ok" : "block",
                phpOk ? I18n.tr("server.um.roundcubePreflight.5", java.util.Map.of("p", String.valueOf((phpRc.isEmpty() ? phpInst : phpRc))))
                      : I18n.tr("server.um.roundcubePreflight.6", java.util.Map.of("phpRc", String.valueOf(phpRc), "phpInst", String.valueOf(phpInst))));
        if (!phpOk) block = true;

        // The script that upgrades the schema: without it, the step cannot be completed.
        boolean updatedb = UpdateManager.ok("test -x \"$1\"/bin/updatedb.sh", 15, UpdateManager.RC_DIR)
                        || UpdateManager.ok("test -f \"$1\"/bin/updatedb.sh", 15, UpdateManager.RC_DIR);
        UpdateManager.addCheck(checks, "updatedb", I18n.tr("server.um.roundcubePreflight.7"), updatedb ? "ok" : "block",
                updatedb ? I18n.tr("server.um.x.updatedbPresent", java.util.Map.of("file", String.valueOf(UpdateManager.RC_DIR + "/bin/updatedb.sh")))
                         : I18n.tr("server.um.roundcubePreflight.8", java.util.Map.of("rcDir", String.valueOf(UpdateManager.RC_DIR))));
        if (!updatedb) block = true;

        // Credentials and state of the database, read from Roundcube's configuration.
        JSONObject dsn = dsnRoundcube();
        long tables = 0;
        if (!dsn.optBoolean("ok")) {
            UpdateManager.addCheck(checks, "dsn", I18n.tr("server.um.roundcubePreflight.9"), "block",
                    I18n.tr("server.um.x.rcNoCreds", java.util.Map.of("error", String.valueOf(dsn.optString("error", "")))));
            block = true;
        } else {
            tables = UpdateManager.number(rcQuery(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_SCHEMA_TABLES, dsn.getString("db")));
            r.put("db", dsn.getString("db")).put("dbUser", dsn.getString("user")).put("tables", tables);
            if (tables == 0) {
                UpdateManager.addCheck(checks, "dsn", I18n.tr("server.um.roundcubePreflight.9"), "block",
                        I18n.tr("server.um.x.rcDbNoAnswer", java.util.Map.of("db", String.valueOf(dsn.getString("db")))));
                block = true;
            } else {
                UpdateManager.addCheck(checks, "dsn", I18n.tr("server.um.roundcubePreflight.9"), "ok",
                        I18n.tr("server.um.x.rcDbOk", java.util.Map.of("db", String.valueOf(dsn.getString("db")), "user", String.valueOf(dsn.getString("user")), "tables", String.valueOf(tables))));
            }
        }

        // A way back is not announced: it is tested, now, for real.
        JSONObject test = testCopy();
        String dbName = dsn.optBoolean("ok") ? dsn.getString("db") : "roundcubemail";
        if (!test.optBoolean("ok")) {
            String inherited = inheritedOptions();
            String gtid = gtidState();
            UpdateManager.addCheck(checks, "copy", I18n.tr("server.um.roundcubePreflight.10"), "block",
                    I18n.tr("server.um.x.rcCopyFails", java.util.Map.of("db", String.valueOf(dbName), "error", String.valueOf(test.optString("error"))))
                    + (inherited.isEmpty() ? ""
                       : "  ||  " + I18n.tr("server.um.x.rcDumpOpts", java.util.Map.of("o", String.valueOf(inherited))))
                    + "  ||  " + (gtid.isEmpty() ? I18n.tr("server.um.x.gtidUnreadable")
                       : I18n.tr("server.um.x.serverState", java.util.Map.of("s", String.valueOf(gtid)))));
            block = true;
        } else if ("server.um.dumpMode.root".equals(test.optString("mode"))) {
            UpdateManager.addCheck(checks, "copy", I18n.tr("server.um.roundcubePreflight.10"), "wait",
                    I18n.tr("server.um.x.rcCopyRoot", java.util.Map.of("db", String.valueOf(dbName), "history", String.valueOf(test.optString("history")), "gtid", String.valueOf(gtidState()))));
        } else if (!"server.um.dumpMode.full".equals(test.optString("mode"))) {
            UpdateManager.addCheck(checks, "copy", I18n.tr("server.um.roundcubePreflight.10"), "wait",
                    I18n.tr("server.um.x.rcCopyReduced", java.util.Map.of("db", String.valueOf(dbName), "mode", String.valueOf(I18n.tr(test.getString("mode"))), "history", String.valueOf(test.optString("history")))));
        } else {
            UpdateManager.addCheck(checks, "copy", I18n.tr("server.um.roundcubePreflight.10"), "ok",
                    I18n.tr("server.um.roundcubePreflight.11", java.util.Map.of("dbName", String.valueOf(dbName))));
        }

        // It asks nothing of the reader: it says what the procedure does. Under the yellow "CHECK"
        // label it looked like something still to do, among lines that were all green.
        UpdateManager.addCheck(checks, "opcache", I18n.tr("server.um.roundcubePreflight.12"), "note",
                I18n.tr("server.um.roundcubePreflight.13"));

        // nginx root: from 1.7 it must point to public_html, otherwise the webmail
        // stops working right after the upgrade.
        JSONArray roots = nginxRoundcubeRoots();
        // The right question is not "am I moving to 1.7?" but "does the version I will have require
        // public_html, and does nginx point to it?". A server ALREADY on 1.7 with the old root has
        // the webmail already broken now: asking only about the move I would not notice it, and
        // I would say "must not be touched" precisely in the case where it must be touched at once.
        java.util.List<String> toMove = new ArrayList<>();
        for (int i = 0; i < roots.length(); i++) {
            JSONObject x = roots.getJSONObject(i);
            if (!x.getBoolean("already"))
                toMove.add(x.getString("file") + ":" + x.getInt("line") + " -> " + x.getString("root") + "/public_html");
        }
        boolean demands = wantsPublicHtml(available);
        boolean already17 = wantsPublicHtml(ver);
        boolean serve = demands && !toMove.isEmpty();
        r.put("roots", roots).put("rootChange", serve);
        if (!demands) {
            UpdateManager.addCheck(checks, "root", I18n.tr("server.um.roundcubePreflight.14"), "ok",
                    I18n.tr("server.um.roundcubePreflight.15", java.util.Map.of("available", String.valueOf(available))));
        } else if (roots.length() == 0) {
            UpdateManager.addCheck(checks, "root", I18n.tr("server.um.roundcubePreflight.14"), "block",
                    I18n.tr("server.um.roundcubePreflight.16", java.util.Map.of("available", String.valueOf(available))));
            block = true;
        } else if (toMove.isEmpty()) {
            UpdateManager.addCheck(checks, "root", I18n.tr("server.um.roundcubePreflight.14"), "ok",
                    I18n.tr("server.um.roundcubePreflight.17"));
        } else {
            UpdateManager.addCheck(checks, "root", I18n.tr("server.um.roundcubePreflight.14"), "wait",
                    (already17
                     ? I18n.tr("server.um.roundcubePreflight.18", java.util.Map.of("ver", String.valueOf(ver)))
                     : I18n.tr("server.um.roundcubePreflight.19", java.util.Map.of("available", String.valueOf(available))))
                    + I18n.tr("server.um.x.rcRootFix", java.util.Map.of("n", String.valueOf(toMove.size()), "lines", String.valueOf(String.join(" ; ", toMove)))));
        }

        // The EXACT plan, as in the guided update: what pkg would do upgrading the
        // webmail, computed on a copy of its database with the same locks removed. It is
        // computed only if there really is an update: otherwise there is nothing to sign.
        if (!pkg.isEmpty() && !available.isEmpty() && !available.equals(ver)) {
            JSONObject plan = roundcubePlan(pkg);
            if (SignedPlans.addPlanChecks(checks, plan, java.util.List.of(pkg), java.util.List.of(pkg), block)) block = true;
            r.put("plan", GuidedUpdate.planForCard(plan)).put("signature", plan.optString("signature", ""));
        }

        r.put("success", true).put("checks", checks).put("canProceed", !block).put("blocked", block);
        return r;
    }

    /** The exact plan to upgrade the webmail: the same computation as the guided one. */
    private static JSONObject roundcubePlan(String pkg) {
        return SignedPlans.judged(PackagePlan.planFor(java.util.List.of(pkg), UpdateManager.lockedNames(),
                GuidedUpdate::reasonNotToUnlock, PackageFamilies::installedFamilyTwin));
    }

    /**
     * Moves the nginx root to public_html, as Roundcube requires from 1.7.
     *
     * Line-by-line rewriting and atomic rewrite of the file: no sed, which on BSD
     * behaves differently from what one is used to and has already written a literal "n" in
     * place of a line break in this very project.
     */
    private static String moveNginxRoot(UpdateManager.Job job, String backupDir) {
        JSONArray roots = nginxRoundcubeRoots();
        java.util.List<String> touched = new ArrayList<>();
        try {
            for (int i = 0; i < roots.length(); i++) {
                JSONObject x = roots.getJSONObject(i);
                if (x.getBoolean("already")) continue;
                String file = x.getString("file"), root = x.getString("root");
                if (!UpdateManager.ok("test -f \"$1\"", 10, file)) continue;
                // If public_html is not there, this build does not use it: it is not a fault,
                // and declaring it one would fail a successful upgrade -- which is the way
                // to get rolled back for no reason. The judge remains the final test: if
                // the webmail does not answer, that test says so.
                if (!UpdateManager.ok("test -d \"$1\"/public_html", 10, root)) {
                    job.write(I18n.tr("server.um.moveNginxRoot.1", java.util.Map.of("root", String.valueOf(root))));
                    job.write(I18n.tr("server.um.moveNginxRoot.2"));
                    return "unneeded";
                }
                String name = file.replaceAll(".*/", "");
                UpdateManager.ok("cp -p \"$1\" \"$2\"/nginx-\"$3\" && fsync \"$2\"/nginx-\"$3\"", 30, file, backupDir, name);
                java.util.List<String> lines = Files.readAllLines(Paths.get(file));
                int n = x.getInt("line") - 1;
                if (n < 0 || n >= lines.size()) { job.write(I18n.tr("server.um.moveNginxRoot.3", java.util.Map.of("file", String.valueOf(file), "p", String.valueOf((n + 1))))); return "failed"; }
                String old = lines.get(n);
                if (!old.contains(root)) { job.write("    " + I18n.tr("server.um.x.lineNoLonger", java.util.Map.of("file", String.valueOf(file), "line", String.valueOf((n + 1)), "root", String.valueOf(root)))); return "failed"; }
                // Pointing to a folder that exists is not enough: there must be something to serve.
                if (!UpdateManager.ok("test -f \"$1\"/public_html/index.php", 10, root)) {
                    job.write(I18n.tr("server.um.moveNginxRoot.4", java.util.Map.of("root", String.valueOf(root))));
                    job.write(I18n.tr("server.um.moveNginxRoot.5"));
                    return "failed";
                }
                lines.set(n, old.replace(root + ";", root + "/public_html;"));
                WholeFile.write(Paths.get(file), lines);
                touched.add(file);
                job.write("    " + file + ":" + (n + 1) + "  root -> " + root + "/public_html");
            }
            if (touched.isEmpty()) { job.write(I18n.tr("server.um.moveNginxRoot.6")); return "unneeded"; }

            // Before reloading: does nginx accept this configuration?
            String test = UpdateManager.sh("nginx -t 2>&1", 60);
            boolean good = test.toLowerCase().contains("syntax is ok") && test.toLowerCase().contains("test is successful");
            if (!good) {
                for (String l : test.split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
                for (String f : touched) {
                    String name = f.replaceAll(".*/", "");
                    UpdateManager.ok("cp -p \"$1\"/nginx-\"$2\" \"$3\"", 30, backupDir, name, f);
                }
                job.write(I18n.tr("server.um.moveNginxRoot.7"));
                return "failed";
            }
            job.write(I18n.tr("server.um.moveNginxRoot.8"));
            String svc = PackageFamilies.realServiceName("nginx");
            if (svc == null) { job.write(I18n.tr("server.um.moveNginxRoot.9")); return "failed"; }
            boolean reloadOutcome = UpdateManager.ok("service \"$1\" reload", 60, svc);
            job.write("    " + (reloadOutcome ? I18n.tr("server.um.x.reloadedYes") : I18n.tr("server.um.x.reloadedNo")));
            return reloadOutcome ? "done" : "failed";
        } catch (Exception e) {
            job.write(I18n.tr("server.um.moveNginxRoot.10", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            return "failed";
        }
    }

    /**
     * Can the panel get into MySQL as root through the unix socket?
     *
     * It is tested, not presumed: a trivial query is run and we look at whether it answers. Presuming
     * it would mean offering as a last resort a road that is not there, and finding that out at the
     * moment it is the only one left.
     */
    private static boolean mysqlRootAvailable() {
        return "1".equals(UpdateManager.mysqlRootOut(org.daemoxcp.mail.database.SqlCatalog.MYSQL_ROOT_PING).trim());
    }

    /** mysqldump's connection arguments, according to the user chosen by the mode. */
    private static java.util.List<String> copyConnection(String who, JSONObject dsn) {
        String h = dsn.getString("host");
        String host = h.contains(":") ? h.substring(0, h.indexOf(':')) : h;
        return "root".equals(who)
                ? java.util.List.of("-u", "root", dsn.getString("db"))            // unix socket, no password
                : java.util.List.of("-u", dsn.getString("user"), "-h", host, dsn.getString("db"));
    }

    /** Why mysqldump does that FLUSH: we look at the server, we do not deduce it. */
    private static String gtidState() {
        String r = UpdateManager.mysqlRootOut(org.daemoxcp.mail.database.SqlCatalog.UM_GTID_STATE);
        return r == null ? "" : r.trim();
    }

    /**
     * Where the options I did not ask for come from.
     *
     * "--print-defaults" prints the command line mysqldump really builds for itself, options
     * from the configuration files included. It is needed because an error on a FLUSH TABLES that
     * nobody asked for is incomprehensible until you see who asked for it: and at that point it
     * stops being a mystery and becomes a line in a file.
     */
    private static String inheritedOptions() {
        String o = UpdateManager.sh("mysqldump --print-defaults 2>&1 | tail -2", 30).replace("\n", " ").trim();
        return o.isEmpty() ? "" : o;
    }

    /**
     * Tests the copy BEFORE it is needed, without the data.
     *
     * A way back that has never been traveled is not a way back: it is a hope.
     * Here a mysqldump --no-data is really run, which takes an instant and tests
     * exactly what matters -- that the command is there, that the credentials get in, that the
     * privileges are enough and that the file reaches the end. If this does not pass, there is no
     * point starting: that is what happened on 2026-08-31, discovered at step 2 instead of here.
     */
    private static JSONObject testCopy() {
        String tmp = "/var/db/daemoxcp-mail/test-dump.sql";
        UpdateManager.ok("mkdir -p /var/db/daemoxcp-mail", 20);
        JSONObject d = dsnRoundcube();
        if (!d.optBoolean("ok"))
            return new JSONObject().put("ok", false)
                    .put("error", I18n.tr("server.um.x.credsUnreadable", java.util.Map.of("reason", String.valueOf(d.optString("error", I18n.tr("server.um.x.reasonUnknown"))))));
        // The same check as the real copy's (rcDump): user, database and host must be plain names
        String refused = dsnRefusal(d);
        if (refused != null) return new JSONObject().put("ok", false).put("error", refused);
        if (!UpdateManager.ok("which mysqldump >/dev/null 2>&1", 20))
            return new JSONObject().put("ok", false)
                    .put("error", I18n.tr("server.um.testCopy.1"));
        StringBuilder history = new StringBuilder();
        try {
            for (String[] m : COPY_MODES) {
                if ("root".equals(m[2]) && !mysqlRootAvailable()) {
                    history.append("[").append(I18n.tr(m[1])).append("] ").append(I18n.tr("server.um.x.notTriedRoot")).append("  ");
                    continue;
                }
                JSONObject e = rcDumpOneAttempt(m[0] + " --no-data",
                        copyConnection(m[2], d), "root".equals(m[2]) ? null : d.getString("pass"), tmp);
                if (e.optBoolean("ok"))
                    return new JSONObject().put("ok", true).put("mode", m[1])
                            .put("history", history.toString().trim());
                history.append("[").append(I18n.tr(m[1])).append("] ").append(e.optString("error")).append("  ");
            }
            return new JSONObject().put("ok", false).put("error", history.toString().trim());
        } finally {
            UpdateManager.ok("rm -f \"$1\" \"$1\".err", 20, tmp);
        }
    }

    /**
     * Why the webmail's database user, database and host from config.inc.php cannot go to mysqldump, or null when they
     * can: plain names only. The test copy (testCopy) did not ask before 14/12/2026, the real copy (rcDump) did. Since
     * 16/12/2026 they reach mysqldump as arguments of their own, not inside its command's text: this check stays as a
     * second defence.
     */
    static String dsnRefusal(JSONObject d) {
        String u = d.optString("user"), db = d.optString("db");
        String h = d.optString("host");
        String host = h.contains(":") ? h.substring(0, h.indexOf(':')) : h;
        if (!u.matches("[A-Za-z0-9_]{1,64}") || !db.matches("[A-Za-z0-9_]{1,64}")
                || !host.matches("[A-Za-z0-9._-]{1,128}"))
            return I18n.tr("server.um.rcDump.1", java.util.Map.of("u", String.valueOf(u), "host", String.valueOf(host), "db", String.valueOf(db)));
        return null;
    }

    /**
     * Copy of the webmail database, with the reason for the failure when it fails.
     *
     * The previous version sent stderr to /dev/null and returned true/false: when it did not
     * succeed, the panel only knew that it had not succeeded -- that is, exactly nothing
     * useful. The mysqldump error IS the diagnosis; throwing it away was the worst defect here.
     *
     * Two options deserve an explanation, because they look like details and they are not:
     *  - --no-tablespaces: without it, the MySQL 8 mysqldump queries the tablespace information
     *    and to do so requires the PROCESS privilege, which an application user does not have and
     *    must not have. It is the most common cause of an "Access denied" that has nothing to do
     *    with the tables to copy.
     *  - --routines and --triggers require still more privileges (SHOW_ROUTINE, TRIGGER). On the
     *    Roundcube schema there is none of that, so if the first attempt fails there it is
     *    retried without them, then in the other ways of COPY_MODES -- and that is WRITTEN DOWN,
     *    instead of delivering a poorer copy than the one promised while pretending nothing happened.
     */
    private static JSONObject rcDump(String destination) {
        JSONObject r = new JSONObject().put("ok", false);
        JSONObject d = dsnRoundcube();
        if (!d.optBoolean("ok"))
            return r.put("error", I18n.tr("server.um.x.rcCredsUnreadable", java.util.Map.of("reason", String.valueOf(d.optString("error", I18n.tr("server.um.x.reasonUnknown"))))));
        String refused = dsnRefusal(d);
        if (refused != null) return r.put("error", refused);
        if (!UpdateManager.ok("which mysqldump >/dev/null 2>&1", 20))
            return r.put("error", I18n.tr("server.um.testCopy.1"));

        StringBuilder history = new StringBuilder();
        for (String[] t : COPY_MODES) {
            if ("root".equals(t[2]) && !mysqlRootAvailable()) {
                history.append("[").append(I18n.tr(t[1])).append("] ").append(I18n.tr("server.um.x.notTriedNoRoot")).append("  ");
                continue;
            }
            JSONObject e = rcDumpOneAttempt(t[0], copyConnection(t[2], d),
                    "root".equals(t[2]) ? null : d.getString("pass"), destination);
            if (e.optBoolean("ok")) {
                r.put("ok", true).put("mode", t[1]);
                if (!t[1].equals("server.um.dumpMode.full")) r.put("reduced", history.toString().trim());
                return r;
            }
            history.append("[").append(I18n.tr(t[1])).append("] ").append(e.optString("error")).append("  ");
        }
        return r.put("error", history.toString().trim());
    }

    /** One attempt at the copy of the webmail database. The final marker of mysqldump proves it is complete. */
    private static JSONObject rcDumpOneAttempt(String options, java.util.List<String> connection,
                                                String pass, String dest) {
        JSONObject r = new JSONObject().put("ok", false);
        String err = dest + ".err";
        try {
            // The copy's file, its errors' file, the options of the mode and the connection: each an argument of its
            // own, never inside the script's text (SHELL-VALUES.md).
            java.util.List<String> cmd = new java.util.ArrayList<>(java.util.List.of("sh", "-c",
                    "d=$1; e=$2; shift 2; mysqldump \"$@\" > \"$d\" 2> \"$e\"", "sh", dest, err));
            cmd.addAll(java.util.List.of(options.trim().split("\\s+")));
            cmd.addAll(connection);
            ProcessBuilder pb = new ProcessBuilder(cmd);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            // The password is in the environment and not on the command line: that way it does not show in ps.
            // For the attempt as root there is no password: it gets in through the unix socket.
            if (pass != null && !pass.isEmpty()) pb.environment().put("MYSQL_PWD", pass);
            Process pr = pb.start();
            if (!pr.waitFor(1800, java.util.concurrent.TimeUnit.SECONDS)) {
                org.daemoxcp.mail.util.ProcessStop.force(pr);
                return r.put("error", I18n.tr("server.um.rcDumpOneAttempt.1"));
            }
            String message = UpdateManager.sh("cat \"$1\" 2>/dev/null", 30, err).replace("\n", " ").trim();
            if (pr.exitValue() != 0)
                return r.put("error", message.isEmpty()
                        ? I18n.tr("server.um.x.exitNoMsg", java.util.Map.of("c", String.valueOf(pr.exitValue())))
                        : I18n.tr("server.um.x.exitMsg", java.util.Map.of("c", String.valueOf(pr.exitValue()), "m", String.valueOf(message))));
            // mysqldump ends with "Dump completed": without that line the file is truncated,
            // and a truncated file that looks like a backup is worse than no backup.
            if (!UpdateManager.ok("tail -3 \"$1\" | grep -q 'Dump completed'", 60, dest))
                return r.put("error", I18n.tr("server.um.x.dumpTruncated")
                        + (message.isEmpty() ? "" : " (" + message + ")"));
            UpdateManager.ok("rm -f \"$1\"", 15, err);
            return r.put("ok", true);
        } catch (Exception e) {
            return r.put("error", org.daemoxcp.mail.util.ErrorText.detail("RoundcubeUpdate", e));
        }
    }

    /**
     * @param approvedSignature the signature of the plan that whoever presses has read: the job recomputes the
     *                          plan and starts only if it is the same (see startGuidedUpdate)
     */
    public static JSONObject startRoundcubeUpdate(String approvedSignature) {
        if (!SignedPlans.validSignature(approvedSignature))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.plan.signatureMissing"));
        String id = "rc-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "roundcube");
        return UpdateManager.startResumable(id, j, I18n.tr("server.um.startRoundcubeUpdate.1"), "roundcube-update",
                EverythingUpdate.resumeOne("roundcube", "", approvedSignature),
                () -> runRoundcubeUpdate(j, approvedSignature));
    }

    /**
     * Major version jump of Roundcube.
     *
     * The package is the easy part. The part that breaks is the database SCHEMA: 1.7
     * changes it, and until bin/updatedb.sh is run the webmail does not work. And that change
     * cannot be undone, so the database copy comes before everything else.
     * The other pitfall is OPcache: once the PHP files are updated, php-fpm would keep serving the
     * old code already compiled in memory -- updated on disk, not in service.
     */
    private static void runRoundcubeUpdate(UpdateManager.Job job, String approvedSignature) {
        try {
            roundcubeSteps(job, approvedSignature);
        } finally {
            job.finish();
        }
    }

    /** Where the copies taken before each webmail update are. */
    private static final String COPIES = "/var/db/daemoxcp-mail/roundcube";

    /**
     * The webmail's database brought to its files' version. Roundcube's own script reads the version in the database and
     * applies only what is missing: run again, it finds nothing to do. False if it says an error, which is in the log.
     */
    private static boolean schemaUpdated(UpdateManager.Job job) {
        String out = UpdateManager.sh("cd \"$1\" && php bin/updatedb.sh --package=roundcube --dir=SQL 2>&1", 900, UpdateManager.RC_DIR);
        for (String l : out.split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
        String ol = out.toLowerCase();
        return !(ol.contains("error") || ol.contains("fatal") || ol.contains("failed"));
    }

    /** The newest folder of copies that holds the webmail's configuration, or "" if there is none. */
    private static String newestCopy() {
        try (java.util.stream.Stream<java.nio.file.Path> dirs = Files.list(Paths.get(COPIES))) {
            return dirs.filter(d -> d.getFileName().toString().matches("[0-9]{8}-[0-9]{6}") && Files.isRegularFile(d.resolve("config.inc.php")))
                    .map(java.nio.file.Path::toString).max(java.util.Comparator.naturalOrder()).orElse("");
        } catch (java.io.IOException e) {
            return "";
        }
    }

    /**
     * The rest of a webmail update that was interrupted after its package (23/12/2026): new files over a database still
     * of the version before do not work. The configuration put back if the package had replaced it, the database brought
     * to the files' version, nginx's folder, the owner of the webmail's own folders. php-fpm is restarted by who calls
     * (InterruptedJobRecovery). All in a log of its own, among the others.
     *
     * @return null if the webmail is whole, otherwise why not
     */
    static String finishInterrupted() {
        UpdateManager.Job job = new UpdateManager.Job("rc-" + System.currentTimeMillis(), "roundcube");
        job.status = "running";
        String why = null;
        try {
            String copy = newestCopy();
            job.write(I18n.tr("server.recovery.webmail.title"));
            if (!dsnRoundcube().optBoolean("ok") && !copy.isEmpty()) {
                UpdateManager.ok("cp -p \"$1\"/config.inc.php \"$2\"/config/config.inc.php", 30, copy, UpdateManager.RC_DIR);
                job.write(I18n.tr("server.um.runRoundcubeUpdate.7"));
            }
            if (!dsnRoundcube().optBoolean("ok")) why = dsnRoundcube().optString("error");
            else if (!schemaUpdated(job)) why = I18n.tr("server.recovery.webmail.database", java.util.Map.of("copy", copy.isEmpty() ? "?" : copy + "/roundcube.sql"));
            String pkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^roundcube' | head -1", 20);
            if (why == null && wantsPublicHtml(UpdateManager.sh("pkg query %v \"$1\"", 20, pkg)) && !copy.isEmpty()
                    && "failed".equals(moveNginxRoot(job, copy))) why = I18n.tr("server.recovery.webmail.nginx", java.util.Map.of("copy", copy));
            RoundcubeUser.repairOwnership();
        } catch (RuntimeException e) {
            why = org.daemoxcp.mail.util.ErrorText.detail("RoundcubeUpdate", e);
        }
        job.status = why == null ? "completed" : "error";
        job.errorMessage = why == null ? "" : why;
        if (why != null) job.write(why);
        job.finish();
        return why;
    }

    /** The catalogue has nothing newer for the webmail. False when that could not be read. */
    static boolean nothingNewer() {
        String pkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^roundcube' | head -1", 20);
        return !pkg.isEmpty() && GuidedUpdate.nothingNewer(pkg);
    }

    /** The steps of the Roundcube update, without closing the log: "Update all" uses them too (finding 207). */
    static void roundcubeSteps(UpdateManager.Job job, String approvedSignature) {
        job.status = "running";
        final int TOT = 8;
        // The on-disk list of this job, to lock again in the finally: empty until it is written.
        java.util.List<String> listed = new ArrayList<>();
        String pkg = "", backupDir = "";
        Map<String, Boolean> servicesBefore = UpdateManager.servicesState();
        InstallSideEffects.Watch sideEffects = new InstallSideEffects.Watch();
        SignedPlans.PlanOutcome outcome = null;
        try {
            job.advance(1, TOT);
            job.write(I18n.tr("server.um.runRoundcubeUpdate.1"));
            job.write("");
            job.write(I18n.tr("server.um.runMigration84.1", java.util.Map.of("total", String.valueOf(TOT))));
            JSONObject pf = roundcubePreflight();
            if (!pf.optBoolean("canProceed", false)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runMigration84.3");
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
            pkg = pf.optString("pkg", "");
            long tablesBefore = pf.optLong("tables", 0);
            job.write("  " + pkg + " " + pf.optString("current") + " -> " + pf.optString("available"));
            // The plan that was read is carried out, or nothing is: before the database copy and
            // everything else, so a changed plan leaves nothing behind.
            JSONObject plan = pf.optJSONObject("plan");
            String mismatch = SignedPlans.approvedPlanMismatch(job, plan, pf.optString("signature", null), approvedSignature);
            if (mismatch != null) {
                job.status = "error";
                job.errorMessage = mismatch;
                return;
            }
            job.write("  " + I18n.tr("server.um.x.dbTables", java.util.Map.of("db", String.valueOf(pf.optString("db")), "n", String.valueOf(tablesBefore))));

            job.advance(2, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.2", java.util.Map.of("total", String.valueOf(TOT))));
            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date");
            backupDir = COPIES + "/" + ts;
            if (!UpdateManager.ok("mkdir -p \"$1\"", 30, backupDir)) throw new IllegalStateException("cannot create " + backupDir);
            UpdateManager.ok("cp -p \"$1\"/config/config.inc.php \"$2\"/config.inc.php && fsync \"$2\"/config.inc.php", 30, UpdateManager.RC_DIR, backupDir);
            JSONObject cp = rcDump(backupDir + "/roundcube.sql");
            if (!cp.optBoolean("ok")) {
                job.write("    " + cp.optString("error"));
                throw new IllegalStateException("the database copy did not succeed: I do not go ahead "
                        + "without a way back. The reason is the line above.");
            }
            if (cp.has("reduced")) {
                job.write("    " + I18n.tr("server.um.x.copyReduced", java.util.Map.of("mode", String.valueOf(I18n.tr(cp.optString("mode"))))));
                job.write("    " + I18n.tr("server.um.x.didNotPass", java.util.Map.of("r", String.valueOf(cp.getString("reduced")))));
                job.write(I18n.tr("server.um.runRoundcubeUpdate.3"));
            }
            job.write("    " + I18n.tr("server.um.x.copyVerified", java.util.Map.of("file", String.valueOf(backupDir + "/roundcube.sql"), "kb", String.valueOf(UpdateManager.number(UpdateManager.sh("wc -c < \"$1\"/roundcube.sql", 30, backupDir)) / 1024))));
            job.write(I18n.tr("server.um.runRoundcubeUpdate.4"));

            job.advance(3, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.5", java.util.Map.of("total", String.valueOf(TOT))));
            // The locks the plan removes, not one fewer nor one more; the on-disk list
            // first, and from here on the finally locks again even if the unlocking failed halfway.
            final String rcPkg = pkg;
            listed = SignedPlans.unlockForPlan(job, plan, java.util.List.of());
            // First download and compute again: until the packages are downloaded pkg does not see
            // the file conflicts (see fetchAndRecheck). -U: the same catalog as the plan.
            SignedPlans.Recheck grown = SignedPlans.fetchAndRecheck(job, "pkg upgrade -F -y -U \"$1\" 2>&1", java.util.List.of(pkg), plan,
                    () -> roundcubePlan(rcPkg));
            if (grown.stop() != null) throw org.daemoxcp.mail.util.ShownException.translated(grown.stop());
            plan = grown.plan();
            SignedPlans.PlanWatch watch = SignedPlans.PlanWatch.take(sideEffects);
            StringBuilder cat = new StringBuilder();
            int code = UpdateManager.runLoggedWith(job, "pkg upgrade -y -U \"$1\" 2>&1", 1800, cat, null, pkg);
            // 4 = EX_NEEDRESTART: pkg upgraded itself and stopped there: the same command, once more.
            if (code == 4) {
                job.write(I18n.tr("server.um.runGuidedUpdate.10"));
                code = UpdateManager.runLoggedWith(job, "pkg upgrade -y -U \"$1\" 2>&1", 1800, cat, null, pkg);
            }
            // The comparison before deciding whether to stop: a pkg that ended badly is exactly the case
            // in which the machine may have been left halfway. php-fpm restarts further down.
            outcome = SignedPlans.checkPlanOutcome(job, watch, plan, "Roundcube update", true);
            if (code != 0) throw new IllegalStateException("pkg upgrade exited with code " + code);
            if (outcome.mapsProblem() != null) throw org.daemoxcp.mail.util.ShownException.translated(outcome.mapsProblem());
            for (String m : PkgMessages.messagesAskingForAction(cat.toString())) {
                job.write("    " + I18n.tr("server.um.x.pkgAsks", java.util.Map.of("m", String.valueOf(m.replace("\n", " | ")))));
            }

            job.advance(4, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.6", java.util.Map.of("total", String.valueOf(TOT))));
            // The package may have put a sample config in place of yours.
            JSONObject dsnAfter = dsnRoundcube();
            if (!dsnAfter.optBoolean("ok")) {
                UpdateManager.ok("cp -p \"$1\"/config.inc.php \"$2\"/config/config.inc.php", 30, backupDir, UpdateManager.RC_DIR);
                job.write(I18n.tr("server.um.runRoundcubeUpdate.7"));
            } else job.write("    " + I18n.tr("server.um.x.confIntact"));

            job.advance(5, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.8", java.util.Map.of("total", String.valueOf(TOT))));
            if (!schemaUpdated(job)) {
                throw new IllegalStateException("updatedb.sh reported an error: the database copy is in "
                        + backupDir + "/roundcube.sql");
            }

            job.advance(6, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.9", java.util.Map.of("total", String.valueOf(TOT))));
            String rootOutcome = "unneeded";
            if (pf.optBoolean("rootChange", false)) {
                rootOutcome = moveNginxRoot(job, backupDir);
                if ("failed".equals(rootOutcome))
                    job.write(I18n.tr("server.um.runRoundcubeUpdate.10", java.util.Map.of("backupDir", String.valueOf(backupDir))));
            } else job.write(I18n.tr("server.um.runRoundcubeUpdate.11"));
            boolean rootOk = !"failed".equals(rootOutcome);

            job.advance(7, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.12", java.util.Map.of("total", String.valueOf(TOT))));
            // The package has just set logs and temp back to www:www: they go back to the webmail before
            // php-fpm restarts, not at the end of the job, because the test below already uses them.
            java.util.List<String> given = RoundcubeUser.repairOwnership();
            if (!given.isEmpty())
                job.write(I18n.tr("server.um.runRoundcubeUpdate.ownership", java.util.Map.of("user", RoundcubeUser.USER,
                        "n", String.valueOf(given.size()))));
            String svc = PackageFamilies.realServiceName("php_fpm");
            // php-fpm not restarted, or back up with the same pid: the webmail is still serving the old code.
            boolean phpHeld = false;
            if (svc != null && sideEffects.configChangedByScript()) {
                // A script changed the configuration and the plan did not say so: restarting would
                // put it into effect without anyone having read it (finding 42). As in the guided
                // update, php-fpm stays with the previous one and the reader decides.
                phpHeld = true;
                job.write(I18n.tr("server.drift.restartHeld", java.util.Map.of("list", svc)));
                job.write(I18n.tr("server.drift.restartHeldCost"));
                job.write("      service " + svc + " restart");
            } else if (svc != null) {
                Shell.Result pr = ServiceChecks.configTest(svc);
                if (pr != null && !pr.success()) {
                    // Restarting it with a configuration it refuses would just shut it down.
                    job.write(I18n.tr("server.um.runGuidedUpdate.22", java.util.Map.of("s", svc)));
                    for (String l : pr.outputTrim().split("\n")) if (!l.trim().isEmpty()) job.write("      " + l);
                    job.write(I18n.tr("server.um.runGuidedUpdate.23"));
                    phpHeld = true;
                } else {
                    String pidBefore = ServiceChecks.servicePid(svc);
                    UpdateManager.ok("service \"$1\" restart", ServiceChecks.RESTART_SECONDS, svc);
                    boolean up = ServiceChecks.cameUp(svc);
                    String pidAfter = ServiceChecks.servicePid(svc);
                    job.write("    " + svc + ": " + (up ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMigration84.26"))
                            + (pidBefore.isEmpty() || pidAfter.isEmpty() ? "" : "  (pid " + pidBefore + " -> " + pidAfter + ")"));
                    // The same pid is the previous process still standing: OPcache would serve the old version.
                    if (!up || (!pidBefore.isEmpty() && pidBefore.equals(pidAfter))) phpHeld = true;
                }
            } else job.write(I18n.tr("server.um.runRoundcubeUpdate.13"));

            job.advance(8, TOT);
            job.write("");
            job.write(I18n.tr("server.um.runRoundcubeUpdate.14", java.util.Map.of("total", String.valueOf(TOT))));
            long tablesAfter = UpdateManager.number(rcQuery(org.daemoxcp.mail.database.SqlCatalog.UM_COUNT_SCHEMA_TABLES, pf.optString("db")));
            job.write(I18n.tr("server.um.runRoundcubeUpdate.15", java.util.Map.of("tablesBefore", String.valueOf(tablesBefore), "tablesAfter", String.valueOf(tablesAfter))));
            boolean tabOk = tablesAfter >= tablesBefore;
            if (!tabOk) job.write(I18n.tr("server.um.runRoundcubeUpdate.16"));

            // Does the webmail really answer? It is not enough that the files are updated.
            //
            // And it must be asked OF THE SERVER. Asking the public name you end up talking
            // to what stands in front -- a CDN, a proxy -- and taking its answer for the
            // server's: it happened here, with a Cloudflare 403 mistaken for a webmail
            // fault while nginx had not even seen the request.
            JSONObject pw = RoundcubeDiagnostics.testWebmailOrigin();
            boolean testedWeb = !pw.has("error") || pw.has("code");
            boolean webOk = pw.optBoolean("ok");
            if (!testedWeb) {
                job.write("    " + I18n.tr("server.um.x.webTestNotRun", java.util.Map.of("e", String.valueOf(pw.optString("error")))));
                webOk = true;   // not tested does not mean broken: I do not fail what I have not measured
            } else if (webOk) {
                job.write("    " + I18n.tr("server.um.x.urlAnswersOrigin", java.util.Map.of("url", String.valueOf(pw.optString("url")), "code", String.valueOf(pw.optString("code")))));
            } else {
                job.write("    " + I18n.tr("server.um.x.urlAnswersBad", java.util.Map.of("url", String.valueOf(pw.optString("url")), "code", String.valueOf(pw.optString("code")))));
                if (pw.optBoolean("viaCdn"))
                    job.write(I18n.tr("server.um.runRoundcubeUpdate.17"));
            }

            job.write("");
            boolean fallen = UpdateManager.fallenServices(job, servicesBefore);
            sideEffects.checkListening(job);
            java.util.List<String> problems = SignedPlans.planProblems(outcome);
            problems.addAll(sideEffects.problems());
            if (phpHeld) problems.add(sideEffects.configChangedByScript()
                    ? I18n.tr("server.drift.restartHeldProblem", java.util.Map.of("list", String.valueOf(svc)))
                    : I18n.tr("server.um.runGuidedUpdate.37"));
            if (fallen && problems.isEmpty()) problems.add(I18n.tr("server.um.runGuidedUpdate.37"));

            if (!problems.isEmpty()) {
                job.status = "error";
                problems.add(I18n.tr("server.um.runRoundcubeUpdate.24", java.util.Map.of("backupDir", String.valueOf(backupDir))));
                job.errorMessage = String.join(" ", problems);
            } else if (tabOk && webOk && rootOk) {
                job.status = "completed";
                job.write("");
                // "In service" can be said only if someone has seen it answer. Without that
                // test the job may have gone perfectly well, but the verdict would be greener
                // than the tests I have: so I say so, and you do the check.
                job.write(testedWeb
                        ? I18n.tr("server.um.runRoundcubeUpdate.18")
                        : I18n.tr("server.um.runRoundcubeUpdate.19"));
                if (!testedWeb)
                    job.write(I18n.tr("server.um.runRoundcubeUpdate.20"));
                if ("unneeded".equals(rootOutcome) && pf.optBoolean("rootChange", false))
                    job.write(I18n.tr("server.um.runRoundcubeUpdate.21"));
                job.write(I18n.tr("server.um.runRoundcubeUpdate.22", java.util.Map.of("backupDir", String.valueOf(backupDir))));
                job.write(I18n.tr("server.um.runRoundcubeUpdate.23"));
            } else {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runRoundcubeUpdate.24", java.util.Map.of("backupDir", String.valueOf(backupDir)));
            }
        } catch (Exception e) {
            job.status = "error";
            job.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("RoundcubeUpdate", e);
            // pkg stopped halfway after a script has already written: both are stated.
            for (String p : sideEffects.problems()) job.errorMessage += " " + p;
            if (outcome != null && !outcome.outsidePlan().isEmpty()) job.errorMessage += " " + SignedPlans.divergenceMessage(outcome.outsidePlan());
            job.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            if (!listed.isEmpty() && !SignedPlans.relockListed(job, listed).isEmpty() && "completed".equals(job.status)) {
                job.status = "error";
                job.errorMessage = I18n.tr("server.um.runGuidedUpdate.42");
            }
        }
    }
}
