package org.daemoxcp.mail.webserver;

import com.sun.net.httpserver.*;
import java.io.*;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * ClamAV: its health, the signatures, the EICAR test and the repairs it offers.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 2). Made with it, which it holds in server; it holds
 * this in clamavHandlers.
 */
final class ClamavHandlers {

    private final SSLMailServer server;

    ClamavHandlers(SSLMailServer server) {
        this.server = server;
    }

    void handleApiClamavHealth(HttpExchange exchange) throws IOException {
        if (!server.isAuthenticated(exchange)) { server.sendJsonError(exchange, 401, I18n.tr("server.unauthorized")); return; }
        String method = exchange.getRequestMethod();
        JSONObject response = new JSONObject();
        try {
            if ("GET".equals(method)) {
                response = buildClamavHealthReport();
            } else if ("POST".equals(method)) {
                String body = server.readRequestBodyWithLimit(exchange);
                if (body == null) { server.sendJsonError(exchange, 413, I18n.tr("server.requestTooLarge")); return; }
                JSONObject req = new JSONObject(body);
                if (!server.validateCsrfForRequest(exchange, req)) { server.sendCsrfError(exchange); return; }
                String action = req.optString("action", "");
                String clientIp = server.getClientIp(exchange);
                switch (action) {
                    case "install_clamav" -> {
                        JSONObject r = installClamav();
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_INSTALLED" : "CLAMAV_INSTALL_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_freshclam_at_boot" -> {
                        JSONObject r = server.sysrcSet("clamav_freshclam_enable", "YES");
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_FRESHCLAM_ENABLED" : "CLAMAV_FRESHCLAM_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "enable_clamd_at_boot" -> {
                        JSONObject r = server.sysrcSet("clamav_clamd_enable", "YES");
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_CLAMD_ENABLED" : "CLAMAV_CLAMD_ENABLE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "update_db" -> {
                        JSONObject r = runFreshclam();
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_DB_UPDATED" : "CLAMAV_DB_UPDATE_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "start_clamd" -> {
                        JSONObject r = server.serviceCommand("clamav_clamd", "start", 60);
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_CLAMD_STARTED" : "CLAMAV_CLAMD_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "start_freshclam" -> {
                        JSONObject r = server.serviceCommand("clamav_freshclam", "start", 30);
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_FRESHCLAM_STARTED" : "CLAMAV_FRESHCLAM_START_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "ensure_rspamd_antivirus" -> {
                        JSONObject r = ensureRspamdAntivirusConfig();
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "RSPAMD_ANTIVIRUS_CONFIGURED" : "RSPAMD_ANTIVIRUS_CONFIG_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    case "fix_all" -> {
                        JSONObject r = runClamavFixAll();
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_FIX_ALL_OK" : "CLAMAV_FIX_ALL_PARTIAL",
                            clientIp, r.optString("message", ""));
                    }
                    case "test_eicar" -> {
                        JSONObject r = runEicarTest();
                        response = r;
                        server.logAudit(r.optBoolean("success") ? "CLAMAV_EICAR_TEST_OK" : "CLAMAV_EICAR_TEST_FAILED",
                            clientIp, r.optString("message", ""));
                    }
                    default -> {
                        response.put("success", false);
                        response.put("error", I18n.tr("server.badActionNamed", Map.of("action", action)));
                    }
                }
            } else {
                server.sendJsonError(exchange, 405, I18n.tr("server.methodNotAllowed"));
                return;
            }
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", ErrorText.forPage("handleApiClamavHealth", e));
        }
        server.sendJsonResponse(exchange, response);
    }

    private JSONObject buildClamavHealthReport() {
        JSONObject r = new JSONObject();
        JSONArray checks = new JSONArray();

        // 1. ClamAV installed
        boolean installed;
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/pkg", "info", "-e", "clamav");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            installed = p.exitValue() == 0;
        } catch (Exception e) { installed = false; }
        checks.put(server.makeCheck("clamav-installed", I18n.tr("server.clam.checkInstalled"), installed,
            installed ? I18n.tr("server.clam.pkgPresent") : I18n.tr("server.clam.pkgMissing"),
            installed ? null : I18n.tr("server.clam.impactInstalled"),
            installed ? null : "install_clamav",
            I18n.tr("server.runs", Map.of("command", "pkg install -y clamav"))));

        // 2. freshclam enabled at boot
        boolean freshclamEnabledBoot = server.isSysrcYes("clamav_freshclam_enable");
        checks.put(server.makeCheck("freshclam-enabled-boot", I18n.tr("server.clam.checkFreshclamBoot"),
            freshclamEnabledBoot,
            freshclamEnabledBoot ? "clamav_freshclam_enable=YES" : I18n.tr("server.clam.freshclamNoBoot"),
            freshclamEnabledBoot ? null : I18n.tr("server.clam.impactFreshclamBoot"),
            (freshclamEnabledBoot || !installed) ? null : "enable_freshclam_at_boot",
            "sysrc clamav_freshclam_enable=YES"));

        // 3. clamd enabled at boot
        boolean clamdEnabledBoot = server.isSysrcYes("clamav_clamd_enable");
        checks.put(server.makeCheck("clamd-enabled-boot", I18n.tr("server.clam.checkClamdBoot"),
            clamdEnabledBoot,
            clamdEnabledBoot ? "clamav_clamd_enable=YES" : I18n.tr("server.clam.clamdNoBoot"),
            clamdEnabledBoot ? null : I18n.tr("server.clam.impactClamdBoot"),
            (clamdEnabledBoot || !installed) ? null : "enable_clamd_at_boot",
            "sysrc clamav_clamd_enable=YES"));

        // 4. Virus databases present (look for .cvd, .cld, .cud -- all the ClamAV formats)
        boolean dbPresent = false;
        long dbAgeDays = -1;
        try {
            java.nio.file.Path dbDir = java.nio.file.Paths.get("/var/db/clamav");
            if (java.nio.file.Files.isDirectory(dbDir)) {
                try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.walk(dbDir, 2)) {
                    java.util.List<java.nio.file.Path> dbFiles = s
                        .filter(p -> {
                            String n = p.getFileName().toString().toLowerCase();
                            // ClamAV signature formats: .cvd (compressed), .cld (downloaded),
                            // .cud (compressed updates), .hdb, .ndb, .ldb, .fp
                            return (n.endsWith(".cvd") || n.endsWith(".cld") || n.endsWith(".cud"))
                                && (n.startsWith("main") || n.startsWith("daily") || n.startsWith("bytecode"));
                        }).collect(java.util.stream.Collectors.toList());
                    if (!dbFiles.isEmpty()) {
                        dbPresent = true;
                        java.time.Instant newest = dbFiles.stream()
                            .map(p -> { try { return java.nio.file.Files.getLastModifiedTime(p).toInstant(); } catch (Exception e) { return java.time.Instant.EPOCH; } })
                            .max(java.time.Instant::compareTo).orElse(java.time.Instant.EPOCH);
                        dbAgeDays = java.time.Duration.between(newest, java.time.Instant.now()).toDays();
                    }
                }
            }
        } catch (Exception ignored) {}
        // Fallback: if clamd answers clamdscan, the DB is there even if we do not recognise its files
        if (!dbPresent) {
            try {
                // TODO: migrate to Shell.run when touched
                ProcessBuilder pb = new ProcessBuilder("/usr/local/bin/clamdscan", "--version");
                org.daemoxcp.mail.util.Shell.applyPath(pb);
                pb.redirectErrorStream(true);
                Process p = pb.start();
                String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
                // clamdscan --version returns info on clamd including the database version
                // e.g.: "ClamAV 1.5.1/27582/Wed May 14 ..."
                if (out.contains("/") && out.matches("(?s).*\\d+/.*")) {
                    dbPresent = true;
                    // estimated age 0 because clamd answers correctly
                    if (dbAgeDays < 0) dbAgeDays = 0;
                }
            } catch (Exception ignored) {}
        }
        String dbStatus = dbPresent
            ? I18n.tr("server.clam.dbFound", Map.of("days", dbAgeDays))
            : I18n.tr("server.clam.dbNone");
        boolean dbOk = dbPresent && dbAgeDays <= 7;
        checks.put(server.makeCheck("clamav-db", I18n.tr("server.clam.checkDb"),
            dbOk,
            dbPresent
                ? (dbAgeDays > 7 ? I18n.tr("server.clam.dbOld", Map.of("status", dbStatus)) : dbStatus)
                : dbStatus,
            dbOk ? null
                : (dbPresent ? I18n.tr("server.clam.impactDbOld")
                             : I18n.tr("server.clam.impactDbMissing")),
            (dbOk || !installed) ? null : "update_db",
            I18n.tr("server.clam.fixDb")));

        // 5. clamd running
        boolean clamdRunning = server.isServiceRunning("clamav_clamd");
        checks.put(server.makeCheck("clamd-running", I18n.tr("server.clam.checkClamdRunning"),
            clamdRunning,
            clamdRunning ? I18n.tr("server.clam.clamdRunning")
                         : (dbPresent ? I18n.tr("server.serviceStopped") : I18n.tr("server.clam.clamdNoDb")),
            clamdRunning ? null
                : I18n.tr("server.clam.impactClamdRunning"),
            (clamdRunning || !installed || !dbPresent) ? null : "start_clamd",
            I18n.tr("server.clam.fixClamdRunning")));

        // 6. freshclam running (auto-update) -- strict check
        boolean freshclamRunning = server.isServiceRunning("clamav_freshclam");
        // Log analysis: look for "is up to date" or "downloading" in the last 48h
        FreshclamLogStatus fcLog = analyzeFreshclamLog();
        boolean autoUpdateOk = freshclamRunning && fcLog.lastUpdateAgeHours >= 0 && fcLog.lastUpdateAgeHours <= 48;
        String fcStatusText;
        if (!freshclamRunning) {
            fcStatusText = I18n.tr("server.serviceStopped");
        } else if (fcLog.lastUpdateAgeHours < 0) {
            fcStatusText = I18n.tr("server.clam.fcNoUpdates");
        } else if (fcLog.lastUpdateAgeHours <= 2) {
            fcStatusText = I18n.tr("server.clam.fcRecent", Map.of("hours", fcLog.lastUpdateAgeHours));
        } else if (fcLog.lastUpdateAgeHours <= 48) {
            fcStatusText = I18n.tr("server.clam.fcHoursAgo", Map.of("hours", fcLog.lastUpdateAgeHours));
        } else {
            fcStatusText = I18n.tr("server.clam.fcOld", Map.of("days", fcLog.lastUpdateAgeHours / 24));
        }
        if (fcLog.lastErrorMessage != null) {
            fcStatusText += " | " + I18n.tr("server.clam.fcLastError", Map.of("error", fcLog.lastErrorMessage));
        }
        checks.put(server.makeCheck("freshclam-running", I18n.tr("server.clam.checkFreshclamRunning"),
            autoUpdateOk,
            fcStatusText,
            autoUpdateOk ? null
                : (freshclamRunning
                    ? I18n.tr("server.clam.impactFcNotUpdating")
                    : I18n.tr("server.clam.impactFcStopped")),
            (autoUpdateOk || !installed) ? null
                : (freshclamRunning ? "update_db" : "start_freshclam"),
            freshclamRunning ? I18n.tr("server.clam.fixFcForce") : "service clamav_freshclam start"));

        // 7. Rspamd -> ClamAV configured
        boolean rspamdHasAntivirus = false;
        try {
            java.nio.file.Path conf = java.nio.file.Paths.get("/usr/local/etc/rspamd/local.d/antivirus.conf");
            if (java.nio.file.Files.exists(conf)) {
                String c = java.nio.file.Files.readString(conf);
                rspamdHasAntivirus = c.contains("clamav") && c.contains("clamd.sock");
            }
        } catch (Exception ignored) {}
        checks.put(server.makeCheck("rspamd-antivirus", I18n.tr("server.clam.checkRspamd"),
            rspamdHasAntivirus,
            rspamdHasAntivirus ? I18n.tr("server.clam.rspamdOk")
                               : I18n.tr("server.clam.rspamdMissing"),
            rspamdHasAntivirus ? null
                : I18n.tr("server.clam.impactRspamd"),
            (rspamdHasAntivirus || !installed) ? null : "ensure_rspamd_antivirus",
            I18n.tr("server.clam.fixRspamd")));

        boolean allOk = installed && freshclamEnabledBoot && clamdEnabledBoot && dbOk
            && clamdRunning && freshclamRunning && rspamdHasAntivirus;
        r.put("success", true);
        r.put("all_ok", allOk);
        r.put("can_fix_all", !allOk);
        r.put("checks", checks);
        return r;
    }

    /** freshclam status from its log. */
    private static class FreshclamLogStatus {
        /** Age in hours of the latest evidence of an update/check. -1 if none. */
        long lastUpdateAgeHours = -1;
        /** Any recent error message. */
        String lastErrorMessage = null;
    }

    /**
     * Analyses /var/log/clamav/freshclam.log to establish WHETHER freshclam is
     * really updating the databases or has errors. Looks for typical patterns:
     *   - "Time: ... update completed"
     *   - "main.cvd is up to date"
     *   - "Downloading"
     *   - "ERROR:" / "WARNING:"
     */
    private FreshclamLogStatus analyzeFreshclamLog() {
        FreshclamLogStatus result = new FreshclamLogStatus();
        java.nio.file.Path logPath = java.nio.file.Paths.get("/var/log/clamav/freshclam.log");
        if (!java.nio.file.Files.exists(logPath)) return result;

        try {
            // The last 32 KB of the log, read by clamav: /var/log/clamav is its folder, and a link put there in the
            // log's place made root show here a line of any file (LogManager.reader).
            org.daemoxcp.mail.util.Shell.Result tail = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(20),
                    org.daemoxcp.mail.monitoring.LogManager.asReader(logPath.toString(),
                            java.util.List.of("tail", "-c", "32768", "--", logPath.toString())).toArray(String[]::new));
            if (!tail.success()) return result;
            java.util.List<String> lines = new java.util.ArrayList<>(tail.output().lines().toList());
            if (tail.output().length() >= 32 * 1024 && !lines.isEmpty()) lines.remove(0); // the partial first line

            // Search from the last line back to the first for the line showing a successful update or check
            // Positive patterns: "up-to-date", "is up to date", "updated", "Downloading", "Time:"
            // Negative patterns (error): "ERROR:", "Can't download", "Mirror error"
            java.util.regex.Pattern timestampPat = java.util.regex.Pattern.compile(
                "(?:^|\\s)([A-Z][a-z]{2}\\s+\\w+\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2}\\s+\\d{4})"
            );
            String lastErrorLine = null;
            for (int i = lines.size() - 1; i >= 0; i--) {
                String ln = lines.get(i);
                String lower = ln.toLowerCase();
                if (lastErrorLine == null && (lower.contains("error:") || lower.contains("can't download") || lower.contains("mirror error") || lower.contains("warning:"))) {
                    String snippet = ln.length() > 200 ? ln.substring(0, 200) : ln;
                    lastErrorLine = snippet.trim();
                }
                if (lower.contains("up to date") || lower.contains("up-to-date")
                    || lower.contains("updated.") || lower.contains("downloading")
                    || lower.contains("daily.cvd updated") || lower.contains("main.cvd updated")) {
                    // Find a timestamp in the line (look for the pattern "Mon Day HH:MM:SS YYYY" or ISO)
                    java.util.regex.Matcher m = timestampPat.matcher(ln);
                    if (m.find()) {
                        try {
                            // Pattern: "Wed May 14 18:30:00 2026"
                            java.text.SimpleDateFormat dateFormat = new java.text.SimpleDateFormat("EEE MMM d HH:mm:ss yyyy", java.util.Locale.US);
                            java.util.Date d = dateFormat.parse(m.group(1).trim());
                            long diffMs = System.currentTimeMillis() - d.getTime();
                            result.lastUpdateAgeHours = diffMs / (1000L * 60 * 60);
                            break;
                        } catch (Exception ignored) {}
                    }
                    // If it cannot parse the timestamp but the "up to date" line is there,
                    // mark it anyway as "present but age unknown" -> 0 (we assume recent)
                    if (result.lastUpdateAgeHours < 0) result.lastUpdateAgeHours = 0;
                    break;
                }
            }
            result.lastErrorMessage = lastErrorLine;
        } catch (Exception e) {
            SSLMailServer.LOGGER.warning("analyzeFreshclamLog: " + e.getMessage());
        }
        return result;
    }

    private JSONObject installClamav() {
        return SSLMailServer.onPackageTurn(I18n.tr("server.install.jobName", Map.of("component", "ClamAV")), this::runInstallClamav);
    }

    private JSONObject runInstallClamav() {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/pkg", "install", "-y", "clamav");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            boolean done = p.waitFor(300, java.util.concurrent.TimeUnit.SECONDS);
            if (!done) { p.destroyForcibly(); r.put("success", false); r.put("message", I18n.tr("server.install.timeout5")); return r; }
            r.put("success", p.exitValue() == 0);
            r.put("message", p.exitValue() == 0 ? I18n.tr("server.clam.installed") : "pkg install exit=" + p.exitValue());
            r.put("output", out.length() > 4000 ? out.substring(out.length() - 4000) : out);
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runInstallClamav", e))));
        }
        return r;
    }

    private JSONObject runFreshclam() {
        JSONObject r = new JSONObject();
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/local/bin/freshclam", "--foreground", "--stdout");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            boolean done = p.waitFor(600, java.util.concurrent.TimeUnit.SECONDS); // 10 min
            if (!done) { p.destroyForcibly(); r.put("success", false); r.put("message", I18n.tr("server.clam.timeout")); return r; }
            r.put("success", p.exitValue() == 0);
            r.put("message", p.exitValue() == 0 ? I18n.tr("server.clam.dbUpdated") : I18n.tr("server.clam.exit", Map.of("code", String.valueOf(p.exitValue()))));
            r.put("output", out.length() > 4000 ? out.substring(out.length() - 4000) : out);
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runFreshclam", e))));
        }
        return r;
    }

    /**
     * End-to-end EICAR test:
     *  1. Creates a temporary file with the EICAR payload (harmless standard virus)
     *  2. Runs clamdscan on the file
     *  3. Checks that the answer contains "FOUND" (clamd detected the virus)
     *  4. Cleans up the file
     *
     * This confirms that the clamd->clamdscan pipeline works end to end.
     * If it passes, ClamAV really protects. If it fails, there is a concrete problem.
     */
    private JSONObject runEicarTest() {
        JSONObject r = new JSONObject();
        java.nio.file.Path tmp = null;
        try {
            // EICAR standard test string -- recognised by ALL antivirus software, harmless
            String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
            tmp = java.nio.file.Files.createTempFile("eicar-test-", ".txt");
            java.nio.file.Files.writeString(tmp, eicar, java.nio.charset.StandardCharsets.US_ASCII);
            // Perm 644 so the clamav user can read it
            try {
                java.nio.file.Files.setPosixFilePermissions(tmp,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            } catch (Exception ignored) {}

            // Run clamdscan
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/local/bin/clamdscan", "--no-summary", tmp.toString());
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            boolean done = p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
            if (!done) { p.destroyForcibly(); r.put("success", false); r.put("message", I18n.tr("server.clam.scanTimeout")); return r; }
            int exit = p.exitValue();

            // Interpreting the clamdscan exit code:
            //   0 = no virus
            //   1 = VIRUS FOUND (that is what we want!)
            //   2 = error
            if (exit == 1 && out.contains("FOUND") && (out.contains("EICAR") || out.contains("Eicar"))) {
                r.put("success", true);
                r.put("message", "✅ " + I18n.tr("server.clam.eicarOk"));
                r.put("scan_output", out.trim());
                r.put("detected", true);
            } else if (exit == 2) {
                r.put("success", false);
                r.put("message", "❌ " + I18n.tr("server.clam.eicarError"));
                r.put("scan_output", out.trim());
            } else if (exit == 0) {
                r.put("success", false);
                r.put("message", "⚠️ " + I18n.tr("server.clam.eicarMissed"));
                r.put("scan_output", out.trim());
            } else {
                r.put("success", false);
                r.put("message", "❓ " + I18n.tr("server.clam.eicarUnexpected", Map.of("exit", exit)));
                r.put("scan_output", out.trim());
            }
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("runEicarTest", e))));
        } finally {
            if (tmp != null) {
                try { java.nio.file.Files.deleteIfExists(tmp); } catch (Exception ignored) {}
            }
        }
        return r;
    }

    private JSONObject ensureRspamdAntivirusConfig() {
        JSONObject r = new JSONObject();
        try {
            java.nio.file.Path confDir = java.nio.file.Paths.get("/usr/local/etc/rspamd/local.d");
            if (!java.nio.file.Files.isDirectory(confDir)) {
                java.nio.file.Files.createDirectories(confDir);
            }
            java.nio.file.Path conf = confDir.resolve("antivirus.conf");
            String content = ""
                + "# Managed by DaemoxCP Mail: Rspamd → ClamAV\n"
                + "clamav {\n"
                + "  action = \"reject\";\n"
                + "  symbol = \"CLAM_VIRUS\";\n"
                + "  type = \"clamav\";\n"
                + "  servers = \"/var/run/clamav/clamd.sock\";\n"
                + "  scan_mime_parts = true;\n"
                + "  scan_text_mime = false;\n"
                + "  scan_image_mime = false;\n"
                + "}\n";
            // Backup if it exists
            if (java.nio.file.Files.exists(conf)) {
                org.daemoxcp.mail.system.ConfigBackups.copy(conf);
            }
            java.nio.file.Files.writeString(conf, content, java.nio.charset.StandardCharsets.UTF_8);
            // Reload rspamd
            try {
                // TODO: migrate to Shell.run when touched
                ProcessBuilder pb = new ProcessBuilder("/usr/sbin/service", "rspamd", "reload");
                org.daemoxcp.mail.util.Shell.applyPath(pb);
                pb.redirectErrorStream(true);
                Process p = pb.start();
                p.waitFor(15, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) {}
            r.put("success", true);
            r.put("message", I18n.tr("server.clamav.confWritten"));
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("ensureRspamdAntivirusConfig", e))));
        }
        return r;
    }

    /** Runs all the fixes needed for ClamAV in the correct order. */
    private JSONObject runClamavFixAll() {
        JSONObject r = new JSONObject();
        JSONArray steps = new JSONArray();
        boolean anyFailed = false;

        // 1. Install
        boolean installed;
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/pkg", "info", "-e", "clamav");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            installed = p.exitValue() == 0;
        } catch (Exception e) { installed = false; }
        if (!installed) {
            JSONObject res = installClamav();
            steps.put(server.buildStep("install_clamav", I18n.tr("server.clam.step.install"), res));
            if (!res.optBoolean("success")) anyFailed = true;
            installed = res.optBoolean("success");
        } else {
            steps.put(server.buildSkipStep("install_clamav", I18n.tr("server.clam.step.installed")));
        }

        if (!installed) {
            r.put("success", false);
            r.put("steps", steps);
            r.put("message", I18n.tr("server.clam.installFailed"));
            return r;
        }

        // 2. Enable freshclam at boot
        if (!server.isSysrcYes("clamav_freshclam_enable")) {
            JSONObject res = server.sysrcSet("clamav_freshclam_enable", "YES");
            steps.put(server.buildStep("enable_freshclam_boot", I18n.tr("server.step.enableBoot", Map.of("service", "freshclam")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("enable_freshclam_boot", I18n.tr("server.unbound.step.bootAlready", Map.of("service", "freshclam"))));
        }

        // 3. Enable clamd at boot
        if (!server.isSysrcYes("clamav_clamd_enable")) {
            JSONObject res = server.sysrcSet("clamav_clamd_enable", "YES");
            steps.put(server.buildStep("enable_clamd_boot", I18n.tr("server.step.enableBoot", Map.of("service", "clamd")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("enable_clamd_boot", I18n.tr("server.unbound.step.bootAlready", Map.of("service", "clamd"))));
        }

        // 4. Update the database (may take minutes)
        boolean dbPresent = false;
        try {
            java.nio.file.Path dbDir = java.nio.file.Paths.get("/var/db/clamav");
            if (java.nio.file.Files.isDirectory(dbDir)) {
                try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.list(dbDir)) {
                    dbPresent = s.anyMatch(p -> {
                        String n = p.getFileName().toString();
                        return n.endsWith(".cvd") || n.endsWith(".cld");
                    });
                }
            }
        } catch (Exception ignored) {}
        if (!dbPresent) {
            JSONObject res = runFreshclam();
            steps.put(server.buildStep("update_db", I18n.tr("server.clam.step.downloadDb"), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("update_db", I18n.tr("server.clam.step.dbPresent")));
        }

        // 5. Start freshclam
        if (!server.isServiceRunning("clamav_freshclam")) {
            JSONObject res = server.serviceCommand("clamav_freshclam", "start", 30);
            steps.put(server.buildStep("start_freshclam", I18n.tr("server.unbound.step.start", Map.of("service", "freshclam")), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("start_freshclam", I18n.tr("server.unbound.step.running", Map.of("service", "freshclam"))));
        }

        // 6. Start clamd
        if (!server.isServiceRunning("clamav_clamd")) {
            JSONObject res = server.serviceCommand("clamav_clamd", "start", 60);
            steps.put(server.buildStep("start_clamd", I18n.tr("server.clam.step.startClamd"), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("start_clamd", I18n.tr("server.unbound.step.running", Map.of("service", "clamd"))));
        }

        // 7. Configure Rspamd -> ClamAV
        boolean rspamdConfigured = false;
        try {
            java.nio.file.Path conf = java.nio.file.Paths.get("/usr/local/etc/rspamd/local.d/antivirus.conf");
            if (java.nio.file.Files.exists(conf)) {
                String c = java.nio.file.Files.readString(conf);
                rspamdConfigured = c.contains("clamav") && c.contains("clamd.sock");
            }
        } catch (Exception ignored) {}
        if (!rspamdConfigured) {
            JSONObject res = ensureRspamdAntivirusConfig();
            steps.put(server.buildStep("ensure_rspamd_antivirus", I18n.tr("server.clam.step.rspamd"), res));
            if (!res.optBoolean("success")) anyFailed = true;
        } else {
            steps.put(server.buildSkipStep("ensure_rspamd_antivirus", I18n.tr("server.clam.step.rspamdDone")));
        }

        r.put("success", !anyFailed);
        r.put("steps", steps);
        r.put("message", I18n.tr(anyFailed ? "server.unbound.someFailed" : "server.clam.allDone"));
        return r;
    }
}
