package org.daemoxcp.mail.webserver;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.logging.Level;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.scripts.*;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONObject;

/**
 * The services, as the handlers drive them: their switch in rc.conf, their commands with a time limit, the steps of
 * a repair's report, the mail configuration written again, and a package installation on the package turn.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Made with it, which it holds in server; it holds
 * this in services.
 */
final class ServiceControl {

    private final SSLMailServer server;

    ServiceControl(SSLMailServer server) {
        this.server = server;
    }

    /**
     * Runs a package installation on the package turn (see
     * PackageQueue): one at a time. If another job is changing the packages, or the list
     * of one that never closed is still there, it does not start and the response says why.
     */
    static JSONObject onPackageTurn(String description, java.util.function.Supplier<JSONObject> work) {
        String id = "install-" + System.nanoTime();
        String refusal = org.daemoxcp.mail.system.PackageQueue.take(id, description);
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal).put("message", refusal);
        try { return work.get(); }
        finally { org.daemoxcp.mail.system.PackageQueue.release(id); }
    }

    void regenerateMailConfigs() {
        // In the web part no script: it asks the root part, which builds it from the rechecked MySQL names.
        if (server.mode == SSLMailServer.Mode.WEB_PART) {
            server.partsRelay.askRoot("mail-folders");
            return;
        }
        try {
            if (Main.mailDatabase != null && Main.mysqlAvailable) {
                String script = new ConfigRegeneratorScript(Main.mailDatabase).getScriptContent();
                // The script's warnings in the log: before, the output was thrown away, and nobody saw a file
                // with several names left as it was (SafeOwnership, finding 252) or a mailbox with the wrong
                // name.
                for (String line : executeScript(script, "config_regen").split("\n"))
                    if (line.startsWith("WARNING") || line.startsWith("[WARNING]") || line.startsWith("[ERROR]"))
                        SSLMailServer.LOGGER.warning("[ConfigRegenerator] " + line);
            }
        } catch (Exception e) {
            SSLMailServer.LOGGER.log(Level.WARNING, "Failed to regenerate mail configs", e);
        }
        // Of a mailbox or a domain just deleted: its forwards and filters must not wait for the next one with that address
        org.daemoxcp.mail.system.SieveRulesLeftBehind.sweepNow();
    }

    boolean executeServiceCommand(String service, String action) {
        SSLMailServer.LOGGER.info("[EXEC] Running: service " + service + " " + action);
        // Shell.run: until 15/12/2026 the output was read to its end before the wait of 30 seconds, so a service that
        // hung held the page for good and the limit never fired
        java.time.Duration limit = java.time.Duration.ofSeconds(30);
        org.daemoxcp.mail.util.Shell.Result r = service.equals("nginx") && action.equals("reload")
                ? org.daemoxcp.mail.system.NginxReload.run(limit, action)
                : org.daemoxcp.mail.util.Shell.run(limit, "service", service, action);
        if (r.timedOut()) {
            SSLMailServer.LOGGER.warning("[EXEC] Timeout after 30 s: stopped");
            return false;
        }
        SSLMailServer.LOGGER.info("[EXEC] Exit code: " + r.exitCode());
        if (!r.output().isBlank()) SSLMailServer.LOGGER.info("[EXEC] Output: " + r.output().trim());
        return r.success();
    }

    private String executeScript(String scriptContent, String scriptName) throws Exception {
        String jarDir = server.getJarDirectory();
        Path scriptPath = Paths.get(jarDir, "install_scripts", "install_" + scriptName + ".sh");
        Files.createDirectories(scriptPath.getParent());
        Files.writeString(scriptPath, scriptContent);
        scriptPath.toFile().setExecutable(true);

        // Built here, not with Shell.run: the configuration script has no time limit on purpose, because cut in the
        // middle it would leave the mail configuration half written
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", scriptPath.toString());
        org.daemoxcp.mail.util.Shell.applyPath(pb);
        pb.redirectErrorStream(true);
        StringBuilder output = new StringBuilder();
        int exitCode;
        org.daemoxcp.mail.util.LinkKept links = org.daemoxcp.mail.util.LinkKept.before(pb.command());
        String lost;
        try {
            Process process = pb.start();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.append(line).append("\n");
                }
            }
            exitCode = process.waitFor();
        } finally {
            lost = links.after();
        }
        if (lost != null) throw new RuntimeException(lost);
        if (exitCode != 0) {
            throw new RuntimeException("Script failed with exit code " + exitCode + "\n" + output);
        }

        return output.toString();
    }

    boolean isSysrcYes(String key) {
        return org.daemoxcp.mail.util.RcValue.on(org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "/usr/sbin/sysrc", "-n", key).output());
    }

    /** Is the service running (ServiceState: its status exits with 0 within 5 seconds)? */
    boolean isServiceRunning(String name) {
        return org.daemoxcp.mail.system.ServiceState.running(name);
    }

    JSONObject sysrcSet(String key, String value) {
        JSONObject r = new JSONObject();
        try {
            org.daemoxcp.mail.util.Shell.Result run = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10), "/usr/sbin/sysrc", key + "=" + value);
            r.put("success", run.success());
            r.put("message", run.success() ? "OK: " + key + "=" + value : "sysrc exit=" + run.exitCode());
            r.put("output", run.output());
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("sysrcSet", e))));
        }
        return r;
    }

    JSONObject serviceCommand(String svc, String cmd, int timeoutSeconds) {
        JSONObject r = new JSONObject();
        try {
            org.daemoxcp.mail.util.Shell.Result run = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(timeoutSeconds), "/usr/sbin/service", svc, cmd);
            String out = run.timedOut()
                    ? I18n.tr("server.cmd.timedOut", Map.of("what", "service " + svc + " " + cmd, "s", String.valueOf(timeoutSeconds)))
                    : run.output();
            boolean ok = run.success();
            r.put("success", ok);
            r.put("message", ok ? I18n.tr("server.service.cmdOk", java.util.Map.of("svc", String.valueOf(svc), "cmd", String.valueOf(cmd))) : "service " + svc + " " + cmd + " exit=" + run.exitCode());
            r.put("output", out);
        } catch (Exception e) {
            r.put("success", false);
            r.put("message", I18n.tr("server.errorWith", Map.of("error", ErrorText.detail("serviceCommand", e))));
        }
        return r;
    }

    JSONObject buildStep(String id, String label, JSONObject result) {
        return new JSONObject()
            .put("id", id)
            .put("label", label)
            .put("success", result.optBoolean("success", false))
            .put("status", "executed")
            .put("message", result.optString("message", ""))
            .put("output", result.optString("output", ""));
    }

    JSONObject buildSkipStep(String id, String reason) {
        return new JSONObject()
            .put("id", id)
            .put("label", reason)
            .put("success", true)
            .put("status", "skipped")
            .put("message", I18n.tr("server.f2bfix.nothingToDo"));
    }

    JSONObject buildErrorStep(String id, String msg) {
        return new JSONObject()
            .put("id", id)
            .put("label", I18n.tr("server.f2bfix.unexpectedError"))
            .put("success", false)
            .put("status", "error")
            .put("message", msg);
    }
}
