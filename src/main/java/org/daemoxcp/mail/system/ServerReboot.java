package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.util.logging.Level;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The server's restart: scheduled, refused while a job runs, cancelled.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class ServerReboot {

    private ServerReboot() {}

    // ===================== jobs in progress =====================

    /**
     * The job running now, in words, or null: the package turn (PackageQueue) or a panel job that has
     * not yet written its end. For the restart, which is not scheduled on top of a half-done job.
     */
    public static String runningWork() {
        String holder = PackageQueue.holder();
        if (holder != null) return holder;
        String left = interrupted();
        if (left != null) return left;
        // Until the end is written the job is running, even with the outcome already set (visibleStatus). One
        // stuck for more than six hours is not a job, it is a defect: it must not prevent the restart forever,
        // which is often the cure.
        long now = System.currentTimeMillis();
        for (UpdateManager.Job j : UpdateManager.JOBS.values()) {
            String v = j.visibleStatus();
            if (("running".equals(v) || "pending".equals(v)) && now - j.startedAt < STUCK_MS)
                return j.type + " (" + j.id + ")";
        }
        return null;
    }

    static final long STUCK_MS = 6 * 3_600_000L;

    /**
     * Started less than six hours ago? What is left of an older one has not been put in order in all that time: it must not
     * prevent the restart for ever. A restart scheduled then is waited for: what is left goes on after it.
     */
    static boolean recent(JSONObject job, long now) {
        try {
            return now - java.time.Instant.parse(job.optString("startedUtc")).toEpochMilli() < STUCK_MS;
        } catch (java.time.format.DateTimeParseException e) {
            return false;
        }
    }

    /**
     * A job that was interrupted: within half a minute the panel puts back in order what it had changed, and goes on with
     * it (LockRecovery.watchOnce). A restart scheduled meanwhile would cut it a second time, and then it waits for a person.
     */
    static String interrupted() {
        for (JSONObject job : java.util.List.of(PackageQueue.runningRecord(), JobResume.left()))
            if (recent(job, System.currentTimeMillis())) return I18n.forReader(job.optString("description")) + " (" + job.optString("id") + ")";
        return VersionJump.goesOnByItself() ? I18n.tr("server.um.jump.turn") : null;
    }

    /**
     * Whether the server needs a restart, for every page of the panel (the strip at the top): light reads,
     * without freebsd-update or pkg. Also a restart already scheduled, so that it can be canceled.
     */
    public static JSONObject rebootState() {
        String installedKernel = UpdateManager.sh("freebsd-version -k 2>/dev/null", 10).trim();
        String runningKernel = UpdateManager.sh("uname -r 2>/dev/null", 10).trim();
        java.time.Instant boot = PanelInfo.bootTime(UpdateManager.sh("sysctl -n kern.boottime 2>/dev/null", 10));
        long installedAt = 0;
        String to = "";
        try {
            if (Files.isRegularFile(FreebsdPatches.osPatchState)) {
                JSONObject st = new JSONObject(Files.readString(FreebsdPatches.osPatchState));
                installedAt = st.optLong("installedAt", 0);
                to = st.optString("to", "");
            }
        } catch (Exception e) {
            UpdateManager.LOGGER.log(Level.FINE, "os-patch state unreadable", e);
        }
        JSONObject r = OsPatch.rebootState(installedKernel, runningKernel, installedAt, boot, to);
        RestartLock.forget();
        RestartLock.State lock = RestartLock.current();
        r.put("scheduled", lock.scheduled());
        // With the server's own time: the page counts by the browser's clock, which may be another
        if (lock.at() > 0) r.put("at", lock.at()).put("now", System.currentTimeMillis());
        if (!lock.known()) r.put("scheduledUnknown", true);
        return r;
    }

    /**
     * Where a command really is, asked of the system instead of remembered.
     *
     * On 2026-08-31 the restart button restarted nothing because I had written
     * /usr/sbin/shutdown from memory. "daemon" forks and then execs: if the exec fails, the
     * failure happens in the child and the parent exits successfully anyway - so not even the
     * exit code revealed it. The manual does not state the path, so the answer
     * is not choosing between /sbin and /usr/sbin: it is asking.
     */
    private static String commandPath(String name, String... candidates) {
        if (!name.matches("[a-z0-9_-]{1,32}")) return "";
        String v = UpdateManager.sh("command -v \"$1\" 2>/dev/null", 20, name).trim();
        if (v.startsWith("/") && UpdateManager.ok("test -x \"$1\"", 10, v)) return v;
        for (String c : candidates) if (UpdateManager.ok("test -x \"$1\"", 10, c)) return c;
        return "";
    }

    /**
     * Cancels a scheduled restart.
     *
     * On FreeBSD there is no option to cancel: the shutdown(8) manual says
     * "A scheduled shutdown can be canceled by killing the shutdown process (a SIGTERM should
     * suffice)". Beware of "shutdown -c": on Linux it cancels, on FreeBSD it is POWER CYCLE -
     * it switches the machine off and on again. On 2026-08-31 I wrote it from memory and got it
     * wrong: it is exactly the kind of memory that must be verified before using it.
     */
    public static JSONObject cancelReboot() {
        try {
            String pid = UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null | head -1", 20).trim();
            if (!pid.matches("[0-9]{1,7}")) pid = UpdateManager.sh("/bin/pgrep -U 0 -j none -f '/shutdown -r' 2>/dev/null | head -1", 20).trim();
            if (!pid.matches("[0-9]{1,7}"))
                return new JSONObject().put("success", true).put("existedBefore", false)
                        .put("note", I18n.tr("server.um.cancelReboot.1"));
            String line = UpdateManager.sh("ps -o command= -p \"$1\" 2>/dev/null", 20, pid).trim();
            boolean done = UpdateManager.ok("kill \"$1\"", 20, pid);
            // The proof that matters: is the process really gone?
            String still = UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null | head -1", 20).trim();
            boolean via = still.isEmpty();
            if (via) RestartLock.cleared(); else RestartLock.forget();
            return new JSONObject().put("success", via).put("existedBefore", true)
                    .put("pid", pid).put("command", line)
                    .put("note", via
                        ? I18n.tr("server.um.cancelReboot.2", java.util.Map.of("pid", String.valueOf(pid), "line", String.valueOf(line)))
                        : I18n.tr("server.um.cancelReboot.3", java.util.Map.of("still", String.valueOf(still), "still2", String.valueOf(still))))
                    .put("error", via ? "" : I18n.tr("server.um.cancelReboot.4"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("cancelReboot", e));
        }
    }

    /**
     * Server restart from the panel.
     *
     * It is the most irreversible action the panel can perform, and it makes sense only since the
     * panel comes back up on its own: without the rc.d script, pressing this button would mean
     * switching off the only interface you are using it from. That is why, without rc.d enabled,
     * it refuses instead of warning. It also refuses while a job is running (runningWork), which the
     * restart would cut off halfway.
     *
     * The restart is SCHEDULED, not immediate, for two reasons. The first is technical: shutdown
     * with a future time keeps running until the given moment (shutdown(8) manual),
     * so it must be launched detached or the HTTP response would never arrive. The second is human:
     * the minutes before it (one by default, at most 60) are the window to change one's mind, and the
     * panel has a button to cancel it.
     * (On FreeBSD it is canceled by terminating the shutdown process: "-c" is power cycle, not cancel.)
     */
    public static JSONObject restartServer(boolean run, int minutes) {
        JSONObject r = new JSONObject();
        try {
            if (minutes < 0 || minutes > 60) minutes = 1;
            JSONObject os = SystemChecks.operatingSystem();
            r.put("installedKernel", os.optString("installedKernel"))
             .put("runningKernel", os.optString("uname"))
             .put("restartNeeded", os.optBoolean("restartNeeded"))
             .put("minutes", minutes);

            JSONObject startup = PanelBootStart.autoStart();
            boolean rc = startup.optBoolean("installed", false);
            boolean enabled = startup.optBoolean("enabled", false);
            r.put("rcActive", startup.optBoolean("active", false));
            r.put("autoStart", startup);
            if (!(rc && enabled)) {
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.restartServer.1"));
            }

            // What stops: listing it beforehand is better than finding out afterwards.
            JSONArray services = new JSONArray();
            for (String[] cand : UpdateManager.SERVICES) {
                String svc = null;
                for (String c : cand)
                    if (UpdateManager.ok("test -f /usr/local/etc/rc.d/\"$1\" -o -f /etc/rc.d/\"$1\"", 10, c)) { svc = c; break; }
                if (svc == null) continue;
                if (UpdateManager.ok("service \"$1\" status", 20, svc)) services.put(svc);
            }
            r.put("services", services);
            r.put("effect", I18n.tr("server.um.restartServer.2", java.util.Map.of("length", String.valueOf(services.length()))));

            // A running job would be cut off halfway by the restart (a pkg replacing the libraries, a file
            // rewritten without the reload): as long as there is one, the restart is not scheduled. This is
            // already said in the dialog, before the button.
            String busy = runningWork();
            if (busy != null) {
                return r.put("success", false).put("busy", busy)
                        .put("error", I18n.tr("server.restartLock.busy", java.util.Map.of("what", busy)));
            }

            String pending = UpdateManager.sh("ps -axo command | grep '^shutdown ' | head -1", 20).trim();
            r.put("gaScheduled", pending);
            // The manual: "-f  Ignore the presence of the /var/run/noshutdown file". If that
            // file exists, shutdown refuses - and it is better to know that before pressing.
            boolean noshutdown = UpdateManager.ok("test -f /var/run/noshutdown", 10);
            r.put("noshutdown", noshutdown);
            String shPrev = commandPath("shutdown", "/sbin/shutdown", "/usr/sbin/shutdown");
            String dmPrev = commandPath("daemon", "/usr/sbin/daemon", "/sbin/daemon");
            r.put("shutdownPath", shPrev.isEmpty() ? I18n.tr("server.um.restartServer.3") : shPrev)
             .put("daemonPath", dmPrev.isEmpty() ? I18n.tr("server.um.restartServer.3") : dmPrev);
            if (noshutdown)
                r.put("noshutdownWarning", I18n.tr("server.um.restartServer.4"));
            if (!run) return r.put("success", true).put("executed", false);

            String msg = "Restart requested by " + Product.NAME;
            String shutdown = commandPath("shutdown", "/sbin/shutdown", "/usr/sbin/shutdown");
            String daemon = commandPath("daemon", "/usr/sbin/daemon", "/sbin/daemon");
            if (shutdown.isEmpty() || daemon.isEmpty())
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.x.noShutdownCmd", java.util.Map.of("cmd", String.valueOf(shutdown.isEmpty() ? "shutdown" : "daemon"))));
            String logR = "/var/db/daemoxcp-mail/reboot.log";
            UpdateManager.ok("mkdir -p /var/db/daemoxcp-mail", 20);
            UpdateManager.ok("rm -f \"$1\"", 15, logR);
            // Detached: shutdown with a future time does not return until it is time. And with -o
            // instead of just -f, if it refuses it tells someone: the first version sent
            // its output to /dev/null and on 2026-08-31 the restart did not happen without
            // anyone knowing why.
            UpdateManager.ok("\"$1\" -f -o \"$2\" \"$3\" -r +\"$4\" \"$5\"", 30, daemon, logR, shutdown,
                    String.valueOf(minutes), msg);

            // "daemon" exits immediately and successfully regardless: its exit code says
            // nothing about shutdown. The only proof is that the shutdown process EXISTS.
            UpdateManager.ok("sleep 2", 15);
            String pidS = UpdateManager.sh(RestartLock.PGREP + " 2>/dev/null | head -1", 20).trim();
            String output = UpdateManager.sh("cat \"$1\" 2>/dev/null", 20, logR).trim();
            if (!pidS.matches("[0-9]{1,7}")) {
                boolean nosh = UpdateManager.ok("test -f /var/run/noshutdown", 10);
                return r.put("success", false).put("executed", false)
                        .put("output", output)
                        .put("error", I18n.tr("server.um.x.restartNotScheduled")
                            + (nosh ? "  " + I18n.tr("server.um.x.noshutdownCause")
                                    : "")
                            + "  " + (output.isEmpty() ? I18n.tr("server.um.x.shutdownSilent")
                                             : I18n.tr("server.um.x.shutdownWrote", java.util.Map.of("u", String.valueOf(output)))));
            }
            RestartLock.record(pidS, System.currentTimeMillis() + minutes * 60_000L);
            return r.put("success", true).put("executed", true).put("pid", pidS)
                    .put("output", output)
                    .put("note", minutes == 1
                        ? I18n.tr("server.um.x.restartIn.one")
                        : I18n.tr("server.um.x.restartIn.other", java.util.Map.of("n", String.valueOf(minutes))))
                    .put("cancel", I18n.tr("server.um.restartServer.6"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("restartServer", e));
        }
    }
}
