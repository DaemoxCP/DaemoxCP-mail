package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONObject;

/**
 * FreeBSD's patches of the same release: searched, installed in a job, and the addresses freebsd-update downloads
 * from.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class FreebsdPatches {

    private FreebsdPatches() {}


    // ===================== FreeBSD patches, installed by the panel (finding 185) =====================

    /** The last patch installation done by the panel: it serves to tell, afterwards, whether the restart is missing. */
    static Path osPatchState = Paths.get("/var/db/daemoxcp-mail/system/os-patch.json");
    /** The freebsd-update configuration the panel installs with: see OsPatch.installConfig. */
    static Path osPatchConfig = Paths.get("/var/db/daemoxcp-mail/system/freebsd-update.conf");

    /**
     * Looks for updates to the base system. It DOWNLOADS, it does not install.
     *
     * It is in a separate action precisely because it writes: "freebsd-update fetch" downloads the
     * patches into /var/db/freebsd-update and leaves them there. Installing them is another command, and it
     * requires a restart if it touches the kernel: I do not start that from a button unless it is a
     * decision made by looking at what would change.
     */
    public static JSONObject startSystemUpdateSearch() {
        String id = "osf-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "os-fetch");
        UpdateManager.JOBS.put(id, j);
        Thread t = UpdateManager.localizedThread(j, () -> {
            j.status = "running";
            try {
                j.advance(1, 1);
                j.write(I18n.tr("server.um.startSystemUpdateSearch.1"));
                j.write(I18n.tr("server.um.startSystemUpdateSearch.2"));
                j.write("");
                JSONObject os = SystemChecks.operatingSystem();
                if (!os.optBoolean("updatableWithFreebsdUpdate", false)) {
                    j.status = "error";
                    j.errorMessage = os.optString("updatesNote", I18n.tr("server.um.findSystemUpdates.1"));
                    j.write(I18n.tr("server.um.startSystemUpdateSearch.3", java.util.Map.of("errorMessage", String.valueOf(j.errorMessage))));
                    return;
                }
                j.write(I18n.tr("server.um.x.youAreAt", java.util.Map.of("uname", String.valueOf(os.optString("uname")))));
                j.write(I18n.tr("server.um.startSystemUpdateSearch.4"));
                j.write(I18n.tr("server.um.startSystemUpdateSearch.5"));
                j.write(I18n.tr("server.um.startSystemUpdateSearch.6"));
                j.write("");

                // Heartbeat: without it, a command that downloads for minutes without a newline looks
                // stuck. It is not an embellishment - it is the difference between "it is working" and
                // "it is dead", which could not otherwise be told apart from the log.
                final long start = System.currentTimeMillis();
                final java.util.concurrent.atomic.AtomicBoolean finished =
                        new java.util.concurrent.atomic.AtomicBoolean(false);
                Thread heartbeat = UpdateManager.localizedThread(() -> {
                    try {
                        while (!finished.get()) {
                            Thread.sleep(30000);
                            if (finished.get()) break;
                            j.write(I18n.tr("server.um.startSystemUpdateSearch.7", java.util.Map.of("p", String.valueOf(((System.currentTimeMillis() - start) / 1000)))));
                        }
                    } catch (InterruptedException ignored) { }
                }, "os-fetch-heartbeat");
                heartbeat.setDaemon(true);
                heartbeat.start();

                StringBuilder cat = new StringBuilder();
                int code;
                try {
                    code = UpdateManager.runLogged(j, "freebsd-update --not-running-from-cron fetch 2>&1", 1800, cat);
                } finally {
                    finished.set(true);
                    heartbeat.interrupt();
                }
                String b2 = cat.toString().toLowerCase();
                boolean nobody = b2.contains("no updates needed") || b2.contains("has no updates available");
                j.write("");
                if (code != 0 && !nobody) {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.startSystemUpdateSearch.8", java.util.Map.of("code", String.valueOf(code)));
                    j.write(I18n.tr("server.um.startSystemUpdateSearch.3", java.util.Map.of("errorMessage", String.valueOf(j.errorMessage))));
                    return;
                }
                j.write(nobody
                        ? I18n.tr("server.um.startSystemUpdateSearch.9")
                        : I18n.tr("server.um.startSystemUpdateSearch.10"));
                j.write(I18n.tr("server.um.startSystemUpdateSearch.11", java.util.Map.of("p", String.valueOf(((System.currentTimeMillis() - start) / 1000)))));
                j.status = "completed";
            } catch (Exception e) {
                j.status = "error"; j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
                j.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            } finally { j.finish(); }
        }, "os-fetch");
        t.setDaemon(true);
        t.start();
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /**
     * Installs the updates of the base system: first it downloads them (the ready ones may be old: on
     * the production server they were from 22 October), then the boot environment to go back, then
     * "freebsd-update install", then it checks the versions and says whether a restart is needed.
     *
     * It takes the package turn (PackageQueue): a pkg upgrade and an installation of the base
     * system at the same time step on each other's toes (the system libraries under the packages being
     * updated), and the turn also holds across processes.
     */
    public static JSONObject startOsPatchInstall() {
        String id = "osp-" + System.currentTimeMillis();
        String refusal = PackageQueue.take(id, I18n.tr("server.osPatch.turn"));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        UpdateManager.Job j = new UpdateManager.Job(id, "os-patch");
        UpdateManager.JOBS.put(id, j);
        PackageQueue.start(id, "os-patch", () -> runOsPatchInstall(j));
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    private static void runOsPatchInstall(UpdateManager.Job j) {
        try {
            osPatchSteps(j);
        } finally {
            j.finish();
        }
    }

    /** The steps of the FreeBSD patches, without closing the log: "Update all" uses them too (finding 207). */
    static void osPatchSteps(UpdateManager.Job j) {
        j.status = "running";
        final int TOT = 5;
        try {
            j.advance(1, TOT);
            j.write("=== " + I18n.tr("server.osPatch.title") + " ===");
            j.write("");
            j.write(I18n.tr("server.osPatch.step1", Map.of("total", String.valueOf(TOT))));
            JSONObject os = SystemChecks.operatingSystem();
            if (!os.optBoolean("updatableWithFreebsdUpdate", false))
                throw org.daemoxcp.mail.util.ShownException.translated(os.optString("updatesNote", I18n.tr("server.um.findSystemUpdates.1")));
            String fromUserland = os.optString("userland");
            j.write("    " + I18n.tr("server.osPatch.now", Map.of("userland", fromUserland, "kernel", os.optString("uname"))));
            long freeKb = UpdateManager.number(UpdateManager.sh("df -k / | awk 'NR==2 {print $4}'", 20));
            if (freeKb < 1024L * 1024L)
                throw org.daemoxcp.mail.util.ShownException.of("server.osPatch.noSpace", Map.of("mb", String.valueOf(freeKb / 1024)));
            if (UpdateManager.ok("pgrep -f '/usr/sbin/freebsd-update' >/dev/null", 10))
                throw org.daemoxcp.mail.util.ShownException.of("server.osPatch.otherRunning");
            if (!UpdateManager.ok("bectl check", 30))
                throw org.daemoxcp.mail.util.ShownException.of("server.osPatch.noBootEnvironments");

            j.advance(2, TOT);
            j.write("");
            j.write(I18n.tr("server.osPatch.step2", Map.of("total", String.valueOf(TOT))));
            StringBuilder fetched = new StringBuilder();
            int code = UpdateManager.runLogged(j, "freebsd-update --not-running-from-cron fetch 2>&1", 1800, fetched);
            if (code != 0 && !OsPatch.nothingToFetch(fetched.toString()))
                throw org.daemoxcp.mail.util.ShownException.of("server.um.startSystemUpdateSearch.8", Map.of("code", String.valueOf(code)));
            String ready = UpdateManager.sh("freebsd-update updatesready 2>&1", 60);
            if (OsPatch.nothingToInstall(ready)) {
                j.write("");
                j.write(I18n.tr("server.osPatch.upToDate", Map.of("userland", fromUserland)));
                j.outcome = I18n.tr("server.osPatch.upToDate", Map.of("userland", fromUserland));
                j.status = "completed";
                return;
            }
            String target = OsPatch.target(UpdateManager.sh("cat /var/db/freebsd-update/tag 2>/dev/null", 10));
            boolean kernelInside = UpdateManager.number(UpdateManager.sh("cat /var/db/freebsd-update/*-install/INDEX-NEW 2>/dev/null"
                    + " | cut -d'|' -f1 | grep -c '^/boot/kernel/'", 30)) > 0;
            j.write("    " + I18n.tr("server.osPatch.toInstall", Map.of("target", target.isEmpty() ? "?" : target))
                    + (kernelInside ? " " + I18n.tr("server.osPatch.withKernel") : ""));

            j.advance(3, TOT);
            j.write("");
            j.write(I18n.tr("server.osPatch.step3", Map.of("total", String.valueOf(TOT))));
            String ts = UpdateManager.sh("date -u '+%Y%m%d-%H%M%S'", 15).trim();
            if (!ts.matches("[0-9]{8}-[0-9]{6}")) throw new IllegalStateException("invalid date");
            String be = BootEnvironments.BE_PREFIX + "freebsd-patches-" + ts;
            if (!UpdateManager.ok("bectl create " + be, 300) || !UpdateManager.ok("bectl list -H 2>/dev/null | cut -f1 | grep -qx '" + be + "'", 30))
                throw org.daemoxcp.mail.util.ShownException.of("server.osPatch.beFailed", Map.of("be", be));
            j.write("    " + I18n.tr("server.osPatch.beCreated", Map.of("be", be)));

            j.advance(4, TOT);
            j.write("");
            j.write(I18n.tr("server.osPatch.step4", Map.of("total", String.valueOf(TOT))));
            Files.createDirectories(osPatchConfig.getParent());
            Files.writeString(osPatchConfig, OsPatch.installConfig(Files.readString(Paths.get("/etc/freebsd-update.conf"))));
            boolean rebootFirst = false;
            for (int round = 1; round <= 3; round++) {
                StringBuilder out = new StringBuilder();
                code = UpdateManager.runLogged(j, "freebsd-update -f " + osPatchConfig + " install 2>&1", 3600, out);
                if (code != 0 && !OsPatch.nothingToInstall(out.toString()))
                    throw org.daemoxcp.mail.util.ShownException.of("server.osPatch.installFailed", Map.of("code", String.valueOf(code), "be", be));
                if (OsPatch.asksRebootFirst(out.toString())) { rebootFirst = true; break; }
                if (OsPatch.nothingToInstall(UpdateManager.sh("freebsd-update updatesready 2>&1", 60))) break;
            }

            j.advance(5, TOT);
            j.write("");
            j.write(I18n.tr("server.osPatch.step5", Map.of("total", String.valueOf(TOT))));
            String installedKernel = UpdateManager.sh("freebsd-version -k 2>/dev/null", 20).trim();
            String runningKernel = UpdateManager.sh("uname -r 2>/dev/null", 20).trim();
            String userland = UpdateManager.sh("freebsd-version -u 2>/dev/null", 20).trim();
            j.write("    " + I18n.tr("server.um.x.kernelInstalled", Map.of("k", installedKernel)));
            j.write("    " + I18n.tr("server.um.x.kernelRunning", Map.of("k", runningKernel)));
            j.write("    userland:             " + userland);
            long now = java.time.Instant.now().getEpochSecond();
            JSONObject state = new JSONObject().put("from", fromUserland).put("to", userland)
                    .put("installedKernel", installedKernel).put("installedAt", now).put("bootEnvironment", be)
                    .put("continueAfterReboot", rebootFirst);
            Files.writeString(osPatchState, state.toString(2));
            boolean reboot = rebootFirst || !installedKernel.equals(runningKernel);
            j.write("");
            j.outcome = reboot
                    ? I18n.tr("server.osPatch.doneReboot", Map.of("to", userland, "kernel", installedKernel))
                    : I18n.tr("server.osPatch.doneAdvised", Map.of("to", userland));
            j.write(j.outcome);
            if (rebootFirst) j.write(I18n.tr("server.osPatch.continueAfterReboot"));
            j.write(I18n.tr("server.osPatch.wayBack", Map.of("be", be)));
            j.status = "completed";
        } catch (Exception e) {
            j.status = "error";
            j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
            j.write(I18n.tr("server.um.startMtaStsActivation.1", Map.of("message", String.valueOf(e.getMessage()))));
        }
    }

    /**
     * Looks for updates to everything, for the "Update the server" tab (finding 186): the package
     * catalog (pkg update), the vulnerability list (pkg audit -F) and the base system patches
     * (freebsd-update fetch, if the release receives them). It only downloads: it installs nothing.
     * Before, each one was in a different tab, and the package overview compares with the catalog already
     * downloaded, without network: without a pkg update the counts were those of the last time.
     *
     * With the package turn: a pkg update while another job installs changes the catalog under
     * its plan.
     */
    public static JSONObject startUpdatesSearch() {
        String id = "srch-" + System.currentTimeMillis();
        String refusal = PackageQueue.take(id, I18n.tr("server.search.turn"));
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        UpdateManager.Job j = new UpdateManager.Job(id, "search");
        UpdateManager.JOBS.put(id, j);
        PackageQueue.start(id, "updates-search", () -> runUpdatesSearch(j));
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    private static void runUpdatesSearch(UpdateManager.Job j) {
        j.status = "running";
        final int TOT = 3;
        try {
            j.advance(1, TOT);
            j.write(I18n.tr("server.search.step1", Map.of("total", String.valueOf(TOT))));
            int code = UpdateManager.runLogged(j, "pkg update 2>&1", 600);
            if (code != 0) throw org.daemoxcp.mail.util.ShownException.of("server.search.pkgFailed", Map.of("code", String.valueOf(code)));

            j.advance(2, TOT);
            j.write("");
            j.write(I18n.tr("server.search.step2", Map.of("total", String.valueOf(TOT))));
            // pkg audit also exits with 1 when it finds vulnerable packages: what counts is the downloaded list.
            UpdateManager.runLogged(j, "pkg audit -F -q 2>&1 | tail -5", 600);

            j.advance(3, TOT);
            j.write("");
            j.write(I18n.tr("server.search.step3", Map.of("total", String.valueOf(TOT))));
            JSONObject os = SystemChecks.operatingSystem();
            if (!os.optBoolean("updatableWithFreebsdUpdate", false)) {
                j.write("    " + os.optString("updatesNote", I18n.tr("server.um.findSystemUpdates.1")));
            } else {
                StringBuilder out = new StringBuilder();
                code = UpdateManager.runLogged(j, "freebsd-update --not-running-from-cron fetch 2>&1", 1800, out);
                if (code != 0 && !OsPatch.nothingToFetch(out.toString()))
                    throw org.daemoxcp.mail.util.ShownException.of("server.um.startSystemUpdateSearch.8", Map.of("code", String.valueOf(code)));
            }
            j.write("");
            j.outcome = I18n.tr("server.search.done");
            j.write(j.outcome);
            j.status = "completed";
        } catch (Exception e) {
            j.status = "error";
            j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
            j.write(I18n.tr("server.um.startMtaStsActivation.1", Map.of("message", String.valueOf(e.getMessage()))));
        } finally {
            j.finish();
        }
    }

    /**
     * Looks for updates to the base system. It DOWNLOADS, it does not install.
     *
     * It runs inside an asynchronous job and not inside the HTTP request: on a system at p0
     * "freebsd-update fetch" has to download months of patches and takes minutes, and on 2026-08-31
     * the browser dropped the connection before the server answered - job done,
     * response lost, and on screen only a "Broken pipe". Long-running operations are followed
     * by polling, like all the others in here.
     */
    private static JSONObject findSystemUpdates() {
        try {
            JSONObject os = SystemChecks.operatingSystem();
            if (!os.optBoolean("updatableWithFreebsdUpdate", false))
                return new JSONObject().put("success", false)
                        .put("error", os.optString("updatesNote", I18n.tr("server.um.findSystemUpdates.1")));
            String out = UpdateManager.sh("freebsd-update --not-running-from-cron fetch 2>&1", 900);
            String b = out.toLowerCase();
            boolean nobody = b.contains("no updates needed") || b.contains("has no updates available");
            return new JSONObject().put("success", true).put("output", out.trim())
                    .put("noUpdate", nobody)
                    .put("note", nobody
                        ? I18n.tr("server.um.startSystemUpdateSearch.9")
                        : I18n.tr("server.um.findSystemUpdates.2"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("findSystemUpdates", e));
        }
    }

    /**
     * Does the panel come back up on its own after a server restart?
     *
     * The answer already existed, but only INSIDE restartServer(): it served to refuse a
     * restart, and it was never told to anyone. So the most important fact - whether the
     * panel switches back on or not - was discovered only by trying to restart, that is at the
     * worst moment to discover it.
     *
     * It matters more than it seems: inside the web server live the DKIM rotation
     * scheduler, the automatic certificate renewal and the periodic report. If the panel does not
     * restart, those things do not break - they stop where they are, and nobody reports it.
     */
    /**
     * One line per range, blank lines and comments discarded.
     *
     * @param ipv4 the expected family: a line of the wrong family is discarded. The
     *             shape check alone does not tell an IPv6 CIDR from an IPv4 one, and a
     *             list that arrived on the wrong file would skew the comparison.
     */
    public static java.util.List<String> downloadIntervals(String url, boolean ipv4) {
        java.util.List<String> out = new java.util.ArrayList<>();
        try {
            var http = java.net.http.HttpClient.newBuilder()
                    .connectTimeout(java.time.Duration.ofSeconds(8)).build();
            var req = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create(url))
                    .timeout(java.time.Duration.ofSeconds(15)).GET().build();
            var resp = http.send(req, java.net.http.HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) return out;
            for (String line : resp.body().split("\n")) {
                String c = line.trim();
                // Only what has the shape of a CIDR is accepted: nothing from an error page or from
                // an unexpected response must get into a trust list.
                if (c.isEmpty() || c.startsWith("#")) continue;
                // Two filters, not one. The shape must hold for the WHOLE line - so a line
                // of HTML that contains a CIDR does not pass - and the line must be a real CIDR
                // of the right family.
                if (!c.matches("[0-9a-fA-F:.]+/[0-9]{1,3}")) continue;
                boolean looksLikeV4 = c.indexOf(':') < 0;
                if (looksLikeV4 != ipv4) continue;
                if (!validCidr(c, ipv4)) continue;
                out.add(c);
            }
        } catch (Exception ignore) { }
        return out;
    }

    /** The CIDR can really be written: a valid literal address and a prefix in the right range. */
    private static boolean validCidr(String cidr, boolean ipv4) {
        try {
            int i = cidr.indexOf('/');
            int prefix = Integer.parseInt(cidr.substring(i + 1));
            if (prefix < 0 || prefix > (ipv4 ? 32 : 128)) return false;
            byte[] b = java.net.InetAddress.getByName(cidr.substring(0, i)).getAddress();
            return b.length == (ipv4 ? 4 : 16);
        } catch (Exception e) {
            return false;
        }
    }
}
