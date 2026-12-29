package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * FreeBSD's patches installed as a step of a job (findings 185 and 207): the checks first (a release, not packaged base,
 * free space, no other freebsd-update, boot environments), an update left halfway finished (FreebsdHalfway), the patches
 * downloaded, the way back made only when there is something to install, freebsd-update install with the panel's own
 * configuration (no boot environment of its own) up to three rounds, then the versions read again and the restart state
 * written on disk. The step does not close the job: "Update everything" runs it among the others.
 *
 * <p>The same steps as DaemoxCP Web's (23/12/2026), with this panel's job.
 */
public final class OsPatchSteps {

    private static final Logger LOGGER = Logger.getLogger(OsPatchSteps.class.getName());

    private OsPatchSteps() {}

    /** The steps of the job. */
    static final int TOTAL = 5;
    /** The space / must have free to install patches: freebsd-update unpacks whole files there. */
    static final long MIN_FREE_KB = 1024L * 1024L;

    // The programs and the files, absolute (from rc.d the PATH does not have everything); tests point them elsewhere.
    static String freebsdUpdate = "/usr/sbin/freebsd-update";
    static String bectl = "/sbin/bectl";
    static String freebsdVersion = "/bin/freebsd-version";
    static String uname = "/usr/bin/uname";
    static String df = "/bin/df";
    static String pgrep = "/bin/pgrep";
    static String pkg = "/usr/sbin/pkg";
    static Path systemConfig = Path.of("/etc/freebsd-update.conf");
    static Path workDir = Path.of("/var/db/freebsd-update");
    /** The panel's configuration for freebsd-update install: the system's with CreateBootEnv no. */
    static Path config = FreebsdPatches.osPatchConfig;
    /** What the panel installed and when: the restart state reads it (OsPatch.rebootState). */
    static Path state = FreebsdPatches.osPatchState;

    /**
     * Is a freebsd-update of root's at work on this server? Not a program of somebody else's with that name, nor "updatesready", which only reads: the page of the updates asks it every time it is
     * opened, and a second tab opened during a search made the search fail (seen on the VM on 25/12/2026).
     */
    private static boolean otherRunning() {
        Shell.Result r = quiet(10, pgrep, "-U", "0", "-j", "none", "-lf", freebsdUpdate);
        return r.success() && r.output().lines().anyMatch(l -> !l.isBlank() && !l.contains(" updatesready"));
    }

    private static Shell.Result quiet(int seconds, String... cmd) {
        return Shell.run(Duration.ofSeconds(seconds), cmd);
    }

    private static String out(int seconds, String... cmd) {
        Shell.Result r = quiet(seconds, cmd);
        return r.success() ? r.outputTrim() : "";
    }

    /** The job went wrong: its status and the message, said in its log too. The end is written by who runs it. */
    private static void fail(UpdateManager.Job j, String message) {
        j.errorMessage = message;
        j.status = "error";
        j.write(message);
    }

    /** The step went well, with the message to show. */
    private static void complete(UpdateManager.Job j, String message) {
        j.outcome = message;
        j.status = "completed";
    }

    /** freebsd-update in the job's log; -1 if it could not be run. Its pages never wait for a key.
     *  In the log only the lines {@code shown} accepts (all if null). */
    private static int run(UpdateManager.Job j, String script, int seconds, StringBuilder captured, Predicate<String> shown, String... values) {
        try {
            return UpdateManager.runLoggedShowing(j, script, seconds, captured, Map.of("PAGER", "cat"), shown, values);
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "[OsPatchSteps] freebsd-update could not be run", e);
            return -1;
        }
    }

    /** The patches, as a step of the job: its status set, its end not written. */
    public static void steps(UpdateManager.Job j) {
        j.status = "running";
        j.advance(1, TOTAL);
        j.write("=== " + I18n.tr("server.osPatch.title") + " ===");
        j.write("");

        // 1. The checks: each refusal says why, and nothing is touched
        j.write(I18n.tr("server.osPatch.step1", Map.of("total", String.valueOf(TOTAL))));
        String fromUserland = out(15, freebsdVersion, "-u");
        String kernelInstalledBefore = out(15, freebsdVersion, "-k");
        String kernelRunning = out(15, uname, "-r");
        if (fromUserland.isEmpty() || kernelInstalledBefore.isEmpty() || kernelRunning.isEmpty()) {
            fail(j, I18n.tr("server.osPatch.unmeasured"));
            return;
        }
        j.write("    " + I18n.tr("server.osPatch.now", Map.of("userland", fromUserland, "kernel", kernelRunning)));
        if (!fromUserland.contains("-RELEASE")) {
            fail(j, I18n.tr("server.osPatch.notRelease", Map.of("userland", fromUserland)));
            return;
        }
        // Packaged base (pkgbase): freebsd-update refuses it, its patches come with the packages
        Shell.Result base = quiet(60, pkg, "query", "%n");
        if (base.success() && base.output().lines().anyMatch(l -> l.startsWith("FreeBSD-"))) {
            fail(j, I18n.tr("server.osPatch.baseInPkg"));
            return;
        }
        long freeKb = freeKb(out(20, df, "-k", "/"));
        if (freeKb < MIN_FREE_KB) {
            fail(j, I18n.tr("server.osPatch.noSpace", Map.of("mb", String.valueOf(Math.max(freeKb, 0) / 1024))));
            return;
        }
        if (otherRunning()) {
            fail(j, I18n.tr("server.osPatch.otherRunning"));
            return;
        }
        if (!quiet(30, bectl, "check").success()) {
            fail(j, I18n.tr("server.osPatch.noBootEnvironments"));
            return;
        }

        // An update left halfway is finished first: until then freebsd-update refuses every new patch.
        String be = null;
        boolean systemFinished = false;
        FreebsdHalfway.Left left = FreebsdHalfway.left(kernelInstalledBefore, kernelRunning);
        if (left == FreebsdHalfway.Left.RESTART) {
            VersionJump.goOnAfterRestart(OsPatch.target(read(workDir.resolve("tag"))));
            fail(j, I18n.tr("server.osPatch.halfway.restart", Map.of("installed", kernelInstalledBefore, "running", kernelRunning)));
            return;
        }
        if (left != FreebsdHalfway.Left.NOTHING) {
            j.write("");
            j.write(I18n.tr("server.osPatch.halfway.found"));
            be = wayBack(j);
            if (be == null || !configWritten(j, be) || install(j, be) == Installed.NOT) return;
            systemFinished = left == FreebsdHalfway.Left.WORLD;
            VersionJump.finishedElsewhere();
            j.write("    " + I18n.tr("server.osPatch.halfway.finished"));
            LOGGER.info("[OsPatchSteps] DONE: an update of FreeBSD left halfway is finished (" + left + ")");
        }

        // 2. The patches downloaded; nothing to install, nothing more
        j.advance(2, TOTAL);
        j.write("");
        j.write(I18n.tr("server.osPatch.step2", Map.of("total", String.valueOf(TOTAL))));
        StringBuilder fetched = new StringBuilder();
        int code = fetch(j, fetched);
        if (code != 0 && !OsPatch.nothingToFetch(fetched.toString())) {
            fail(j, (be == null ? "" : I18n.tr("server.osPatch.halfway.finished") + " ")
                    + I18n.tr("server.osPatch.fetchFailed", Map.of("code", String.valueOf(code))));
            return;
        }
        boolean nothingNew = nothingReady();
        if (nothingNew && !systemFinished) {
            j.write("");
            complete(j, (be == null ? "" : I18n.tr("server.osPatch.halfway.finished") + " ")
                    + I18n.tr("server.osPatch.upToDate", Map.of("userland", out(15, freebsdVersion, "-u"))));
            j.write(j.outcome);
            return;
        }
        boolean rebootFirst = false;
        if (!nothingNew) {
            String target = OsPatch.target(read(workDir.resolve("tag")));
            boolean kernelInside = kernelInside();
            j.write("    " + I18n.tr("server.osPatch.toInstall", Map.of("target", target.isEmpty() ? "?" : target))
                    + (kernelInside ? " " + I18n.tr("server.osPatch.withKernel") : ""));

            // 3. The way back, made and checked before anything is installed
            j.advance(3, TOTAL);
            j.write("");
            j.write(I18n.tr("server.osPatch.step3", Map.of("total", String.valueOf(TOTAL))));
            if (be == null) be = wayBack(j);
            if (be == null) return;

            // 4. Installed, with the panel's configuration: no boot environment of freebsd-update's own
            j.advance(4, TOTAL);
            j.write("");
            j.write(I18n.tr("server.osPatch.step4", Map.of("total", String.valueOf(TOTAL))));
            if (!configWritten(j, be)) return;
            Installed how = install(j, be);
            if (how == Installed.NOT) return;
            rebootFirst = how == Installed.RESTART_FIRST;
            if (rebootFirst) VersionJump.goOnAfterRestart(target);
        }

        // 5. The versions read again, the restart state on disk
        j.advance(5, TOTAL);
        j.write("");
        j.write(I18n.tr("server.osPatch.step5", Map.of("total", String.valueOf(TOTAL))));
        String installedKernel = out(20, freebsdVersion, "-k");
        String runningKernel = out(20, uname, "-r");
        String userland = out(20, freebsdVersion, "-u");
        j.write("    " + I18n.tr("server.osPatch.kernelInstalled", Map.of("k", installedKernel)));
        j.write("    " + I18n.tr("server.osPatch.kernelRunning", Map.of("k", runningKernel)));
        j.write("    " + I18n.tr("server.osPatch.userland", Map.of("u", userland)));
        JSONObject s = new JSONObject().put("from", fromUserland).put("to", userland)
                .put("installedKernel", installedKernel).put("installedAt", Instant.now().getEpochSecond())
                .put("bootEnvironment", be).put("continueAfterReboot", rebootFirst);
        try {
            writeRootOnly(state, s.toString(2) + "\n");
        } catch (Exception e) {
            // Not a failure of the patches: the page only cannot advise the restart for the new libraries
            LOGGER.log(Level.WARNING, "[OsPatchSteps] cannot write " + state, e);
            j.write("    " + I18n.tr("server.osPatch.stateNotWritten"));
        }
        boolean reboot = rebootFirst || (!installedKernel.isEmpty() && !installedKernel.equals(runningKernel));
        j.write("");
        complete(j, (left == FreebsdHalfway.Left.NOTHING ? "" : I18n.tr("server.osPatch.halfway.finished") + " ")
                + (reboot
                ? I18n.tr("server.osPatch.doneReboot", Map.of("to", userland, "kernel", installedKernel))
                : I18n.tr("server.osPatch.doneAdvised", Map.of("to", userland))));
        j.write(j.outcome);
        if (rebootFirst) j.write(I18n.tr("server.osPatch.continueAfterReboot"));
        j.write(I18n.tr("server.osPatch.wayBack", Map.of("be", be)));
        LOGGER.info("[OsPatchSteps] FreeBSD's patches installed: " + fromUserland + " -> " + userland
                + (reboot ? ", restart needed" : "") + "; the way back: " + be);
    }

    /** The boot environment made and seen in the list, before anything is installed; null if not, and the job says why. */
    private static String wayBack(UpdateManager.Job j) {
        String be = BootEnvironments.BE_PREFIX + "freebsd-patches-" + DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC).format(Instant.now());
        Shell.Result made = quiet(300, bectl, "create", be);
        if (!made.success() || quiet(30, bectl, "list", "-H").output().lines().noneMatch(l -> l.split("\t", 2)[0].equals(be))) {
            if (!made.outputTrim().isEmpty()) j.write("    " + made.outputTrim());
            fail(j, I18n.tr("server.osPatch.beFailed", Map.of("be", be)));
            return null;
        }
        j.write("    " + I18n.tr("server.osPatch.beCreated", Map.of("be", be)));
        return be;
    }

    /** The panel's configuration for freebsd-update, from the system's; false if not written, and the job says it. */
    private static boolean configWritten(UpdateManager.Job j, String be) {
        try {
            writeRootOnly(config, OsPatch.installConfig(Files.readString(systemConfig, StandardCharsets.UTF_8)));
            return true;
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "[OsPatchSteps] cannot write " + config, e);
            fail(j, I18n.tr("server.osPatch.configNotWritten", Map.of("be", be)));
            return false;
        }
    }

    /** How the installation ended: whole, to go on after a restart, or not (the job has already failed and says why). */
    private enum Installed { WHOLE, RESTART_FIRST, NOT }

    /**
     * freebsd-update install, again until nothing is left: a run that ends well can still leave the next one to do. Before
     * the run that takes the old libraries away, those still in use are kept (FreebsdHalfway). It never says "whole" with
     * an update still halfway.
     */
    private static Installed install(UpdateManager.Job j, String be) {
        for (int round = 1; round <= 3; round++) {
            if (halfway() == FreebsdHalfway.Left.LIBRARIES) {
                String why = FreebsdHalfway.keepWanted(j::write);
                if (why != null) {
                    fail(j, why + " " + I18n.tr("server.osPatch.wayBack", Map.of("be", be)));
                    return Installed.NOT;
                }
            }
            StringBuilder installed = new StringBuilder();
            int code = run(j, "\"$1\" -f \"$2\" install 2>&1", 3600, installed, null, freebsdUpdate, config.toString());
            // 2 is freebsd-update's "nothing to install" (its manual), an answer and not a failure
            if (code != 0 && code != 2 && !OsPatch.nothingToInstall(installed.toString())) {
                fail(j, I18n.tr("server.osPatch.installFailed", Map.of("code", String.valueOf(code), "be", be)));
                return Installed.NOT;
            }
            if (OsPatch.asksRebootFirst(installed.toString())) return Installed.RESTART_FIRST;
            if (nothingReady()) break;
        }
        if (halfway() == FreebsdHalfway.Left.NOTHING) return Installed.WHOLE;
        fail(j, I18n.tr("server.osPatch.halfway.still", Map.of("be", be)));
        return Installed.NOT;
    }

    /** What is left now of an update of FreeBSD already begun (FreebsdHalfway). */
    static FreebsdHalfway.Left halfway() {
        return FreebsdHalfway.left(out(15, freebsdVersion, "-k"), out(15, uname, "-r"));
    }

    /** Is there nothing ready to install? freebsd-update updatesready says so with its code 2, and in words. */
    static boolean nothingReady() {
        Shell.Result r = Shell.runShellWith(Duration.ofSeconds(60), "PAGER=cat \"$1\" updatesready 2>&1", freebsdUpdate);
        return r.exitCode() == 2 || OsPatch.nothingToInstall(r.output());
    }

    /**
     * What the updates page needs to decide FreeBSD's step, without network and touching nothing: the versions, whether
     * freebsd-update applies here (a release, not packaged base), whether patches are already downloaded and ready
     * ("updatesready", which downloads nothing), to which level, with a kernel inside or not.
     */
    public static JSONObject readiness() {
        JSONObject r = new JSONObject();
        String userland = out(15, freebsdVersion, "-u"), kernel = out(15, freebsdVersion, "-k"), running = out(15, uname, "-r");
        r.put("userland", userland).put("installedKernel", kernel).put("runningKernel", running)
                .put("restartNeeded", !kernel.isEmpty() && !running.isEmpty() && !kernel.equals(running));
        if (userland.isEmpty()) return r.put("success", false).put("error", I18n.tr("server.osPatch.unmeasured"));
        Shell.Result base = quiet(60, pkg, "query", "%n");
        boolean packagedBase = base.success() && base.output().lines().anyMatch(l -> l.startsWith("FreeBSD-"));
        boolean release = userland.contains("-RELEASE");
        r.put("updatableWithFreebsdUpdate", release && !packagedBase);
        if (!release) r.put("updatesNote", I18n.tr("server.osPatch.notRelease", Map.of("userland", userland)));
        else if (packagedBase) r.put("updatesNote", I18n.tr("server.osPatch.baseInPkg"));
        else {
            // Ready only on exit 0: freebsd-update's other answers (2, nothing to install; an error) never offer a step
            Shell.Result ready = Shell.runShellWith(Duration.ofSeconds(60), "PAGER=cat \"$1\" updatesready 2>&1", freebsdUpdate);
            boolean exist = ready.exitCode() == 0 && !OsPatch.nothingToInstall(ready.output());
            FreebsdHalfway.Left left = FreebsdHalfway.left(kernel, running);
            r.put("readyExist", exist || left != FreebsdHalfway.Left.NOTHING).put("halfway", left != FreebsdHalfway.Left.NOTHING)
                    .put("beforeRestart", left.beforeRestart());
            if (exist && left == FreebsdHalfway.Left.NOTHING) r.put("readyTarget", OsPatch.target(read(workDir.resolve("tag")))).put("readyKernel", kernelInside());
        }
        return r.put("success", true);
    }

    /**
     * The search's part (the updates search job): the patches downloaded with "freebsd-update fetch", never installed.
     * Where freebsd-update does not apply it says why and goes on. Null if it went well, otherwise why not.
     */
    public static String fetchOnly(UpdateManager.Job j) {
        String userland = out(15, freebsdVersion, "-u");
        Shell.Result base = quiet(60, pkg, "query", "%n");
        if (!userland.contains("-RELEASE")) {
            j.write("    " + I18n.tr("server.osPatch.notRelease", Map.of("userland", userland.isEmpty() ? "?" : userland)));
            return null;
        }
        if (base.success() && base.output().lines().anyMatch(l -> l.startsWith("FreeBSD-"))) {
            j.write("    " + I18n.tr("server.osPatch.baseInPkg"));
            return null;
        }
        if (otherRunning()) return I18n.tr("server.osPatch.otherRunning");
        // freebsd-update refuses to download with an update halfway: "Update everything" finishes it, then downloads.
        if (halfway() != FreebsdHalfway.Left.NOTHING) {
            j.write("    " + I18n.tr("server.osPatch.halfway.search"));
            return null;
        }
        StringBuilder fetched = new StringBuilder();
        int code = fetch(j, fetched);
        if (code != 0 && !OsPatch.nothingToFetch(fetched.toString()))
            return I18n.tr("server.osPatch.fetchFailed", Map.of("code", String.valueOf(code)));
        return null;
    }

    /**
     * "freebsd-update fetch", in the job's log without its lists of files (one path a line, thousands from an old
     * patch level), which are counted in one line instead; its whole output in {@code fetched}. The exit code.
     */
    static int fetch(UpdateManager.Job j, StringBuilder fetched) {
        int code = run(j, "\"$1\" --not-running-from-cron fetch 2>&1", 1800, fetched, l -> !l.startsWith("/"), freebsdUpdate);
        long files = fetched.toString().lines().filter(l -> l.startsWith("/")).count();
        if (files > 0) j.write("    " + I18n.tr(files == 1 ? "server.osPatch.filesListed.one" : "server.osPatch.filesListed.other",
                Map.of("n", String.valueOf(files))));
        return code;
    }

    /** Do the downloaded patches install a kernel file? Read from freebsd-update's own list for this system. */
    static boolean kernelInside() {
        return OsPatch.kernelFiles(read(FreebsdHalfway.pending().resolve("INDEX-NEW"))) > 0;
    }

    /** The free kilobytes from "df -k /": the fourth column of its second line; -1 if not read. */
    static long freeKb(String dfOutput) {
        String[] lines = (dfOutput == null ? "" : dfOutput).split("\n");
        if (lines.length < 2) return -1;
        String[] c = lines[1].trim().split("\\s+");
        try {
            return c.length >= 4 ? Long.parseLong(c[3]) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    static String read(Path p) {
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    /** Written whole or not at all, readable by root only. */
    private static void writeRootOnly(Path file, String text) throws java.io.IOException {
        Files.createDirectories(file.getParent());
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(tmp, text, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }
}
