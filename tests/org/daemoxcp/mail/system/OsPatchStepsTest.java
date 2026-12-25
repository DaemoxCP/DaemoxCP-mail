package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;

/**
 * FreeBSD's patches as a step of a job (findings 185 and 207; the decisions alone are in OsPatchTest too).
 *
 * <ol>
 *   <li>The decisions with no system underneath: the target from freebsd-update's tag, its outputs (nothing to fetch,
 *   nothing to install, restart then install again), the restart state, the configuration with CreateBootEnv no, the
 *   kernel files in its lists, the free space from df.</li>
 *   <li>The steps for real, through a job and the shell, with small shell scripts in place of freebsd-update,
 *   bectl, freebsd-version, uname, df, pgrep and pkg: every refusal touches nothing and makes no boot environment,
 *   nothing to install makes none either, the way back is made before the install and checked, the install runs with
 *   the panel's configuration, at most three rounds, the restart state written for root only.</li>
 * </ol>
 *
 * Usage: java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.OsPatchStepsTest
 */
public class OsPatchStepsTest {

    static int failed = 0;
    static Path d;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + what);
        if (!ok) failed++;
    }

    static void put(String name, String text) throws Exception {
        Files.writeString(d.resolve(name), text);
    }

    static String get(String name) {
        try { return Files.readString(d.resolve(name)); } catch (Exception e) { return ""; }
    }

    static void script(String name, String body) throws Exception {
        Path p = d.resolve(name);
        Files.writeString(p, "#!/bin/sh\nD='" + d + "'\n" + body);
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwx------"));
    }

    /** A machine at 15.1-RELEASE-p2 with p3 to install, enough space, nothing else running, boot environments working. */
    static void machine() throws Exception {
        for (String f : List.of("calls", "bes", "install.code", "install.out", "install.newkernel", "ready.left", "fetch.code",
                "fetch.out", "pgrep.code", "check.code", "create.code", "pkg.out", "df.out", "userland", "kernel", "running"))
            Files.deleteIfExists(d.resolve(f));
        Files.deleteIfExists(OsPatchSteps.state);
        Files.deleteIfExists(VersionJump.jumpState);
        Files.deleteIfExists(OsPatchSteps.config);
        for (String m : List.of("kerneldone", "worlddone", "kernelfirst")) Files.deleteIfExists(FreebsdHalfway.pending().resolve(m));
        for (String f : List.of("stubborn", "fetch.brings")) Files.deleteIfExists(d.resolve(f));
        put("userland", "15.1-RELEASE-p2\n");
        put("kernel", "15.1-RELEASE-p2\n");
        put("running", "15.1-RELEASE-p2\n");
        put("fetch.code", "0");
        put("fetch.out", "The following files will be updated as part of updating to\n15.1-RELEASE-p3:\n/bin/sh\n");
        put("ready.left", "1");
        put("install.code", "0");
        put("install.out", "Installing updates... done.\n");
        put("pgrep.code", "1");
        put("pgrep.out", "4321 /bin/sh /usr/sbin/freebsd-update --not-running-from-cron fetch\n");
        put("check.code", "0");
        put("create.code", "0");
        put("pkg.out", "nginx\nphp84\n");
        put("df.out", "Filesystem 1024-blocks Used Avail Capacity Mounted on\nzroot/ROOT/default 30000000 5000000 25000000 17% /\n");
        put("bes", "default\n");
    }

    static UpdateManager.Job run(String id) {
        UpdateManager.Job j = new UpdateManager.Job(id, "os_patch");
        OsPatchSteps.steps(j);
        j.finish();
        return j;
    }

    static String log(UpdateManager.Job j) {
        return j.toJson().getString("consoleLog");
    }

    static long count(String calls, String what) {
        return calls.lines().filter(l -> l.startsWith(what)).count();
    }

    public static void main(String[] args) throws Exception {
        I18n.setProcessLanguage("en");

        System.out.println("== 1. The decisions ==");
        check("target: p6 from a real tag", OsPatch.target("freebsd-update|arm64|15.1-RELEASE|6|3b46c9fe530b8e80e7cc977d7619a523ace29a3ec12a38238635fb1d6fb1fa3c|1806537600")
                .equals("15.1-RELEASE-p6"));
        check("target: level 0 is the release itself", OsPatch.target("freebsd-update|amd64|14.3-RELEASE|0|abc|1806537600").equals("14.3-RELEASE"));
        check("target: a tag of another shape gives nothing", OsPatch.target("something else").isEmpty() && OsPatch.target(null).isEmpty()
                && OsPatch.target("freebsd-update|arm64|15.1-RELEASE|x|abc|1").isEmpty());
        check("nothing to fetch", OsPatch.nothingToFetch("src component not installed, skipped\nNo updates needed to update system to 15.1-RELEASE-p6.")
                && !OsPatch.nothingToFetch("The following files will be updated as part of updating to\n15.1-RELEASE-p6:"));
        check("nothing to install", OsPatch.nothingToInstall("src component not installed, skipped\nNo updates are available to install.")
                && !OsPatch.nothingToInstall("There are updates available to install."));
        check("restart then install again", OsPatch.asksRebootFirst(
                "Installing updates...\nKernel updates have been installed.  Please reboot and run\n'/usr/sbin/freebsd-update install' again to finish installing updates."));
        check("  an ordinary patch does not ask for it", !OsPatch.asksRebootFirst("Creating snapshot of existing boot environment... done.\nInstalling updates... done."));
        Instant boot = Instant.parse("2026-12-21T06:00:00Z");
        long before = boot.getEpochSecond() - 3600, after = boot.getEpochSecond() + 600;
        check("restart needed: the installed kernel is not the running one",
                OsPatch.rebootState("15.1-RELEASE-p6", "15.1-RELEASE", after, boot, "15.1-RELEASE-p6").getString("state").equals("needed"));
        check("  even without patches from the panel", OsPatch.rebootState("15.1-RELEASE-p6", "15.1-RELEASE-p3", 0, boot, "").getString("state").equals("needed"));
        check("restart advised: patches installed after the boot, the right kernel",
                OsPatch.rebootState("15.1-RELEASE-p6", "15.1-RELEASE-p6", after, boot, "15.1-RELEASE-p6").getString("state").equals("advised"));
        JSONObject done = OsPatch.rebootState("15.1-RELEASE-p6", "15.1-RELEASE-p6", before, boot, "15.1-RELEASE-p6");
        check("no restart: patches installed before the boot, and it says which", done.getString("state").equals("none")
                && done.optString("done").equals("15.1-RELEASE-p6"));
        check("unreadable versions: no restart made up", OsPatch.rebootState("", "15.1-RELEASE", 0, null, "").getString("state").equals("none"));
        String conf = OsPatch.installConfig("KeyPrint 800651ef4b4c71c27e60786d7b487188970f4b4169cc055784e21eb71d410cc5\nServerName update.FreeBSD.org\n"
                + "Components src world kernel\n# CreateBootEnv yes\nCreateBootEnv yes\n");
        check("the configuration keeps the key, the server and the components", conf.contains("KeyPrint 800651ef")
                && conf.contains("ServerName update.FreeBSD.org") && conf.contains("Components src world kernel") && conf.contains("# CreateBootEnv yes"));
        check("  with CreateBootEnv no, exactly once (freebsd-update refuses duplicates)",
                conf.lines().filter(l -> l.trim().startsWith("CreateBootEnv")).toList().equals(List.of("CreateBootEnv no")));
        check("kernel files in freebsd-update's list", OsPatch.kernelFiles("/bin/sh|f|0|0|0555|0|abc|\n/boot/kernel/kernel|f|0|0|0555|0|def|\n") == 1
                && OsPatch.kernelFiles("/bin/sh|f|0|0|0555|0|abc|\n/boot/kernel.old/kernel|f|x\n") == 0 && OsPatch.kernelFiles(null) == 0);
        check("free space from df -k /", OsPatchSteps.freeKb("Filesystem 1024-blocks Used Avail Capacity Mounted on\nzroot/ROOT/default 30000000 5000000 25000000 17% /\n") == 25_000_000L
                && OsPatchSteps.freeKb("") == -1 && OsPatchSteps.freeKb("header\nbroken line") == -1);

        System.out.println("\n== 2. The steps, with scripts in place of the system's programs ==");
        d = Files.createTempDirectory("os-patch-steps");
        JobJournal.dir = d.resolve("jobs");
        OsPatchSteps.systemConfig = d.resolve("freebsd-update.conf.system");
        put("freebsd-update.conf.system", "KeyPrint 800651ef4b4c71c27e60786d7b487188970f4b4169cc055784e21eb71d410cc5\nServerName update.FreeBSD.org\nCreateBootEnv yes\n");
        OsPatchSteps.workDir = d.resolve("fu");
        Files.createDirectories(OsPatchSteps.workDir.resolve(FreebsdHalfway.HOST + "-install"));
        Files.writeString(OsPatchSteps.workDir.resolve("tag"), "freebsd-update|arm64|15.1-RELEASE|3|abc|1806537600\n");
        Files.writeString(OsPatchSteps.workDir.resolve(FreebsdHalfway.HOST + "-install/INDEX-NEW"), "/bin/sh|f|0|0|0555|0|abc|\n");
        OsPatchSteps.config = d.resolve("data/freebsd-update.conf");
        OsPatchSteps.state = d.resolve("data/os-patch.json");
        VersionJump.jumpState = d.resolve("data/version-jump.json");
        script("freebsd-update", """
                echo "freebsd-update $*" >> "$D/calls"
                I=$(echo "$D"/fu/f465*-install)
                case "$*" in
                  *fetch*) if [ -e "$I/kerneldone" ]; then echo "You have a partially completed upgrade pending"; exit 1; fi
                           [ -e "$D/fetch.brings" ] && cp "$D/fetch.brings" "$D/ready.left"
                           cat "$D/fetch.out"; exit $(cat "$D/fetch.code") ;;
                  *updatesready*) [ -e "$I/kerneldone" ] && { echo "There are updates available to install."; exit 0; }
                                  n=$(cat "$D/ready.left"); if [ "$n" -gt 0 ]; then echo "There are updates available to install."; exit 0; fi
                                  echo "No updates are available to install."; exit 2 ;;
                  *install*) if [ -e "$I/kerneldone" ] && [ ! -e "$D/stubborn" ]; then
                                if [ -e "$I/worlddone" ]; then rm -f "$I/kerneldone" "$I/worlddone" "$I/kernelfirst"; echo "Installing updates... done."; exit 0; fi
                                : > "$I/worlddone"; echo "Completing this upgrade requires removing old shared object files. Please upgrade or rebuild all installed 3rd party software"; exit 0
                             fi
                             cat "$D/install.out"; c=$(cat "$D/install.code")
                             if [ "$c" = 0 ]; then n=$(cat "$D/ready.left"); [ "$n" -gt 0 ] && echo $((n - 1)) > "$D/ready.left"
                                [ -e "$D/install.newkernel" ] && cp "$D/install.newkernel" "$D/kernel"; fi
                             exit $c ;;
                esac
                exit 9
                """);
        script("bectl", """
                echo "bectl $*" >> "$D/calls"
                case "$1" in
                  check) exit $(cat "$D/check.code") ;;
                  create) c=$(cat "$D/create.code"); [ "$c" = 0 ] && echo "$2" >> "$D/bes"; exit $c ;;
                  list) while read -r b; do printf '%s\\t-\\t-\\t1G\\t2026-12-21 06:00\\n' "$b"; done < "$D/bes"; exit 0 ;;
                esac
                exit 9
                """);
        script("freebsd-version", "case \"$1\" in -u) cat \"$D/userland\" ;; -k) cat \"$D/kernel\" ;; esac\n");
        script("uname", "cat \"$D/running\"\n");
        script("df", "cat \"$D/df.out\"\n");
        script("pgrep", "cat \"$D/pgrep.out\"\nexit $(cat \"$D/pgrep.code\")\n");
        script("pkg", "cat \"$D/pkg.out\"\n");
        OsPatchSteps.freebsdUpdate = d.resolve("freebsd-update").toString();
        OsPatchSteps.bectl = d.resolve("bectl").toString();
        OsPatchSteps.freebsdVersion = d.resolve("freebsd-version").toString();
        OsPatchSteps.uname = d.resolve("uname").toString();
        OsPatchSteps.df = d.resolve("df").toString();
        OsPatchSteps.pgrep = d.resolve("pgrep").toString();
        OsPatchSteps.pkg = d.resolve("pkg").toString();

        // The refusals: each says why, makes no boot environment, installs nothing
        record Refusal(String what, String file, String value, String says) {}
        List<Refusal> refusals = List.of(
                new Refusal("not a release", "userland", "15.1-STABLE\n", "is not a release"),
                new Refusal("packaged base", "pkg.out", "FreeBSD-runtime\nnginx\n", "pkgbase"),
                new Refusal("not enough space on /", "df.out", "Filesystem 1024-blocks Used Avail Capacity Mounted on\nzroot/ROOT/default 3000000 2500000 500000 83% /\n", "Only 488 MB free"),
                new Refusal("another freebsd-update running", "pgrep.code", "0", "Another freebsd-update is running"),
                new Refusal("bectl check failing", "check.code", "1", "bectl check fails"),
                new Refusal("the download failing", "fetch.code", "1", "fetch failed (code 1)"));
        int n = 0;
        for (Refusal r : refusals) {
            machine();
            put(r.file(), r.value());
            UpdateManager.Job j = run("os-refuse-" + (++n));
            String calls = get("calls");
            check(r.what() + ": refused, and it says why", "error".equals(j.status) && j.errorMessage.contains(r.says()));
            check("  no boot environment made, nothing installed", count(calls, "bectl create") == 0 && !calls.contains(" install"));
        }

        // The search, beside another freebsd-update: a download makes it wait for another time, the page's own look at what
        // is ready ("updatesready", at every opening of the page) does not.
        machine();
        put("pgrep.code", "0");
        String refused = OsPatchSteps.fetchOnly(new UpdateManager.Job("os-search-beside", "updates_search"));
        check("the search beside another download: refused, and it says why", refused != null && refused.contains("Another freebsd-update is running")
                && !get("calls").contains(" fetch"));
        put("pgrep.out", "4322 /bin/sh /usr/sbin/freebsd-update updatesready\n");
        check("  beside a page that only reads what is ready: done", OsPatchSteps.fetchOnly(new UpdateManager.Job("os-search-page", "updates_search")) == null
                && get("calls").contains("--not-running-from-cron fetch"));

        machine();
        put("ready.left", "0");
        put("pgrep.code", "0");
        put("pgrep.out", "4322 /bin/sh /usr/sbin/freebsd-update updatesready\n");
        UpdateManager.Job upToDate = run("os-uptodate");
        String calls = get("calls");
        check("nothing to install: completed, \"already at the latest patch\"", "completed".equals(upToDate.status)
                && upToDate.outcome.contains("already at the latest patch"));
        check("  no boot environment made, no install, no state written", count(calls, "bectl create") == 0
                && !calls.contains(" install") && !Files.exists(OsPatchSteps.state));
        check("  the download ran without a pager waiting", calls.contains("--not-running-from-cron fetch"));

        machine();
        put("create.code", "1");
        UpdateManager.Job noBe = run("os-nobe");
        check("the boot environment not made: refused before the install", "error".equals(noBe.status)
                && noBe.errorMessage.contains("does not appear to have been created") && !get("calls").contains(" install"));

        machine();
        UpdateManager.Job ok = run("os-ok");
        calls = get("calls");
        String okLog = log(ok);
        check("patches to install: completed, a restart advised (the same kernel)", "completed".equals(ok.status)
                && ok.outcome.contains("A restart brings the services back up"));
        check("  the boot environment made before the install, and checked in the list",
                calls.indexOf("bectl create before-freebsd-patches-") >= 0 && calls.indexOf("bectl create before-freebsd-patches-") < calls.indexOf(" install")
                        && calls.contains("bectl list -H"));
        check("  the install with the panel's configuration, once (nothing left after)", count(calls, "freebsd-update -f " + OsPatchSteps.config + " install") == 1);
        String conf2 = get("data/freebsd-update.conf");
        check("  that configuration: CreateBootEnv no, exactly once, and root only", conf2.lines().filter(l -> l.trim().startsWith("CreateBootEnv")).toList()
                .equals(List.of("CreateBootEnv no")) && PosixFilePermissions.toString(Files.getPosixFilePermissions(OsPatchSteps.config)).equals("rw-------"));
        check("  the log names the target and the way back", okLog.contains("To install: FreeBSD 15.1-RELEASE-p3") && okLog.contains("To go back: bectl activate before-freebsd-patches-"));
        check("  freebsd-update's list of files counted, not written line by line", okLog.contains("freebsd-update listed 1 file:")
                && !okLog.contains("  /bin/sh") && okLog.contains("will be updated as part of updating to"));
        JSONObject st = new JSONObject(get("data/os-patch.json"));
        check("  the restart state on disk, root only: from, to, kernel, when, the boot environment",
                st.optString("from").equals("15.1-RELEASE-p2") && st.optString("to").equals("15.1-RELEASE-p2")
                        && st.optLong("installedAt") > 0 && st.optString("bootEnvironment").startsWith("before-freebsd-patches-")
                        && !st.optBoolean("continueAfterReboot")
                        && PosixFilePermissions.toString(Files.getPosixFilePermissions(OsPatchSteps.state)).equals("rw-------"));

        machine();
        put("install.newkernel", "15.1-RELEASE-p3\n");
        Files.writeString(OsPatchSteps.workDir.resolve(FreebsdHalfway.HOST + "-install/INDEX-NEW"), "/boot/kernel/kernel|f|0|0|0555|0|def|\n");
        UpdateManager.Job kernel = run("os-kernel");
        check("a new kernel: completed, the restart needed and said", "completed".equals(kernel.status)
                && kernel.outcome.contains("takes effect with a restart") && kernel.outcome.contains("15.1-RELEASE-p3"));
        check("  and the log said it before installing", log(kernel).contains("a restart will be needed"));
        Files.writeString(OsPatchSteps.workDir.resolve(FreebsdHalfway.HOST + "-install/INDEX-NEW"), "/bin/sh|f|0|0|0555|0|abc|\n");

        machine();
        put("install.out", "Kernel updates have been installed.  Please reboot and run\n'/usr/sbin/freebsd-update install' again to finish installing updates.\n");
        put("ready.left", "5");
        UpdateManager.Job first = run("os-rebootfirst");
        check("restart before going on: one install round, the restart needed, said what to do after",
                "completed".equals(first.status) && count(get("calls"), "freebsd-update -f") == 1
                        && first.outcome.contains("takes effect with a restart") && log(first).contains("goes on by itself")
                        && new JSONObject(get("data/os-patch.json")).optBoolean("continueAfterReboot"));
        JSONObject goesOn = new JSONObject(get("data/version-jump.json"));
        check("  and what is left is on disk for after the restart: " + goesOn, goesOn.optString("phase").equals("awaiting-restart")
                && goesOn.optString("target").equals("15.1") && goesOn.optInt("byItself", -1) == 0 && goesOn.optString("language").equals("en"));
        machine();
        run("os-ordinary");
        check("  ordinary patches leave nothing to go on with", !Files.exists(VersionJump.jumpState));

        machine();
        put("ready.left", "9");
        run("os-rounds");
        check("still something ready after each round: at most three rounds", count(get("calls"), "freebsd-update -f") == 3);

        machine();
        put("install.code", "1");
        put("install.out", "freebsd-update: something went wrong\n");
        UpdateManager.Job broken = run("os-broken");
        check("the install failing: an error that names the way back", "error".equals(broken.status)
                && broken.errorMessage.contains("install exited with 1") && broken.errorMessage.contains("boot environment before-freebsd-patches-")
                && !Files.exists(OsPatchSteps.state));

        machine();
        put("install.code", "2");
        put("install.out", "No updates are available to install.\n");
        UpdateManager.Job two = run("os-code2");
        check("install's code 2 (nothing left to install) is an answer, not a failure", "completed".equals(two.status));

        System.out.println("== 3. An update left halfway ==");
        FreebsdHalfway.roots = List.of();
        FreebsdHalfway.known = List.of(d.resolve("known"));
        Files.createDirectories(d.resolve("known"));
        Files.write(d.resolve("known/pkg"), new byte[]{0x7f, 'E', 'L', 'F', 0, 'l', 'i', 'b', 'c', '.', 's', 'o', '.', '7', 0});
        Files.setPosixFilePermissions(d.resolve("known/pkg"), PosixFilePermissions.fromString("rwxr-xr-x"));
        FreebsdHalfway.base = d.resolve("base");
        Files.writeString(FreebsdHalfway.pending().resolve("INDEX-OLD"), "/bin/sh|f|0|0|0555|0|aaa|\n");

        machine();
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        Files.createFile(FreebsdHalfway.pending().resolve("worlddone"));
        JSONObject ready = OsPatchSteps.readiness();
        check("the page: a step to make, said to be halfway, with no target to promise", ready.optBoolean("readyExist") && ready.optBoolean("halfway")
                && !ready.has("readyTarget"));
        check("  and to be finished before any restart", ready.optBoolean("beforeRestart"));
        UpdateManager.Job search = new UpdateManager.Job("os-half-search", "updates_search");
        check("the search does not fail and does not download: it says who finishes it", OsPatchSteps.fetchOnly(search) == null
                && !get("calls").contains(" fetch") && log(search).contains("\u00abUpdate everything\u00bb finishes it"));
        put("calls", "");
        // As the real one: once the old update is finished nothing is ready, until the download brings the new patches.
        put("ready.left", "0");
        put("fetch.brings", "1");
        UpdateManager.Job half = run("os-half");
        calls = get("calls");
        check("only the last run left: made first, then the new patches downloaded and installed", "completed".equals(half.status)
                && count(calls, "freebsd-update -f") == 2 && calls.indexOf(" install") < calls.indexOf(" fetch") && half.outcome.contains("A restart brings the services back up")
                && half.outcome.startsWith("The update left halfway is finished. "));
        check("  one way back, made before anything", count(calls, "bectl create") == 1 && calls.indexOf("bectl create") < calls.indexOf(" install"));
        check("  nothing halfway after it", OsPatchSteps.halfway() == FreebsdHalfway.Left.NOTHING && !OsPatchSteps.readiness().optBoolean("halfway"));

        machine();
        put("ready.left", "0");
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        Files.createFile(FreebsdHalfway.pending().resolve("worlddone"));
        UpdateManager.Job onlyLast = run("os-half-last");
        check("the last run left and no new patch: completed, both things said", "completed".equals(onlyLast.status)
                && onlyLast.outcome.contains("left halfway is finished") && onlyLast.outcome.contains("already at the latest patch"));

        machine();
        put("ready.left", "0");
        put("kernel", "15.1-RELEASE-p3\n");
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        UpdateManager.Job world = run("os-half-world");
        check("patches interrupted after the kernel: the files, then the libraries, then what is new", "completed".equals(world.status)
                && count(get("calls"), "freebsd-update -f") == 2 && OsPatchSteps.halfway() == FreebsdHalfway.Left.NOTHING);
        check("  the restart for the new kernel is said", world.outcome.contains("takes effect with a restart"));

        machine();
        put("kernel", "15.1-RELEASE\n");
        put("running", "15.0-RELEASE-p4\n");
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        Files.createFile(FreebsdHalfway.pending().resolve("kernelfirst"));
        UpdateManager.Job wait = run("os-half-restart");
        check("a release upgrade that waits for its restart: said, nothing touched", "error".equals(wait.status)
                && wait.errorMessage.contains("Restart the server") && !get("calls").contains(" install") && count(get("calls"), "bectl create") == 0);
        check("  after the restart it goes on by itself", new JSONObject(get("data/version-jump.json")).optString("phase").equals("awaiting-restart"));

        machine();
        put("stubborn", "1");
        put("ready.left", "9");
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        UpdateManager.Job still = run("os-half-still");
        check("still halfway after three runs: an error with the way back, never \"done\"", "error".equals(still.status)
                && still.errorMessage.contains("still halfway") && still.errorMessage.contains("bectl activate before-freebsd-patches-") && !get("calls").contains(" fetch"));

        machine();
        Files.deleteIfExists(d.resolve("known/pkg"));
        Files.createDirectories(d.resolve("base/usr/lib"));
        Files.writeString(d.resolve("base/usr/lib/libold.so.12"), "x");
        Files.writeString(FreebsdHalfway.pending().resolve("INDEX-OLD"), "/usr/lib/libold.so.12|f|0|0|0444|0|aaa|\n");
        Files.createFile(FreebsdHalfway.pending().resolve("kerneldone"));
        Files.createFile(FreebsdHalfway.pending().resolve("worlddone"));
        UpdateManager.Job blind = run("os-half-blind");
        check("who uses the old libraries not known: the run that removes them is not made", "error".equals(blind.status)
                && blind.errorMessage.contains("nothing was removed") && !get("calls").contains(" install"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
