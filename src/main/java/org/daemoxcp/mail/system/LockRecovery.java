package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

/**
 * The locks put back after a job that stopped halfway (the panel restarted, the server switched off): at the start,
 * and by a watch that looks again while the panel runs.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class LockRecovery {

    private LockRecovery() {}


    /** How often the running service checks whether a package job died halfway. */
    static int watchSeconds = 60;
    private static Thread interruptionWatch;

    /**
     * To be called at panel startup. If the state file exists, a package job did not
     * reach the end: the listed packages must be locked again right away. Locking again something
     * already locked has no effect, so it is safe even if in fact everything went well.
     *
     * Three things measured on the VM on 2026-11-06 (finding 147), and the answer to each:
     *  - every start of the jar passes through here, even the console menu opened while the web panel
     *    is updating: without the turn between processes it locked again the packages of the running
     *    job and deleted their list. Now the turn is taken, and if another process holds it nothing
     *    is touched;
     *  - if pkg is still working (the panel was killed, not pkg), "pkg lock" fails and the
     *    package stayed unlocked until the NEXT restart. Now it retries on its own every
     *    half minute, until pkg has finished;
     *  - the interruption was noted only in the log. Now there is a warning (PackageRecovery) that the
     *    Updates page and the report show until someone checks.
     */
    public static String restoreLocksAfterCrash() {
        return restoreLocksAfterCrash(I18n.tr("server.recovery.turnAtStartup"));
    }

    /**
     * The watchdog of the --web service: every watchSeconds, the startup restore if a package
     * job died halfway WHILE the panel was running.
     *
     * <p>Measured on the VM on 2026-11-06 (finding 165): the complete reinstallation killed halfway
     * left the 39 packages unlocked with the list on disk, and the running service did not
     * notice: the restore was done only by its next startup, that is, even days later. The
     * same for any job of another panel process (the menu, a console command).
     */
    public static void startInterruptionWatch() {
        synchronized (UpdateManager.class) {
            if (interruptionWatch != null && interruptionWatch.isAlive()) return;
            interruptionWatch = new Thread(() -> {
                while (true) {
                    try {
                        Thread.sleep(watchSeconds * 1000L);
                        watchOnce();      // whatever it finds, the restore already writes in the log
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    } catch (Throwable e) {
                        // An Error too: what leaves this loop ends the watch until the panel's next start.
                        UpdateManager.LOGGER.warning("Watching for interrupted package jobs failed: " + e.getMessage());
                    }
                }
            }, "package-job-watch");
            interruptionWatch.setDaemon(true);
            interruptionWatch.start();
        }
    }

    /**
     * One round of the watchdog. The startup restore only if the list is there and whoever wrote it is gone: for
     * the JVM update that is its script, which works outside the panel and takes the list away at its end. The turn is then checked by the restore: if someone else holds it, it does not
     * touch anything. "" if there was nothing to do. With a restart of the server scheduled only the locks are put back:
     * the rest would be cut halfway once more, and goes on after it, once rc has started the services (ServerStart).
     */
    static String watchOnce() {
        String relock = relockOnce();
        if (RestartLock.ahead() || ServerStart.going.getAsBoolean()) return relock;
        // Then, with the packages locked and pkg stopped, the interrupted job is completed: services put back in
        // service and checked (InterruptedJobRecovery). Only here, in the panel in service: not in the console menu.
        String completed = InterruptedJobRecovery.completeIfInterrupted(new RecoveryMachine());
        // Asked again: completing may take minutes, and a restart scheduled meanwhile would cut what goes on.
        return relock + completed + (PackageRecovery.installing().isEmpty() && !RestartLock.ahead() ? goOn() : "");
    }

    /**
     * What goes on by itself: the rest of an "Update everything" that was interrupted (JobResume), and a jump to a new
     * FreeBSD that waited for its restart, or was interrupted. Not while a pkg or a freebsd-update that outlived the
     * panel still installs.
     */
    private static String goOn() {
        return JobResume.once(EverythingUpdate::resume) + VersionJump.continueByItself();
    }

    private static String relockOnce() {
        if (!PackageQueue.statePresent()) return "";
        if (PackageQueue.listAtWork()) return "";
        return restoreLocksAfterCrash(I18n.tr("server.recovery.turnWatch"));
    }

    /** The real system for InterruptedJobRecovery: pkg, the rc.d services, the mail searches. */
    static final class RecoveryMachine implements InterruptedJobRecovery.Machine {
        @Override public long now() { return java.time.Instant.now().getEpochSecond(); }
        @Override public boolean installing() { return !PackageRecovery.installing().isEmpty(); }
        @Override public Map<String, String> inventory() { return UpgradeOutcome.versionsOnly(PackagePlan.installed()); }
        @Override public Map<String, Long> installTimes(java.util.Collection<String> names) {
            Map<String, Long> out = new LinkedHashMap<>();
            for (String n : names) {
                if (!UpdateManager.isValidName(n)) continue;
                long t = UpdateManager.number(UpdateManager.sh("pkg query %t \"$1\" 2>/dev/null", 20, n).trim());
                if (t > 0) out.put(n, t);
            }
            return out;
        }
        @Override public Map<String, Long> installTimesAll() {
            Map<String, Long> out = new LinkedHashMap<>();
            for (String line : UpdateManager.sh("pkg query '%n\t%t' 2>/dev/null", 60).split("\n")) {
                String[] c = line.split("\t");
                long t = c.length == 2 && UpdateManager.isValidName(c[0].trim()) ? UpdateManager.number(c[1].trim()) : 0;
                if (t > 0) out.put(c[0].trim(), t);
            }
            return out;
        }
        @Override public java.util.List<String> servicesOf(String pkg) {
            java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
            for (String logical : PackageFamilies.servicesToRestart(pkg)) {
                String real = PackageFamilies.realServiceName(logical);
                if (real != null) out.add(real);
            }
            return new ArrayList<>(out);
        }
        @Override public Map<String, Boolean> servicesState() { return UpdateManager.servicesState(); }
        @Override public String pid(String service) { return ServiceChecks.servicePid(service); }
        @Override public long processStart(String pid) {
            if (pid == null || !pid.matches("[0-9]{1,10}")) return -1;
            String e = UpdateManager.sh("ps -o etimes= -p \"$1\" 2>/dev/null", 10, pid).trim();
            return e.matches("[0-9]+") ? now() - Long.parseLong(e) : -1;
        }
        @Override public Shell.Result configTest(String service) {
            return ServiceChecks.configTest(service);
        }
        @Override public boolean restart(String service) { return UpdateManager.isValidName(service) && UpdateManager.ok("service \"$1\" restart", ServiceChecks.RESTART_SECONDS, service); }
        @Override public boolean start(String service) { return UpdateManager.isValidName(service) && UpdateManager.ok("service \"$1\" start", ServiceChecks.RESTART_SECONDS, service); }
        @Override public boolean running(String service) { return UpdateManager.isValidName(service) && ServiceChecks.cameUp(service, 0); }
        @Override public boolean cameUp(String service) { return UpdateManager.isValidName(service) && ServiceChecks.cameUp(service); }
        @Override public boolean starting(String service) { return ServiceChecks.atWork(service); }
        @Override public String dataCheck(String service, long before) {
            String label = ServiceChecks.dataLabel(service);
            if (label == null) return null;
            return !ServiceChecks.lostData(before, ServiceChecks.heldAfterStart(service)) ? "" : I18n.tr("server.recovery.complete.dataEmpty", java.util.Map.of("s", service,
                    "what", I18n.tr(label)));
        }
        @Override public java.util.List<String> checksumFailures(java.util.Collection<String> pkgs) {
            java.util.List<String> names = new ArrayList<>();
            for (String p : pkgs) if (UpdateManager.isValidName(p)) names.add(p);
            if (names.isEmpty()) return java.util.List.of();
            java.util.LinkedHashSet<String> bad = new java.util.LinkedHashSet<>();
            String out = UpdateManager.sh("pkg check -s \"$@\" 2>&1", 600, names.toArray(String[]::new));
            for (String line : out.split("\n")) {
                String l = line.trim();
                if (!l.contains("checksum mismatch") && !l.contains("missing file")) continue;
                for (String n : names) if (l.startsWith(n + "-")) bad.add(n);
            }
            return new ArrayList<>(bad);
        }
        @Override public void protect(String pkg) {
            if (UpdateManager.isValidName(pkg) && !UpdateManager.ok("pkg lock -y \"$1\"", 60, pkg))
                UpdateManager.LOGGER.warning("[LockRecovery] " + pkg + " was brought back but not protected again (pkg lock)");
        }
        @Override public String finishWebmail() { return RoundcubeUpdate.finishInterrupted(); }
        @Override public String reinstall(java.util.List<String> pkgs) {
            for (String p : pkgs) if (!UpdateManager.isValidName(p)) return "invalid package name: " + p;
            java.util.List<String> toUnlock = new ArrayList<>();
            Set<String> locked = UpdateManager.lockedNames();
            for (String p : pkgs) if (locked.contains(p)) toUnlock.add(p);
            if (!toUnlock.isEmpty()) {
                // The rules of every unlock: the list on disk first, then the unlock; and it always locks again.
                String err = PackageQueue.writeState(toUnlock);
                if (err != null) return err;
                for (String p : toUnlock) if (!UpdateManager.ok("pkg unlock -y \"$1\"", 30, p)) { relockAll(toUnlock); return "cannot unlock " + p; }
            }
            try {
                Shell.Result r = Shell.runShellWith(Duration.ofSeconds(1800), "pkg install -f -y -U \"$@\" 2>&1",
                        pkgs.toArray(String[]::new));
                if (r.success()) return null;
                String[] lines = r.outputTrim().split("\n");
                return "pkg install -f exit " + r.exitCode() + ": " + lines[lines.length - 1];
            } finally {
                if (!toUnlock.isEmpty()) relockAll(toUnlock);
            }
        }
        private static void relockAll(java.util.List<String> names) {
            int done = 0;
            for (String p : names) if (UpdateManager.ok("pkg info -e \"$1\"", 15, p) && UpdateManager.ok("pkg lock -y \"$1\"", 30, p)) done++;
            if (done == names.size()) UpdateManager.clearState();
        }
        @Override public String mailLookups() {
            java.util.List<String> problems = new ArrayList<>();
            Path map = Paths.get("/usr/local/etc/postfix/mysql-virtual-mailboxes.cf");
            if (Files.isRegularFile(map) && UpdateManager.ok("service postfix status", 15)) {
                Shell.Result r = Shell.run(Duration.ofSeconds(30), "/usr/local/sbin/postmap", "-q", MailDbUsers.PROBE, "mysql:" + map);
                if (!MailDbUsers.postmapAnswered(r)) problems.add("postmap -q: exit " + r.exitCode() + " " + r.outputTrim());
            }
            if (Files.isExecutable(Paths.get(DovecotAuthWorker.DOVEADM)) && DovecotAuthWorker.running()) {
                int rc = DovecotAuthWorker.lookup();
                if (!DovecotAuthWorker.LOOKUP_OK.contains(rc)) problems.add("doveadm auth lookup: exit " + rc);
            }
            return problems.isEmpty() ? null : String.join("; ", problems);
        }
    }

    static String restoreLocksAfterCrash(String turnDescription) {
        // PackageQueue.list, not the path written here: it is the same file, but it is the one read
        // by PackageRecovery.statePackages and by the tests, which move it into a folder of their own.
        Path f = PackageQueue.list;
        if (!Files.exists(f)) return "";
        // The JVM update's script starts the panel and asks it for an answer: until it ends the list is its own, because it
        // may stop this panel again and put back the Java from before. It protects the packages itself.
        if (PackageQueue.jobRecord().optBoolean("expectsRestart") && PackageQueue.listAtWork()) return "";
        String refusal = PackageQueue.takeForLocks("startup-restore", turnDescription);
        if (refusal != null) {
            // In English, as above: the caller prints it in the log.
            // Without "a job is running there", which was there before: whoever holds the turn can also be the
            // watchdog of another process that is putting the locks back (test M4, 2026-11-22). Who it is is said
            // by holderForLog.
            String msg = "A list of unlocked packages is on disk, but another panel process holds the package turn ("
                    + PackageQueue.holderForLog() + "): the list is not touched.";
            UpdateManager.LOGGER.info(msg);
            return msg;
        }
        try {
            JSONObject job = PackageQueue.jobRecord();
            List<String> names = PackageRecovery.statePackages();
            Set<String> lockedNow = UpdateManager.lockedNames();
            List<String> unlockedNow = new ArrayList<>();
            for (String n : names) if (!lockedNow.contains(n) && UpdateManager.ok("pkg info -e \"$1\"", 15, n)) unlockedNow.add(n);
            String pkgNow = PackageRecovery.pkgRunning();
            // The JVM update's script has ended and a package or more stayed on its list: if they are locked again
            // meanwhile and pkg is no longer working, it is not an interruption.
            boolean expected = job.optBoolean("expectsRestart") && unlockedNow.isEmpty() && pkgNow.isEmpty()
                    && PackageQueue.javaScript.get() != JavaUpdate.Script.CUT;
            if (!expected) PackageRecovery.recordInterruption(job, names, unlockedNow, pkgNow);
            StringBuilder log = new StringBuilder();
            boolean done = relockFromState(f, log);
            String msg = "Interrupted package job detected: " + log;
            if (!done) {
                msg += (pkgNow.isEmpty() ? "" : "pkg is still working (" + pkgNow.replace("\n", "; ") + "): ")
                        + "retrying every " + PackageRecovery.retrySeconds + " seconds until they are protected again.\n";
                PackageRecovery.retryInBackground(LockRecovery::retryRelock);
            } else if (!expected) {
                PackageRecovery.markRelocked();
            }
            UpdateManager.LOGGER.warning(msg);
            return msg;
        } finally {
            PackageQueue.release("startup-restore");
        }
    }

    /**
     * Locks the packages in the list again. True if at the end they are all locked (or no longer
     * installed) and the list has been removed; false if some did not get locked again, and then
     * the list stays.
     */
    static boolean relockFromState(Path f, StringBuilder log) {
        int done = 0, totals = 0, skipped = 0;
        try {
            for (String line : Files.readString(f).split("\n")) {
                String n = line.trim();
                if (n.isEmpty()) continue;
                if (!UpdateManager.isValidName(n)) { log.append("  name ignored: ").append(n).append('\n'); continue; }
                totals++;
                if (!UpdateManager.ok("pkg info -e \"$1\"", 15, n)) { skipped++; log.append("  ").append(n).append(": not installed, skipped\n"); continue; }
                if (UpdateManager.ok("pkg lock -y \"$1\"", 30, n)) { done++; log.append("  ").append(n).append(": protected again\n"); }
                else log.append("  ").append(n).append(": PROTECTING AGAIN FAILED\n");
            }
            log.insert(0, done + "/" + totals + " packages protected again.\n");
            if (done + skipped == totals) { UpdateManager.clearState(); log.append("State cleared.\n"); return true; }
            log.append("Some were not protected again: the state stays.\n");
        } catch (Exception e) {
            log.append("Restore ERROR: ").append(e.getMessage()).append('\n');
        }
        return false;
    }

    /**
     * One attempt of the background restore (PackageRecovery.retryInBackground): true when
     * the list is no longer there, that is, when there is nothing left to do. It takes the turn at
     * every attempt, so as not to step on a job started in the meantime.
     */
    static boolean retryRelock() {
        Path f = PackageQueue.list;
        if (!Files.exists(f)) return true;
        if (PackageQueue.takeForLocks("relock-retry", I18n.tr("server.recovery.turnRetry")) != null) return false;
        try {
            StringBuilder log = new StringBuilder();
            if (!relockFromState(f, log)) return false;
            PackageRecovery.markRelocked();
            PackageLocks.refreshLockTrace();
            UpdateManager.LOGGER.warning("Packages of the interrupted job protected again in the background: " + log);
            return true;
        } finally {
            PackageQueue.release("relock-retry");
        }
    }
}
