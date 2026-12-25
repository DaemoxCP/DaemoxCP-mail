package org.daemoxcp.mail.system;

import org.json.JSONObject;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * A package job that died halfway is completed by the panel (InterruptedJobRecovery), with a fake system:
 *
 *  1. the package turn leaves its trace: written when a job takes it, with packages and services as they were, removed
 *     when it is released; the relock (takeForLocks) leaves none;
 *  2. what is changed, and what to do with a service: restart if it still runs on the old files, start if it was on
 *     and fell, only check if it already started after the change, nothing if it was off and still is;
 *  3. the completion: services restarted with their configuration tested first and a new pid, a service that falls
 *     started again, files that do not match reinstalled, the mail lookups checked; every fault (configuration
 *     refused, same pid, not running after, lookups failing, files still broken) said in the notice; a notice created
 *     for a job that had unlocked nothing; the complete reinstallation not touched;
 *  4. when it waits and when it does nothing: a job of a live process, the list still on disk, pkg still working, a
 *     restart by design; otherwise it takes the turn, completes and removes the trace.
 *
 * Usage:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InterruptedJobRecoveryTest
 */
public class InterruptedJobRecoveryTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Shell.Result result(int code, String out) { return new Shell.Result(code, out, false, List.of()); }

    /** A fake machine: packages, services with pids and start times, and the faults to plant. */
    static final class Fake implements InterruptedJobRecovery.Machine {
        long now = 2_000_000;
        boolean installing;
        Map<String, String> inventory = new TreeMap<>();
        Map<String, Long> installed = new TreeMap<>();
        Map<String, List<String>> servicesOf = new TreeMap<>();
        Map<String, Boolean> running = new TreeMap<>();
        Map<String, Integer> pid = new TreeMap<>();
        Map<String, Long> started = new TreeMap<>();
        java.util.Set<String> configRefused = new java.util.TreeSet<>(), samePid = new java.util.TreeSet<>(),
                cannotStart = new java.util.TreeSet<>(), broken = new java.util.TreeSet<>(), stillBroken = new java.util.TreeSet<>();
        String lookups;
        String reinstallError;
        /** What the catalogue holds for a package that is not installed: a reinstallation brings it. */
        Map<String, String> catalogue = new TreeMap<>();
        List<String> protectedAgain = new ArrayList<>();
        /** The rest of the webmail's update: how many times asked, and what it answers. */
        int webmail;
        String webmailError;
        List<String> restarted = new ArrayList<>(), startedAgain = new ArrayList<>(), reinstalled = new ArrayList<>();
        int pids = 100;

        void service(String name, boolean on, long since) {
            running.put(name, on);
            if (on) { pid.put(name, ++pids); started.put(name, since); }
        }

        @Override public long now() { return now; }
        @Override public boolean installing() { return installing; }
        @Override public Map<String, String> inventory() { return new TreeMap<>(inventory); }
        @Override public Map<String, Long> installTimes(Collection<String> names) {
            Map<String, Long> m = new LinkedHashMap<>();
            for (String n : names) if (installed.containsKey(n)) m.put(n, installed.get(n));
            return m;
        }
        @Override public Map<String, Long> installTimesAll() { return new TreeMap<>(installed); }
        @Override public List<String> servicesOf(String pkg) { return servicesOf.getOrDefault(pkg, List.of()); }
        @Override public Map<String, Boolean> servicesState() { return new TreeMap<>(running); }
        @Override public String pid(String service) { return running.getOrDefault(service, false) ? String.valueOf(pid.get(service)) : ""; }
        @Override public long processStart(String p) {
            for (Map.Entry<String, Integer> e : pid.entrySet())
                if (String.valueOf(e.getValue()).equals(p)) return started.getOrDefault(e.getKey(), -1L);
            return -1;
        }
        @Override public Shell.Result configTest(String service) {
            return configRefused.contains(service) ? result(1, "syntax error") : result(0, "");
        }
        @Override public boolean restart(String s) {
            restarted.add(s);
            if (cannotStart.contains(s)) { running.put(s, false); return false; }
            if (!samePid.contains(s)) pid.put(s, ++pids);
            started.put(s, now);
            if (slow.contains(s)) running.put(s, false);
            return true;
        }
        @Override public boolean start(String s) {
            startedAgain.add(s);
            if (cannotStart.contains(s)) return false;
            running.put(s, true);
            pid.put(s, ++pids);
            started.put(s, now);
            return true;
        }
        @Override public boolean running(String s) { return running.getOrDefault(s, false); }
        /** Up only once it is given its time: MySQL updating its data at its first start with a new version. */
        java.util.Set<String> slow = new java.util.TreeSet<>(), starting = new java.util.TreeSet<>();
        @Override public boolean cameUp(String s) {
            if (slow.remove(s)) running.put(s, true);
            return running(s);
        }
        @Override public boolean starting(String s) { return starting.contains(s); }
        /** What each service holds after its restart, and the check of the real machine on it. */
        Map<String, Long> holds = new TreeMap<>();
        @Override public String dataCheck(String s, long before) {
            return !holds.containsKey(s) ? null : ServiceChecks.lostData(before, holds.get(s)) ? s + " without its data" : "";
        }
        @Override public List<String> checksumFailures(Collection<String> pkgs) {
            List<String> out = new ArrayList<>();
            for (String p : pkgs) if (broken.contains(p)) out.add(p);
            return out;
        }
        @Override public String reinstall(List<String> pkgs) {
            reinstalled.addAll(pkgs);
            if (reinstallError != null) return reinstallError;
            for (String p : pkgs) if (!stillBroken.contains(p)) broken.remove(p);
            for (String p : pkgs) if (!inventory.containsKey(p) && catalogue.containsKey(p)) { inventory.put(p, catalogue.get(p)); installed.put(p, now); }
            return null;
        }
        @Override public String mailLookups() { return lookups; }
        @Override public void protect(String pkg) { protectedAgain.add(pkg); }
        @Override public String finishWebmail() { webmail++; return webmailError; }
    }

    static Path dir;

    /** A trace of a job of a dead process: the inventory and the services at its start. */
    static JSONObject trace(String id, Map<String, String> inventory, Map<String, Boolean> services) throws Exception {
        Process p = new ProcessBuilder("true").start();
        p.waitFor();
        JSONObject inv = new JSONObject(), svc = new JSONObject();
        inventory.forEach(inv::put);
        services.forEach(svc::put);
        return new JSONObject().put("id", id).put("description", "guided update of nginx-probe")
                .put("startedUtc", "2026-11-08T10:00:00Z").put("startedEpoch", 1_000_000).put("pid", p.pid())
                .put("expectsRestart", false).put("inventory", inv).put("services", svc);
    }

    static void writeTrace(JSONObject t) throws Exception {
        Files.writeString(PackageQueue.running(), t.toString(2));
    }

    static void clean() throws Exception {
        Files.deleteIfExists(PackageQueue.running());
        Files.deleteIfExists(PackageRecovery.notice);
        Files.deleteIfExists(PackageQueue.list);
    }

    /** A machine where the job upgraded nginx-probe 1.0 -> 1.1 (installed at 1_500_000) and nginx runs since 1_200_000. */
    static Fake upgradedNginx() {
        Fake f = new Fake();
        f.inventory.put("nginx-probe", "1.1");
        f.inventory.put("postfix", "3.11");
        f.installed.put("nginx-probe", 1_500_000L);
        f.servicesOf.put("nginx-probe", List.of("nginx"));
        f.service("nginx", true, 1_200_000);
        f.service("postfix", true, 1_200_000);
        f.service("unbound", false, 0);
        return f;
    }

    static Map<String, String> before() { return Map.of("nginx-probe", "1.0", "postfix", "3.11"); }
    static Map<String, Boolean> servicesBefore() { return Map.of("nginx", true, "postfix", true, "unbound", false); }

    public static void main(String[] args) throws Exception {
        dir = Files.createTempDirectory("interrupted-recovery");
        PackageQueue.list = dir.resolve("locks");
        PackageQueue.turnLock = dir.resolve("package-turn.lock");
        PackageRecovery.notice = dir.resolve("interrupted.json");
        JobResume.bootEnvironment = () -> "default";
        PackageQueue.javaScript = () -> JavaUpdate.Script.ENDED;
        I18n.setCurrent("en");

        System.out.println("== 1. The trace of the turn");
        PackageQueue.snapshot = () -> new JSONObject().put("inventory", new JSONObject().put("a", "1"))
                .put("services", new JSONObject().put("nginx", true));
        check("a job takes the turn", PackageQueue.take("job-1", "a test job") == null);
        JSONObject rec = PackageQueue.runningRecord();
        check("its trace is written: who, from which process, packages and services " + rec.keySet(),
                "job-1".equals(rec.optString("id")) && rec.optLong("pid") == ProcessHandle.current().pid()
                        && "1".equals(rec.getJSONObject("inventory").optString("a")) && rec.getJSONObject("services").optBoolean("nginx"));
        check("it sits next to the turn's lock (tests that move the lock move it too)",
                PackageQueue.running().getParent().equals(dir));
        PackageQueue.release("job-1");
        check("released: the trace is gone", !Files.exists(PackageQueue.running()));
        check("the relock takes the turn without leaving a trace",
                PackageQueue.takeForLocks("relock", "relock") == null && !Files.exists(PackageQueue.running()));
        PackageQueue.release("relock");

        System.out.println("== 2. Decisions");
        Map<String, String[]> ch = InterruptedJobRecovery.changes(
                Map.of("a", "1", "b", "1", "c", "1"), Map.of("a", "2", "c", "1", "d", "1"));
        check("changes: upgraded, removed, installed, and the unchanged left out",
                ch.size() == 3 && ch.get("a")[1].equals("2") && ch.get("b")[1].isEmpty() && ch.get("d")[0].isEmpty() && !ch.containsKey("c"));
        check("running on the old files: restart", InterruptedJobRecovery.decide(true, true, 100, 200) == InterruptedJobRecovery.Action.RESTART);
        check("running, start time unknown: restart (the safe side)", InterruptedJobRecovery.decide(true, true, -1, 200) == InterruptedJobRecovery.Action.RESTART);
        check("already started after the change (a reboot): only check", InterruptedJobRecovery.decide(true, true, 300, 200) == InterruptedJobRecovery.Action.CHECK);
        check("on at the start, off now: start", InterruptedJobRecovery.decide(true, false, -1, 200) == InterruptedJobRecovery.Action.START);
        check("off at the start and now: nothing", InterruptedJobRecovery.decide(false, false, -1, 200) == null);

        System.out.println("== 2b. A service that holds data: what it had at the start");
        for (long[] c : new long[][]{{0, 0, 1}, {12, 0, 0}, {12, 12, 1}, {-1, 0, 0}}) {
            clean();
            Fake d = upgradedNginx();
            d.holds.put("nginx", c[1]);
            JSONObject t = trace("held-" + c[0], before(), servicesBefore());
            if (c[0] >= 0) t.put("held", new JSONObject().put("nginx", c[0]));
            JSONObject done = InterruptedJobRecovery.complete(d, t);
            check((c[0] < 0 ? "not noted" : c[0] + " at the start") + ", " + c[1] + " after the restart: " + (c[2] == 1 ? "all well" : "said"),
                    done.optBoolean("ok") == (c[2] == 1) && done.getJSONArray("problems").toString().contains("without its data") == (c[2] == 0));
        }

        System.out.println("== 2c. The unprotected packages: of a job at work, or of one that was interrupted");
        clean();
        check("a job at work unprotects nginx-probe", PackageQueue.take("list-1", "guided update of nginx-probe") == null
                && PackageQueue.writeState(List.of("nginx-probe")) == null);
        check("  nobody is told that something was interrupted", PackageQueue.listAtWork() && !PackageRecovery.status().has("stillUnprotected"));
        PackageQueue.release("list-1");
        check("  the job gone and its list still there: said", !PackageQueue.listAtWork()
                && PackageRecovery.status().getJSONArray("stillUnprotected").toList().equals(List.of("nginx-probe")));
        Path record = PackageQueue.jobRecordPath();
        JSONObject wrote = PackageQueue.jobRecord();
        check("  the list's record says when its job began, to know its pid again after a restart",
                Math.abs(wrote.optLong("startedEpoch") - System.currentTimeMillis() / 1000) < 600);
        long init = 1;
        Files.writeString(record, wrote.put("pid", init).toString());
        check("  written by another panel still at work: not said", PackageQueue.listAtWork());
        Files.writeString(record, wrote.put("startedEpoch", 1000).toString());
        check("  its pid now another program's (the server restarted): said", !PackageQueue.listAtWork());
        PackageQueue.deleteState();
        check("  handed to the program of the panel's Java", PackageQueue.take("list-2", "the panel's Java") == null
                && PackageQueue.writeStateForRestart(List.of("openjdk25")) == null);
        PackageQueue.release("list-2");
        PackageQueue.javaScript = () -> JavaUpdate.Script.WORKING;
        check("    while it works: not said", !PackageRecovery.status().has("stillUnprotected"));
        PackageQueue.javaScript = () -> JavaUpdate.Script.CUT;
        check("    cut: said", PackageRecovery.status().has("stillUnprotected"));
        PackageQueue.javaScript = () -> JavaUpdate.Script.ENDED;
        PackageQueue.deleteState();

        System.out.println("== 3. The completion");
        clean();
        Fake f = upgradedNginx();
        JSONObject r = InterruptedJobRecovery.complete(f, trace("guid-1", before(), servicesBefore()));
        JSONObject n = PackageRecovery.notice();
        check("nginx, which still ran on the old files, restarted; postfix (not concerned) not touched",
                f.restarted.equals(List.of("nginx")));
        check("verified: ok, nothing to do, and the notice is created for a job that unlocked nothing",
                r.optBoolean("ok") && PackageRecovery.completed(n) && PackageRecovery.reportItem() == null);
        String text = PackageRecovery.text(n);
        check("the notice says what changed and what was done: " + text,
                text.contains("nginx-probe 1.0 -> 1.1") && text.contains("nginx restarted (pid 101 -> ")
                        && text.contains("nothing to do"));
        check("the page shows it as completed", PackageRecovery.status().getJSONObject("notice").optBoolean("completed"));

        clean();
        f = upgradedNginx();
        f.started.put("nginx", 1_600_000L);         // started after the package: the machine rebooted
        r = InterruptedJobRecovery.complete(f, trace("guid-2", before(), servicesBefore()));
        check("a service already on the new files is only checked, not restarted",
                f.restarted.isEmpty() && r.optBoolean("ok") && r.getJSONArray("services").getJSONObject(0).optString("action").equals("check"));

        clean();
        f = upgradedNginx();
        f.configRefused.add("nginx");
        r = InterruptedJobRecovery.complete(f, trace("guid-3", before(), servicesBefore()));
        check("a configuration refused: not restarted (it would stop), and said",
                f.restarted.isEmpty() && !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("does not accept its configuration")
                        && PackageRecovery.reportItem() != null);

        clean();
        f = upgradedNginx();
        f.samePid.add("nginx");
        r = InterruptedJobRecovery.complete(f, trace("guid-4", before(), servicesBefore()));
        check("the same pid after the restart: said", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("same process"));

        clean();
        f = upgradedNginx();
        f.cannotStart.add("nginx");
        r = InterruptedJobRecovery.complete(f, trace("guid-5", before(), servicesBefore()));
        check("a service that does not come back: said", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("nginx is not running"));

        clean();
        f = upgradedNginx();
        f.running.put("postfix", false);             // fell during the job
        r = InterruptedJobRecovery.complete(f, trace("guid-6", before(), servicesBefore()));
        check("a service on at the start and off now is started again", f.startedAgain.equals(List.of("postfix")) && r.optBoolean("ok"));
        check("unbound, off at the start, stays off", !f.startedAgain.contains("unbound") && !f.restarted.contains("unbound"));

        clean();
        f = upgradedNginx();
        f.slow.add("nginx");
        r = InterruptedJobRecovery.complete(f, trace("guid-12", before(), servicesBefore()));
        check("a service that takes its time to start is waited for, not said stopped", r.optBoolean("ok") && f.restarted.contains("nginx"));

        clean();
        f = upgradedNginx();
        f.running.put("postfix", false);
        f.starting.add("postfix");
        r = InterruptedJobRecovery.complete(f, trace("guid-13", before(), servicesBefore()));
        check("a service whose program is at work already is not started a second time, and it is said",
                f.startedAgain.isEmpty() && !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("postfix is not running"));

        clean();
        f = upgradedNginx();
        f.broken.add("nginx-probe");
        r = InterruptedJobRecovery.complete(f, trace("guid-7", before(), servicesBefore()));
        check("files that do not match are reinstalled, then checked again: ok",
                f.reinstalled.equals(List.of("nginx-probe")) && r.optBoolean("ok") && PackageRecovery.text(PackageRecovery.notice()).contains("Reinstalled"));
        clean();
        f = upgradedNginx();
        f.inventory.put("oldlib", "2.0");
        f.installed.put("oldlib", 1_400_000L);
        f.inventory.put("glib", "2.2");
        f.installed.put("glib", 1_499_000L);
        f.inventory.put("libz", "1.4");
        f.installed.put("libz", 1_499_995L);
        Map<String, String> four = new TreeMap<>(before());
        four.putAll(Map.of("oldlib", "1.0", "glib", "2.1", "libz", "1.3"));
        r = InterruptedJobRecovery.complete(f, trace("guid-21", four, servicesBefore()));
        check("cut right after the last package's files: it, those of the last seconds and the one before are installed again, no other (" + f.reinstalled + ")",
                f.reinstalled.equals(List.of("glib", "libz", "nginx-probe")) && r.optBoolean("ok"));
        check("  and the notice says why", PackageRecovery.text(PackageRecovery.notice())
                .contains("their installation may not have finished: glib libz nginx-probe.") && !PackageRecovery.text(PackageRecovery.notice()).contains("Reinstalled"));
        clean();
        f = upgradedNginx();
        f.reinstallError = "pkg install -f exit 1";
        r = InterruptedJobRecovery.complete(f, trace("guid-22", before(), servicesBefore()));
        check("  it cannot be done: to do, with the command", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("pkg install -f nginx-probe"));
        check("the Java the panel runs on is left to its own update; nothing installed, nothing to do",
                InterruptedJobRecovery.lastInstalled(Map.of("openjdk25", 900L, "libX11", 895L, "zip", 100L)).equals(List.of("libX11", "zip"))
                        && InterruptedJobRecovery.lastInstalled(Map.of()).isEmpty());

        clean();
        f = upgradedNginx();
        f.installed.put("postfix", 1_400_000L);      // installed again by the job, at the same version
        f.servicesOf.put("postfix", List.of("postfix"));
        r = InterruptedJobRecovery.complete(f, trace("guid-23", before(), servicesBefore()));
        check("a package installed again at the same version after the job started counts as changed: its service restarted",
                f.restarted.containsAll(List.of("nginx", "postfix")) && r.optBoolean("ok"));
        check("  and the notice says it was installed again, not \"3.11 -> 3.11\"", PackageRecovery.text(PackageRecovery.notice()).contains("postfix 3.11 (installed again")
                && !PackageRecovery.text(PackageRecovery.notice()).contains("3.11 -> 3.11"));
        clean();
        f = upgradedNginx();
        f.installed.put("postfix", 900_000L);        // installed before the job: not its doing
        f.servicesOf.put("postfix", List.of("postfix"));
        r = InterruptedJobRecovery.complete(f, trace("guid-24", before(), servicesBefore()));
        check("one installed before the job started, at the same version, is not counted",
                f.restarted.equals(List.of("nginx")) && r.getJSONArray("changed").length() == 1);

        clean();
        f = upgradedNginx();
        f.broken.add("nginx-probe");
        f.stillBroken.add("nginx-probe");
        r = InterruptedJobRecovery.complete(f, trace("guid-8", before(), servicesBefore()));
        check("still broken after the reinstallation: said", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("still do not match"));

        clean();
        f = upgradedNginx();
        f.lookups = "doveadm auth lookup: exit 75";
        r = InterruptedJobRecovery.complete(f, trace("guid-9", before(), servicesBefore()));
        check("the mail lookups failing: said", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("mail lookups"));

        clean();
        f = upgradedNginx();
        r = InterruptedJobRecovery.complete(f, trace(InstallLocks.REINSTALL_TURN_PREFIX + "x", before(), servicesBefore()));
        check("the complete reinstallation: nothing restarted, the notice keeps it as a thing to do",
                f.restarted.isEmpty() && f.startedAgain.isEmpty() && !r.optBoolean("ok") && PackageRecovery.reportItem() != null);

        clean();
        f = upgradedNginx();
        f.inventory.put("nginx-probe", "1.0");
        f.installed.put("nginx-probe", 900_000L);
        r = InterruptedJobRecovery.complete(f, trace("guid-10", before(), servicesBefore()));
        check("stopped before changing anything: nothing done, no notice", r == null && f.restarted.isEmpty() && PackageRecovery.notice().isEmpty());

        System.out.println("== 4. When it waits");
        clean();
        // The live job's turn first (with a trace on disk no real job takes it: case 4b), then its trace.
        PackageQueue.take("guid-11-live", "a live job of this process");
        writeTrace(trace("guid-11", before(), servicesBefore()).put("pid", ProcessHandle.current().pid()));
        f = upgradedNginx();
        check("a job of this process still running: nothing", InterruptedJobRecovery.completeIfInterrupted(f).isEmpty() && f.restarted.isEmpty());
        PackageQueue.release("guid-11-live");

        clean();
        Process live = new ProcessBuilder("sleep", "30").start();
        Thread.sleep(1100);     // its trace written after it started, as a job's is
        writeTrace(trace("guid-12", before(), servicesBefore()).put("pid", live.pid()).put("startedEpoch", System.currentTimeMillis() / 1000));
        f = upgradedNginx();
        check("a job of another live process: nothing", InterruptedJobRecovery.completeIfInterrupted(f).isEmpty() && Files.exists(PackageQueue.running()));
        // After a restart of the server the dead job's pid can be another process's, started after the trace: not the
        // writer, the job is completed (otherwise it would stay "running" for ever).
        writeTrace(trace("guid-16", before(), servicesBefore()).put("pid", live.pid()).put("startedEpoch", System.currentTimeMillis() / 1000 - 3600));
        f = upgradedNginx();
        String reused = InterruptedJobRecovery.completeIfInterrupted(f);
        check("its pid used again by a process started after the trace: completed (" + reused + ")",
                reused.contains("all verified") && !Files.exists(PackageQueue.running()));
        live.destroy();

        clean();
        writeTrace(trace("guid-13", before(), servicesBefore()).put("expectsRestart", true));
        f = upgradedNginx();
        check("a restart by design: the trace goes, nothing done",
                InterruptedJobRecovery.completeIfInterrupted(f).isEmpty() && !Files.exists(PackageQueue.running()) && f.restarted.isEmpty());

        clean();
        writeTrace(trace("guid-14", before(), servicesBefore()));
        Files.writeString(PackageQueue.list, "nginx-probe\n");
        f = upgradedNginx();
        check("the list of unlocked packages still on disk: it waits", InterruptedJobRecovery.completeIfInterrupted(f).isEmpty()
                && Files.exists(PackageQueue.running()) && f.restarted.isEmpty());
        Files.delete(PackageQueue.list);
        f.installing = true;
        check("pkg still working: it waits", InterruptedJobRecovery.completeIfInterrupted(f).isEmpty() && Files.exists(PackageQueue.running()));
        f.installing = false;
        String done = InterruptedJobRecovery.completeIfInterrupted(f);
        check("then it completes, removes the trace and gives the turn back (" + done + ")",
                done.contains("all verified") && !Files.exists(PackageQueue.running()) && PackageQueue.holder() == null
                        && f.restarted.equals(List.of("nginx")));

        System.out.println("== 4b. No real job over the trace of a dead one");
        clean();
        writeTrace(trace("guid-15", before(), servicesBefore()));
        String notTaken = PackageQueue.take("catalog-1", "catalog refresh");
        check("a real job does not take the turn while the dead job waits to be completed, and says so (" + notTaken + ")",
                notTaken != null && notTaken.equals(I18n.tr("server.turn.interruptedPending")) && PackageQueue.holder() == null);
        check("  the dead job's trace is still the dead job's", "guid-15".equals(PackageQueue.runningRecord().optString("id")));
        check("  the locks can still be put back meanwhile", PackageQueue.takeForLocks("relock-4b", "relock") == null
                && "guid-15".equals(PackageQueue.runningRecord().optString("id")));
        PackageQueue.release("relock-4b");
        check("  released, the trace stays", "guid-15".equals(PackageQueue.runningRecord().optString("id")));
        f = upgradedNginx();
        String completed4b = InterruptedJobRecovery.completeIfInterrupted(f);
        check("  the recovery completes it (" + completed4b + "), then a real job takes the turn",
                completed4b.contains("all verified") && PackageQueue.take("catalog-2", "catalog refresh") == null);
        PackageQueue.release("catalog-2");
        check("  and its own trace goes with it", !Files.exists(PackageQueue.running()));
        // The Java upgrade's trace, left on purpose for its restart: its process gone, a real job removes it and starts.
        writeTrace(trace("guid-17", before(), servicesBefore()).put("expectsRestart", true));
        check("the Java upgrade's trace, its process gone: a real job takes the turn", PackageQueue.take("catalog-3", "catalog refresh") == null
                && "catalog-3".equals(PackageQueue.runningRecord().optString("id")));
        PackageQueue.release("catalog-3");

        System.out.println("== 5. A package missing in the middle");
        clean();
        Fake gone = new Fake();
        gone.inventory.putAll(Map.of("php84", "8.4.28"));
        gone.catalogue.putAll(Map.of("nginx", "1.30.9", "zip", "3.1", "newlib", "1.0"));
        gone.servicesOf.put("nginx", List.of("nginx"));
        gone.service("nginx", false, 0);
        JSONObject caught = trace("all-40", Map.of("nginx", "1.30.5", "php84", "8.4.26", "oldlib", "1", "zip", "3.0"), Map.of("nginx", true))
                .put("locked", new org.json.JSONArray().put("nginx").put("php84"));
        PackageQueue.writeJson(PackageQueue.running(), caught);
        PackageQueue.planInTrace("all-40", new JSONObject("{\"changes\":[{\"type\":\"upgrade\",\"name\":\"nginx\",\"to\":\"1.30.9\"},{\"type\":\"install\",\"name\":\"newlib\",\"to\":\"1.0\"},"
                + "{\"type\":\"remove\",\"name\":\"oldlib\"}]}"));
        PackageQueue.planInTrace("all-40", new JSONObject("{\"changes\":[{\"type\":\"reinstall\",\"name\":\"zip\",\"to\":\"3.1\"}]}"));
        PackageQueue.planInTrace("another", new JSONObject("{\"changes\":[{\"type\":\"upgrade\",\"name\":\"php84\",\"to\":\"9\"}]}"));
        JSONObject written = PackageQueue.runningRecord().optJSONObject("targets");
        check("the trace holds what the plans of the job's steps install, not what they remove, and no other job's: " + written,
                written != null && written.keySet().equals(java.util.Set.of("nginx", "newlib", "zip")));
        InterruptedJobRecovery.completeIfInterrupted(gone);
        check("taken away by pkg and not back yet: installed again; one the plan removed stays removed, a new one waits for its step (" + gone.reinstalled + ")",
                gone.reinstalled.equals(List.of("nginx", "zip")));
        check("  the one that was protected is protected again, the other is not", gone.protectedAgain.equals(List.of("nginx")));
        check("  its service starts again, and the notice says it", gone.startedAgain.contains("nginx")
                && PackageRecovery.completed(PackageRecovery.notice())
                && PackageRecovery.text(PackageRecovery.notice()).contains("installed again: nginx zip."));
        clean();
        gone = new Fake();
        gone.inventory.put("php84", "8.4.28");
        gone.reinstallError = "pkg install -f exit 1";
        PackageQueue.writeJson(PackageQueue.running(), trace("all-41", Map.of("nginx", "1.30.5", "php84", "8.4.26"), Map.of())
                .put("targets", new JSONObject().put("nginx", "1.30.9")));
        InterruptedJobRecovery.completeIfInterrupted(gone);
        check("it cannot be installed again: to do, with its name and the command", !PackageRecovery.completed(PackageRecovery.notice())
                && PackageRecovery.text(PackageRecovery.notice()).contains("pkg install nginx"));
        check("pkg does not answer (no inventory at all): nothing is taken for missing", InterruptedJobRecovery.missing(new JSONObject()
                .put("targets", new JSONObject().put("nginx", "1")).put("inventory", new JSONObject().put("nginx", "1")), Map.of()).isEmpty());

        clean();
        gone = new Fake();
        gone.inventory.put("roundcube-php84", "1.7.1");
        gone.installed.put("roundcube-php84", 1_500_000L);
        r = InterruptedJobRecovery.complete(gone, trace("rc-42", Map.of("roundcube-php84", "1.7.0"), Map.of()));
        check("the webmail's package had changed: the rest of its update is made, once", gone.webmail == 1 && r.optBoolean("ok"));
        gone.webmailError = "its database is at the earlier version.";
        r = InterruptedJobRecovery.complete(gone, trace("rc-43", Map.of("roundcube-php84", "1.7.0"), Map.of()));
        check("  not made: to do, with the reason", !r.optBoolean("ok") && r.getJSONArray("problems").toString().contains("its database is at the earlier version."));
        f = upgradedNginx();
        InterruptedJobRecovery.complete(f, trace("guid-44", before(), servicesBefore()));
        check("  no webmail package changed: its update is not touched", f.webmail == 0);

        System.out.println("== 6. The Java upgrade, whose script works outside the panel");
        clean();
        PackageQueue.snapshot = () -> new JSONObject().put("inventory", new JSONObject().put("openjdk25", "25.0.4")).put("services", new JSONObject());
        PackageQueue.take("jdk-1", "Java upgrade");
        check("handed to its script, the list written for the restart", PackageQueue.writeStateForRestart(List.of("openjdk25")) == null);
        PackageQueue.planInTrace("jdk-1", new JSONObject("{\"changes\":[{\"type\":\"upgrade\",\"name\":\"openjdk25\",\"to\":\"25.0.5\"}]}"));
        PackageQueue.release("jdk-1");
        check("  the turn given back, its trace stays for the panel that will start", PackageQueue.runningRecord().optString("id").equals("jdk-1")
                && PackageQueue.runningRecord().optBoolean("expectsRestart") && PackageQueue.runningRecord().getJSONObject("targets").has("openjdk25"));
        Files.delete(PackageQueue.list);       // the panel has started again and put the locks back
        Files.deleteIfExists(PackageQueue.jobRecordPath());
        writeTrace(trace("jdk-1", Map.of("openjdk25", "25.0.4", "libX11", "1.8.13"), Map.of()).put("expectsRestart", true)
                .put("targets", new JSONObject().put("openjdk25", "25.0.5").put("libX11", "1.8.14")));
        f = new Fake();
        f.inventory.put("openjdk25", "25.0.5");
        f.installed.put("openjdk25", 1_500_000L);
        f.catalogue.put("libX11", "1.8.14");
        PackageQueue.javaScript = () -> JavaUpdate.Script.WORKING;
        check("the script still works: nothing is done and nothing starts", InterruptedJobRecovery.completeIfInterrupted(f).isEmpty()
                && Files.exists(PackageQueue.running()) && PackageQueue.take("other-1", "another job") != null);
        PackageQueue.javaScript = () -> JavaUpdate.Script.CUT;
        check("the script was cut (the power): no other job before it is completed", PackageQueue.take("other-2", "another job") != null
                && Files.exists(PackageQueue.running()));
        // Its report, cut in the middle: the update of a package that is always there, asked for its version only.
        Path logsBefore = JavaUpdate.logs;
        JavaUpdate.logs = Files.createTempDirectory("java-logs");
        Path log = Files.writeString(JavaUpdate.logs.resolve("20261224-200000.log"), "package=pkg from=0 to=0.0.1\n[4/7] x\n"),
                wayBack = Files.writeString(JavaUpdate.logs.resolve("way-back"), "/nowhere\n");
        InterruptedJobRecovery.completeIfInterrupted(f);
        check("  completed like any other: what pkg had taken away comes back (" + f.reinstalled + ")", f.reinstalled.equals(List.of("libX11"))
                && !Files.exists(PackageQueue.running()) && PackageRecovery.completed(PackageRecovery.notice()));
        check("  its report says how it ended, and its copy is not put back at the next start", Files.readString(log).contains("result=interrupted\n=== OUTCOME: ")
                && !Files.exists(wayBack));
        Files.deleteIfExists(log);
        Files.deleteIfExists(JavaUpdate.logs);
        JavaUpdate.logs = logsBefore;
        clean();
        PackageQueue.take("jdk-2", "Java upgrade");
        PackageQueue.writeStateForRestart(List.of("openjdk25"));
        UpdateManager.clearState();
        PackageQueue.release("jdk-2");
        check("the script could not be started: no trace is left", !Files.exists(PackageQueue.running()));
        check("the script's log and its process say how it is", JavaUpdate.script("=== 2026 ===\nx", true) == JavaUpdate.Script.WORKING
                && JavaUpdate.script("x\n=== OUTCOME: SUCCEEDED (2026) ===\n", false) == JavaUpdate.Script.ENDED
                && JavaUpdate.script("x\n=== OUTCOME: CANCELLED (2026) ===\n", false) == JavaUpdate.Script.ENDED
                && JavaUpdate.script("4/7 installing", false) == JavaUpdate.Script.CUT);

        clean();
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
