package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;
import org.daemoxcp.mail.util.Shell;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Package protection, updates and vulnerabilities for the mail stack.
 *
 * The point of this class is not "to show that there are updates": pkg already does
 * that. The point is to answer the question that pkg CANNOT ask itself -- does *this*
 * update break *this* mail server? -- and to physically prevent the ones that
 * would break it.
 *
 * The case that motivated all of it: the panel generates the Dovecot configuration with
 * the 2.3 syntax (mail_location, passdb/userdb without a name, variables %u %d %n).
 * Dovecot 2.4 does not degrade on that configuration: it REFUSES to start. A trivial
 * "pkg upgrade" would stop the mail, and no version number would say so.
 */
public final class UpdateManager {

    static final Logger LOGGER = Logger.getLogger(UpdateManager.class.getName());

    /**
     * The installed packages (name -> version), the locked ones and the services running now: the snapshot at the start of a job, which
     * PackageQueue takes when a job takes the package turn.
     */
    static JSONObject jobSnapshot() {
        JSONObject inv = new JSONObject();
        JSONArray locked = new JSONArray();
        for (Map.Entry<String, String[]> e : PackagePlan.installed().entrySet()) {
            inv.put(e.getKey(), e.getValue()[0]);
            if ("1".equals(e.getValue()[1])) locked.put(e.getKey());
        }
        JSONObject svc = new JSONObject();
        for (Map.Entry<String, Boolean> e : servicesState().entrySet()) svc.put(e.getKey(), e.getValue());
        return new JSONObject().put("inventory", inv).put("locked", locked).put("services", svc);
    }
    static final Map<String, Job> JOBS = new ConcurrentHashMap<>();

    /** List of the packages unlocked during a maintenance, to put them back in place after a crash. */
    static final String MAINTENANCE_STATE = PackageQueue.STATE_PATH;

    private UpdateManager() {}

    // ===================== running commands =====================

    /** Shell command, full output. Explicit timeout: a pkg that does not return would block an HTTP thread. */
    static String sh(String cmd, int seconds) {
        return Shell.runShell(Duration.ofSeconds(seconds), cmd).outputTrim();
    }

    static String sh(String cmd) { return sh(cmd, 60); }

    /** The same with values: the script is fixed text and reads them as "$1", "$2", "$@" (Shell.runShellWith). */
    static String sh(String script, int seconds, String... values) {
        return Shell.runShellWith(Duration.ofSeconds(seconds), script, values).outputTrim();
    }

    static boolean ok(String cmd, int seconds) {
        return Shell.runShell(Duration.ofSeconds(seconds), cmd).success();
    }

    /** The same with values: the script is fixed text and reads them as "$1", "$2", "$@" (Shell.runShellWith). */
    static boolean ok(String script, int seconds, String... values) {
        return Shell.runShellWith(Duration.ofSeconds(seconds), script, values).success();
    }

    /**
     * A package name ends up inside a command line: only plausible names are
     * accepted. It is not theory -- "roundcube-php84" and "py311-fail2ban" contain digits
     * and hyphens, so the rule must be precise without being permissive.
     */
    public static boolean isValidName(String n) {
        // The first character a letter or a digit: the name ends up in pkg and service commands, and one that
        // starts with a hyphen would become one of their options. No FreeBSD package or service starts that way
        // (finding 205).
        return n != null && n.matches("[A-Za-z0-9][A-Za-z0-9._+-]{0,63}");
    }

    // ===================== which packages concern mail =====================

    /**
     * Packages are RECOGNIZED, not listed. Hard-coding "mysql80-server" or "php84"
     * means having to rewrite this class at the first version change -- and that is
     * exactly the mistake that this panel's installation scripts already
     * contain. Here we start from what is actually installed and classify it.
     */
    private static final String[][] ROLES = {
        {"^postfix(-.*)?$",            "SMTP (Postfix)"},
        // With the port flavors: dovecot-mysql IS Dovecot, not one of its components, and it is the
        // package the installation puts in. The same for dovecot24-mysql of 2.4.
        {"^dovecot[0-9]*(-(mysql|pgsql|sqlite3|ldap|cdb))?$", "IMAP/POP3 (Dovecot)"},
        {"^dovecot[0-9]*-pigeonhole(-.*)?$", "server.um.role.sieve"},
        {"^dovecot[0-9]*-.*$",         "server.um.role.dovecotPart"},
        {"^rspamd$",                   "server.um.role.rspamd"},
        {"^redis(-.*)?$",              "server.um.locked.1"},
        {"^clamav(-.*)?$",             "Antivirus"},
        {"^roundcube(-php[0-9]+)?$",   "Webmail (Roundcube)"},
        {"^nginx(-.*)?$",              "server.um.locked.2"},
        {"^php[0-9]+$",                "PHP"},
        {"^php[0-9]+-.+$",             "server.um.role.phpExt"},
        {"^mysql[0-9]+-server$",       "Database (server)"},
        {"^mysql[0-9]+-client$",       "Database (client)"},
        {"^py[0-9]+-fail2ban$",        "server.um.role.fail2ban"},
        {"^(py[0-9]+-)?certbot$",      "server.um.locked.3"},
        {"^unbound$",                  "server.um.role.unbound"},
        {"^opendkim$",                 "server.um.role.opendkim"},
        {"^openssl[0-9]*$",            "server.um.role.openssl"},
        {"^openjdk[0-9]*$",            "server.um.locked.4"},
    };

    /** Role of the package in the mail stack, or null if it does not concern it. */
    static String roleOf(String name) {
        for (String[] r : ROLES) if (name.matches(r[0])) return I18n.tr(r[1]);
        return null;
    }

    /**
     * Services that this panel manages. Each row lists the POSSIBLE names of the same
     * service, because the rc.d script can be called in different ways: PHP-FPM is "php_fpm"
     * (with the underscore, as the rest of the panel calls it) and the resolver can be
     * "unbound" from the port or "local_unbound" from the base system.
     *
     * It is not a detail: a wrong name does not produce an error, it produces a SILENCE. The
     * service simply does not appear among the checked ones, and an update that
     * stopped it would be declared successful. It happened: php-fpm with the hyphen was never
     * found, so the webmail was not watched at all.
     */
    public static final String[][] SERVICES = {
        {"postfix"}, {"dovecot"}, {"rspamd"}, {"redis"},
        // Both spellings: the panel itself, in Main.java, tries "clamav_clamd" and then
        // "clamav-clamd", a sign that the name of the rc.d script changes between port versions.
        {"clamav_clamd", "clamav-clamd"}, {"clamav_freshclam", "clamav-freshclam"},
        {"mysql-server"}, {"nginx"},
        {"php_fpm", "php-fpm"},
        {"fail2ban"},
        {"unbound", "local_unbound"},
        // pf and ntpd belong to the base system and pkg does not update them, but if they were running
        // before and are not afterwards something happened anyway, and it is worth noticing:
        // without a firewall the server is exposed, without the right time DKIM and TLS break.
        {"pf"},
        {"ntpd"},
        // They are NOT added, and the reason must be written down because they look like omissions:
        //  - sendmail: the panel STOPS it on purpose, it conflicts with Postfix. Putting it
        //    here would mean declaring a correct state broken.
        //  - roundcube: it is not a daemon, there is no rc.d script at all. The reference to
        //    "service roundcube" elsewhere in the panel is most likely a mistake.
    };

    /**
     * What became of the services, compared with how they were BEFORE the job.
     *
     * "Not running now" does not mean "crashed". On this machine local_unbound is not
     * even enabled and ntpd does not start: a check that looks only at the present declares
     * EVERY update broken. Measured on the FreeBSD 15.1 VM on 2026-10-23: a guided
     * nginx update that succeeded in every single step -- plan followed, service
     * restarted, pid changed, package locked again -- ended in "error" with "a service
     * did not restart as it should", for two services that were not running even
     * before.
     *
     * An alarm that always rings teaches people to ignore it, and when it rings for real nobody
     * tells it apart. That it was not running even before is said anyway: it is something
     * to know, not a failure of this job.
     *
     * It lives in one place only because four jobs ask for it (maintenance, guided
     * update, update of the unlocked packages, MySQL migration) and the same decision
     * written four times became four different decisions: one right and three wrong.
     *
     * @param before the state of the services at the start of the job, from {@link #servicesState()}
     * @return true if at least one service that was running is no longer running now
     */
    static boolean fallenServices(Job job, Map<String, Boolean> before) {
        return fallenServices(job, before, servicesAfter());
    }

    /** The comparison itself, without asking the system anything: that way it can be tested. */
    static boolean fallenServices(Job job, Map<String, Boolean> before, Map<String, Boolean> now) {
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>(before.keySet());
        names.addAll(now.keySet());   // a service that appeared with the update is visible
        boolean fallen = false;
        for (String s : names) {
            boolean wasActive = Boolean.TRUE.equals(before.get(s));
            boolean active = Boolean.TRUE.equals(now.get(s));
            if (wasActive && !active) {
                fallen = true;
                job.write(I18n.tr("server.um.runMaintenanceJob.21", java.util.Map.of("key", String.valueOf(s))));
                continue;
            }
            job.write("    " + s + ": "
                    + (active ? I18n.tr("server.um.x.running") : I18n.tr("server.um.runMaintenanceJob.22"))
                    + (!active && !wasActive ? I18n.tr("server.um.runMaintenanceJob.23") : ""));
        }
        return fallen;
    }

    /**
     * Which services run, noted before a job. One look, since a page's request asks for it too (the job's trace): a MySQL
     * still starting counts as running, and nobody waits for it here.
     */
    static Map<String, Boolean> servicesState() { return servicesState(ServiceChecks::runsOrStarts); }

    /**
     * Which services run after a job, to compare with before: a MySQL that is starting is given the time it needs
     * (ServiceChecks.cameUp). For the job's own thread, never for a page.
     */
    static Map<String, Boolean> servicesAfter() { return servicesState(s -> ServiceChecks.cameUp(s, 0)); }

    /** Which services are running now, for a page: nothing is waited for. */
    static Map<String, Boolean> servicesNow() { return servicesState(s -> ok("service \"$1\" status", 15, s)); }

    /** Only those actually present on the system. */
    private static Map<String, Boolean> servicesState(java.util.function.Predicate<String> running) {
        Map<String, Boolean> m = new LinkedHashMap<>();
        for (String[] candidates : SERVICES) {
            // A service that is not installed has not "crashed": it must be told apart, otherwise
            // the final check would report as broken something that was never there. Presence
            // is decided by the rc.d script, not by the result of "status": that is non-zero
            // both for a stopped service and for a nonexistent one, and would mix up the two.
            for (String s : candidates) {
                if (!isValidName(s)) continue;
                if (!ok("test -f /usr/local/etc/rc.d/\"$1\" -o -f /etc/rc.d/\"$1\"", 10, s)) continue;
                m.put(s, running.test(s));
                break;   // found the right name: the others are the same service
            }
        }
        return m;
    }

    static Set<String> unlockedByHand() {
        Set<String> r = new TreeSet<>();
        if (org.daemoxcp.mail.Main.mailDatabase == null) return r;
        for (String n : org.daemoxcp.mail.Main.mailDatabase.getSetting(PackageLocks.UNLOCKED_BY_HAND, "").split(","))
            if (isValidName(n.trim())) r.add(n.trim());
        return r;
    }

    /**
     * The job on the package turn, with the ownership of the webmail files reasserted
     * when it ends: the post-install of roundcube-php84 does "chown www:www" of logs and temp at every
     * installation and update (measured on the FreeBSD 15.1 VM on 2026-10-31), and the PHP of
     * Roundcube, which runs as roundcube, could no longer write there. It wraps all the jobs of
     * the turn, like withLockTrace: even those that update Roundcube without saying so.
     */
    static Runnable withWebmailOwnership(Runnable work) {
        return () -> {
            try { work.run(); }
            finally {
                try {
                    java.util.List<String> changed = RoundcubeUser.repairOwnership();
                    if (!changed.isEmpty()) LOGGER.info("Webmail files given back to " + RoundcubeUser.USER + ": " + changed);
                } catch (RuntimeException e) {
                    LOGGER.log(Level.WARNING, "Cannot give the webmail files back to " + RoundcubeUser.USER, e);
                }
            }
        };
    }

    // ===================== compatibility of the live configuration =====================

    static final String DOVECOT_DIR = "/usr/local/etc/dovecot";

    /**
     * The package job running now, for "Update the server" (finding 206): who holds the turn, since when,
     * and its id if it is a job the page can follow. The owner, refused twice while a search was running:
     * "it does not show what it is doing or anything". The turn is the one of this process (PackageQueue):
     * the panel's jobs, whoever started them, from this page, from another one or from another tab.
     */
    public static JSONObject packageTurn() {
        JSONObject r = new JSONObject().put("success", true);
        String who = PackageQueue.holder();
        if (who == null) {
            // The Java update: the script works outside the panel, so the panel's turn is free.
            // On the production server, on 2026-11-09, "Update everything" handed over to it and the script
            // worked for 4 minutes: after reloading the page, the card said "1 step to do: Java" and a
            // warning about a job "that has not finished", nothing about what was happening
            // (finding 210). Now the turn says so, with its log.
            JSONObject java = JavaUpdate.javaUpdateInProgress();
            if (java == null) return r.put("running", false);
            String text = java.optString("text");
            return r.put("running", true).put("java", true).put("who", I18n.tr("server.um.javaRunningWho"))
                    .put("log", text.length() > 6000 ? text.substring(text.length() - 6000) : text);
        }
        r.put("running", true).put("who", who);
        String id = PackageQueue.holderId();
        if (id != null && JOBS.containsKey(id)) r.put("jobId", id);
        return r;
    }

    /** A long operation that the panel follows while it happens. */
    public static final class Job {
        public final String id;
        public final String type;
        public volatile String status = "pending";
        public volatile String errorMessage = "";
        /** The final message of a successful job, to be shown as it is (e.g. the branch change). */
        public volatile String outcome = "";
        public volatile int step, total;
        public final long startedAt = System.currentTimeMillis();
        public volatile long finishedAt;
        private final StringBuilder log = new StringBuilder();
        /**
         * The on-disk log of this job (JobJournal), or null if it could not be opened. It is opened at the
         * first line, not when the job is born: a job refused because the turn belongs to another one writes
         * nothing, and before it left a log with the start and without the end, which Diagnostics counted
         * among those "finished without an end". On the production server, on 2026-11-09, two "Update the
         * packages" pressed during a search (finding 206).
         */
        private java.nio.file.Path journal;
        private boolean journalOpened;
        /**
         * What must be done before the end is written: the cleanup of the way back (withWayBack). Before, it
         * ran after the job, so after the end: on the VM, on 2026-11-09, "Update everything" wrote "Way back:
         * older boot environment ... removed" after "=== end", and the list of logs, which reads the last
         * line, reported it as "without an end" (finding 207). And the page saw the job finished while bectl
         * was still working.
         */
        private final java.util.List<Runnable> beforeEnd = new java.util.ArrayList<>();

        Job(String id, String type) {
            this.id = id;
            this.type = type;
        }

        private java.nio.file.Path journal() {
            if (!journalOpened) {
                journalOpened = true;
                journal = JobJournal.open(id, type, startedAt);
            }
            return journal;
        }

        public synchronized void write(String line) {
            log.append('[')
               .append(new java.text.SimpleDateFormat("HH:mm:ss").format(new java.util.Date()))
               .append("] ").append(line).append('\n');
            // A pkg upgrade of a hundred packages produces thousands of lines: without a cap the
            // job would keep all the output in memory and the page would become unreadable.
            if (log.length() > 200_000) log.delete(0, log.length() - 150_000);
            JobJournal.append(journal(), line);
        }

        public void advance(int s, int t) { this.step = s; this.total = t; }

        /**
         * The end of the job: the time, and in the on-disk log the outcome (status, error, duration). Once
         * only: whoever writes it second changes nothing.
         */
        public void finish() {
            synchronized (this) { if (finishedAt != 0) return; }
            // Outside the lock: bectl can take minutes, and meanwhile the page asks for the status (toJson).
            runBeforeEnd();
            synchronized (this) {
                if (finishedAt != 0) return;
                finishedAt = System.currentTimeMillis();
                JobJournal.end(journal(), status, errorMessage, outcome, (finishedAt - startedAt) / 1000);
            }
        }

        /** To be done before the end is written, once only. The end is written by the job's thread. */
        void beforeEnd(Runnable r) {
            synchronized (this) { beforeEnd.add(r); }
        }

        /** What is waiting for the end, now: each one once only, even if one throws an exception. */
        void runBeforeEnd() {
            java.util.List<Runnable> todo;
            synchronized (this) {
                todo = new java.util.ArrayList<>(beforeEnd);
                beforeEnd.clear();
            }
            for (Runnable r : todo) {
                try { r.run(); }
                catch (RuntimeException e) { LOGGER.warning("[Job " + id + "] before the end: " + e); }
            }
        }

        /** Writes the end, if the job has not already written it by itself: see withEndMarked. */
        void markFinished() { finish(); }

        /**
         * The status as whoever is waiting for the job must see it.
         *
         * A job writes "completed" or "error" when it has an outcome, but it often still has things
         * to do: the full maintenance writes "completed" as soon as pkg upgrade exits with 0, and
         * AFTERWARDS compares with the plan and the inventory, locks the packages again, checks
         * locks and services -- and each of these steps can change the outcome to "error".
         * The page stops asking at the first outcome it sees: a job that went wrong could
         * appear as successful, and the lines of the final check did not reach the screen.
         * Measured on the VM on 2026-10-23: a probe stopped at the first "completed" found 14
         * packages out of 39 still to be locked again.
         *
         * So an outcome is visible only when the end is written, that is, when the job has
         * really finished. Until then the job is "running", as it is.
         *
         * The order of the two reads matters: first the end, then the status. They are volatile
         * fields and the job writes the status BEFORE the end, so whoever sees the end also sees
         * the status there was at that point. In the opposite order one could read the status from
         * before the finally and the end from after it, and show as final a "completed" already
         * superseded.
         */
        String visibleStatus() {
            long f = finishedAt;
            String s = status;
            return f == 0 && ("completed".equals(s) || "error".equals(s)) ? "running" : s;
        }

        public synchronized JSONObject toJson() {
            return new JSONObject()
                    .put("id", id).put("type", type).put("status", visibleStatus())
                    .put("step", step).put("total", total)
                    .put("percent", total > 0 ? (step * 100 / total) : 0)
                    .put("errorMessage", errorMessage)
                    .put("result", outcome)
                    .put("elapsedSeconds", ((finishedAt > 0 ? finishedAt : System.currentTimeMillis()) - startedAt) / 1000)
                    .put("consoleLog", log.toString());
        }
    }

    public static JSONObject jobStatus(String id) {
        Job j = JOBS.get(id);
        // "unknown": the panel no longer knows the job (it has restarted). The page stops asking and says
        // where the on-disk log is, instead of asking forever.
        return j == null ? new JSONObject().put("success", false).put("unknown", true).put("error", I18n.tr("server.um.jobStatus.1"))
                         : new JSONObject().put("success", true).put("job", j.toJson());
    }

    /**
     * Runs a long command, writing the output to the job's log as it arrives.
     * Shell.run collects everything and returns at the end: for a pkg upgrade lasting minutes
     * it would mean a frozen page without knowing whether it is working.
     */
    static int runLogged(Job job, String command, int timeoutSeconds) throws Exception {
        return runLogged(job, command, timeoutSeconds, null);
    }

    static int runLogged(Job job, String command, int timeoutSeconds, StringBuilder capture) throws Exception {
        return runLogged(job, command, timeoutSeconds, capture, null);
    }

    /** The exit code of a command stopped when the time runs out, like timeout(1). */
    static final int TIMED_OUT = 124;

    /**
     * A command that changes the packages or the system, which does NOT stop when the time runs out.
     *
     * Measured on the VM on 2026-11-06 (finding 147): when the time ran out the log said "terminating
     * the process", but the process terminated was the shell; pkg, its child, kept going and finished,
     * and runLogged returned only at the end of pkg with IOException instead of a code. The job
     * ended in error while pkg was still installing. Really stopping it is not the cure: a pkg
     * killed in the middle of an installation leaves packages half installed. So for these
     * commands the time becomes a warning threshold: it says it is still working and waits.
     * Downloading (-F) and simulating (-n), instead, can be stopped.
     */
    static boolean mustNotBeKilled(String command) {
        for (String part : command.split("[;&|]")) {
            String c = part.trim();
            String[] w = c.split("\\s+");
            if (w.length == 0) continue;
            String cmd = w[0].substring(w[0].lastIndexOf('/') + 1);
            if (cmd.equals("pkg") || cmd.equals("pkg-static")) {
                String sub = null;
                for (int i = 1; i < w.length; i++) if (!w[i].startsWith("-")) { sub = w[i]; break; }
                if (sub == null || !Set.of("upgrade", "install", "delete", "remove", "autoremove", "add").contains(sub)) continue;
                List<String> words = List.of(w);
                if (words.contains("-n") || words.contains("--dry-run") || words.contains("-F") || words.contains("--fetch-only")) continue;
                return true;
            }
            if (cmd.equals("freebsd-update") && (List.of(w).contains("install") || List.of(w).contains("rollback"))) return true;
        }
        return false;
    }

    /** Stops the process and ALL its descendants: first gently, after 10 seconds forcibly. */
    static void stopTree(Process p) {
        List<ProcessHandle> tree = p.descendants().toList();
        tree.forEach(ProcessHandle::destroy);
        p.destroy();
        long until = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < until && (p.isAlive() || tree.stream().anyMatch(ProcessHandle::isAlive))) {
            try { Thread.sleep(200); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        }
        tree.stream().filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly);
        if (p.isAlive()) p.destroyForcibly();
    }

    static int runLogged(Job job, String command, int timeoutSeconds,
                            StringBuilder capture, Map<String, String> environment) throws Exception {
        return runWords(job, command, List.of("sh", "-c", command), timeoutSeconds, capture, environment, null);
    }

    /**
     * runLogged with values: the script is fixed text and reads them as "$1", "$2", "$@", never pasted into it
     * (SHELL-VALUES.md). capture and environment may be null.
     */
    static int runLoggedWith(Job job, String script, int timeoutSeconds, StringBuilder capture,
                             Map<String, String> environment, String... values) throws Exception {
        return runLoggedShowing(job, script, timeoutSeconds, capture, environment, null, values);
    }

    /**
     * As runLoggedWith, writing in the job's log only the lines {@code shown} accepts (all if null); capture receives
     * them all. freebsd-update lists thousands of files, and they would push everything else out of the page's log.
     */
    static int runLoggedShowing(Job job, String script, int timeoutSeconds, StringBuilder capture, Map<String, String> environment,
                                java.util.function.Predicate<String> shown, String... values) throws Exception {
        List<String> words = new ArrayList<>(List.of("sh", "-c", script, "sh"));
        words.addAll(java.util.Arrays.asList(values));
        return runWords(job, script, words, timeoutSeconds, capture, environment, shown);
    }

    /** The command given word by word; shown is the script, for the job's lines and for mustNotBeKilled. */
    private static int runWords(Job job, String shown, List<String> words, int timeoutSeconds,
                                StringBuilder capture, Map<String, String> environment,
                                java.util.function.Predicate<String> kept) throws Exception {
        // A list of its own: applyPath writes the program's full path in its first word.
        ProcessBuilder pb = new ProcessBuilder(new ArrayList<>(words));
        org.daemoxcp.mail.util.Shell.applyPath(pb);
        if (environment != null) pb.environment().putAll(environment);
        // Standard input is /dev/null, as in Shell: the default pipe of
        // ProcessBuilder never reaches EOF, so a command that reads would stay
        // stuck for the whole timeout -- here 1800 or 3600 seconds. The full reason is
        // on the NO_STDIN field of Shell.
        pb.redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
        pb.redirectErrorStream(true);
        Process p = pb.start();

        // The timeout must be watched from OUTSIDE. Putting it only on the final waitFor would
        // be of no use: if the process hangs without closing standard output,
        // readLine waits forever and the waitFor is never reached.
        boolean keepWaiting = mustNotBeKilled(shown);
        java.util.concurrent.atomic.AtomicBoolean stopped = new java.util.concurrent.atomic.AtomicBoolean(false);
        Thread guard = localizedThread(() -> {
            try {
                long waited = 0;
                while (!p.waitFor(timeoutSeconds, java.util.concurrent.TimeUnit.SECONDS)) {
                    waited += timeoutSeconds;
                    if (keepWaiting || org.daemoxcp.mail.util.Shell.changesTheSystem(p)) {
                        job.write(I18n.tr("server.um.runLogged.pkgStillRunning", java.util.Map.of(
                                "cmd", shown.trim().split("\\s+")[0], "minutes", String.valueOf(Math.max(1, waited / 60)))));
                        continue;
                    }
                    stopped.set(true);
                    job.write(I18n.tr("server.um.runLogged.stopped", java.util.Map.of("timeoutSeconds", String.valueOf(timeoutSeconds))));
                    stopTree(p);
                    return;
                }
            } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }, "update-watchdog");
        guard.setDaemon(true);
        guard.start();

        // The output is read in a separate thread, and the end is decided by the PROCESS, not by the output.
        // A process that the command launched and let go (a subshell with "&", a daemon that
        // does not close standard output) leaves the tree and keeps the pipe open: by reading it
        // here to the end, runLogged would have waited for it, timeout or not. Measured on the VM on
        // 2026-11-06: "(sleep 71 &); sleep 63" with a 3-second timeout returned after 71.
        java.util.concurrent.CountDownLatch drained = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<java.io.IOException> readError = new java.util.concurrent.atomic.AtomicReference<>();
        Thread reader = localizedThread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String l;
                while ((l = br.readLine()) != null) {
                    if (kept == null || kept.test(l)) job.write(l);
                    if (capture != null) synchronized (capture) { capture.append(l).append('\n'); }
                }
            } catch (java.io.IOException e) {
                // After stopTree the stream closes under the read: what has arrived is everything.
                if (!stopped.get()) readError.set(e);
            } finally {
                drained.countDown();
            }
        }, "update-output");
        reader.setDaemon(true);
        reader.start();
        int code = p.waitFor();
        guard.interrupt();
        if (!drained.await(stopped.get() ? 5 : OUTPUT_GRACE_SECONDS, java.util.concurrent.TimeUnit.SECONDS))
            job.write(I18n.tr("server.um.runLogged.outputHeld"));
        if (readError.get() != null) throw readError.get();
        return stopped.get() ? TIMED_OUT : code;
    }

    /** How long the output is waited for after the end of the command, before no longer waiting for it. */
    static int OUTPUT_GRACE_SECONDS = 30;

    // ===================== state on disk, to survive a crash =====================

    /**
     * The final block of runMaintenanceJob is not executed if the process dies
     * (panel restart, kill, JVM crash): the packages would stay unlocked and
     * nobody would notice until a later update takes a service
     * down. This file is the only thing that survives.
     *
     * It is written with PackageQueue.writeState, which says whether it succeeded: before, a write
     * error ended up in a warning and the job unlocked anyway. Whoever fails to write it
     * unlocks nothing.
     */
    static void clearState() {
        PackageQueue.deleteState();
    }

    /** Set of the packages locked now, names without version. */
    static Set<String> lockedNames() {
        return lockedNames(sh("pkg lock -l 2>/dev/null"));
    }

    /**
     * A catalog query with the panel's credentials, taken from the configuration, via JDBC: the
     * values as parameters. The rows one per line and the columns separated by a tab, as the
     * mysql client used before wrote them; "" if MySQL does not respond. Before, it went through
     * "sh -c" with the SQL text inside the command line.
     */
    static String mysqlOut(String sql, Object... params) {
        String user = Product.ID, pass = "", db = Product.ID, host = "127.0.0.1", port = "3306";
        try (java.sql.ResultSet rs = org.daemoxcp.mail.Main.dbManager.get_data_config()) {
            if (rs.next()) {
                String u = rs.getString("mysql_user"), p2 = org.daemoxcp.mail.Main.dbManager.mysqlPassword();
                String d = rs.getString("mysql_database"), h = rs.getString("mysql_host"), po = rs.getString("mysql_port");
                if (u != null && !u.isBlank()) user = u.trim();
                if (p2 != null) pass = p2;
                if (d != null && !d.isBlank()) db = d.trim();
                if (h != null && !h.isBlank()) host = h.trim();
                if (po != null && po.matches("[0-9]{1,5}")) port = po.trim();
            }
        } catch (Exception ignored) {}
        if (!user.matches("[A-Za-z0-9_]{1,64}") || !db.matches("[A-Za-z0-9_]{1,64}")
                || !host.matches("[A-Za-z0-9._-]{1,128}")) return "";
        return jdbcRows(host, port, db, user, pass, sql, params);
    }

    /**
     * A catalog query via JDBC, with that user on that database: the rows one per line, the columns
     * separated by a tab; "" if it cannot log in or MySQL refuses. Host, port and database have already
     * passed a strict format; the values go as parameters.
     */
    static String jdbcRows(String host, String port, String db, String user, String password, String sql, Object... params) {
        Shell.Result r = org.daemoxcp.mail.database.MysqlRoot.jdbc(host, port, db, user, password, sql, params);
        return r.success() ? r.outputTrim() : "";
    }

    /**
     * Privileged query as root, with the password from the secrets file (MysqlRoot).
     *
     * It is needed to read mysql.user, which the application user cannot see: the alternative
     * would be to ask for a GRANT to be run by hand, that is, exactly the dictating of commands
     * that we want to avoid. Before, it got in through the socket without a password, which on
     * FreeBSD works only where root has no password: that is, where anyone gets in. Since
     * 2026-11-07 root has its own password also on the servers installed before
     * (MysqlRoot.ensureAtBoot).
     */
    static String mysqlRootOut(String sql) {
        return org.daemoxcp.mail.database.MysqlRoot.query(sql);
    }

    /** Number from command output; 0 if it contains no digits. */
    static long number(String v) {
        try { return Long.parseLong(v == null ? "" : v.trim().replaceAll("[^0-9]", "")); }
        catch (Exception e) { return 0L; }
    }

    /** JSONArray of strings -> Java list, so they can be joined and looped over. */
    static java.util.List<String> jsonArrayToList(JSONArray a) {
        java.util.List<String> l = new ArrayList<>();
        for (int i = 0; a != null && i < a.length(); i++) {
            String v = a.optString(i, "");
            if (!v.isEmpty()) l.add(v);
        }
        return l;
    }

    /** A line of the checks report: outcome, what was checked, why it matters. */
    static void addCheck(JSONArray a, String id, String label, String level, String detail) {
        a.put(new JSONObject().put("id", id).put("label", label)
                .put("level", level).put("detail", detail));
    }

    /**
     * A job thread that writes in the language of whoever started it: the I18n ThreadLocal does not
     * pass to new threads by itself, and without this the log of a job would always come out in Italian.
     */
    static Thread localizedThread(Runnable work, String name) {
        return new Thread(I18n.withCurrent(work), name);
    }

    /** The thread of a Job: as above, and with the end written in any case (withEndMarked). */
    static Thread localizedThread(Job j, Runnable work, String name) {
        return localizedThread(withEndMarked(j, work), name);
    }

    /**
     * The work of a Job, with the end written in any case when the thread exits.
     *
     * An outcome becomes visible only once the end is written (Job.visibleStatus): a job that
     * gave an outcome and exited without writing the end -- because of a forgotten return, or of
     * an exception outside its try -- would stay "running" forever in the eyes of the
     * page. Every job already writes its own end as its last step; this is the
     * floor, and it does not move the end of a job that wrote it.
     */
    static Runnable withEndMarked(Job j, Runnable work) {
        return () -> {
            try { work.run(); }
            finally { j.markFinished(); }
        };
    }

    private static Runnable endedAfter(Job j, Runnable work, java.util.function.Consumer<Job> ended) {
        return () -> {
            try { work.run(); }
            finally {
                try { ended.accept(j); }
                catch (RuntimeException e) { LOGGER.log(java.util.logging.Level.WARNING, "Package job " + j.id + ": what follows its end failed", e); }
            }
        };
    }

    /**
     * The job with its way back (PackageWayBack): the boot environment before, and the cleanup
     * after (it is removed if no package changed, otherwise the oldest ones are). If the boot
     * environment cannot be created on a system that has them, the job ends in error without starting.
     */
    static Runnable withWayBack(Job j, String kind, Runnable work) {
        return () -> {
            PackageWayBack.Prepared wb;
            try {
                wb = PackageWayBack.before(j::write, kind);
            } catch (IllegalStateException e) {
                j.status = "error";
                j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e);
                j.write(e.getMessage());
                return;
            }
            j.write("");
            // Before the end is written: if the job writes it itself, the cleanup runs there; if not, here.
            j.beforeEnd(() -> PackageWayBack.after(j::write, wb));
            try { work.run(); }
            finally { j.runBeforeEnd(); }
        };
    }

    /**
     * Starts a package job in its own thread, after taking the turn: one at a time
     * (see PackageQueue). If the turn belongs to someone else, or there is the list of a job that did not
     * close, the job does not start and the response says why.
     */
    static JSONObject startOnTurn(String id, Job j, String description, String threadName, Runnable work) {
        return startResumable(id, j, description, threadName, null, work);
    }

    /** Like {@link #startOnTurn}, for a job the panel resumes by itself if it is interrupted (JobResume.of); null: not resumed. */
    static JSONObject startResumable(String id, Job j, String description, String threadName, JSONObject resume, Runnable work) {
        return startResumable(id, j, description, threadName, resume, work, null);
    }

    /** @param ended run once at the job's end, however it went: also when its boot environment could not be made and nothing ran */
    static JSONObject startResumable(String id, Job j, String description, String threadName, JSONObject resume, Runnable work,
                                     java.util.function.Consumer<Job> ended) {
        String refusal = PackageQueue.take(id, description);
        if (refusal != null) return new JSONObject().put("success", false).put("error", refusal);
        if (resume != null) PackageQueue.addToTrace(id, "resume", resume);
        // First of all the way back: a boot environment, or the job touches nothing.
        work = withWayBack(j, threadName, work);
        // Every job of the turn may have removed and restored locks, or upgraded locked
        // packages (which lose the annotation that way): the record is brought up to date at the end.
        work = PackageLocks.withLockTrace(work);
        work = withWebmailOwnership(work);
        JOBS.put(id, j);
        PackageQueue.start(id, threadName, withEndMarked(j, ended == null ? work : endedAfter(j, work, ended)));
        return new JSONObject().put("success", true).put("jobId", id).put("async", true);
    }

    /** The panel's MySQL password, from its configuration: "" if it cannot be read. */
    static String panelDbPassword() {
        try (java.sql.ResultSet rs = org.daemoxcp.mail.Main.dbManager.get_data_config()) {
            if (rs.next()) {
                String pw = org.daemoxcp.mail.Main.dbManager.mysqlPassword();
                return pw == null ? "" : pw;
            }
        } catch (Exception ignored) {}
        return "";
    }

    /**
     * Where Postfix delivers with LMTP, from its virtual_transport: {host, port}. Null if it is not a TCP address (a
     * socket, or another transport): then the LMTP test is not done, and the log says so.
     */
    static String[] lmtpTarget(String transport) {
        Matcher m = Pattern.compile("^lmtp:(?:inet:)?(127\\.0\\.0\\.1|localhost|\\[::1\\]|::1):([0-9]{1,5})$")
                .matcher(transport == null ? "" : transport.trim());
        if (!m.find()) return null;
        String host = m.group(1).replace("[", "").replace("]", "");
        return new String[]{"localhost".equals(host) ? "127.0.0.1" : host, m.group(2)};
    }

    /**
     * The Unix socket Postfix delivers to with LMTP, from its virtual_transport and its queue: lmtp:unix:private/X
     * is relative to the queue (finding 234). Null if it is not a Unix socket, or if the names do not have the
     * expected form.
     */
    static Path lmtpSocket(String transport, String queueDirectory) {
        Matcher m = Pattern.compile("^lmtp:unix:([A-Za-z0-9._/-]{1,200})$").matcher(transport == null ? "" : transport.trim());
        if (!m.find() || m.group(1).contains("..")) return null;
        String p = m.group(1);
        if (p.startsWith("/")) return Paths.get(p);
        String q = queueDirectory == null ? "" : queueDirectory.trim();
        if (!q.matches("/[A-Za-z0-9._/-]{1,200}") || q.contains("..")) return null;
        return Paths.get(q, p);
    }

    /**
     * What the mail tests saw: for each test null if it passed, otherwise the reason; the addresses Dovecot
     * listens on; the Sieve extensions announced (null without ManageSieve); the user the process that looks up
     * passwords runs as (auth-worker, "" if root: DovecotAuthWorker).
     */
    record MailState(LinkedHashMap<String, String> results, Set<String> listeners, Set<String> sieve, String workerUser) {
        java.util.List<String> failed() {
            java.util.List<String> f = new ArrayList<>();
            for (Map.Entry<String, String> e : results.entrySet()) if (e.getValue() != null) f.add(e.getKey() + ": " + e.getValue());
            return f;
        }
    }

    /**
     * What stops the move, comparing the tests after with those before: a failed test, a listening address lost
     * or newly appeared, a Sieve extension gone (the users' rules use it). Empty if everything is as before or
     * better.
     */
    static java.util.List<String> mailStateProblems(MailState before, MailState after) {
        java.util.List<String> p = new ArrayList<>(after.failed());
        for (String k : before.results().keySet())
            if (!after.results().containsKey(k)) p.add(I18n.tr("server.um.dv24move.notRun", Map.of("test", k)));
        Set<String> lost = new TreeSet<>(before.listeners()), added = new TreeSet<>(after.listeners());
        lost.removeAll(after.listeners());
        added.removeAll(before.listeners());
        if (!lost.isEmpty()) p.add(I18n.tr("server.um.dv24move.portsLost", Map.of("list", String.join(", ", lost))));
        if (!added.isEmpty()) p.add(I18n.tr("server.um.dv24move.portsAdded", Map.of("list", String.join(", ", added))));
        if (before.sieve() != null && after.sieve() != null) {
            Set<String> gone = new TreeSet<>(before.sieve());
            gone.removeAll(after.sieve());
            if (!gone.isEmpty()) p.add(I18n.tr("server.um.dv24move.sieveLost", Map.of("list", String.join(" ", gone))));
        }
        // The process that looks up passwords does not go back to root: if it ran as an internal user it stays so.
        String wb = before.workerUser() == null ? "" : before.workerUser(), wa = after.workerUser() == null ? "" : after.workerUser();
        if (!wb.isEmpty() && !"root".equals(wb) && !wb.equals(wa))
            p.add(I18n.tr("server.um.dv24move.workerChanged", Map.of("before", wb, "after", wa.isEmpty() ? "root" : wa)));
        return p;
    }

    // ===================== guided Roundcube update =====================

    static final String RC_DIR = "/usr/local/www/roundcube";
    /** The panel service: its script and the pidfile that daemon -p writes for it (RcScriptRepair). */
    static final String RC_NAME = PanelRcScript.NAME;
    static String rcScript = PanelRcScript.PATH;
    static String rcPidfile = PanelRcScript.PIDFILE;

    /** The packages locked now, by name, from an output of "pkg lock -l". */
    static Set<String> lockedNames(String lockOutput) {
        Set<String> r = new java.util.TreeSet<>();
        for (String line : lockOutput.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.endsWith(":")) continue;
            int d = t.lastIndexOf('-');
            String n = d > 0 && d + 1 < t.length() && Character.isDigit(t.charAt(d + 1)) ? t.substring(0, d) : t;
            if (isValidName(n)) r.add(n);
        }
        return r;
    }

    /**
     * The FreeBSD ports defaults, read from the official source.
     *
     * Columns: component, default value, how what is installed is detected,
     * what departing from it entails.
     *
     * SOURCE: Mk/bsd.default-versions.mk from the official ports repository
     * (cgit.freebsd.org), branches main and 2026Q3 - they match. Verified on 2026-08-31.
     *
     * It is a dated snapshot, not a live read: the panel does not go on the internet.
     * It must be re-verified when the quarter changes, and the tab says so instead of making people
     * believe it is always up to date. It serves to answer the question we lacked today -
     * "is what I installed what the system expects?" - before a
     * migration, not after.
     */
    static final String[][] DEFAULTS = {
        {"MySQL", "8.4", "server.um.mysqlClientDiagnostics.1"},
        {"PHP", "8.4", "server.um.mysqlClientDiagnostics.2"},
        {"Python", "3.12", "server.um.mysqlClientDiagnostics.3"},
        {"OpenSSL", "base", "server.um.mysqlClientDiagnostics.4"},
        {"Perl", "5.42", "server.um.mysqlClientDiagnostics.5"},
        {"Java", "25", "server.um.mysqlClientDiagnostics.6"},
    };

    /**
     * What is installed of a component of DEFAULTS, as pkg names it. Each script is written here whole, as fixed text:
     * until 16/12/2026 it was the table's third column, which the check of SHELL-VALUES.md cannot tell from a value.
     */
    static String installedOf(String component) {
        return switch (component) {
            case "MySQL" -> sh("pkg query %n | grep -E '^mysql[0-9]+-server$'", 60);
            case "PHP" -> sh("pkg query %n | grep -E '^php[0-9]+$'", 60);
            case "Python" -> sh("pkg query %n | grep -E '^py[0-9]+-' | sed 's/-.*//' | sort -u | tr '\n' ' '", 60);
            case "OpenSSL" -> sh("pkg query %n | grep -E '^openssl[0-9]*$' | tr '\n' ' '", 60);
            case "Perl" -> sh("pkg query %v perl5 2>/dev/null", 60);
            case "Java" -> sh("pkg query %n | grep -E '^openjdk[0-9]+$' | tr '\n' ' '", 60);
            default -> "";
        };
    }

    /**
     * End of support of the FreeBSD releases, from the official security page.
     *
     * A dated snapshot like DEFAULTS, for the same reason: the panel does not go on the internet.
     * Source: https://www.FreeBSD.org/security/ - read on 2026-08-31.
     * To be reread when a new release comes out: a wrong end-of-support date is worse
     * than no date, because it reassures instead of prompting a check.
     */
    static final String[][] END_OF_SUPPORT = {
        {"15.1", "31/03/2027", "server.um.mysqlClientDiagnostics.7"},
        {"15.0", "30/09/2026", "server.um.mysqlClientDiagnostics.8"},
        {"14.4", "31/12/2026", "server.um.mysqlClientDiagnostics.9"},
    };
    static final String SUPPORT_SOURCE =
        "server.um.mysqlClientDiagnostics.10";

    /** For how many days a file has not been touched. -1 if it does not exist or cannot be read. */
    static long daysSince(String path) {
        try {
            String m = sh("stat -f %m \"$1\" 2>/dev/null", 15, path).trim();
            if (m.isEmpty()) return -1;
            long epoch = Long.parseLong(m);
            return (System.currentTimeMillis() / 1000L - epoch) / 86400L;
        } catch (Exception e) {
            return -1;
        }
    }
}
