package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;

/**
 * The detached script that upgrades the JVM the panel runs on (finding 195), and the way back it takes by itself.
 *
 * Tried from the browser on the VM on 08/11/2026, the old script reported SUCCEEDED while:
 *  - the panel came back outside its service (no pidfile: "service daemoxcp_mail status" said it was off,
 *    a stop would not stop it, a start would start a second one);
 *  - it never checked the panel answered: separated, the port belongs to the web part, the root
 *    part has none, so the port was "not known" and the check was skipped;
 *  - two report lines were broken by a half-done rename ({VIA} and {backupPath} are not variables
 *    of the script: "way back: " empty and "{backupPath}" printed as it is);
 *  - pkg upgraded four libraries the page never showed, and downloaded 185 MB with the panel off.
 *
 * Until 24/12/2026 a new Java on which the panel did not answer stayed there, with the panel off: only a java that did
 * not start at all was taken back. Now the one from before comes back by itself in every case.
 *
 * Here the script is generated as the panel does and RUN, with fake pkg, sockstat, curl, ps, pgrep and java in front of
 * the PATH, and sleeping processes as the panel, its web part and the web part's supervisor: the fake start line starts
 * new ones and notes the Java they started on. Nothing real is touched: the panel log, the backup folder, the list of
 * unlocked packages and the pidfiles are in a temporary folder. FreeBSD only (sh, stat -f): on the VM.
 */
public class JavaUpdateScriptTest {

    private static int failures = 0;
    private static final String FROM = "25.0.4", TO = "25.0.5";

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        Path root = Files.createTempDirectory("java-update-test");
        try {
            staticChecks(root);
            serviceDetection(root);
            succeeded(root);
            nothingDone(root);
            rootSupervisor(root);
            backByItself(root);
            backNotEnough(root);
            killed(root);
            notProtected(root);
            outcomeForThePage(root);
            closedByThePanel(root);
            oldCopies(root);
        } finally {
            run(List.of("rm", "-rf", root.toString()), 30);
        }
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    // ===== The text of the script, in both languages =====

    static void staticChecks(Path root) throws Exception {
        System.out.println("== the script as text, in English and in Italian ==");
        for (String lang : List.of("en", "it")) {
            I18n.setCurrent(lang);
            String s = JavaUpdate.javaUpdateScript(plan(root.resolve("static-" + lang), true, 1234, "/usr/sbin/service daemoxcp_mail onestart"));
            I18n.setCurrent("en");
            Path f = root.resolve("static-" + lang + ".sh");
            Files.writeString(f, s);
            check(lang + ": sh -n reads it", run(List.of("sh", "-n", f.toString()), 30).exit == 0);
            check(lang + ": no {{...}} left", !s.contains("{{") && !s.contains("server.um."));
            Matcher left = Pattern.compile("\\{[A-Za-z]+[A-Za-z_]*\\}").matcher(s.replaceAll("\\$\\{[^}]*\\}", ""));
            check(lang + ": no placeholder left in the text" + (left.find() ? " (" + left.group() + ")" : ""), !left.reset().find());
            // Every variable an echo line prints must be set by the script: {VIA} and {BK} were not.
            List<String> unset = new ArrayList<>();
            for (String line : s.split("\n")) {
                if (!line.contains("echo '")) continue;
                Matcher v = Pattern.compile("\"\\$([A-Z_]+)\"").matcher(line);
                while (v.find()) {
                    String name = v.group(1);
                    boolean set = Pattern.compile("(?m)(^|[\\s;])" + name + "=|for " + name + " in ").matcher(s).find();
                    if (!set && !unset.contains(name)) unset.add(name);
                }
            }
            check(lang + ": every variable the report prints is set" + (unset.isEmpty() ? "" : " " + unset), unset.isEmpty());
            check(lang + ": every date in UTC", !s.contains("$(date)") && s.contains("date -u"));
            check(lang + ": started by the service, checked by the service", s.contains("SERVICE='1'")
                    && s.contains("if [ $SERVICE -eq 1 ] && ! /usr/sbin/service " + UpdateManager.RC_NAME + " status > /dev/null 2>&1; then"));
        }
    }

    static void serviceDetection(Path root) throws Exception {
        System.out.println("\n== started by the service? ==");
        Path rc = root.resolve("rc-daemoxcp_mail"), pidfile = root.resolve("daemoxcp_mail.pid");
        String rcBefore = UpdateManager.rcScript, pidBefore = UpdateManager.rcPidfile;
        UpdateManager.rcScript = rc.toString();
        UpdateManager.rcPidfile = pidfile.toString();
        try {
            check("no rc script: no", !JavaUpdate.startedByService(4242));
            Files.writeString(rc, "#!/bin/sh\n");
            check("rc script without pidfile: no", !JavaUpdate.startedByService(4242));
            Files.writeString(pidfile, "4242\n");
            check("its pid in the pidfile: yes", JavaUpdate.startedByService(4242));
            check("another pid in the pidfile: no", !JavaUpdate.startedByService(4243));
        } finally {
            UpdateManager.rcScript = rcBefore;
            UpdateManager.rcPidfile = pidBefore;
        }
    }

    // ===== The script run, with fakes =====

    static void succeeded(Path root) throws Exception {
        System.out.println("\n== everything works ==");
        Run r = execute(root.resolve("ok"), "");
        check("SUCCEEDED, with nothing to explain", r.ended("SUCCEEDED", ""));
        Path copy = r.dir.resolve("backup/openjdk25-" + FROM + ".pkg");
        check("the way back is named in the report", r.log.contains("way back: " + copy));
        check("the backup folder is named in the report", r.log.contains("The way back stays in " + r.dir.resolve("backup")));
        check("the versions are in the report, for the page", r.log.contains("\npackage=openjdk25 from=" + FROM + " to=" + TO + "\n"));
        check("no placeholder in the report", !Pattern.compile("\\{[A-Za-z_]+\\}").matcher(r.log).find());
        int create = r.at("create -l fast -o " + r.dir.resolve("backup") + " openjdk25"), unlockJdk = r.at("unlock -y openjdk25"),
                unlockLib = r.at("unlock -y libX11"), fetch = r.at("upgrade -F -y -U openjdk25"),
                upgrade = r.at("upgrade -y -U openjdk25"), lockJdk = r.at("lock -y openjdk25"), lockLib = r.at("lock -y libX11");
        check("pkg: way back, unlock both, download, upgrade, lock both", create >= 0 && unlockJdk > create && unlockLib > create
                && fetch > Math.max(unlockJdk, unlockLib) && upgrade > fetch && lockJdk > upgrade && lockLib > upgrade);
        check("the download came before the panel stopped", r.log.indexOf("Downloading") < r.log.indexOf("Stopping the panel"));
        check("the panel that asked for it was stopped before the upgrade", !r.panel.isAlive() && r.stopped().equals("no panel at upgrade"));
        check("the web part's supervisor was stopped, and the report says so", !r.web.isAlive() && r.log.contains("the web part was still running: stopped"));
        check("the panel was started once, on the new Java", r.starts().equals(List.of(TO)) && r.running() == 1);
        check("it checked who holds the port", r.log.contains("the panel answers on port 2096"));
        check("every date in UTC", r.log.contains(" UTC ==="));
        check("the copy was named for the server's next start before anything stopped, and until the panel answered",
                r.named("upgrade -F").isEmpty() && r.named("upgrade -y").equals(copy.toString()) && r.named("start " + TO).equals(copy.toString())
                && !Files.exists(r.dir.resolve("way-back")));
        check("the list of unlocked packages is there until the end, then it goes with its record", r.listed("start " + TO) && !r.list());
        check("one copy, the fast one: the update does not stand halfway while it is compressed", r.calls.lines().filter(l -> l.startsWith("create ")).count() == 1);
        r = execute(root.resolve("fast"), "fast");
        check("a pkg that refuses the fast compression: the usual copy, and it goes on", r.at("create -o " + r.dir.resolve("backup") + " openjdk25") > 0
                && r.ended("SUCCEEDED", ""));
    }

    static void nothingDone(Path root) throws Exception {
        System.out.println("\n== nothing to update with: the panel never stops ==");
        for (String[] c : new String[][] {{"fetch", "download"}, {"create", "copy"}}) {
            Run r = execute(root.resolve(c[0]), c[0]);
            check(c[0] + " fails: CANCELLED, and why", r.ended("CANCELLED", c[1]));
            check("  nothing upgraded, no panel started, the one that asked is still there", r.at("upgrade -y -U openjdk25") < 0 && r.starts().isEmpty()
                    && r.panelStayed && r.webStayed);
            check("  the list closed, no copy named for the next start", !r.list() && !Files.exists(r.dir.resolve("way-back")));
            if (c[0].equals("fetch"))
                check("  both protected again", r.at("lock -y openjdk25") > r.at("upgrade -F -y -U openjdk25") && r.at("lock -y libX11") > 0);
            else
                check("  nothing unlocked, nothing downloaded", r.calls.lines().noneMatch(l -> l.startsWith("unlock ") || l.startsWith("upgrade ")));
        }
    }

    static void rootSupervisor(Path root) throws Exception {
        System.out.println("\n== the supervisor pidfile names a root process ==");
        Run r = execute(root.resolve("rootsup"), "rootsupervisor");
        check("a root process with the supervisor's title is not signalled, and the report does not say it was",
                r.webStayed && !r.log.contains("the web part was still running: stopped"));
    }

    static void backByItself(Path root) throws Exception {
        System.out.println("\n== the Java from before comes back by itself ==");
        for (String[] c : new String[][] {
                {"install", "install", "pkg fails in the middle of the new one"},
                {"other", "install", "pkg installs a version nobody approved"},
                {"java", "broken", "the new java does not start"},
                {"panel", "panel", "the new java starts, and the panel does not answer on it"},
                {"root", "panel", "on the new java the page answers, and the part that does the work never starts"},
                {"user", "panel", "on the new java the panel comes back without the separation"}}) {
            Run r = execute(root.resolve("back-" + c[0]), c[0]);
            String copy = "add -f " + r.dir.resolve("backup/openjdk25-" + FROM + ".pkg");
            boolean started = c[1].equals("panel");
            check(c[2] + ": BACK, and why", r.ended("BACK", c[1]));
            check("  the copy was put back, with no panel running", r.at(copy) > r.at("upgrade -y -U openjdk25") && r.stopped().equals("no panel at upgrade, no panel at add"));
            check("  the panel answers on the Java from before" + (started ? ", after it was tried on the new one" : ", and never started on the new one"),
                    r.starts().equals(started ? List.of(TO, FROM) : List.of(FROM)) && r.running() == 1 && r.version().equals(FROM));
            check("  both protected again after it, the list closed", r.last("lock -y openjdk25") > r.at(copy) && r.last("lock -y libX11") > r.at(copy)
                    && r.last("lock -y openjdk25") > r.last("unlock -y openjdk25") && !r.list());
            check("  nothing left to put back at the server's next start", !Files.exists(r.dir.resolve("way-back")));
            if (c[0].equals("install")) check("  what pkg had unpacked beside the real files is gone, the rest is not touched",
                    !Files.exists(r.dir.resolve("jdk/lib/.pkgtemp.modules.x1")) && Files.exists(r.dir.resolve("jdk/lib/modules")));
            if (c[0].equals("panel")) check("  the report says what did not answer", r.log.contains("nothing answers on port 2096") && r.log.contains("the panel does NOT answer on the new Java"));
            if (c[0].equals("root")) check("  the report says so", r.log.contains("the page answers on port 2096, but the panel has not finished starting"));
            if (c[0].equals("user")) check("  the report says who held the port", r.log.contains("port 2096 is held by root, not by daemoxcp_mail"));
        }
        // On the test VM on 24/12/2026 the service's own start put it back, and the update called itself done.
        Run r = execute(root.resolve("back-swap"), "swap");
        check("somebody else puts the one from before back while the panel starts: never called done", r.ended("BACK", "install") && r.version().equals(FROM)
                && r.running() == 1 && r.last("lock -y openjdk25") > r.last("unlock -y openjdk25") && !r.list() && !Files.exists(r.dir.resolve("way-back")));
    }

    static void backNotEnough(Path root) throws Exception {
        System.out.println("\n== the way back does not solve it ==");
        Run r = execute(root.resolve("never"), "never");
        check("the panel does not answer on the Java from before either: TO CHECK", r.ended("TO CHECK", "not_started"));
        check("  it is in its place, protected, and nothing is to be put back again", r.version().equals(FROM) && r.starts().equals(List.of(TO, FROM))
                && !r.list() && !Files.exists(r.dir.resolve("way-back")));
        r = execute(root.resolve("noback"), "java add");
        check("the copy cannot be put back: TO CHECK", r.ended("TO CHECK", "no_java"));
        check("  what starts all the same is started, and the server's next start tries the copy again", r.starts().size() == 1
                && Files.exists(r.dir.resolve("way-back")));
    }

    static void killed(Path root) throws Exception {
        System.out.println("\n== the script's steps killed ==");
        Run r = execute(root.resolve("cut-fetch"), "cut-fetch");
        check("while it downloads: CANCELLED, the panel never stopped, protected again", r.ended("CANCELLED", "interrupted") && r.panelStayed
                && r.starts().isEmpty() && r.last("lock -y openjdk25") > r.last("unlock -y openjdk25") && !r.list());
        for (String when : List.of("cut-upgrade", "cut-start")) {
            r = execute(root.resolve(when), when);
            check((when.equals("cut-upgrade") ? "while pkg installs" : "while the panel starts on the new Java") + ": the one from before, and the panel on it",
                    r.ended("BACK", "interrupted") && r.version().equals(FROM) && r.starts().get(r.starts().size() - 1).equals(FROM) && r.running() == 1
                    && r.last("lock -y openjdk25") > r.last("unlock -y openjdk25") && !r.list() && !Files.exists(r.dir.resolve("way-back"))
                    && !r.stopped().contains("while pkg works"));
        }
    }

    static void notProtected(Path root) throws Exception {
        System.out.println("\n== a package that cannot be protected again ==");
        Run r = execute(root.resolve("lock"), "lock");
        check("the update went well, and the list stays for the panel", r.ended("SUCCEEDED", "") && r.log.contains("libX11: PROTECTING AGAIN FAILED") && r.list());
    }

    // ===== What the page is told =====

    static void outcomeForThePage(Path root) throws Exception {
        System.out.println("\n== how the last one went, for the Updates page ==");
        Path before = JavaUpdate.logs, dir = Files.createDirectories(root.resolve("logs"));
        var scriptBefore = PackageQueue.javaScript;
        JavaUpdate.logs = dir;
        PackageQueue.javaScript = () -> JavaUpdate.Script.ENDED;
        try {
            Instant now = Instant.now();
            check("no log: nothing to tell", JavaUpdate.last(now) == null && !JavaUpdate.javaUpdateStatus().optBoolean("present"));
            Path log = dir.resolve("20261224-200000.log");
            String versions = "=== JVM update ===\npackage=openjdk25 from=25.0.4 to=25.0.5\n";
            Files.writeString(log, "=== JVM update ===\n=== OUTCOME: SUCCEEDED (2026-12-01 10:00:00 UTC) ===\n");
            check("a log of a version of before, without the versions: nothing to tell", JavaUpdate.last(now) == null
                    && JavaUpdate.javaUpdateStatus().optBoolean("succeeded"));
            for (String[] c : new String[][] {{"SUCCEEDED", "", "done"}, {"CANCELLED", "download", "unchanged"}, {"BACK", "panel", "back"},
                    {"TO CHECK", "no_java", "failed"}, {"SUCCEEDED", "interrupted", "done"}}) {
                Files.writeString(log, versions + "x\nresult=" + c[1] + "\n=== OUTCOME: " + c[0] + " (2026-12-24 20:01:00 UTC) ===\n");
                JSONObject j = JavaUpdate.last(now), st = JavaUpdate.javaUpdateStatus();
                check(c[0] + " " + c[1] + ": " + c[2], j != null && j.getString("state").equals(c[2]) && j.getString("reason").equals(c[1])
                        && j.getString("from").equals("25.0.4") && j.getString("to").equals("25.0.5") && st.getString("outcome").equals(c[0])
                        && st.getBoolean("finished"));
                check("  its report " + (c[2].equals("done") && c[1].isEmpty() ? "only in Diagnostics" : "with it, in the reader's words"),
                        c[2].equals("done") && c[1].isEmpty() ? !j.has("log") : j.getString("log").contains("RESULT: ") && !j.getString("log").contains("OUTCOME"));
            }
            Files.writeString(log, versions + "result=<b>\n=== OUTCOME: BACK (2026-12-24 20:01:00 UTC) ===\n");
            check("a reason that is not of the list is not passed on", JavaUpdate.last(now).getString("reason").isEmpty());
            Files.writeString(log, versions + "[4/7] ...\n");
            check("no outcome and nobody at work: interrupted", JavaUpdate.last(now).getString("state").equals("interrupted"));
            PackageQueue.javaScript = () -> JavaUpdate.Script.WORKING;
            check("  at work: nothing yet, the page shows it as in progress", JavaUpdate.last(now) == null);
            PackageQueue.javaScript = () -> JavaUpdate.Script.ENDED;
            Files.writeString(log, versions + "result=panel\n=== OUTCOME: BACK (2026-12-24 20:01:00 UTC) ===\n");
            Files.setLastModifiedTime(log, FileTime.from(now.minus(Duration.ofDays(2))));
            check("one that went back is told for three days", JavaUpdate.last(now) != null);
            Files.setLastModifiedTime(log, FileTime.from(now.minus(Duration.ofDays(4))));
            check("  not after", JavaUpdate.last(now) == null);
            Files.writeString(log, versions + "result=\n=== OUTCOME: SUCCEEDED (2026-12-24 20:01:00 UTC) ===\n");
            Files.setLastModifiedTime(log, FileTime.from(now.minus(Duration.ofHours(2))));
            check("one that went well, for one hour", JavaUpdate.last(now) == null);
        } finally {
            JavaUpdate.logs = before;
            PackageQueue.javaScript = scriptBefore;
        }
    }

    static void closedByThePanel(Path root) throws Exception {
        System.out.println("\n== the whole script cut (the power): its report closed by the panel that has put things in order ==");
        Path before = JavaUpdate.logs, dir = Files.createDirectories(root.resolve("closed")), home = Files.createDirectories(root.resolve("closed-jdk/lib"));
        JavaUpdate.logs = dir;
        try {
            JavaUpdate.closeCut("");
            check("no log: nothing written", Files.list(dir).findAny().isEmpty());
            // pkg itself: always installed, and only asked for its version.
            String real = run(List.of("pkg", "query", "%v", "pkg"), 30).output.trim();
            Path log = dir.resolve("20261224-210000.log"), wayBack = dir.resolve("way-back");
            for (String to : List.of(real, "0.0.1")) {
                Files.writeString(log, "package=pkg from=0 to=" + to + "\n[4/7] ...\n");
                Files.writeString(wayBack, "/nowhere\n");
                Files.writeString(home.resolve(".pkgtemp.modules.x1"), "x");
                Files.writeString(home.resolve("modules"), "x");
                JavaUpdate.closeCut(home.getParent().toString());
                String text = Files.readString(log);
                check(to.equals(real) ? "the new one is there: SUCCEEDED, interrupted" : "it is not: CANCELLED, interrupted",
                        text.contains("\nresult=interrupted\n=== OUTCOME: " + (to.equals(real) ? "SUCCEEDED" : "CANCELLED") + " (") && text.contains(" UTC) ==="));
                check("  the copy is not put back any more at the next start, and pkg's leftovers are gone", !Files.exists(wayBack)
                        && !Files.exists(home.resolve(".pkgtemp.modules.x1")) && Files.exists(home.resolve("modules")));
                String closed = text;
                Files.writeString(wayBack, "/nowhere\n");
                JavaUpdate.closeCut("");
                check("  closed once: a second time nothing changes", Files.readString(log).equals(closed) && Files.exists(wayBack));
            }
        } finally {
            JavaUpdate.logs = before;
        }
    }

    static void oldCopies(Path root) throws Exception {
        System.out.println("\n== of the Java of before only the last copy is kept ==");
        Path before = JavaUpdate.logs, dir = Files.createDirectories(root.resolve("copies"));
        JavaUpdate.logs = dir;
        try {
            JavaUpdate.forgetOldCopies();
            List<String> stamps = List.of("20260831-170041", "20261109-155918", "20261202-233256", "20261217-223328");
            for (String s : stamps) {
                Path d = Files.createDirectories(dir.resolve(s));
                Files.writeString(d.resolve("openjdk25-25.0." + stamps.indexOf(s) + ".pkg"), "x");
                Files.writeString(d.resolve("upgrade-jdk.sh"), "#!/bin/sh\n");
                Files.writeString(dir.resolve(s + ".log"), "result=done\n=== OUTCOME: SUCCEEDED (x UTC) ===\n");
            }
            Files.createDirectories(dir.resolve("20261220-000000"));       // the newest, without a package: not a way back
            Files.writeString(dir.resolve(stamps.get(1)).resolve("mine.txt"), "x");
            Path elsewhere = Files.createDirectories(root.resolve("elsewhere"));
            Files.writeString(elsewhere.resolve("a.pkg"), "x");
            Files.createSymbolicLink(dir.resolve("20260101-000000"), elsewhere);
            Files.writeString(dir.resolve("way-back"), "/nowhere\n");
            JavaUpdate.forgetOldCopies();
            check("a new Java not answered on yet: everything stays", Files.exists(dir.resolve(stamps.get(0)).resolve("openjdk25-25.0.0.pkg")));
            Files.delete(dir.resolve("way-back"));
            JavaUpdate.forgetOldCopies();
            check("the last one stays, with its package", Files.exists(dir.resolve(stamps.get(3)).resolve("openjdk25-25.0.3.pkg")) && Files.exists(dir.resolve(stamps.get(3)).resolve("upgrade-jdk.sh")));
            check("the older ones are gone, their logs stay", !Files.exists(dir.resolve(stamps.get(0))) && !Files.exists(dir.resolve(stamps.get(2)))
                    && stamps.stream().allMatch(s -> Files.exists(dir.resolve(s + ".log"))));
            check("a file the panel did not put there stays, without the package", Files.exists(dir.resolve(stamps.get(1)).resolve("mine.txt"))
                    && !Files.exists(dir.resolve(stamps.get(1)).resolve("openjdk25-25.0.1.pkg")));
            check("a link is not followed", Files.exists(elsewhere.resolve("a.pkg")));
        } finally {
            JavaUpdate.logs = before;
        }
    }

    record Run(Path dir, String log, String calls, Process panel, Process web, boolean panelStayed, boolean webStayed) {
        /** The one outcome, and its reason on the line before it. */
        boolean ended(String outcome, String reason) {
            return log.contains("\nresult=" + reason + "\n=== OUTCOME: " + outcome + " (") && log.split("=== OUTCOME: ", -1).length == 2;
        }
        /** The position of the first pkg call that is exactly this line, or -1; and of the last. */
        int at(String call) { return calls.lines().toList().indexOf(call); }
        int last(String call) { return calls.lines().toList().lastIndexOf(call); }
        boolean list() { return Files.exists(dir.resolve("list")) || Files.exists(dir.resolve("list.json")); }
        String version() throws Exception { return Files.readString(dir.resolve("version")).trim(); }
        /** The Java each panel was started on, in order. */
        List<String> starts() throws Exception { return lines("starts"); }
        /** What pkg found running when it changed the files. */
        String stopped() throws Exception { return String.join(", ", lines("at-pkg")); }
        /** What way-back said when that happened ("what|the copy named, or nothing|is the list there"). */
        private String[] seen(String what) throws Exception {
            for (String l : lines("seen")) if (l.startsWith(what + "|")) return l.split("\\|", -1);
            return new String[] {what, "not seen", ""};
        }
        String named(String what) throws Exception { return seen(what)[1]; }
        boolean listed(String what) throws Exception { return seen(what)[2].equals("list"); }
        /** How many panels started here are alive (all are ended at the end of the run, so it is read before). */
        int running() throws Exception { return Integer.parseInt(Files.readString(dir.resolve("alive")).trim()); }
        private List<String> lines(String f) throws Exception {
            return Files.exists(dir.resolve(f)) ? Files.readAllLines(dir.resolve(f)) : List.of();
        }
    }

    /**
     * Generates the script as the panel does and runs it with the fakes. fail, one or more words: "create", "fast",
     * "fetch", "install" (pkg fails halfway), "other" (another version than the approved one), "java" (the new one does not
     * start), "panel" (nobody answers on the new one), "root" (its page only), "swap" (another program changes
     * it back), "user" (root holds the port on it), "never" (nobody answers any more),
     * "add" (the copy cannot be put back), "lock" (libX11 cannot be protected), "rootsupervisor", "cut-fetch", "cut-upgrade"
     * and "cut-start" (the steps are killed there).
     */
    static Run execute(Path dir, String fail) throws Exception {
        for (String d : List.of("bin", "jdk/bin", "jdk/lib", "backup")) Files.createDirectories(dir.resolve(d));
        Files.writeString(dir.resolve("jdk/lib/modules"), "x");
        Files.writeString(dir.resolve("version"), FROM + "\n");
        for (String f : List.of("calls", "procs")) Files.writeString(dir.resolve(f), "");
        Files.writeString(dir.resolve("list"), "openjdk25\nlibX11\n");
        Files.writeString(dir.resolve("list.json"), "{}");
        String set = "D='" + dir + "'; FAIL=' " + fail + " '\n"
                + "fails() { case \"$FAIL\" in *\" $1 \"*) return 0 ;; esac; return 1; }\n"
                + "version() { cat \"$D/version\"; }\n"
                + "seen() { echo \"$1|$(cat \"$D/way-back\" 2>/dev/null)|$([ -f \"$D/list\" ] && echo list)\" >> \"$D/seen\"; }\n"
                // The panels' processes alive now: "user pid command name, command line"
                + "alive() { while read -r u p rest; do kill -0 \"$p\" 2>/dev/null && echo \"$u $p $rest\"; done < \"$D/procs\"; }\n"
                + "root_parts() { alive | grep -cE 'daemoxcp-mail.jar( --web)?$'; }\n"
                + "nobody() { [ \"$(alive | grep -cE 'daemoxcp-mail.jar( --web(-part)?)?$')\" = 0 ] && echo \"no panel at $1\" >> \"$D/at-pkg\" || echo \"A PANEL at $1\" >> \"$D/at-pkg\"; }\n"
                // The process of the script's steps, killed with everything it had started left alone.
                + "cut() { p=$$; while [ \"$p\" -gt 1 ]; do case $(/bin/ps -o command= -p $p) in *'upgrade-jdk.sh steps') kill -9 $p; return ;; esac; p=$(/bin/ps -o ppid= -p $p | tr -d ' '); done; }\n";
        fake(dir.resolve("bin/pkg"), set + "echo \"$*\" >> \"$D/calls\"\n"
                + "case \"$1 $2\" in\n"
                + "  create*) fails create && exit 1; [ \"$2\" = -l ] && { fails fast && exit 1; shift 2; }; touch \"$3/$4-$(version).pkg\" ;;\n"
                + "  'query %v') version ;;\n"
                + "  'upgrade -F') seen 'upgrade -F'; fails cut-fetch && { cut; sleep 1; }; fails fetch && exit 1 ;;\n"
                + "  'upgrade -y') seen 'upgrade -y'; nobody upgrade; fails install && { echo x > \"$D/jdk/lib/.pkgtemp.modules.x1\"; exit 1; }\n"
                + "     fails cut-upgrade && { touch \"$D/pkg-at-work\"; cut; sleep 2; }\n"
                + "     fails other && echo 25.0.6 > \"$D/version\" || echo " + TO + " > \"$D/version\"; rm -f \"$D/pkg-at-work\" ;;\n"
                + "  'add -f') [ -f \"$D/pkg-at-work\" ] && echo 'add while pkg works' >> \"$D/at-pkg\"; nobody add; fails add && exit 1; echo " + FROM + " > \"$D/version\" ;;\n"
                + "  'lock -y') [ \"$3\" = libX11 ] && fails lock && exit 1 ;;\n"
                + "esac\nexit 0\n");
        fake(dir.resolve("bin/sockstat"), set + "echo 'USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS'\n"
                + "[ $(root_parts) -gt 0 ] || exit 0\n"
                + "v=$(tail -1 \"$D/starts\" 2>/dev/null); u=" + PanelSeparation.USER + "\n"
                + "fails never && exit 0; [ \"$v\" = " + TO + " ] && { fails panel && exit 0; fails user && u=root; }\n"
                + "echo \"$u java 999 5 tcp46 *:2096 *:*\"\n");
        fake(dir.resolve("bin/curl"), "exit 0\n");
        // A pkg that lost whoever had started it goes on to its end: whoever repairs waits for it.
        fake(dir.resolve("bin/pgrep"), set + "case \"$*\" in *pkg*) [ -f \"$D/pkg-at-work\" ] ;; *) false ;; esac\n");
        Process panel = new ProcessBuilder("sleep", "600").start(), web = new ProcessBuilder("sleep", "600").start();
        // Other Java programs of root's that are not the panel's service: never stopped.
        Process check = new ProcessBuilder("sleep", "600").start(), other = new ProcessBuilder("sleep", "600").start();
        String jar = "/home/panel/daemoxcp-mail.jar", java = dir.resolve("jdk/bin/java").toString();
        Files.writeString(dir.resolve("web-supervisor.pid"), web.pid() + "\n");
        Files.writeString(dir.resolve("started"), panel.pid() + "\n");
        // The web part's supervisor is recognised by its owner and its daemon(8) title. With "rootsupervisor" the pidfile names
        // a root process with the right title, as a web part that wrote its pidfile could make it: not to be believed.
        Files.writeString(dir.resolve("procs"), "root " + panel.pid() + " java " + java + " -jar " + jar + "\n"
                + ("rootsupervisor".equals(fail) ? "root" : PanelSeparation.USER) + " " + web.pid() + " daemon daemon: " + PanelSeparation.TITLE + "[1000] (daemon)\n"
                + "root " + check.pid() + " java " + java + " -jar " + jar + " --check\n"
                + "root " + other.pid() + " java /usr/local/openjdk21/bin/java -jar /opt/other.jar --web\n");
        // ps as the script asks it: everybody; the name of one; the owner and the command line of one.
        fake(dir.resolve("bin/ps"), set + "case \"$*\" in\n"
                + "  '-axww '*) alive ;;\n"
                + "  '-o comm= -p '*) alive | awk -v p=\"$4\" '$2 == p {print $3}' ;;\n"
                + "  '-o user= -o command= -p '*) alive | awk -v p=\"$6\" '$2 == p {$2 = \"\"; $3 = \"\"; print}' ;;\n"
                + "esac\nexit 0\n");
        fake(dir.resolve("jdk/bin/java"), set + "[ \"$(version)\" = " + FROM + " ] || { fails java && exit 1; }\necho \"openjdk version $(version)\"\n");
        // The panel's start: its root part and its web part, noted with the Java they start on.
        fake(dir.resolve("bin/start-the-panel"), set + "v=$(version); seen \"start $v\"; echo \"$v\" >> \"$D/starts\"; fails swap && echo " + FROM + " > \"$D/version\"\n"
                + "sleep 600 > /dev/null 2>&1 & echo \"root $! java " + java + " -jar " + jar + " --web\" >> \"$D/procs\"\n"
                // The page answers at once; the start is complete later, and on a Java that breaks only the root part, never.
                + "echo $! > \"$D/half\"; { sleep 1; fails root && [ \"$v\" = " + TO + " ] || mv \"$D/half\" \"$D/started\"; } > /dev/null 2>&1 &\n"
                + "sleep 600 > /dev/null 2>&1 & echo \"" + PanelSeparation.USER + " $! java " + java + " -jar " + jar + " --web-part\" >> \"$D/procs\"\n"
                + "[ $(grep -c . \"$D/starts\") = 1 ] && fails cut-start && cut\nexit 0\n");
        Path script = dir.resolve("upgrade-jdk.sh");
        Files.writeString(script, JavaUpdate.javaUpdateScript(plan(dir, false, panel.pid(), "start-the-panel")));
        ProcessBuilder pb = new ProcessBuilder("sh", script.toString());
        pb.environment().put("PATH", dir.resolve("bin") + ":/bin:/usr/bin:/sbin:/usr/sbin");
        Result r = run(pb, 240);
        check(dir.getFileName() + ": the script ended by itself (exit " + r.exit + ")", r.exit >= 0);
        boolean panelStayed = panel.isAlive(), webStayed = web.isAlive();
        check("  root's other Java programs were left alone", check.isAlive() && other.isAlive());
        int alive = 0;
        for (String l : Files.readAllLines(dir.resolve("procs"))) {
            String[] c = l.split(" ");
            var p = ProcessHandle.of(Long.parseLong(c[1])).filter(ProcessHandle::isAlive);
            if (p.isEmpty()) continue;
            if (l.endsWith(" --web") && l.contains(jar)) alive++;
            p.get().destroyForcibly();
        }
        Files.writeString(dir.resolve("alive"), alive + "\n");
        panel.waitFor(5, TimeUnit.SECONDS);
        web.waitFor(5, TimeUnit.SECONDS);
        String log = Files.exists(dir.resolve("report.log")) ? Files.readString(dir.resolve("report.log")) : "";
        return new Run(dir, log, Files.readString(dir.resolve("calls")), panel, web, panelStayed, webStayed);
    }

    static JavaUpdate.JavaScriptPlan plan(Path dir, boolean service, long pid, String start) {
        return new JavaUpdate.JavaScriptPlan("openjdk25", FROM, TO, dir.resolve("jdk").toString(), dir.resolve("backup").toString(),
                dir.resolve("way-back").toString(), dir.resolve("report.log").toString(), dir.resolve("list").toString(),
                dir.resolve("list.json").toString(), pid, "daemoxcp-mail.jar", List.of("openjdk25", "libX11"), start, dir.toString(),
                service, 2096, dir.resolve("started").toString(), PanelSeparation.USER, dir.resolve("web-supervisor.pid").toString(), dir.resolve("log/panel.log").toString(), 5, 4);
    }

    static void fake(Path f, String body) throws Exception {
        Files.writeString(f, "#!/bin/sh\n" + body);
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rwxr-xr-x"));
    }

    record Result(int exit, String output) { }

    static Result run(List<String> cmd, int seconds) throws Exception {
        return run(new ProcessBuilder(cmd), seconds);
    }

    static Result run(ProcessBuilder pb, int seconds) throws Exception {
        pb.redirectErrorStream(true);
        Process p = pb.start();
        p.getOutputStream().close();
        String out = new String(p.getInputStream().readAllBytes());
        if (!p.waitFor(seconds, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            return new Result(-1, out);
        }
        return new Result(p.exitValue(), out);
    }

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }
}
