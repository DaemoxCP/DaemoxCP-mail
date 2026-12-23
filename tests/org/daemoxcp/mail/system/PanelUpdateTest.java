package org.daemoxcp.mail.system;

import org.json.JSONObject;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The panel's side of the update with one click (PanelUpdate): the program installed at every start, the state read
 * for the page, the button's checks, and the start, detached, with exactly the words it must have. Everything in a
 * folder of its own: the real /usr/local/sbin/daemoxcp-mail-update and /var/log/daemoxcp-mail are never touched,
 * and no update is ever started (the program started here is a stand-in that writes what it received).
 *
 * As root on the VM (daemon(8), the owner root:wheel):
 *   java -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelUpdateTest
 */
public class PanelUpdateTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String run(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        return out;
    }

    static String rights(Path p) throws Exception {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    static Object inode(Path p) throws Exception {
        return Files.getAttribute(p, "unix:ino", LinkOption.NOFOLLOW_LINKS);
    }

    static void waitFor(Path p, int seconds) throws Exception {
        for (int i = 0; i < seconds * 10 && !Files.exists(p); i++) Thread.sleep(100);
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name"))) {
            System.out.println("SKIP: run as root (owner root:wheel, daemon(8))");
            System.exit(2);
        }
        Path base = Files.createTempDirectory("panel-update-test.");
        Path sbin = Files.createDirectory(base.resolve("sbin"));
        Path state = base.resolve("state");
        PanelUpdate.script = sbin.resolve("daemoxcp-mail-update");
        PanelUpdate.stateDir = state;
        PanelUpdate.lock = base.resolve("update.lock");
        List<String> logged = new ArrayList<>();
        Logger.getLogger(PanelUpdate.class.getName()).addHandler(new Handler() {
            @Override public void publish(LogRecord r) { logged.add(r.getLevel() + " " + r.getMessage()); }
            @Override public void flush() { }
            @Override public void close() { }
        });
        try {
            program(base, sbin, logged);
            stateRead(state);
            button(state);
            launch(base, sbin, state, logged);
        } finally {
            run(List.of("rm", "-rf", base.toString()));
        }
        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------------------------------------------------------

    static void program(Path base, Path sbin, List<String> logged) throws Exception {
        System.out.println("== The program in the jar, installed at every start ==");
        byte[] carried = PanelUpdate.carried();
        byte[] resource;
        try (InputStream in = PanelUpdate.class.getResourceAsStream(PanelUpdate.RESOURCE)) {
            resource = in.readAllBytes();
        }
        String text = new String(carried, StandardCharsets.UTF_8);
        check("the jar carries " + PanelUpdate.RESOURCE + ", a sh script", text.startsWith("#!/bin/sh\n") && java.util.Arrays.equals(carried, resource));
        Path copy = base.resolve("copy.sh");
        Files.write(copy, carried);
        check("sh -n reads it", run(List.of("sh", "-n", copy.toString())).isEmpty());
        check("it trusts only the project's public key (the one of the signing key's public half)",
                text.contains("MCowBQYDK2VwAyEAqyVRBNQWvAPJCBsgKh47187HhHlOu/x0nLzqeFv0WDA=")
                        && text.split("BEGIN PUBLIC KEY", -1).length == 2);

        Path target = PanelUpdate.script;
        logged.clear();
        PanelUpdate.ensureAtBoot();
        check("the first start installs it", Files.exists(target) && java.util.Arrays.equals(Files.readAllBytes(target), carried));
        check("root:wheel rwxr-xr-x", rights(target).equals("root:wheel rwxr-xr-x"));
        check("and says DONE once", logged.size() == 1 && logged.get(0).startsWith("INFO [PanelUpdate] DONE: " + target));
        logged.clear();
        PanelUpdate.ensureAtBoot();
        check("the second start finds it right and says nothing (the second start of an upgrade must be silent)", logged.isEmpty());
        check("no temporary file left beside it", listNames(sbin).equals(List.of("daemoxcp-mail-update")));

        // An old copy, still open by an upgrade running: the new one arrives with a rename, a new file.
        Files.writeString(target, "#!/bin/sh\necho older program\n");
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rwxr-xr-x"));
        Object before = inode(target);
        try (InputStream open = Files.newInputStream(target)) {
            PanelUpdate.ensureAtBoot();
            check("a different copy is rewritten with this jar's", java.util.Arrays.equals(Files.readAllBytes(target), carried));
            check("with a rename: a new file (inode " + before + " -> " + inode(target) + ")", !before.equals(inode(target)));
            check("and whoever had the old one open still reads the old one, whole",
                    new String(open.readAllBytes(), StandardCharsets.UTF_8).equals("#!/bin/sh\necho older program\n"));
        }

        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rwxrwxrwx"));
        logged.clear();
        PanelUpdate.ensureAtBoot();
        check("rights changed (rwxrwxrwx): put back to rwxr-xr-x", rights(target).equals("root:wheel rwxr-xr-x") && logged.size() == 1);
        run(List.of("chown", "nobody:nobody", target.toString()));
        PanelUpdate.ensureAtBoot();
        check("another owner (nobody): back to root:wheel", rights(target).equals("root:wheel rwxr-xr-x"));

        // A link in its place: replaced by the program, the file it pointed to untouched.
        Path victim = base.resolve("victim");
        Files.writeString(victim, "not to be written\n");
        Files.delete(target);
        Files.createSymbolicLink(target, victim);
        PanelUpdate.ensureAtBoot();
        check("a symbolic link at its place is replaced, not followed",
                Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && Files.readString(victim).equals("not to be written\n"));

        Path gone = PanelUpdate.script;
        PanelUpdate.script = base.resolve("no-such-folder").resolve("daemoxcp-mail-update");
        logged.clear();
        PanelUpdate.ensureAtBoot();
        check("without the folder nothing is created and nothing is said", !Files.exists(PanelUpdate.script.getParent()) && logged.isEmpty());
        PanelUpdate.script = gone;
    }

    static List<String> listNames(Path dir) throws Exception {
        try (var s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    // ---------------------------------------------------------------------------------------------------------------

    static void stateRead(Path state) throws Exception {
        System.out.println("== The state the program writes, read for the page ==");
        Files.createDirectories(state);
        Path file = state.resolve(PanelUpdate.STATUS_NAME);
        check("no state: nothing to say", PanelUpdate.readStatus(file).isEmpty());

        Files.writeString(file, "state=done\nstep=done\ncommand=upgrade\nversion=1.0.3\nfrom=1.0.2\nwork=/home/panel-upgrade-x\n"
                + "boot_environment=before-panel-upgrade-x\npid=123\nupdated=2026-12-16T10:00:00Z\nmessage=fine\n"
                + "evil=<script>\nstate=failed\nbroken line\n");
        Map<String, String> m = PanelUpdate.readStatus(file);
        check("the known keys, the first value of each", m.size() == 10 && "done".equals(m.get("state")) && "1.0.3".equals(m.get("version")));
        check("an unknown key and a line without = are left out", !m.containsKey("evil") && !m.containsKey("broken line"));

        Files.write(file, ("state=done\nmessage=café \u001b[31m\nversion=1.0.3\n").getBytes(StandardCharsets.UTF_8));
        m = PanelUpdate.readStatus(file);
        check("a value with characters outside printable ASCII is left out", !m.containsKey("message") && "1.0.3".equals(m.get("version")));

        Files.writeString(file, "state=done\n" + "message=" + "x".repeat(17000) + "\n");
        check("a file over 16 KB is not read", PanelUpdate.readStatus(file).isEmpty());

        Path real = state.resolve("elsewhere");
        Files.writeString(real, "state=done\nversion=6.6.6\n");
        Files.delete(file);
        Files.createSymbolicLink(file, real);
        check("a link in its place is not followed", PanelUpdate.readStatus(file).isEmpty());
        Files.delete(file);
        Files.delete(real);

        System.out.println("== Running, or interrupted ==");
        Instant now = Instant.now();
        Path fake = state.resolve("daemoxcp-mail-update");
        Files.writeString(fake, "sleep 60\n");
        Process alive = new ProcessBuilder("/bin/sh", fake.toString()).start();
        Process other = new ProcessBuilder("/bin/sleep", "60").start();
        try {
            check("running, and its process is the update program: running",
                    PanelUpdate.running(Map.of("state", "running", "pid", String.valueOf(alive.pid())), now));
            check("running, and its pid is another program now: not running",
                    !PanelUpdate.running(Map.of("state", "running", "pid", String.valueOf(other.pid())), now));
        } finally {
            alive.destroyForcibly().waitFor();
            other.destroyForcibly().waitFor();
        }
        check("running, and its process is gone: not running", !PanelUpdate.running(Map.of("state", "running", "pid", String.valueOf(alive.pid())), now));
        check("a pid that is not a number: not running", !PanelUpdate.running(Map.of("state", "running", "pid", "1;2"), now));
        check("just started by the panel (no pid, 10 s ago): running",
                PanelUpdate.running(Map.of("state", "running", "pid", "", "updated", now.minusSeconds(10).toString()), now));
        check("started by the panel 2 minutes ago and never by the program: not running",
                !PanelUpdate.running(Map.of("state", "running", "pid", "", "updated", now.minusSeconds(120).toString()), now));
        check("a start written in the future (a clock that jumped): not running",
                !PanelUpdate.running(Map.of("state", "running", "pid", "", "updated", now.plusSeconds(3600).toString()), now));
        check("no time at all: not running", !PanelUpdate.running(Map.of("state", "running", "pid", ""), now));
        check("done, failed, rolled back: not running", !PanelUpdate.running(Map.of("state", "done", "pid", String.valueOf(ProcessHandle.current().pid())), now));

        Files.writeString(file, "state=running\nstep=first_start\ncommand=upgrade\nversion=1.0.3\nfrom=1.0.2\nwork=/home/panel-upgrade-x\n"
                + "boot_environment=before-panel-upgrade-x\npid=" + alive.pid() + "\nupdated=" + now + "\nmessage=start\n");
        JSONObject st = PanelUpdate.status();
        JSONObject last = st.optJSONObject("last");
        check("the page: a running one whose process is gone is \"interrupted\", at its step",
                !st.getBoolean("running") && last != null && "interrupted".equals(last.optString("state")) && "first_start".equals(last.optString("step")));
        check("the keys as the page reads them (bootEnvironment), the pid not sent",
                "before-panel-upgrade-x".equals(last.optString("bootEnvironment")) && !last.has("pid") && !last.has("boot_environment"));

        System.out.println("== Cut in the middle, then the panel starts ==");
        String cut = "state=running\nstep=STEP\ncommand=upgrade\nversion=1.0.6\nfrom=1.0.5\nwork=/home/daemoxcp-mail-update-x\n"
                + "boot_environment=before-panel-upgrade-x\npid=" + alive.pid() + "\nupdated=" + now + "\nmessage=start\n";
        // The copy of the release the program had no time to remove, beside what is not to be touched.
        PanelUpdate.temporary = Files.createTempDirectory("copies");
        java.nio.file.attribute.FileTime before = java.nio.file.attribute.FileTime.from(java.time.Instant.now().minusSeconds(600));
        Map<String, Boolean> goes = new java.util.LinkedHashMap<>();
        goes.put("daemoxcp-mail-update.Ab12Cd", true);
        goes.put("panel-upgrade.Zz90Aa", true);
        goes.put("daemoxcp-mail-update.today1", false);
        goes.put("daemoxcp-mail-update.Ab12Cd-mine", false);
        goes.put("someone.Ab12Cd", false);
        for (int i = 0; i < 8; i++) goes.put("daemoxcp-mail-update.Copy0" + i, true);
        for (String n : goes.keySet()) {
            Path f = Files.createDirectories(PanelUpdate.temporary.resolve(n));
            Files.writeString(f.resolve("daemoxcp-mail.jar"), "x");
            if (!n.endsWith("today1")) Files.setLastModifiedTime(f, before);
        }
        // Eight that cannot be removed among the ones that can: a folder is read in the disk's order, and one that stays
        // must not keep the others (the whole suite found it on 23/12/2026, the test alone had not).
        List<Path> deep = new java.util.ArrayList<>();
        for (int i = 0; i < 8; i++) {
            Path d = PanelUpdate.temporary.resolve("daemoxcp-mail-update.Deep0" + i);
            Files.createDirectories(d.resolve("inside"));
            Files.writeString(d.resolve("inside/kept"), "x");
            Files.setLastModifiedTime(d, before);
            deep.add(d);
        }
        Path aimed = Files.createTempDirectory("aimed");
        Files.writeString(aimed.resolve("kept"), "x");
        Files.setLastModifiedTime(aimed, before);
        Files.createSymbolicLink(PanelUpdate.temporary.resolve("daemoxcp-mail-update.Linked"), aimed);
        Files.writeString(file, cut.replace("STEP", "first_start"));
        PanelUpdate.settleInterrupted("1.0.6");
        last = PanelUpdate.status().optJSONObject("last");
        check("  the copy of the release it left is removed, and nothing else: not a newer one, another name, what is behind a link, a folder's folder",
                goes.entrySet().stream().allMatch(e -> Files.exists(PanelUpdate.temporary.resolve(e.getKey()).resolve("daemoxcp-mail.jar")) != e.getValue())
                        && goes.entrySet().stream().allMatch(e -> Files.exists(PanelUpdate.temporary.resolve(e.getKey())) != e.getValue())
                        && Files.exists(aimed.resolve("kept")) && deep.stream().allMatch(d -> Files.exists(d.resolve("inside/kept"))));
        // At a boot the clock is set right, and the JVM's own handle does not know its start any more: nobody asks it.
        Path sources = Path.of("src/main/java");
        List<String> asked = new java.util.ArrayList<>();
        if (Files.isDirectory(sources)) try (var all = Files.walk(sources)) {
            for (Path f : all.filter(x -> x.toString().endsWith(".java")).toList())
                if (Files.readString(f).contains("ProcessHandle.current().info()")) asked.add(f.getFileName().toString());
        }
        check("  no class asks the JVM's own handle when it started: " + asked, asked.isEmpty());
        check("the new version is in place and has just started: done, and where it was interrupted is said", last != null && "done".equals(last.optString("state"))
                && last.optString("message").contains("interrupted at first_start"));
        check("  what is needed to go back stays named", last != null && "before-panel-upgrade-x".equals(last.optString("bootEnvironment"))
                && "/home/daemoxcp-mail-update-x".equals(last.optString("work")));
        Files.writeString(file, cut.replace("STEP", "copy"));
        PanelUpdate.settleInterrupted("1.0.5");
        last = PanelUpdate.status().optJSONObject("last");
        check("the version from before starts: the update did not go ahead, nothing was changed", last != null && "failed".equals(last.optString("state"))
                && "copy".equals(last.optString("step")) && last.optString("message").contains("nothing was changed"));
        for (String[] c : new String[][]{{cut.replace("STEP", "rollback"), "1.0.5", "a way back cut in the middle"},
                {cut.replace("STEP", "swap"), "9.9.9", "a version that is neither of the two"},
                {cut.replace("STEP", "swap").replace("state=running", "state=done"), "1.0.6", "an update that had ended"},
                {cut.replace("STEP", "download").replaceAll("pid=[0-9]+", "pid="), "1.0.5", "the panel's own download (no pid)"}}) {
            Files.writeString(file, c[0]);
            PanelUpdate.settleInterrupted(c[1]);
            check("  left as it is: " + c[2], Files.readString(file).equals(c[0]));
        }
        // An update cut and begun again at once: the state is the second's, and the first one's copy has nobody but the start.
        Path old = PanelUpdate.temporary.resolve("daemoxcp-mail-update.Old001"), fresh = PanelUpdate.temporary.resolve("daemoxcp-mail-update.New001");
        for (Path d : List.of(old, fresh)) {
            Files.createDirectories(d);
            Files.writeString(d.resolve("daemoxcp-mail.jar"), "x");
            Files.setLastModifiedTime(d, java.nio.file.attribute.FileTime.from(java.time.Instant.now().minusSeconds(d == old ? 7200 : 1800)));
        }
        Process still = new ProcessBuilder("/bin/sh", fake.toString()).start();
        try {
            String live = cut.replace("STEP", "first_start").replaceAll("pid=[0-9]+", "pid=" + still.pid());
            Files.writeString(file, live);
            PanelUpdate.settleInterrupted("1.0.6");
            check("  the first start the program itself makes: its state is its own", Files.readString(file).equals(live));
            check("  and the copies of an earlier one stay while it works", Files.isDirectory(old) && Files.isDirectory(fresh));
        } finally {
            still.destroyForcibly().waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
        }
        Files.writeString(file, cut.replace("STEP", "done").replace("state=running", "state=done"));
        PanelUpdate.settleInterrupted("1.0.6");
        check("  nothing at work: at any start the copies of an hour ago go, those of now stay", !Files.exists(old) && Files.isDirectory(fresh));
    }

    // ---------------------------------------------------------------------------------------------------------------

    static void button(Path state) throws Exception {
        System.out.println("== The button ==");
        JSONObject newest = new JSONObject().put("version", "9.9.9").put("current", "1.0.2");
        Path script = PanelUpdate.script;
        check("an update running: not now (running)", "running".equals(PanelUpdate.notNow(true, newest)));
        check("nothing newer: not now (nothing_newer)", "nothing_newer".equals(PanelUpdate.notNow(false, null)));
        PanelUpdate.script = state.resolve("missing");
        check("the program not installed: not now (not_installed)", "not_installed".equals(PanelUpdate.notNow(false, newest)));
        PanelUpdate.script = script;
        String daemon = PanelUpdate.daemon;
        PanelUpdate.daemon = state.resolve("no-daemon").toString();
        check("no daemon(8): not now (no_daemon)", "no_daemon".equals(PanelUpdate.notNow(false, newest)));
        PanelUpdate.daemon = daemon;
        check("otherwise: it can start", PanelUpdate.notNow(false, newest) == null || "package_job".equals(PanelUpdate.notNow(false, newest)));
        String program = new String(PanelUpdate.carried(), java.nio.charset.StandardCharsets.UTF_8);
        java.util.regex.Matcher half = java.util.regex.Pattern.compile("\\nHALF_WAY=.*\\(([a-z|-]+)\\)\"'\\n").matcher(program);
        check("the program run from the terminal waits for the same jump: its state file and its phases half way", program.contains("\nJUMP_STATE=" + VersionJump.jumpState + "\n")
                && half.find() && java.util.Set.of(half.group(1).split("\\|")).equals(VersionJump.JUMP_HALF_WAY));
        java.nio.file.Path wasJump = VersionJump.jumpState;
        VersionJump.jumpState = java.nio.file.Files.createTempFile("version-jump", ".json");
        java.nio.file.Files.writeString(VersionJump.jumpState, "{\"phase\": \"awaiting-restart\"}");
        check("a version jump half way: not now (jump)", List.of("jump", "package_job").contains(String.valueOf(PanelUpdate.notNow(false, newest))) && VersionJump.halfWay());
        java.nio.file.Files.writeString(VersionJump.jumpState, "{\"phase\": \"finished\"}");
        check("  finished: it can", !"jump".equals(PanelUpdate.notNow(false, newest)));
        java.nio.file.Files.delete(VersionJump.jumpState);
        VersionJump.jumpState = wasJump;

        boolean refused = true;
        for (String bad : new String[]{"", "latest", "1.0", "1.0.3; touch /tmp/x", "1.0.3 --source /tmp", "--source", "../../1.0.3",
                "1.0.3\n", "v1.0.3", "1.0.3-", "1.0.3-" + "a".repeat(19), "123456.0.0"}) {
            JSONObject r = PanelUpdate.start(bad);
            if (r.optBoolean("success") || !"bad_version".equals(r.optString("error"))) { refused = false; System.out.println("    not refused: " + bad); }
        }
        check("a version that is not one is refused before anything (bad_version): no option, no path, no line break", refused);
        JSONObject r = PanelUpdate.start("9.9.9");
        check("a version the release check did not find newer is refused (not_newest)", !r.optBoolean("success") && "not_newest".equals(r.optString("error")));
        check("and nothing was written for the page", !Files.exists(state.resolve(PanelUpdate.STATUS_NAME)) || !"9.9.9".equals(PanelUpdate.readStatus(state.resolve(PanelUpdate.STATUS_NAME)).get("version")));
        // With a release found newer (9.9.9): only that one, and then the reasons of notNow; the program moved away
        // so that nothing can start.
        PanelUpdate.script = state.resolve("missing");
        r = PanelUpdate.start("9.9.8", newest);
        check("a version other than the newest found is refused (not_newest)", !r.optBoolean("success") && "not_newest".equals(r.optString("error")));
        r = PanelUpdate.start("9.9.10", newest);
        check("a newer one than the newest found too (not_newest)", !r.optBoolean("success") && "not_newest".equals(r.optString("error")));
        r = PanelUpdate.start("9.9.9", newest);
        check("the newest found passes, then notNow decides (not_installed here: " + r.optString("error") + ")",
                !r.optBoolean("success") && "not_installed".equals(r.optString("error")));
        PanelUpdate.script = script;
        check("still nothing written for the page", !Files.exists(state.resolve(PanelUpdate.STATUS_NAME)) || !"9.9.9".equals(PanelUpdate.readStatus(state.resolve(PanelUpdate.STATUS_NAME)).get("version")));
        JSONObject st = PanelUpdate.status();
        check("status: installed, nothing to install here (no release check in this test)",
                st.getBoolean("installed") && !st.getBoolean("canInstall") && "nothing_newer".equals(st.optString("notNow")));

        System.out.println("== The test server's options ==");
        System.clearProperty("daemoxcp.mail.update.source");
        System.clearProperty("daemoxcp.mail.update.trustKey");
        check("a real server: no option", PanelUpdate.testOptions().isEmpty());
        System.setProperty("daemoxcp.mail.update.source", "/var/tmp/release");
        check("only the folder: no option (both, or nothing)", PanelUpdate.testOptions().isEmpty());
        System.setProperty("daemoxcp.mail.update.trustKey", "/var/tmp/key.pem");
        check("the folder and the key: --source and --trust-key",
                PanelUpdate.testOptions().equals(List.of("--source", "/var/tmp/release", "--trust-key", "/var/tmp/key.pem")));
        System.clearProperty("daemoxcp.mail.update.source");
        System.clearProperty("daemoxcp.mail.update.trustKey");
    }

    // ---------------------------------------------------------------------------------------------------------------

    static void launch(Path base, Path sbin, Path state, List<String> logged) throws Exception {
        System.out.println("== The start: detached, with exactly its words ==");
        Path out = base.resolve("received");
        // The stand-in: what it was given, where it runs, and whether it shares the panel's session.
        Path standIn = sbin.resolve("daemoxcp-mail-update");
        Files.writeString(standIn, "#!/bin/sh\n"
                + "for a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done > " + out + ".tmp\n"
                + "printf 'state=%s\\nlock=%s\\n' \"$DAEMOXCP_MAIL_UPDATE_STATE\" \"$DAEMOXCP_MAIL_UPDATE_LOCK\" >> " + out + ".tmp\n"
                + "printf 'session=%s\\n' \"$(ps -o sess= -p $$ | tr -d ' ')\" >> " + out + ".tmp\n"
                + "printf 'tty=%s\\n' \"$(ps -o tty= -p $$ | tr -d ' ')\" >> " + out + ".tmp\n"
                + "printf 'pwd=%s\\n' \"$(pwd)\" >> " + out + ".tmp\n"
                + "echo 'the output goes to the log'\n"
                + "mv " + out + ".tmp " + out + "\n");
        Files.setPosixFilePermissions(standIn, PosixFilePermissions.fromString("rwxr-xr-x"));

        PanelUpdate.writeStarting("9.9.9", "1.0.2");
        Map<String, String> st = PanelUpdate.readStatus(state.resolve(PanelUpdate.STATUS_NAME));
        check("before the start the page reads: running, download, 9.9.9 from 1.0.2, no pid",
                "running".equals(st.get("state")) && "download".equals(st.get("step")) && "9.9.9".equals(st.get("version"))
                        && "1.0.2".equals(st.get("from")) && "".equals(st.get("pid")));
        check("so the button is not offered again meanwhile", PanelUpdate.status().getBoolean("running"));
        PanelUpdate.writeStarting("9.9.9", "not a version; x");
        check("a running version that is not one is not written", "".equals(PanelUpdate.readStatus(state.resolve(PanelUpdate.STATUS_NAME)).get("from")));
        check("the state folder is root's only (rwx------)", rights(state).endsWith("rwx------"));

        logged.clear();
        Path log = PanelUpdate.launch("9.9.9");
        waitFor(out, 20);
        List<String> got = Files.exists(out) ? Files.readAllLines(out) : List.of();
        check("the program is started with three words: upgrade --version 9.9.9",
                got.size() >= 3 && got.subList(0, 3).equals(List.of("arg=upgrade", "arg=--version", "arg=9.9.9"))
                        && got.stream().filter(l -> l.startsWith("arg=")).count() == 3);
        check("its state folder and lock are the panel's (here the test's)",
                got.contains("state=" + state) && got.contains("lock=" + PanelUpdate.lock));
        String mySession = run(List.of("ps", "-o", "sess=", "-p", String.valueOf(ProcessHandle.current().pid()))).trim();
        String session = got.stream().filter(l -> l.startsWith("session=")).findFirst().orElse("session=?").substring(8);
        check("in a session of its own (daemon -f), not the panel's: stopping the panel does not stop it",
                !session.isEmpty() && !"?".equals(session) && !session.equals(mySession));
        check("without a terminal, from /", got.contains("tty=-") && got.contains("pwd=/"));
        for (int i = 0; i < 50 && !Files.readString(log).contains("the output goes to the log"); i++) Thread.sleep(100);
        check("its output in " + log.getFileName() + ", root's only (rw-------)",
                Files.readString(log).contains("the output goes to the log") && rights(log).endsWith("rw-------"));
        check("no test option on a real server", logged.stream().noneMatch(l -> l.contains("Test release")));

        System.setProperty("daemoxcp.mail.update.source", "/var/tmp/release");
        System.setProperty("daemoxcp.mail.update.trustKey", "/var/tmp/key.pem");
        Files.delete(out);
        Thread.sleep(1100);
        PanelUpdate.launch("9.9.9");
        waitFor(out, 20);
        got = Files.exists(out) ? Files.readAllLines(out) : List.of();
        check("a test server: the folder and the key passed, after the three words",
                got.stream().filter(l -> l.startsWith("arg=")).toList().equals(List.of("arg=upgrade", "arg=--version", "arg=9.9.9",
                        "arg=--source", "arg=/var/tmp/release", "arg=--trust-key", "arg=/var/tmp/key.pem")));
        check("and the panel's log says so", logged.stream().anyMatch(l -> l.startsWith("INFO [PanelUpdate] Test release: from /var/tmp/release")));
        System.clearProperty("daemoxcp.mail.update.source");
        System.clearProperty("daemoxcp.mail.update.trustKey");

        System.out.println("== The old logs ==");
        for (int i = 0; i < 12; i++) Files.writeString(state.resolve(String.format("panel-update-2026-01-%02d-000000.log", i + 1)), "old\n");
        Files.writeString(state.resolve("panel-update-notes.txt"), "kept\n");
        PanelUpdate.prune();
        try (var s = Files.list(state)) {
            List<String> logs = s.map(p -> p.getFileName().toString()).filter(n -> n.startsWith("panel-update-2")).sorted().toList();
            check("the newest " + PanelUpdate.KEEP + " logs are kept (the two of today's starts among them), the older ones go",
                    logs.size() == PanelUpdate.KEEP && logs.stream().filter(l -> !l.startsWith("panel-update-2026-01-")).count() == 2);
            check("the oldest went", !logs.contains("panel-update-2026-01-01-000000.log") && !logs.contains("panel-update-2026-01-04-000000.log")
                    && logs.contains("panel-update-2026-01-05-000000.log"));
        }
        check("a file with another name is not touched", Files.exists(state.resolve("panel-update-notes.txt")));
    }
}
