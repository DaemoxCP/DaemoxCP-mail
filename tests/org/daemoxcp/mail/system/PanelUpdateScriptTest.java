package org.daemoxcp.mail.system;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * The update program (daemoxcp-mail-update, carried by the jar): everything it must refuse before it touches the
 * panel. A release signed with a key made here, in a folder (--source, --trust-key: the options for the tests),
 * and one defect at a time: the project's key does not trust it, a description changed after the signature, a
 * signature of another size, another product, a line that is not key=value, a version older than the running
 * one, a jar whose fingerprint or version is not the signed one. Each must stop with its reason, write "failed"
 * for the page, and leave the running panel as it was: same process, same jar, no boot environment, no folder.
 * Then what it does without the panel: check, status, --check-log, the order of versions, the lock, the usage.
 *
 * The upgrade itself, which stops and starts the panel, is tried separately on the VM (the button, the terminal,
 * the way back by itself): it is not a test to run between two others.
 *
 * As root on the VM, with the panel running as a service:
 *   java -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelUpdateScriptTest
 */
public class PanelUpdateScriptTest {

    static int failed = 0;
    static Path base, script, state, lock, release, testKey, testPub;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    record Result(int code, String out) {
        boolean says(String s) { return out.contains(s); }
    }

    static Result sh(List<String> cmd, Map<String, String> env) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().putAll(env);
        Process p = pb.start();
        p.getOutputStream().close();
        byte[] b = p.getInputStream().readAllBytes();
        if (!p.waitFor(120, TimeUnit.SECONDS)) p.destroyForcibly();
        return new Result(p.exitValue(), new String(b, StandardCharsets.UTF_8));
    }

    static Result update(String... words) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("/bin/sh", script.toString()));
        cmd.addAll(List.of(words));
        return sh(cmd, Map.of("DAEMOXCP_MAIL_UPDATE_STATE", state.toString(), "DAEMOXCP_MAIL_UPDATE_LOCK", lock.toString()));
    }

    static String out(String... cmd) throws Exception {
        return sh(List.of(cmd), Map.of()).out().trim();
    }

    static String status(String key) throws Exception {
        Path f = state.resolve("panel-update.status");
        return Files.exists(f) ? PanelUpdate.readStatus(f).getOrDefault(key, "") : "";
    }

    // ---------------------------------------------------------------------------------------------------------------
    // A release in a folder

    /** A jar as far as the program looks: an intact zip with build-info.properties. */
    static byte[] jar(String version) throws Exception {
        var bytes = new java.io.ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bytes)) {
            z.putNextEntry(new ZipEntry("build-info.properties"));
            z.write(("version=" + version + "\nbuild=4242\ncommit=" + "ab".repeat(20) + "\nmodified=false\n").getBytes(StandardCharsets.UTF_8));
            z.closeEntry();
            z.putNextEntry(new ZipEntry("README.txt"));
            z.write("a stand-in for a release jar, never installed\n".getBytes(StandardCharsets.UTF_8));
            z.closeEntry();
        }
        return bytes.toByteArray();
    }

    static String sha(Path p) throws Exception {
        return out("sha256", "-q", p.toString());
    }

    /** The release folder: the jar, its description signed with the test key. {@code edit} changes the text before the signature. */
    static void release(String version, byte[] jarBytes, java.util.function.UnaryOperator<String> edit) throws Exception {
        sh(List.of("rm", "-rf", release.toString()), Map.of());
        Files.createDirectories(release);
        Path jar = release.resolve("daemoxcp-mail.jar");
        Files.write(jar, jarBytes);
        String text = "product=daemoxcp-mail\nversion=" + version + "\nbuild=4242\ncommit=" + "ab".repeat(20)
                + "\njar=daemoxcp-mail.jar\nsha256=" + sha(jar) + "\n";
        Path manifest = release.resolve("daemoxcp-mail-release.txt");
        Files.writeString(manifest, edit.apply(text));
        String r = out("/usr/bin/openssl", "pkeyutl", "-sign", "-inkey", testKey.toString(), "-rawin", "-in", manifest.toString(),
                "-out", release.resolve("daemoxcp-mail-release.txt.sig").toString());
        if (!r.isEmpty()) System.out.println("    openssl: " + r);
    }

    static void release(String version) throws Exception {
        release(version, jar(version), t -> t);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The panel, which must stay as it is

    record Panel(String status, String jarSha, String bes, String folders) { }

    static Panel panel() throws Exception {
        String jar = out("sysrc", "-n", "daemoxcp_mail_jar");
        if (jar.isEmpty() || jar.contains("unknown variable")) jar = "/home/panel/daemoxcp-mail.jar";
        String parent = Path.of(jar).getParent().getParent().toString();
        return new Panel(out("service", "daemoxcp_mail", "status"), out("sha256", "-q", jar), out("bectl", "list", "-H"),
                out("sh", "-c", "ls -1d " + parent + "/panel-upgrade-* 2>/dev/null; true"));
    }

    /**
     * The running panel installed its own program at its start (PanelUpdate.ensureAtBoot): the file in
     * /usr/local/sbin is the one its jar carries, root:wheel 0755. A running jar without it is an older panel.
     */
    static void installedByThePanel() throws Exception {
        String jar = out("sysrc", "-n", "daemoxcp_mail_jar");
        if (jar.isEmpty() || jar.contains("unknown variable")) jar = "/home/panel/daemoxcp-mail.jar";
        byte[] carried;
        try (java.util.zip.ZipFile z = new java.util.zip.ZipFile(jar)) {
            java.util.zip.ZipEntry e = z.getEntry(PanelUpdate.RESOURCE.substring(1));
            if (e == null) {
                System.out.println("  (the running jar, " + jar + ", is older than the update program: nothing to compare)");
                return;
            }
            try (java.io.InputStream in = z.getInputStream(e)) { carried = in.readAllBytes(); }
        }
        Path installed = Path.of("/usr/local/sbin/daemoxcp-mail-update");
        boolean same = Files.isRegularFile(installed, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                && java.util.Arrays.equals(Files.readAllBytes(installed), carried);
        check("the running panel installed its program: " + installed + " is the one its jar carries", same);
        if (same) {
            var a = Files.readAttributes(installed, java.nio.file.attribute.PosixFileAttributes.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            check("root:wheel, rwxr-xr-x (" + a.owner().getName() + ":" + a.group().getName() + " "
                    + java.nio.file.attribute.PosixFilePermissions.toString(a.permissions()) + ")",
                    "root".equals(a.owner().getName()) && "wheel".equals(a.group().getName())
                    && "rwxr-xr-x".equals(java.nio.file.attribute.PosixFilePermissions.toString(a.permissions())));
        }
    }

    static boolean same(Panel a, Panel b) {
        // The boot environments' sizes change by themselves: their names and flags are compared.
        java.util.function.Function<String, String> names = s -> s.lines().map(l -> l.split("\\s+")[0] + " " + l.split("\\s+")[1])
                .sorted().reduce("", (x, y) -> x + y + "\n");
        return a.status().equals(b.status()) && a.jarSha().equals(b.jarSha()) && names.apply(a.bes()).equals(names.apply(b.bes()))
                && a.folders().equals(b.folders());
    }

    // ---------------------------------------------------------------------------------------------------------------

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !Files.exists(Path.of("/usr/local/etc/rc.d/daemoxcp_mail"))) {
            System.out.println("SKIP: run as root on a server where the panel runs as a service");
            System.exit(2);
        }
        if (!out("service", "daemoxcp_mail", "status").contains("is running")) {
            System.out.println("SKIP: the panel is not running");
            System.exit(2);
        }
        base = Files.createTempDirectory(Path.of("/var/tmp"), "panel-update-script-test.");
        script = base.resolve("daemoxcp-mail-update");
        Files.write(script, PanelUpdate.carried());
        state = base.resolve("state");
        lock = base.resolve("update.lock");
        release = base.resolve("release");
        testKey = base.resolve("test-key.pem");
        testPub = base.resolve("test-key-public.pem");
        out("/usr/bin/openssl", "genpkey", "-algorithm", "ed25519", "-out", testKey.toString());
        out("/usr/bin/openssl", "pkey", "-in", testKey.toString(), "-pubout", "-out", testPub.toString());
        Panel before = panel();
        String running = PanelInfo.build().version();
        System.out.println("The running panel: " + before.status().replace('\n', ' ') + " (this jar says " + running + ")");
        installedByThePanel();
        try {
            refusals(before);
            signalDuringSnapshot();
            withoutPanel();
        } finally {
            sh(List.of("rm", "-rf", base.toString()), Map.of());
        }
        Panel after = panel();
        check("at the end the panel is as it was: same process, same jar, no boot environment, no upgrade folder", same(before, after));
        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------------------------------------------------------

    static void refusals(Panel before) throws Exception {
        String[] trust = {"--source", release.toString(), "--trust-key", testPub.toString()};

        System.out.println("== A good release in a folder ==");
        release("9.9.9");
        Result r = update(concat("check", trust));
        check("check: the release, signature valid, and how to install it (exit 0)",
                r.code() == 0 && r.says("release: 9.9.9 (build 4242, commit " + "ab".repeat(20) + "), signature valid")
                        && r.says("to install it: daemoxcp-mail-update upgrade"));
        check("check says the running panel and its build", r.says("running: ") && r.says("(build "));
        check("check writes no state for the page (only upgrade and rollback do)", !Files.exists(state.resolve("panel-update.status")));

        System.out.println("== Refused before anything, with its reason ==");
        r = update("check", "--source", release.toString());
        check("signed with another key, read with the project's: refused (" + r.code() + ")",
                r.code() == 1 && r.says("is not the project's: nothing was installed"));

        r = update(concat("upgrade", "--source", release.toString()));
        check("the same with upgrade: refused, \"failed\" at the step signature for the page",
                r.code() == 1 && r.says("is not the project's") && "failed".equals(status("state")) && "signature".equals(status("step")));
        check("the page's state says what stopped it", status("message").contains("is not the project's"));
        check("and the panel is as it was", same(before, panel()));

        release("9.9.9");
        Files.writeString(release.resolve("daemoxcp-mail-release.txt"),
                Files.readString(release.resolve("daemoxcp-mail-release.txt")).replace("version=9.9.9", "version=9.9.8"));
        r = update(concat("upgrade", trust));
        check("a description changed after its signature: refused", r.code() == 1 && r.says("is not the project's"));

        release("9.9.9");
        Files.write(release.resolve("daemoxcp-mail-release.txt.sig"), new byte[63]);
        r = update(concat("upgrade", trust));
        check("a signature that is not 64 bytes: refused", r.code() == 1 && r.says("is not an Ed25519 signature (64 bytes)"));

        release("9.9.9");
        Files.delete(release.resolve("daemoxcp-mail-release.txt.sig"));
        r = update(concat("upgrade", trust));
        check("no signature: refused", r.code() == 1 && r.says("cannot download daemoxcp-mail-release.txt.sig"));

        release("9.9.9", jar("9.9.9"), t -> t.replace("product=daemoxcp-mail", "product=daemoxcp-web"));
        r = update(concat("upgrade", trust));
        check("signed, but another product's: refused", r.code() == 1 && r.says("is not daemoxcp-mail's but daemoxcp-web's"));

        release("9.9.9", jar("9.9.9"), t -> t + "note=a value with spaces\n");
        r = update(concat("upgrade", trust));
        check("signed, with a line that is not key=value: refused", r.code() == 1 && r.says("has a line that is not key=value"));

        release("9.9.9", jar("9.9.9"), t -> t.replace("version=9.9.9", "version=9.9.9;reboot"));
        r = update(concat("upgrade", trust));
        check("signed, a version that is not one: refused", r.code() == 1 && r.says("the release's version is not a version"));

        release("9.9.9", jar("9.9.9"), t -> t.replace("jar=daemoxcp-mail.jar", "jar=../../etc/passwd"));
        r = update(concat("upgrade", trust));
        check("signed, another jar name: refused", r.code() == 1 && r.says("the release's jar is not daemoxcp-mail.jar"));

        release("9.9.9", jar("9.9.9"), t -> t.replaceAll("sha256=[0-9a-f]+", "sha256=XYZ"));
        r = update(concat("upgrade", trust));
        check("signed, a fingerprint that is not a SHA-256: refused", r.code() == 1 && r.says("the release's fingerprint is not a SHA-256"));

        release("9.9.9", jar("9.9.9"), t -> t.replaceAll("commit=[0-9a-f]+", "commit=main"));
        r = update(concat("upgrade", trust));
        check("signed, a commit that is not one: refused", r.code() == 1 && r.says("the release's commit is not a commit"));

        System.out.println("== Older, or not what was asked ==");
        release("0.0.1");
        r = update(concat("check", trust));
        check("check with an older release: nothing newer (exit 3)", r.code() == 3 && r.says("nothing newer to install"));
        r = update(concat("upgrade", trust));
        check("upgrade to an older release: refused, nothing to do", r.code() == 1 && r.says("(0.0.1) is not newer than the running panel"));
        check("and the panel is as it was", same(before, panel()));

        release("9.9.9");
        r = update(concat(concat("upgrade", "--version", "9.9.8"), trust));
        check("asked for 9.9.8, the release says 9.9.9: refused", r.code() == 1 && r.says("asked for 9.9.8, the release says 9.9.9"));

        System.out.println("== The jar: the signed fingerprint, its version ==");
        release("9.9.9");
        Files.write(release.resolve("daemoxcp-mail.jar"), jar("9.9.9-other"));
        r = update(concat("upgrade", trust));
        check("a jar that is not the one signed: refused at the step signature", r.code() == 1
                && r.says("the downloaded jar's fingerprint is not the one the release signed: nothing was installed") && "signature".equals(status("step")));

        release("9.9.9", jar("9.9.7"), t -> t);
        r = update(concat("upgrade", trust));
        check("a signed jar whose own version is another: refused", r.code() == 1 && r.says("the jar inside the release is not version 9.9.9"));

        release("9.9.9", "not a zip at all".getBytes(StandardCharsets.UTF_8), t -> t);
        r = update(concat("upgrade", trust));
        check("a signed file that is not an archive: refused", r.code() == 1 && r.says("is not an intact archive"));

        Path own = base.resolve("own.jar");
        Files.write(own, jar("9.9.9"));
        r = update("upgrade", "--jar", own.toString(), "--sha256", "0".repeat(64));
        check("a jar of one's own with another fingerprint: refused", r.code() == 1 && r.says("the new jar's fingerprint is"));
        check("after all of them the panel is as it was", same(before, panel()));
        check("and nothing left in /var/tmp by the downloads", out("sh", "-c", "ls -d /var/tmp/daemoxcp-mail-update.* 2>/dev/null; true").isEmpty());
    }

    static String[] concat(String first, String... rest) {
        String[] a = new String[rest.length + 1];
        a[0] = first;
        System.arraycopy(rest, 0, a, 1, rest.length);
        return a;
    }

    static String[] concat(String[] first, String... rest) {
        String[] a = java.util.Arrays.copyOf(first, first.length + rest.length);
        System.arraycopy(rest, 0, a, first.length, rest.length);
        return a;
    }

    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Ctrl-C or kill while the snapshot is taken: the way out is said where the program's output is read (the terminal,
     * or the log the panel gives to daemon(8)), not inside the snapshot's file, which was the output of the function
     * running when the shell handled the signal (found on the VM on 16/12/2026). The panel is not touched yet.
     */
    static void signalDuringSnapshot() throws Exception {
        System.out.println("== A signal during the snapshot ==");
        release("9.9.9");
        Files.deleteIfExists(state.resolve("panel-update.status"));
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", script.toString(), "upgrade", "--source", release.toString(),
                "--trust-key", testPub.toString()).redirectErrorStream(true);
        pb.environment().putAll(Map.of("DAEMOXCP_MAIL_UPDATE_STATE", state.toString(), "DAEMOXCP_MAIL_UPDATE_LOCK", lock.toString()));
        Process p = pb.start();
        p.getOutputStream().close();
        var said = new java.io.ByteArrayOutputStream();
        Thread reader = new Thread(() -> { try { p.getInputStream().transferTo(said); } catch (java.io.IOException e) { /* ended */ } });
        reader.start();
        for (int i = 0; i < 1200 && !"snapshot".equals(status("step")) && p.isAlive(); i++) Thread.sleep(50);
        String pid = status("pid");
        boolean there = "snapshot".equals(status("step")) && pid.matches("[0-9]{1,10}");
        check("the round reached the snapshot (step " + status("step") + ")" + (there ? "" : ": " + status("message")), there);
        if (there) out("kill", "-TERM", pid);
        if (!p.waitFor(300, TimeUnit.SECONDS)) p.destroyForcibly();
        reader.join(5000);
        String text = said.toString(StandardCharsets.UTF_8);
        String work = status("work");
        check("it stops there, and says so where its output is read (exit " + p.exitValue() + ")",
                p.exitValue() == 1 && text.contains("STOPPED (snapshot): interrupted by a signal"));
        Path snapshot = work.isEmpty() ? null : Path.of(work, "state-before.txt");
        check("not inside the snapshot's file", snapshot != null && Files.isRegularFile(snapshot) && !Files.readString(snapshot).contains("STOPPED"));
        check("the page's state: failed at the snapshot, interrupted by a signal",
                "failed".equals(status("state")) && "snapshot".equals(status("step")) && status("message").contains("interrupted by a signal"));
        check("no way back needed: the panel was never stopped", !text.contains("BACK:") && !text.contains("started again"));
        // Its folder goes, so that the panel ends as it began (no upgrade folder).
        if (work.matches("/[A-Za-z0-9/_.-]*/panel-upgrade-[0-9-]{17}")) sh(List.of("rm", "-rf", work), Map.of());
    }

    static void withoutPanel() throws Exception {
        System.out.println("== status ==");
        Files.createDirectories(state);
        Files.writeString(state.resolve("panel-update.status"), "state=running\nstep=first_start\ncommand=upgrade\nversion=9.9.9\nfrom=1.0.2\n"
                + "work=\nboot_environment=\npid=999999\nupdated=2026-12-16T10:00:00Z\nmessage=x\n");
        Result r = update("status");
        check("running, and its process gone: interrupted, then the state", r.code() == 0
                && r.says("state=interrupted (it said running, and its process 999999 is gone)") && r.says("step=first_start"));
        Files.delete(state.resolve("panel-update.status"));
        r = update("status");
        check("no state yet: it says so", r.code() == 0 && r.says("No upgrade from this script yet."));

        System.out.println("== --check-log ==");
        Path log = base.resolve("start.log");
        Files.writeString(log, "INFO: [Fail2banJailSetup] DONE: filter written\nINFO: DaemoxCP Mail server started on port 2096\n");
        check("a first start with migrations and no warning: go", update("--check-log", log.toString(), "first").code() == 0);
        r = update("--check-log", log.toString(), "second");
        check("the same as a second start: stopped (it had to be silent)", r.code() == 1 && r.says("outcome: STOPPED"));
        Files.writeString(log, "INFO: DaemoxCP Mail server started on port 2096\nWARNING: [X] something\n");
        check("a warning: stopped", update("--check-log", log.toString(), "first").code() == 1);
        Files.writeString(log, "WARNING: [LocalMta] myorigin example.org is not in mydestination: it becomes localhost first\n");
        check("the announcement of LocalMtaRepair is not a warning that stops", update("--check-log", log.toString(), "first").code() == 0);
        String start = "Starting in web-only mode: no on-screen menu.\n";
        Path before = Files.writeString(base.resolve("before.log"), "WARNING: [A] of an older start\n" + start + "WARNING: [B] how this server is made\n");
        Files.writeString(log, start + "WARNING: [B] how this server is made\n");
        check("what the panel of before said at its last start too, in the same words: go", update("--check-log", log.toString(), "second", before.toString()).code() == 0);
        Files.writeString(log, start + "WARNING: [A] of an older start\n");
        check("  at an older start only (one of a version that went back, say): stopped", update("--check-log", log.toString(), "first", before.toString()).code() == 1);
        Files.writeString(log, start + "WARNING: [B] how this server is made now\n");
        check("  other words: stopped", update("--check-log", log.toString(), "first", before.toString()).code() == 1);
        String web = "DaemoxCP Mail started: the web part answers on port 2096\n", acme = "INFO: [ACME] Checking certificate status at startup...\n";
        for (String over : List.of(web + "WARNING: [C] of the certificates' thread\n" + acme, acme + "WARNING: [C] of the certificates' thread\n" + web)) {
            Files.writeString(before, start + over);
            Files.writeString(log, start + "WARNING: [C] of the certificates' thread\n");
            check("  between the start's two last lines, whichever comes first: go", update("--check-log", log.toString(), "first", before.toString()).code() == 0);
        }
        Files.writeString(before, start + web + acme + "WARNING: [D] said weeks after its start\n");
        Files.writeString(log, start + "WARNING: [D] said weeks after its start\n");
        check("  said after its start was over: stopped, it is not what a start says", update("--check-log", log.toString(), "first", before.toString()).code() == 1);

        // Whose the programs are that the update waits for: another user's can call itself as the panel's do, or "pkg" (29/12/2026).
        System.out.println("== The panel's own programs, and nobody else's ==");
        Path whose = base.resolve("whose.sh");
        Files.writeString(whose, "pgrep() { [ \"$1 $2 $3 $4 $5\" = \"-j none -f -- -jar /p/panel.jar\" ] && echo 41 42; }\nps() { case $4 in 41) echo 'shop    ' ;; 42) echo \"$OTHER\" ;; esac; }\n"
                + out("sed", "-n", "/^panel_runs() {/,/^}/p", script.toString()) + "\nOTHER=$1; panel_runs /p/panel.jar\n");
        boolean own = true;
        for (String u : List.of("root", "daemoxcp_mail", "mailpanel  ")) own &= sh(List.of("/bin/sh", whose.toString(), u), Map.of()).code() == 0;
        check("root's and its web part's are the panel's", own);
        check("  another user's with the same words is not", sh(List.of("/bin/sh", whose.toString(), "shop"), Map.of()).code() == 1);
        List<String> anybody = Files.readString(script).lines().filter(l -> !l.strip().startsWith("#") && l.contains("pgrep ") && !l.matches(".*pgrep (-q?U 0|-q?j none) .*")).toList();
        check("no process is looked for by its name alone" + (anybody.isEmpty() ? "" : ": " + anybody), anybody.isEmpty());

        // A page of the panel left open reads with pkg: the upgrade refused to start for that (29/12/2026).
        Path pkg = base.resolve("pkg.sh");
        Files.writeString(pkg, "say() { echo \"$*\"; }\nn=0; pgrep() { n=$((n + 1)); [ $n -le $FOR ]; }\nsleep() { :; }\nFOR=$1\nPKG_WAIT=120\n"
                + out("sed", "-n", "/^pkg_over() {/,/^}/p", script.toString()) + "\npkg_over; echo \"code $? after $n\"\n");
        check("a pkg at work is waited for, and it is said once", sh(List.of("/bin/sh", pkg.toString(), "3"), Map.of()).out().strip().matches("A pkg is running: [^\\n]*\\ncode 0 after 4"));
        check("  none: nothing said, nothing waited", sh(List.of("/bin/sh", pkg.toString(), "0"), Map.of()).out().strip().equals("code 0 after 1"));
        check("  one that goes on is not waited for ever", sh(List.of("/bin/sh", pkg.toString(), "9000"), Map.of()).out().strip().endsWith("\ncode 1 after 121"));

        System.out.println("== The server is still starting ==");
        // As ps wrote them two minutes after a start (23/12/2026), then what stays in the background, what only names it, a jail's.
        String rc = "  0 root       1 Is+  /bin/sh -o verify /etc/rc autoboot";
        String[] not = {"  0 root       1 I    /bin/sh -o verify /etc/rc autoboot", "  0 root       1 Is   vi /etc/rc", "  0 root     700 Is   /bin/sh /etc/rc autoboot",
                "  0 root       1 Is   /bin/sh /etc/rc", "  0 shop       1 Is   /bin/sh /etc/rc autoboot", "  3 root       1 Is   /bin/sh /etc/rc autoboot", ""};
        String functions = out("sed", "-n", "/^rc_at_work() {/,/^}/p; /^wait_for_services() {/,/^}/p", script.toString());
        Path is = base.resolve("starting.sh");
        Files.writeString(is, functions + "\nprintf '%s\\n' \"$1\" | rc_at_work\n");
        boolean told = sh(List.of("/bin/sh", is.toString(), "  0 root      18 I+   /bin/sh -o verify /etc/rc autoboot\n" + rc), Map.of()).code() == 0;
        for (String l : not) told &= sh(List.of("/bin/sh", is.toString(), l), Map.of()).code() != 0;
        check("the server's start is recognised, and nothing else is taken for it", told);
        Path left = base.resolve("starting");
        Files.writeString(is, "say() { echo \"$*\"; }\nstatus() { echo \"status $3\"; }\nsleep() { :; }\nps() { n=$(cat \"$LEFT\"); [ $n -gt 0 ] || return 0; echo $((n - 1)) > \"$LEFT\"; echo '" + rc + "'; }\n"
                + functions + "\nLEFT=$1; wait_for_services; echo \"then $(cat \"$LEFT\")\"\n");
        Files.writeString(left, "4\n");
        r = sh(List.of("/bin/sh", is.toString(), left.toString()), Map.of());
        check("the upgrade waits for its end, and says it", r.says("still starting its services: I wait for them")
                && r.says("status the server is still starting its services") && r.says("then 0"));
        Files.writeString(left, "0\n");
        r = sh(List.of("/bin/sh", is.toString(), left.toString()), Map.of());
        check("  a server that has started: nothing said, nothing waited", r.says("then 0") && !r.says("still starting"));
        Files.writeString(left, "9000\n");
        r = sh(List.of("/bin/sh", is.toString(), left.toString()), Map.of());
        check("  a start that never ends is not waited for ever", r.says("then 8549"));

        System.out.println("== The order of versions (the panel's ReleaseCheck) ==");
        Path fn = base.resolve("newer.sh");
        Files.writeString(fn, out("sed", "-n", "/^newer() {/,/^}/p", script.toString()) + "\nnewer \"$1\" \"$2\"\n");
        String[] order = {"0.9.0", "0.9.1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.10.0", "2.0.0"};
        boolean sorted = true;
        for (int i = 0; i < order.length; i++)
            for (int j = 0; j < order.length; j++) {
                boolean said = sh(List.of("/bin/sh", fn.toString(), order[i], order[j]), Map.of()).code() == 0;
                boolean java = ReleaseCheck.Version.parse(order[i]).compareTo(ReleaseCheck.Version.parse(order[j])) > 0;
                if (said != (i > j) || said != java) { sorted = false; System.out.println("    " + order[i] + " vs " + order[j] + ": " + said); }
            }
        check("every pair of " + order.length + " versions in the order of semver.org, as ReleaseCheck says", sorted);

        System.out.println("== One at a time ==");
        Process holder = new ProcessBuilder("lockf", "-k", lock.toString(), "sleep", "30").start();
        try {
            for (int i = 0; i < 50 && !Files.exists(lock); i++) Thread.sleep(100);
            Thread.sleep(300);
            release("9.9.9");
            Files.deleteIfExists(state.resolve("panel-update.status"));
            long t0 = System.nanoTime();
            r = update("upgrade", "--source", release.toString(), "--trust-key", testPub.toString());
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check("an upgrade while another holds the lock: it does not start, at once (" + ms + " ms, exit " + r.code() + ")",
                    r.code() == 75 && ms < 5000);
            check("and it writes nothing for the page (the other one's state stays)", !Files.exists(state.resolve("panel-update.status")));
            r = update("rollback", "/nonexistent");
            check("a rollback too", r.code() == 75);
        } finally {
            holder.destroyForcibly().waitFor();
        }

        System.out.println("== The words it accepts ==");
        String[][] bad = {{}, {"upgrade-now"}, {"upgrade", "--jar", "/x"}, {"upgrade", "--sha256", "ab"}, {"check", "--full"},
                {"check", "/home/x"}, {"status", "-m", "a@b"}, {"upgrade", "--jar", "/x", "--sha256", "ab", "--version", "9.9.9"},
                {"upgrade", "--version"}, {"rollback", "/a", "/b"}, {"install", "--jar", "/x", "--sha256", "ab"}, {"upgrade", "--bogus"}};
        boolean all = true;
        for (String[] words : bad) {
            r = update(words);
            if (r.code() != 64) { all = false; System.out.println("    accepted (" + r.code() + "): " + String.join(" ", words)); }
        }
        check("wrong words: the usage, exit 64, nothing done", all);
        r = update("rollback", base.resolve("not-an-upgrade").toString());
        check("a rollback from a folder that is not an upgrade's: refused", r.code() == 1 && r.says("is not the folder of an upgrade"));
        // The last upgrade cut before its copies were whole (the power): nothing to go back from, and the one before it named.
        Path beside = Files.createDirectories(base.resolve("upgrades-beside"));
        for (String when : List.of("2026-01-01-000000", "2026-02-01-000000", "2026-04-01-000000"))
            for (String f : List.of("summary.txt", "panel-dir.tar", "previous.jar"))
                Files.writeString(Files.createDirectories(beside.resolve("panel-upgrade-" + when)).resolve(f), "x\n");
        Path cut = Files.createDirectories(beside.resolve("panel-upgrade-2026-03-01-000000"));
        Files.writeString(cut.resolve("summary.txt"), "x\n");
        Files.delete(beside.resolve("panel-upgrade-2026-02-01-000000/previous.jar"));
        String lastState = "state=failed\nstep=copy\ncommand=upgrade\nwork=" + cut + "\n";
        Files.writeString(state.resolve("panel-update.status"), lastState);
        r = update("rollback");
        check("a rollback after an upgrade cut before it changed anything: nothing to go back from, and the whole one before it named", r.code() == 1
                && r.says("there is nothing to go back from") && r.says("daemoxcp-mail-update rollback " + beside.resolve("panel-upgrade-2026-01-01-000000")));
        check("  nothing written: asked again, it says the same", Files.readString(state.resolve("panel-update.status")).equals(lastState)
                && Files.readString(cut.resolve("summary.txt")).equals("x\n"));
        Files.delete(beside.resolve("panel-upgrade-2026-01-01-000000/previous.jar"));
        r = update("rollback");
        check("  with no whole one before it: said, and none named", r.code() == 1 && r.says("there is nothing to go back from") && !r.says("before it: "));
        r = update("rollback", cut.toString());
        check("  that folder named by hand: refused", r.code() == 1 && r.says("is not the folder of an upgrade"));
        Files.deleteIfExists(state.resolve("panel-update.status"));
    }
}
