package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.function.Function;

/**
 * RcScriptRepair: the start script written by the panel, with the files under their old names, in a
 * temporary folder. The script is the real one of the committente's mail server (read on
 * 31/10/2026, written by the 11/10 version, its comments put into English here), with the signature,
 * the log and the two messages taken from the code and from the data file instead of written here: the
 * messages as the versions before wrote them, and as the panel writes them now (in English, seen in
 * Italian after "service mailpanel start" on the clean VM on 16/11/2026). sh -n is the real one: it is
 * on macOS and on FreeBSD.
 *
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.system.RcScriptRepairTest
 */
public class RcScriptRepairTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  NO   ") + what);
        if (!ok) failed++;
    }

    /**
     * The log as the scripts of before cited it, and the name RcScriptRepair gives it, from the data file ("files"):
     * the folder is still the one of before, DataFolderRename moves it afterwards.
     */
    static final String[] LOG_PAIR = LegacyNames.pairs("files").stream()
            .filter(p -> p[0].endsWith("/pannello.log")).findFirst().orElse(new String[] {"", ""});
    static final String NEW_LOG = LOG_PAIR[1];
    static final String OLD_LOG = LOG_PAIR[0];

    /**
     * The server's script, with @LOG@ in place of the log path and @MARKER@ in place of the signature.
     * Placeholders that do not appear in the script: "LOG" is also in "REQUIRE: LOGIN".
     */
    static final String SERVER_SCRIPT = """
            #!/bin/sh
            #
            # PROVIDE: mailpanel
            # REQUIRE: LOGIN
            # KEYWORD: shutdown
            #
            # @MARKER@. Starts the panel in
            # web-only mode (--web): no on-screen menu, no terminal needed.
            # To get the menu back: service mailpanel stop, then start it by hand without --web.
            #
            # Enabling:  sysrc mailpanel_enable=YES

            . /etc/rc.subr

            name=mailpanel
            rcvar=mailpanel_enable

            load_rc_config $name

            : ${mailpanel_enable:="NO"}
            : ${mailpanel_dir:="/home/panel"}
            : ${mailpanel_java:="/usr/local/openjdk25/bin/java"}
            : ${mailpanel_jar:="/home/panel/daemoxcp-mail-1.0.jar"}
            : ${mailpanel_opts:=""}
            : ${mailpanel_log:="@LOG@"}

            pidfile="/var/run/${name}.pid"
            procname="${mailpanel_java}"

            start_cmd="${name}_start"
            stop_postcmd="${name}_poststop"

            mailpanel_start()
            {
            	if [ -f "${pidfile}" ] && kill -0 "$(cat "${pidfile}")" 2>/dev/null; then
            		@RUNNING@
            		return 1
            	fi
            	mkdir -p "$(dirname "${mailpanel_log}")"
            	if [ -f "${mailpanel_log}" ] && [ $(stat -f %z "${mailpanel_log}") -gt 10485760 ]; then
            		mv "${mailpanel_log}" "${mailpanel_log}.1"
            	fi
            	@STARTING@
            	/usr/sbin/daemon -f -o "${mailpanel_log}" -p "${pidfile}" -t "${name}" \\
            		/bin/sh -c "cd '${mailpanel_dir}' && exec '${mailpanel_java}' ${mailpanel_opts} -jar '${mailpanel_jar}' --web"
            }

            mailpanel_poststop()
            {
            	rm -f "${pidfile}"
            }

            run_rc_command "$1"
            """;

    /** The script with the old messages (as the versions before wrote them) or with today's. */
    static String script(String log, boolean ours, boolean oldMessages) {
        return SERVER_SCRIPT.replace("@MARKER@", ours ? RcScriptRepair.MARKER : "Written by hand").replace("@LOG@", log)
                .replace("@STARTING@", RcScriptRepair.MESSAGES.get(0)[oldMessages ? 0 : 1])
                .replace("@RUNNING@", RcScriptRepair.MESSAGES.get(1)[oldMessages ? 0 : 1]);
    }

    static String script(String log, boolean ours) { return script(log, ours, false); }

    static final Function<Path, Shell.Result> SH_N = f -> Shell.run(java.time.Duration.ofSeconds(30), "sh", "-n", f.toString());

    static int checks;

    static final Function<Path, Shell.Result> COUNTING_SH_N = f -> { checks++; return SH_N.apply(f); };

    public static void main(String[] args) throws Exception {
        List<String[]> pairs = LegacyNames.pairs("files");
        check("the data file gives an old name for the log (" + OLD_LOG + ")", !OLD_LOG.equals(NEW_LOG) && OLD_LOG.endsWith(".log"));
        check("the server's script passes sh -n, as it is", SH_N.apply(write(script(OLD_LOG, true, true))).success());
        check("the old messages are other lines than today's, and today's have no old word",
                RcScriptRepair.MESSAGES.stream().allMatch(m -> !m[0].equals(m[1]))
                && RcScriptRepair.MESSAGES.get(0)[1].equals(RcScriptRepair.STARTING)
                && RcScriptRepair.MESSAGES.get(1)[1].equals(RcScriptRepair.RUNNING));

        System.out.println("\n== The server's script ==");
        Path dir = Files.createTempDirectory("rc-script-repair");
        Path rc = dir.resolve("mailpanel");
        Files.writeString(rc, script(OLD_LOG, true, true));
        Files.setPosixFilePermissions(rc, PosixFilePermissions.fromString("r-xr-xr-x"));
        RcScriptRepair.Report r = RcScriptRepair.repair(rc, pairs, SH_N);
        System.out.println("        -> " + r.outcome() + ": " + r.detail());
        check("repaired: DONE", r.outcome() == RcScriptRepair.Outcome.DONE);
        check("  the log now has the new name, the messages are today's, and nothing else changed",
                Files.readString(rc).equals(script(NEW_LOG, true)));
        check("  with the old permissions (r-xr-xr-x)",
                PosixFilePermissions.toString(Files.getPosixFilePermissions(rc)).equals("r-xr-xr-x"));
        check("  and no file next to it", List.of(dir.toFile().list()).equals(List.of("mailpanel")));
        check("  and the repaired script passes sh -n", SH_N.apply(rc).success());

        System.out.println("\n== The second start ==");
        checks = 0;
        r = RcScriptRepair.repair(rc, pairs, COUNTING_SH_N);
        check("nothing to do, not even sh -n", r.outcome() == RcScriptRepair.Outcome.NOTHING && checks == 0
                && Files.readString(rc).equals(script(NEW_LOG, true)));

        System.out.println("\n== Only the messages ==");
        Path messagesOnly = dir.resolve("messages-only");
        Files.writeString(messagesOnly, script(NEW_LOG, true, true));
        r = RcScriptRepair.repair(messagesOnly, pairs, SH_N);
        System.out.println("        -> " + r.outcome() + ": " + r.detail());
        check("the log already new, the messages old: DONE, only the two lines change",
                r.outcome() == RcScriptRepair.Outcome.DONE && Files.readString(messagesOnly).equals(script(NEW_LOG, true)));
        Path theirMessages = dir.resolve("their-messages");
        Files.writeString(theirMessages, script(NEW_LOG, false, true));
        r = RcScriptRepair.repair(theirMessages, pairs, SH_N);
        check("the old messages in a script without the panel's signature: NOT_OURS, as it was",
                r.outcome() == RcScriptRepair.Outcome.NOT_OURS && Files.readString(theirMessages).equals(script(NEW_LOG, false, true)));
        Path quoted = dir.resolve("quoted");
        String quotedText = script(NEW_LOG, true) + "# " + RcScriptRepair.MESSAGES.get(0)[0] + " was the old line\n";
        Files.writeString(quoted, quotedText);
        r = RcScriptRepair.repair(quoted, pairs, SH_N);
        check("an old message inside a longer line (a comment): NOTHING, only whole lines change",
                r.outcome() == RcScriptRepair.Outcome.NOTHING && Files.readString(quoted).equals(quotedText));

        System.out.println("\n== Things that are not touched ==");
        Path theirs = dir.resolve("theirs");
        Files.writeString(theirs, script(OLD_LOG, false));
        r = RcScriptRepair.repair(theirs, pairs, SH_N);
        check("a script with the old name but without the panel's signature: NOT_OURS, as it was",
                r.outcome() == RcScriptRepair.Outcome.NOT_OURS && Files.readString(theirs).equals(script(OLD_LOG, false)));

        Path broken = dir.resolve("broken");
        String brokenText = script(OLD_LOG, true).replace("run_rc_command \"$1\"", "run_rc_command \"$1");
        Files.writeString(broken, brokenText);
        r = RcScriptRepair.repair(broken, pairs, SH_N);
        check("a script sh -n refuses: REFUSED, as it was, and no file next to it",
                r.outcome() == RcScriptRepair.Outcome.REFUSED && Files.readString(broken).equals(brokenText)
                        && !Files.exists(dir.resolve(".broken.panel-new")));

        Path longer = dir.resolve("longer");
        String longerText = script(OLD_LOG + "s", true);
        Files.writeString(longer, longerText);
        r = RcScriptRepair.repair(longer, pairs, SH_N);
        check("a path that starts with the old name but is another file: NOTHING",
                r.outcome() == RcScriptRepair.Outcome.NOTHING && Files.readString(longer).equals(longerText));

        Path mixed = dir.resolve("mixed");
        String extra = "# " + OLD_LOG + "s: another file, not the log\n";
        Files.writeString(mixed, script(OLD_LOG, true) + extra);
        r = RcScriptRepair.repair(mixed, pairs, SH_N);
        check("with the log and a longer path that starts the same: only the log changes",
                r.outcome() == RcScriptRepair.Outcome.DONE && Files.readString(mixed).equals(script(NEW_LOG, true) + extra));

        r = RcScriptRepair.repair(dir.resolve("missing"), pairs, SH_N);
        check("no script: NOTHING", r.outcome() == RcScriptRepair.Outcome.NOTHING);

        System.out.println("\n== The script the panel writes today (PanelRcScript) ==");
        String today = PanelRcScript.text("/home/panel", "/usr/local/openjdk25/bin/java", "/home/panel/daemoxcp-mail-1.0.jar", "");
        check("it has a signature RcScriptRepair recognises", RcScriptRepair.writtenByPanel(today));
        check("it writes today's two messages", today.contains("\t" + PanelRcScript.STARTING + "\n")
                && today.contains("\t\t" + PanelRcScript.RUNNING + "\n"));
        check("and none of the old ones: the repair finds nothing to change in it",
                RcScriptRepair.currentMessages(today).equals(today)
                        && RcScriptRepair.MESSAGES.stream().noneMatch(m -> today.contains(m[0])));
        check("it passes sh -n", SH_N.apply(write(today)).success());

        System.out.println("\n== The java cut in the middle of its update ==");
        check("today's script puts back a java that does not start, before the start", today.contains(PanelRcScript.JAVA_BACK)
                && today.indexOf(PanelRcScript.JAVA_BACK) < today.indexOf("/usr/sbin/daemon -f -o"));
        String before = today.replace(PanelRcScript.JAVA_BACK, "");
        Path older = dir.resolve("older");
        Files.writeString(older, before);
        r = RcScriptRepair.repair(older, pairs, SH_N);
        check("the script of before gets those lines, and nothing else changes", r.outcome() == RcScriptRepair.Outcome.DONE
                && Files.readString(older).equals(today) && r.detail().contains("java"));
        check("  a second time: NOTHING", RcScriptRepair.repair(older, pairs, SH_N).outcome() == RcScriptRepair.Outcome.NOTHING);
        String hand = before.replace(PanelMarker.WRITTEN, "Written by hand");
        Files.writeString(older, hand);
        check("  one that is not the panel's is left alone", RcScriptRepair.repair(older, pairs, SH_N).outcome() == RcScriptRepair.Outcome.NOTHING
                && Files.readString(older).equals(hand));
        // Version 1.0.7 had other lines there: they are the ones to replace, on every server it was installed on.
        String of107 = today.replace(PanelRcScript.JAVA_BACK, PanelRcScript.JAVA_BACK_107);
        Files.writeString(older, of107);
        r = RcScriptRepair.repair(older, pairs, SH_N);
        check("the lines of version 1.0.7 become today's, and nothing else changes", r.outcome() == RcScriptRepair.Outcome.DONE
                && Files.readString(older).equals(today) && !of107.equals(today));
        check("  a second time: NOTHING", RcScriptRepair.repair(older, pairs, SH_N).outcome() == RcScriptRepair.Outcome.NOTHING);
        String changed = of107.replace("putting back ${_copy}", "putting back the copy ${_copy}");
        Files.writeString(older, changed);
        check("  lines somebody changed by hand are left as they are", !changed.equals(of107)
                && RcScriptRepair.repair(older, pairs, SH_N).outcome() == RcScriptRepair.Outcome.NOTHING && Files.readString(older).equals(changed));
        startLines(dir);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }

    /**
     * The lines for real, with a java and a pkg of the test's own; the update's script, when it is at work, is a real
     * process with its name (pgrep is the real one).
     */
    static void startLines(Path dir) throws Exception {
        Path jdk = dir.resolve("jdk"), older = jdk.resolve("20261220-010000/openjdk25-25.0.3.pkg"), copy = jdk.resolve("20261223-010000/openjdk25-25.0.4.pkg"),
                named = jdk.resolve("way-back"), jvm = dir.resolve("java"), called = dir.resolve("pkg.calls"), locked = dir.resolve("locked"),
                refuses = dir.resolve("refuses"), run = dir.resolve("start.sh"), pkg = dir.resolve("pkg");
        for (Path p : List.of(older, copy)) {
            Files.createDirectories(p.getParent());
            Files.writeString(p, "x");
        }
        Files.setLastModifiedTime(older, java.nio.file.attribute.FileTime.from(java.time.Instant.now().minusSeconds(3600)));
        String lines = PanelRcScript.JAVA_BACK.replace(JavaUpdate.JDK_DIR, jdk.toString()).replace("/usr/sbin/pkg", pkg.toString());
        Files.writeString(run, "name=test\n" + PanelRcScript.NAME + "_java='" + jvm + "'\n" + lines + "echo started\n");
        // pkg as it is: it refuses to add over a locked package.
        Files.writeString(pkg, "#!/bin/sh\necho \"$*\" >> '" + called + "'\ncase \"$1 $2\" in\n"
                + "  'query -F') echo openjdk25 ;;\n  'query %k') [ -f '" + locked + "' ] && echo 1 || echo 0 ;;\n"
                + "  'unlock -qy') rm -f '" + locked + "' ;;\n  'lock -qy') touch '" + locked + "' ;;\n"
                + "  'add -f') [ -f '" + locked + "' ] && exit 3; [ -f '" + refuses + "' ] && exit 1\n"
                + "     printf '#!/bin/sh\\nexit 0\\n' > '" + jvm + "'; chmod 755 '" + jvm + "' ;;\nesac\nexit 0\n");
        pkg.toFile().setExecutable(true);
        String add = "add -f " + copy;

        Files.writeString(locked, "");
        check("java missing: the copy made last is put back, then the panel starts", startOutput(run, called).contains("started") && calls(called).contains(add)
                && Files.isExecutable(jvm));
        check("  the package was protected: it is so again, and only the time it takes without", Files.exists(locked)
                && calls(called).indexOf("unlock -qy openjdk25") < calls(called).indexOf(add) && calls(called).indexOf(add) < calls(called).indexOf("lock -qy openjdk25"));
        check("  java that works, nothing in the middle: pkg is not even asked", startOutput(run, called).contains("started") && calls(called).isEmpty());

        Files.writeString(named, copy + "\n");
        Files.delete(locked);
        check("java works, but the panel had not answered on it yet: the copy named is put back", startOutput(run, called).contains("started")
                && calls(called).contains(add) && !Files.exists(named));
        check("  the package was not protected: it stays so", !calls(called).contains("lock -qy openjdk25") && !Files.exists(locked));
        check("  once: the next start does nothing", startOutput(run, called).contains("started") && calls(called).isEmpty());

        Files.writeString(named, older + "\n");
        startOutput(run, called);
        check("the copy named, not the last one made", calls(called).contains("add -f " + older) && !calls(called).contains(add));

        Files.writeString(named, copy + "\n");
        Files.writeString(refuses, "");
        check("the copy is refused: the panel starts all the same, and the next start tries again", startOutput(run, called).contains("started")
                && calls(called).contains(add) && Files.exists(named));
        Files.delete(refuses);

        Files.writeString(named, jdk.resolve("20261223-010000/gone.pkg") + "\n");
        check("the copy named is not there any more and java works: nothing is put back", startOutput(run, called).contains("started") && calls(called).isEmpty());
        Files.delete(jvm);
        check("  java does not start either: the last one made", startOutput(run, called).contains("started") && calls(called).contains(add));

        // The update's script at work: it starts the panel on the new Java to ask it for an answer.
        Files.writeString(named, copy + "\n");
        Path script = Files.writeString(jdk.resolve("20261223-010000/upgrade-jdk.sh"), "sleep 60\nexit 0\n");
        Process working = new ProcessBuilder("/bin/sh", script.toString()).start();
        Thread.sleep(500);
        check("the update's script is at work: nothing is put back, the copy stays named", startOutput(run, called).contains("started") && calls(called).isEmpty()
                && Files.exists(named));
        working.descendants().forEach(ProcessHandle::destroyForcibly);
        working.destroyForcibly().waitFor();
        // As it really goes: the script itself starts the panel, so it is an ancestor of these lines.
        Path own = Files.createDirectories(jdk.resolve("20261223-020000")).resolve("upgrade-jdk.sh");
        Files.writeString(own, "sh '" + run + "' && echo by-the-script\nexit 0\n");
        Files.writeString(called, "");
        Shell.Result by = Shell.run(java.time.Duration.ofSeconds(20), "/bin/sh", own.toString());
        check("  the same when it is the script that starts the panel", by.output().contains("started") && by.output().contains("by-the-script")
                && calls(called).isEmpty() && Files.exists(named));
        check("  and it is when it is gone", startOutput(run, called).contains("started") && calls(called).contains(add) && !Files.exists(named));
    }

    /** What the start lines print; the calls to pkg are counted from here. */
    static String startOutput(Path run, Path called) throws Exception {
        Files.writeString(called, "");
        Shell.Result r = Shell.run(java.time.Duration.ofSeconds(20), "sh", run.toString());
        return r.success() ? r.output() : "FAILED " + r.output();
    }

    static List<String> calls(Path called) throws Exception { return Files.readAllLines(called); }

    static Path write(String text) throws Exception {
        Path f = Files.createTempFile("rc-script", "");
        Files.writeString(f, text);
        return f;
    }
}
