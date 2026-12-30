package org.daemoxcp.mail.util;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** {@link LinkKept}, as root and with the real sysrc and postconf (where it is installed): their links stay, and their files change. */
public class LinkKeptTest {

    private static int failed;

    private static void check(String what, boolean ok) {
        if (!ok) failed++;
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
    }

    private static Shell.Result run(String... cmd) { return Shell.run(Duration.ofSeconds(30), cmd); }

    private static String mode(Path p) throws Exception { return PosixFilePermissions.toString(Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS)); }

    /**
     * Another program (this class again): a script adds a value, which sysrc writes through the link, and changes one, which puts a file in the
     * link's place; and the power goes before anybody puts the link back.
     */
    private static void cut(Path rc, String what) throws Exception {
        Process p = new ProcessBuilder(ProcessHandle.current().info().command().orElse("java"), "-Ddaemoxcp.by.hand.dir=" + System.getProperty("daemoxcp.by.hand.dir"),
                "-cp", System.getProperty("java.class.path"), LinkKeptTest.class.getName(), "cut", rc.toString(), what, "a_enable=NO").inheritIO().start();
        if (p.waitFor() != 9) throw new IllegalStateException("the program to cut ended by itself: " + p.exitValue());
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 4 && args[0].equals("cut")) {
            LinkKept.files = List.of(Path.of(args[1]));
            LinkKept.before(List.of("/bin/sh", "/nowhere/install.sh"));
            if (new ProcessBuilder("/usr/sbin/sysrc", "-f", args[1], args[2], args[3]).start().waitFor() != 0) System.exit(1);
            Runtime.getRuntime().halt(9);
        }
        Path dir = Files.createTempDirectory("link-kept").toRealPath();
        try {
            Path etc = Files.createDirectory(dir.resolve("etc")), git = Files.createDirectory(dir.resolve("git"));
            for (Path p : List.of(dir, etc, git)) Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
            Path mine = Files.writeString(git.resolve("rc"), "# mine\na_enable=\"YES\"\n"), rc = Files.createSymbolicLink(etc.resolve("rc.conf"), mine);
            Files.setPosixFilePermissions(mine, PosixFilePermissions.fromString("rw-r-----"));
            LinkKept.files = List.of(rc, etc.resolve("main.cf"));

            System.out.println("== sysrc");
            Shell.Result r = run("/usr/sbin/sysrc", "-f", rc.toString(), "a_enable=NO", "b_enable=YES");
            check("a value changed and one added: in the file of theirs (" + r.outputTrim().replace("\n", ", ") + ")", r.success()
                    && Files.readString(mine).equals("# mine\na_enable=\"NO\"\nb_enable=\"YES\"\n"));
            check("  the link is the one they made", Files.isSymbolicLink(rc) && Files.readSymbolicLink(rc).equals(mine));
            check("  the file has its own permissions, not the link's", mode(mine).equals("rw-r-----"));
            r = Shell.runShell(Duration.ofSeconds(30), "sysrc -f " + rc + " -x b_enable");
            check("one taken away, from a line of shell", r.success() && Files.isSymbolicLink(rc) && Files.readString(mine).equals("# mine\na_enable=\"NO\"\n"));
            Path script = Files.writeString(dir.resolve("install.sh"), "sysrc -f " + rc + " a_enable=YES\n");
            r = run("/bin/sh", script.toString());
            check("from a script", r.success() && Files.isSymbolicLink(rc) && Files.readString(mine).equals("# mine\na_enable=\"YES\"\n"));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "a_enable");
            check("only read: nothing moves", r.outputTrim().equals("YES") && Files.isSymbolicLink(rc));
            Path minutes = Files.writeString(dir.resolve("minutes.sh"), "touch " + dir + "/under-way; sleep 6\n");
            Thread longOne = Thread.ofPlatform().start(() -> run("/bin/sh", minutes.toString()));
            while (!Files.exists(dir.resolve("under-way"))) Thread.sleep(20);
            long asked = System.nanoTime();
            r = run("sysrc", "-f", rc.toString(), "-n", "a_enable");
            long waited = (System.nanoTime() - asked) / 1_000_000;
            check("  while a script that takes minutes is under way, nobody waits for it (" + waited + " ms)", r.outputTrim().equals("YES") && longOne.isAlive());
            longOne.join();

            System.out.println("== a package that changes it");
            Path pkg = Files.writeString(dir.resolve("pkg"), "#!/bin/sh\n/usr/sbin/sysrc -f " + rc + " c_enable=YES\n");
            Files.setPosixFilePermissions(pkg, PosixFilePermissions.fromString("rwxr-xr-x"));
            r = run(pkg.toString(), "install", "something");
            check("its program too: in the file of theirs, the link stays", r.success() && Files.isSymbolicLink(rc) && Files.readString(mine).contains("c_enable=\"YES\"\n"));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-x", "c_enable");
            System.out.println("== two at once");
            List<Thread> both = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                String name = "t" + i + "_enable=YES";
                both.add(Thread.ofPlatform().start(() -> run("/usr/sbin/sysrc", "-f", rc.toString(), name)));
            }
            for (Thread t : both) t.join();
            String all4 = Files.readString(mine);
            check("four changes at the same time: every one is there, and the link", Files.isSymbolicLink(rc) && List.of("t0_", "t1_", "t2_", "t3_").stream().allMatch(all4::contains));
            Files.writeString(mine, "# mine\na_enable=\"YES\"\n");

            System.out.println("== its place given to a file of the panel's, while a command is reading it");
            Path slow = Files.writeString(dir.resolve("slow.sh"), "/usr/sbin/sysrc -f " + rc + " -n a_enable; touch " + dir + "/reading; sleep 2\n");
            for (String how : List.of("a script", "a package")) {
                Files.deleteIfExists(dir.resolve("reading"));
                Files.writeString(pkg, Files.readString(slow).replaceFirst("^", "#!/bin/sh\n"));
                Thread reading = Thread.ofPlatform().start(() -> { if (how.equals("a script")) run("/bin/sh", slow.toString()); else run(pkg.toString(), "install", "something"); });
                while (!Files.exists(dir.resolve("reading"))) Thread.sleep(20);
                Path theirs = Files.writeString(etc.resolve("the-panels"), "a_enable=\"PANEL\"\n");
                LinkKept.replace(rc, theirs);
                reading.join();
                check(how + ": the file stays in the link's place, and theirs is as it was", Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS)
                        && Files.readString(rc).equals("a_enable=\"PANEL\"\n") && Files.readString(mine).equals("# mine\na_enable=\"YES\"\n"));
                Files.delete(rc);
                Files.createSymbolicLink(rc, mine);
                r = run("/usr/sbin/sysrc", "-f", rc.toString(), "a_enable=YES");
                check("  a link made again later is kept as always", r.success() && Files.isSymbolicLink(rc));
            }

            System.out.println("== the link put back, when the panel's own did not work");
            Files.deleteIfExists(dir.resolve("reading"));
            Path late = Files.writeString(dir.resolve("late.sh"), "touch " + dir + "/reading; sleep 2; /usr/sbin/sysrc -f " + rc + " d_enable=YES\n");
            Thread later = Thread.ofPlatform().start(() -> run("/bin/sh", late.toString()));
            while (!Files.exists(dir.resolve("reading"))) Thread.sleep(20);
            Path aside = Files.createSymbolicLink(etc.resolve("aside"), mine);
            LinkKept.replace(rc, Files.writeString(etc.resolve("the-panels"), "a_enable=\"PANEL\"\n"));
            LinkKept.giveBack(rc, aside);
            later.join();
            check("what a command begun before writes goes in theirs, and the link stays", Files.isSymbolicLink(rc)
                    && Files.readString(mine).equals("# mine\na_enable=\"YES\"\nd_enable=\"YES\"\n"));
            Files.writeString(mine, "# mine\na_enable=\"YES\"\n");

            System.out.println("== a file that is not root's alone to change");
            Files.setPosixFilePermissions(git, PosixFilePermissions.fromString("rwxrwxrwx"));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "a_enable=NO");
            check("the link stays, their file too, and the command counts as failed: " + r.outputTrim(), !r.success() && r.outputTrim().contains(git + ", on the way")
                    && Files.isSymbolicLink(rc) && Files.readString(mine).equals("# mine\na_enable=\"YES\"\n"));
            check("  said before an installation: " + LinkKept.refused(), LinkKept.refused().equals(List.of(rc + " (" + git + ")")));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "a_enable");
            check("  reading it is no failure", r.success() && r.outputTrim().equals("YES"));
            Files.setPosixFilePermissions(git, PosixFilePermissions.fromString("rwxr-xr-x"));

            System.out.println("== the folder they are in is the link");
            Files.createSymbolicLink(dir.resolve("app"), git);
            LinkKept.files = List.of(dir.resolve("app/rc"));
            r = run("/usr/sbin/sysrc", "-f", dir.resolve("app/rc").toString(), "a_enable=NO");
            check("root's: written there", r.success() && Files.readString(mine).equals("# mine\na_enable=\"NO\"\n"));
            Files.setPosixFilePermissions(git, PosixFilePermissions.fromString("rwxrwxrwx"));
            r = run("/usr/sbin/sysrc", "-f", dir.resolve("app/rc").toString(), "a_enable=YES");
            check("others can change it: the file says what it said, and the command counts as failed: " + r.outputTrim(), !r.success() && r.outputTrim().contains(git + ", on the way")
                    && Files.readString(mine).equals("# mine\na_enable=\"NO\"\n") && mode(mine).equals("rw-r-----"));
            Files.deleteIfExists(dir.resolve("reading"));
            Thread minutesLong = Thread.ofPlatform().start(() -> run("/bin/sh", slow.toString()));
            while (!Files.exists(dir.resolve("reading"))) Thread.sleep(20);
            Files.writeString(mine, "# mine\na_enable=\"BY HAND\"\n");
            minutesLong.join();
            check("  changed by hand while a script runs: what they wrote stays", Files.readString(mine).equals("# mine\na_enable=\"BY HAND\"\n"));
            Files.writeString(mine, "# mine\na_enable=\"NO\"\n");
            Files.setPosixFilePermissions(git, PosixFilePermissions.fromString("rwxr-xr-x"));
            LinkKept.files = List.of(rc, etc.resolve("main.cf"));

            System.out.println("== cut halfway: the power, or the program killed");
            Path traces = Path.of(System.getProperty("daemoxcp.by.hand.dir")).resolve("links-at-work");
            check("the commands of before left no trace", !Files.exists(traces) || traces.toFile().list().length == 0);
            Files.writeString(mine, "# mine\na_enable=\"YES\"\n");
            cut(rc, "cut_enable=YES");
            check("a file is in the link's place, and theirs does not know all of it", Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(mine).equals("# mine\na_enable=\"YES\"\ncut_enable=\"YES\"\n") && traces.toFile().list().length == 1);
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "cut_enable");
            check("the next command, even one that only reads: the link is back, and what was written is in the file of theirs", r.outputTrim().equals("YES")
                    && Files.isSymbolicLink(rc) && Files.readSymbolicLink(rc).equals(mine) && Files.readString(mine).equals("# mine\na_enable=\"NO\"\ncut_enable=\"YES\"\n"));
            check("  no trace is left", traces.toFile().list().length == 0);
            cut(rc, "cut_enable=YES");
            Files.delete(rc);
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "cut_enable");
            check("cut with nothing at all in the link's place: the link is back", r.outputTrim().equals("YES") && Files.isSymbolicLink(rc));
            cut(rc, "cut_enable=YES");
            String before = Files.readString(mine);
            Files.delete(rc);
            Files.createFile(rc);
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "cut_enable");
            check("cut with an empty file in the link's place: the link is back, and the file of theirs is not emptied", r.outputTrim().equals("YES")
                    && Files.isSymbolicLink(rc) && Files.readString(mine).equals(before));
            cut(rc, "cut_enable=NO");
            Thread.sleep(2100);
            Files.writeString(mine, Files.readString(rc));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "cut_enable");
            check("cut when what was written was in the file of theirs already: the link is back", Files.isSymbolicLink(rc) && r.outputTrim().equals("NO"));
            cut(rc, "cut_enable=YES");
            Thread.sleep(1100);
            LinkKept.started = Files.writeString(dir.resolve("started"), "");
            Thread.sleep(1100);
            Files.delete(rc);
            Files.writeString(rc, "a_enable=\"BY HAND\"\n");
            before = Files.readString(mine);
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "a_enable");
            check("the server started again, and they put a file of theirs in the link's place: it stays", r.outputTrim().equals("BY HAND") && Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(mine).equals(before) && traces.toFile().list().length == 0);
            LinkKept.started = Path.of("/var/run/dmesg.boot");
            Files.delete(rc);
            Files.createSymbolicLink(rc, mine);
            LinkKept stopped = LinkKept.before(List.of("/usr/sbin/sysrc", "x=y"));
            Files.delete(rc);
            check("sysrc stopped between taking the old file away and putting the new one: the link is back", stopped.after() == null && Files.isSymbolicLink(rc) && Files.readString(mine).equals(before));
            cut(rc, "cut_enable=NO");
            Thread.sleep(2100);
            Files.writeString(mine, "# mine, changed after the cut\n");
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "cut_enable");
            check("they changed their file after the cut: both stay as they are", r.outputTrim().equals("NO") && Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(mine).equals("# mine, changed after the cut\n") && traces.toFile().list().length == 0);
            Files.delete(rc);
            Files.createSymbolicLink(rc, mine);
            Files.writeString(mine, "a_enable=\"YES\"\n# mine\n");
            cut(rc, "cut_enable=YES");
            LinkKept.replace(rc, Files.writeString(etc.resolve("the-panels"), "a_enable=\"PANEL\"\n"));
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "a_enable");
            check("its place given to the panel's file after the cut: that stays", r.outputTrim().equals("PANEL") && Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(mine).equals("a_enable=\"YES\"\n# mine\ncut_enable=\"YES\"\n") && traces.toFile().list().length == 0);
            Files.delete(rc);
            Files.createSymbolicLink(rc, mine);
            Files.writeString(traces.resolve("half"), "{\"link\":\"/et");
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "-n", "a_enable");
            check("a trace that was not whole yet goes, and nothing else happens", Files.isSymbolicLink(rc) && traces.toFile().list().length == 0);

            System.out.println("== no link");
            Files.delete(rc);
            Files.writeString(rc, "a_enable=\"YES\"\n");
            r = run("/usr/sbin/sysrc", "-f", rc.toString(), "a_enable=NO");
            check("a file: as always", r.success() && Files.isRegularFile(rc, LinkOption.NOFOLLOW_LINKS) && Files.readString(rc).equals("a_enable=\"NO\"\n"));

            System.out.println("== its new file is made in /etc: from /tmp, another file system, the last step is a copy, empty after a power cut");
            ProcessBuilder pb = new ProcessBuilder("/usr/sbin/sysrc", "x=y");
            LinkKept.beside(pb);
            check("sysrc", "/etc".equals(pb.environment().get("TMPDIR")));
            pb = new ProcessBuilder("sh", "-c", "sysrc \"$1\" && true", "sh", "x=y");
            LinkKept.beside(pb);
            LinkKept.beside(pb);
            check("a line of shell: once, its values where they were", pb.command().equals(List.of("sh", "-c", LinkKept.SYSRC + "sysrc \"$1\" && true", "sh", "x=y")) && pb.environment().get("TMPDIR") == null);
            pb = new ProcessBuilder("sh", "-c", "pkg query %n");
            LinkKept.beside(pb);
            check("another command: as it is", pb.command().size() == 3 && pb.command().get(2).equals("pkg query %n") && pb.environment().get("TMPDIR") == null);
            r = Shell.runShell(Duration.ofSeconds(30), "sysrc -f " + rc + " a_enable=THERE && sysrc -f " + rc + " -n a_enable && ls /etc/sysrc.* 2>/dev/null; echo ${TMPDIR:-none}");
            check("with the real one: written, nothing left in /etc, and the other programs keep their own folder (" + r.outputTrim().replace("\n", ", ") + ")",
                    r.outputTrim().endsWith("THERE\nnone"));

            System.out.println("== postconf");
            if (Shell.resolve("postconf") == null) System.out.println("  NOT RUN HERE: no Postfix on this server");
            else {
                Path cf = Files.writeString(git.resolve("main"), "# mine\nmynetworks_style = subnet\n");
                Files.createSymbolicLink(etc.resolve("main.cf"), Path.of("../git/main"));
                Files.writeString(etc.resolve("master.cf"), "smtp inet n - n - - smtpd\n");
                r = run("postconf", "-c", etc.toString(), "-e", "mynetworks_style = host");
                check("a setting: in the file of theirs, the link still relative (" + r.outputTrim() + ")", r.success() && Files.readString(cf).equals("# mine\nmynetworks_style = host\n")
                        && Files.isSymbolicLink(etc.resolve("main.cf")) && Files.readSymbolicLink(etc.resolve("main.cf")).equals(Path.of("../git/main")));
            }
            List<String> left = new ArrayList<>();
            try (var all = Files.walk(dir)) { all.filter(p -> p.getFileName().toString().startsWith(".")).forEach(p -> left.add(p.toString())); }
            check("nothing left beside them " + left, left.isEmpty());

            System.out.println("== in the sources (run from the project's folder)");
            // Two updates that go on by themselves once the panel has stopped, sendmail and postmap: none writes the four files.
            List<String> none = List.of("PanelUpdate", "JavaUpdate", "ReportDelivery", "PostfixMaps"), alone = new ArrayList<>();
            Path src = Path.of("src/main/java", LinkKept.class.getPackageName().replace('.', '/')).getParent();
            try (var all = Files.walk(src)) {
                for (Path p : all.filter(x -> x.toString().endsWith(".java")).toList()) {
                    String s = Files.readString(p);
                    // A script has every program in it; the installation's scripts hold sysrc and postconf.
                    String name = p.getFileName().toString().replace(".java", "");
                    if (s.contains("new ProcessBuilder(") && (s.contains("sysrc") || s.contains("postconf") || s.contains("\"/bin/sh\""))
                            && !s.contains("LinkKept.before(") && !none.contains(name)) alone.add(name);
                }
            }
            // A script's own line that writes with sysrc: the function at its beginning, or in the class that puts it in all of them.
            Path everyScript = src.resolve("scripts/InstallScripts.java");
            boolean inAll = Files.exists(everyScript) && Files.readString(everyScript).contains("LinkKept.SYSRC");
            List<String> fromTmp = new ArrayList<>();
            try (var all = Files.walk(src)) {
                for (Path p : all.filter(x -> x.toString().endsWith(".java")).toList()) {
                    String s = Files.readString(p);
                    if (java.util.regex.Pattern.compile("(?m)^\\s*(sysrc +[^-\\s]|(\\+ *)?\"sysrc +[^-\\s\"][^\"]*\\\\n\")").matcher(s).find() && !s.contains("LinkKept.SYSRC")
                            && !(inAll && p.getParent().endsWith("scripts"))) fromTmp.add(p.getFileName().toString());
                    if (java.util.regex.Pattern.compile("(?m)^(?!\\s*(\\*|//)).*/usr/sbin/sysrc (?!-n|\\\\\"\\$@)").matcher(s).find()) fromTmp.add(p.getFileName() + " (/usr/sbin/sysrc in a line of shell)");
                }
            }
            check("no script writes rc.conf with a new file from /tmp: " + fromTmp, fromTmp.isEmpty());
            check("who starts a program by itself, and has one of the two or a script to run, looks after the links: " + alone, alone.isEmpty());
        } finally {
            try (var all = Files.walk(dir)) { all.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete()); }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
