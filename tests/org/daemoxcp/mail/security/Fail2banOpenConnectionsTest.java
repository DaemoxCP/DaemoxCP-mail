package org.daemoxcp.mail.security;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ThreadLocalRandom;
import org.daemoxcp.mail.util.Shell;

/**
 * A banned address's open connections closed, to its jail's ports (Fail2banOpenConnections).
 *
 * <ol>
 * <li>the files, in a folder of the test's own: the program (root's, 755, its folder made 755) and action.d/pf.local
 *     (644) written, not again when the same; a pf.local of someone else's left, the program still written; a
 *     program of someone else's left; without fail2ban the panel's program removed;</li>
 * <li>fail2ban reads that pf.local, on a copy of the VM's configuration: the configuration test passes, and every jail
 *     with the pf action bans with fail2ban's own command, then the program with the address, its own ports and
 *     protocol, in quotes;</li>
 * <li>the program, with a pfctl and a sockstat of the test's own (the pfctl gives states and writes down the keys it
 *     is asked to close): from the address and to the jail's ports only (a name through the system's services, a
 *     range, braces), IPv4 and IPv6 (any case), the ban's protocol only (tcp when not given or not filled); never to
 *     port 22, to a Port or ListenAddress port of sshd's configuration or to a port sshd listens on, never one of
 *     another address (192.0.2.7 is not 192.0.2.70), never one the server opened, never ICMP; an address that is not
 *     one, nothing run; exit 0 even when pfctl fails;</li>
 * <li>on the server, after the panel's start: both files there; fail2ban runs every jail's pf ban with the program;
 *     the status of a jail and the pf check read the ban as before;</li>
 * <li>for real: a second network stack on the VM (a jail of its own with an epair, an address of 198.51.100.0/24: pf
 *     skips the loopback, so the VM cannot be its own peer) holds an IMAP and an SSH connection open. Dovecot's jail
 *     bans it: the IMAP connection's state is gone and a command on it gets no answer; the SSH connection is still
 *     there and answers. The address again, a new IMAP connection, and recidive (every port) bans it: the same. All
 *     undone after: the bans, the jail, the epair.</li>
 * </ol>
 */
public class Fail2banOpenConnectionsTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(30);
    static final String DOVECOT_PORTS = "pop3,pop3s,imap,imaps,submission,465,sieve";

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String attrs(Path p) throws Exception {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    public static void main(String[] args) throws Exception {
        // The test runs itself again with the panel's umask to make the two files: "--ensure <program> <pf.local>"
        if (args.length == 3 && args[0].equals("--ensure")) {
            Fail2banOpenConnections.script = Path.of(args[1]);
            Fail2banOpenConnections.actionLocal = Path.of(args[2]);
            System.exit(Fail2banOpenConnections.ensure() ? 0 : 1);
        }
        if (!System.getProperty("os.name").contains("FreeBSD") || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("Only on FreeBSD, as root");
            System.exit(2);
        }
        Path realScript = Fail2banOpenConnections.script;
        Path realAction = Fail2banOpenConnections.actionLocal;
        Path base = Files.createTempDirectory(Path.of("/var/tmp"), "f2boc-");
        try {
            files(base);
            fail2banReadsIt(base, realScript);
            theProgram(base);
        } finally {
            Fail2banOpenConnections.script = realScript;
            Fail2banOpenConnections.actionLocal = realAction;
            Shell.run(LIMIT, "rm", "-rf", base.toString());
        }
        onTheServer();
        forReal();
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static String actionLine(Path script) {
        return "actionban = " + BannedVisitors.script + " ban '<name>' '<ip>'\n"
                + "            %(known/actionban)s && { " + script + " '<ip>' '<closeports>' '<protocol>' || true; }";
    }

    static void files(Path base) throws Exception {
        System.out.println("\n== 1. The files, in a folder of the test's own");
        Path script = base.resolve("libexec/daemoxcp-mail/close-connections");
        Path action = base.resolve("fail2ban/action.d/pf.local");
        Files.createDirectories(action.getParent());
        Fail2banOpenConnections.script = script;
        Fail2banOpenConnections.actionLocal = action;
        check("written: fail2ban must reload", Fail2banOpenConnections.ensure());
        check("the program: root's, 755, its text (" + attrs(script) + ")", attrs(script).equals("root:wheel rwxr-xr-x")
                && Files.readString(script).equals(Fail2banOpenConnections.scriptText()));
        check("  its folder made 755 (" + attrs(script.getParent()) + ")",
                attrs(script.getParent()).equals("root:wheel rwxr-xr-x"));
        check("pf.local: root's, 644, its text (" + attrs(action) + ")", attrs(action).equals("root:wheel rw-r--r--")
                && Files.readString(action).equals(Fail2banOpenConnections.actionText()));
        check("  it names the program, the jail's ports and protocol, in quotes",
                Files.readString(action).contains(actionLine(script) + "\n")
                && Files.readString(action).contains("\ncloseports = <port>\n"));
        FileTime t1 = Files.getLastModifiedTime(script), t2 = Files.getLastModifiedTime(action);
        Thread.sleep(1100);
        check("the second time nothing", !Fail2banOpenConnections.ensure()
                && Files.getLastModifiedTime(script).equals(t1) && Files.getLastModifiedTime(action).equals(t2));
        long left;
        try (var s = Files.list(script.getParent())) { left = s.count(); }
        check("  no temporary file left", left == 1);

        String theirs = "[Definition]\nactionban = <pfctl> -t <tablename>-<name> -T add <ip>\n";
        Files.writeString(action, theirs);
        Files.delete(script);
        check("a pf.local of someone else's: no reload", !Fail2banOpenConnections.ensure());
        check("  left as it is", Files.readString(action).equals(theirs));
        check("  the program written all the same", Files.exists(script));
        Files.delete(action);
        String program = "#!/bin/sh\n# mine\nexit 0\n";
        Files.writeString(script, program);
        check("a program of someone else's: pf.local written", Fail2banOpenConnections.ensure());
        check("  the program left", Files.readString(script).equals(program));
        Files.delete(script);
        Fail2banOpenConnections.ensure();

        String older = "#!/bin/sh\n" + Fail2banOpenConnections.marker() + ".\n# an older one\nexit 0\n";
        Files.writeString(script, older);
        String olderAction = Fail2banOpenConnections.marker() + ", an older one.\n[Definition]\n";
        Files.writeString(action, olderAction);
        check("the panel's older files: fail2ban must reload", Fail2banOpenConnections.ensure());
        check("  both written again", Files.readString(script).equals(Fail2banOpenConnections.scriptText())
                && Files.readString(action).equals(Fail2banOpenConnections.actionText()));

        // The panel runs with umask 077 (its rc.d script): the folder and the files keep their modes all the same
        Path under = base.resolve("umask");
        Path uScript = under.resolve("libexec/daemoxcp-mail/close-connections");
        Path uAction = under.resolve("fail2ban/action.d/pf.local");
        Files.createDirectories(uAction.getParent());
        String java = ProcessHandle.current().info().command().orElse("java");
        Shell.Result u = Shell.run(LIMIT, "/bin/sh", "-c", "umask 077 && exec \"$0\" -cp \"$1\" "
                + Fail2banOpenConnectionsTest.class.getName() + " --ensure \"$2\" \"$3\"",
                java, System.getProperty("java.class.path"), uScript.toString(), uAction.toString());
        check("with the panel's umask 077: written (" + u.exitCode() + ")", u.exitCode() == 0);
        check("  its folder 755, the program 755, pf.local 644 (" + (Files.exists(uScript) ? attrs(uScript.getParent())
                + ", " + attrs(uScript) + ", " + attrs(uAction) : "missing") + ")", Files.exists(uScript)
                && attrs(uScript.getParent()).equals("root:wheel rwxr-xr-x")
                && attrs(uScript).equals("root:wheel rwxr-xr-x") && attrs(uAction).equals("root:wheel rw-r--r--"));

        Fail2banOpenConnections.actionLocal = base.resolve("none/action.d/pf.local");
        check("without fail2ban: no reload", !Fail2banOpenConnections.ensure());
        check("  the panel's program removed", !Files.exists(script));
        Files.writeString(script, program);
        Fail2banOpenConnections.ensure();
        check("  one of someone else's left", Files.readString(script).equals(program));
        Files.delete(script);
        Fail2banOpenConnections.actionLocal = action;
    }

    /** On a copy of the VM's fail2ban configuration, with the test's pf.local: what fail2ban would run. */
    static void fail2banReadsIt(Path base, Path realScript) throws Exception {
        System.out.println("\n== 2. fail2ban reads it, on a copy of the VM's configuration");
        Path conf = base.resolve("conf");
        Shell.run(LIMIT, "cp", "-Rp", "/usr/local/etc/fail2ban/.", conf + "/");
        Path testScript = Fail2banOpenConnections.script;
        Fail2banOpenConnections.script = realScript;
        Files.writeString(conf.resolve("action.d/pf.local"), Fail2banOpenConnections.actionText());
        Fail2banOpenConnections.script = testScript;
        Shell.Result t = Shell.run(LIMIT, Fail2banClient.PATH, "-c", conf.toString(), "-t");
        check("the configuration test passes", t.success() && t.output().contains("configuration test is successful"));
        String dump = Shell.run(LIMIT, Fail2banClient.PATH, "-c", conf.toString(), "-d").output();
        // The dump is Python's: a value with an apostrophe in it is written in double quotes
        List<String> pf = new ArrayList<>();
        for (String line : dump.split("\n")) if (line.matches(".*'actionban', [\"'].*pfctl .*")) pf.add(line);
        check("jails with the pf action (" + pf.size() + ")", pf.size() >= 5);
        String program = java.util.regex.Pattern.quote(realScript.toString());
        int good = 0;
        String visitors = java.util.regex.Pattern.quote(BannedVisitors.script.toString());
        for (String line : pf) if (line.matches(".*'actionban', \"" + visitors + " ban '\\S+' '<ip>'\\\\n\\s*pfctl -a f2b/\\S+ -t f2b-\\S+ -T add <ip> && \\{ "
                + program + " '<ip>' '[^']+' 'tcp' \\|\\| true; \\}\".*")) good++;
        check("  each one: fail2ban's ban, then the program with the address, its ports and protocol ("
                + good + " of " + pf.size() + ")", good == pf.size());
        for (String[] what : new String[][] {{"actionunban", "unban '\\S+' '<ip>'", "-T delete <ip>"}, {"actionflush", "flush '\\S+'", "-T flush"},
                // With both kinds of quotes in it Python writes the apostrophes with a backslash
                {"actionstart", "flush \\\\?'[^']+'", "pfctl -a f2b/"}}) {
            int each = 0;
            for (String line : dump.split("\n")) if (line.matches(".*'" + what[0] + "', [\"']" + visitors + " " + what[1] + "\\\\n.*"
                    + java.util.regex.Pattern.quote(what[2]) + ".*")) each++;
            check("  " + what[0] + ": the address for the panel and the webmail, then fail2ban's own (" + each + " of " + pf.size() + ")", each == pf.size());
        }
        int stops = 0;
        for (String line : dump.split("\n")) if (line.matches(".*'actionstop', [\"'].*" + visitors + " flush '\\S+'.*")) stops++;
        check("  actionstop: they are let in, as in pf (" + stops + " of " + pf.size() + ")", stops == pf.size());
        check("  dovecot's ports as its jail has them", dump.contains("f2b-dovecot -T add <ip> && { " + realScript
                + " '<ip>' '" + DOVECOT_PORTS + "' 'tcp' || true; }\""));
        // SSH's port left out of the bans, as on a new installation, or not.
        check("  recidive's: every port", java.util.stream.Stream.of("0:65535", "1:21,23:65535").anyMatch(p -> dump.contains("f2b-recidive -T add <ip> && { " + realScript
                + " '<ip>' '" + p + "' 'tcp' || true; }\"")));
    }

    static final String STATES = String.join("\n",
            "all tcp 192.0.2.10:993 <- 192.0.2.7:50001       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:22 <- 192.0.2.7:50002       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:2222 <- 192.0.2.7:50003       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:80 <- 192.0.2.7:50004       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:993 <- 192.0.2.70:50005       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:50006 -> 192.0.2.7:993       ESTABLISHED:ESTABLISHED",
            "all tcp 2001:db8::10[993] <- 2001:db8::7[50007]       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:2022 <- 192.0.2.7:50008       ESTABLISHED:ESTABLISHED",
            "all udp 192.0.2.10:4190 <- 192.0.2.7:50009       MULTIPLE:SINGLE",
            "all icmp 192.0.2.10:8 <- 192.0.2.7:8       0:0",
            "all tcp 192.0.2.10:587 <- 192.0.2.7:50010       FIN_WAIT_2:FIN_WAIT_2",
            "all tcp 2001:db8::10[22] <- 2001:db8::7[50011]       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:2323 <- 192.0.2.7:50012       ESTABLISHED:ESTABLISHED",
            "all tcp 192.0.2.10:2200 <- 192.0.2.7:50013       ESTABLISHED:ESTABLISHED") + "\n";

    static int lastExit;
    /** Whether the program asked the test's pfctl for the states at all. */
    static boolean asked;

    /** The keys the program asked the test's pfctl to close, for this address, these ports and this protocol. */
    static Set<String> closed(Path base, boolean pfctlFails, String... args) throws Exception {
        Path killed = base.resolve("killed"), calls = base.resolve("calls");
        Files.deleteIfExists(killed);
        Files.deleteIfExists(calls);
        Files.writeString(base.resolve("states"), STATES);
        Path pfctl = base.resolve("pfctl");
        Files.writeString(pfctl, "#!/bin/sh\n"
                + "case $1 in\n"
                + "  -s) echo states >> " + calls + "; cat " + base.resolve("states") + " ;;\n"
                + "  -k) printf '%s\\n' \"$4\" >> " + killed + "; exit " + (pfctlFails ? 1 : 0) + " ;;\n"
                + "esac\n");
        Path sockstat = base.resolve("sockstat");
        Files.writeString(sockstat, "#!/bin/sh\n"
                + "echo 'USER          COMMAND      PID FD PROTO LOCAL ADDRESS         FOREIGN ADDRESS'\n"
                + "echo 'root          sshd         901 4  tcp4  *:2022                *:*'\n"
                + "echo 'root          dovecot      902 37 tcp4  *:993                 *:*'\n");
        for (Path p : List.of(pfctl, sockstat))
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwx------"));
        Files.writeString(base.resolve("sshd_config"),
                "#Port 2200\nPort 22\nPort 2222\nListenAddress 192.0.2.10:2323\n");
        List<String> cmd = new ArrayList<>(List.of("/usr/bin/env", "DAEMOXCP_PFCTL=" + pfctl,
                "DAEMOXCP_SOCKSTAT=" + sockstat, "DAEMOXCP_SSHD_CONFIG=" + base.resolve("sshd_config"),
                "/bin/sh", Fail2banOpenConnections.script.toString()));
        cmd.addAll(List.of(args));
        lastExit = Shell.run(LIMIT, cmd.toArray(String[]::new)).exitCode();
        asked = Files.exists(calls);
        return Files.exists(killed) ? new TreeSet<>(Files.readAllLines(killed)) : new TreeSet<>();
    }

    static Set<String> keys(String... k) { return new TreeSet<>(List.of(k)); }

    static void theProgram(Path base) throws Exception {
        System.out.println("\n== 3. The program, with a pfctl and a sockstat of the test's own");
        Fail2banOpenConnections.ensure();
        Set<String> c = closed(base, false, "192.0.2.7", DOVECOT_PORTS, "tcp");
        check("dovecot's ports, tcp: 993 and 587 (" + c + ")",
                c.equals(keys("tcp 192.0.2.10:993 <- 192.0.2.7:50001", "tcp 192.0.2.10:587 <- 192.0.2.7:50010")));
        check("  exit 0", lastExit == 0);
        c = closed(base, false, "192.0.2.7", DOVECOT_PORTS);
        check("no protocol given: tcp (" + c.size() + ")", c.size() == 2);
        c = closed(base, false, "192.0.2.7", DOVECOT_PORTS, "<protocol>");
        check("a protocol fail2ban did not fill: tcp (" + c.size() + ")", c.size() == 2);
        c = closed(base, false, "192.0.2.7", DOVECOT_PORTS, "{tcp,udp}");
        check("tcp and udp: the UDP one to 4190 too (" + c + ")", c.size() == 3
                && c.contains("udp 192.0.2.10:4190 <- 192.0.2.7:50009"));
        c = closed(base, false, "192.0.2.7", "0:65535", "tcp");
        check("every port: all its connections but SSH's (22, Port 2222, ListenAddress 2323, sshd on 2022) (" + c + ")",
                c.equals(keys("tcp 192.0.2.10:993 <- 192.0.2.7:50001", "tcp 192.0.2.10:80 <- 192.0.2.7:50004",
                        "tcp 192.0.2.10:587 <- 192.0.2.7:50010", "tcp 192.0.2.10:2200 <- 192.0.2.7:50013")));
        c = closed(base, false, "192.0.2.7", "http,https");
        check("the public page's: only 80 (" + c + ")", c.equals(keys("tcp 192.0.2.10:80 <- 192.0.2.7:50004")));
        c = closed(base, false, "2001:DB8::7", "0:65535");
        check("IPv6, written in capitals: its 993, not its 22 (" + c + ")",
                c.equals(keys("tcp 2001:db8::10[993] <- 2001:db8::7[50007]")));
        c = closed(base, false, "192.0.2.7", "{nosuchservice,993}");
        check("braces, a name that is no service: only 993 (" + c + ")",
                c.equals(keys("tcp 192.0.2.10:993 <- 192.0.2.7:50001")));
        check("  the states asked of pfctl", asked);
        c = closed(base, false, "192.0.2.7", "<port>");
        check("ports fail2ban did not fill: pfctl not even asked, exit 0", c.isEmpty() && !asked && lastExit == 0);
        c = closed(base, false, "192.0.2.7", "22,2222,2022,2323");
        check("asked for SSH's ports: nothing", c.isEmpty());
        Path mark = base.resolve("ran");
        c = closed(base, false, "192.0.2.7;touch " + mark, "0:65535");
        check("an address that is not one: nothing run, pfctl not even asked, exit 0",
                c.isEmpty() && !Files.exists(mark) && !asked && lastExit == 0);
        c = closed(base, false, "", "0:65535");
        check("no address: pfctl not even asked", c.isEmpty() && !asked);
        c = closed(base, false, "1111:2222:3333:4444:5555:6666:7777:8888:9999:0000", "0:65535");
        check("an address too long: pfctl not even asked", c.isEmpty() && !asked);
        c = closed(base, true, "192.0.2.7", "imaps");
        check("pfctl fails: exit 0 all the same (" + lastExit + ")", lastExit == 0 && c.size() == 1);
    }

    static void onTheServer() throws Exception {
        System.out.println("\n== 4. On the server, after the panel's start");
        Path script = Fail2banOpenConnections.script, action = Fail2banOpenConnections.actionLocal;
        check("the program there, root's 755 (" + (Files.exists(script) ? attrs(script) : "missing") + ")",
                Files.exists(script) && attrs(script).equals("root:wheel rwxr-xr-x")
                && Files.readString(script).equals(Fail2banOpenConnections.scriptText()));
        check("pf.local there, root's 644", Files.exists(action) && attrs(action).equals("root:wheel rw-r--r--")
                && Files.readString(action).equals(Fail2banOpenConnections.actionText()));
        Fail2banManager m = new Fail2banManager();
        List<String> jails = m.getStatus().activeJails;
        check("fail2ban's jails (" + jails.size() + ")", jails.size() > 1);
        int pf = 0, withProgram = 0;
        for (String jail : jails) {
            String actions = m.client("get", jail, "actions");
            String queue = actions.contains(":") ? actions.substring(actions.lastIndexOf(':') + 1) : actions;
            for (String a : queue.split("[,\\n]")) {
                a = a.trim().replaceAll("^[`|'-]+", "").trim();
                if (a.isEmpty()) continue;
                String ban = m.client("get", jail, "action", a, "actionban");
                if (!ban.contains("pfctl")) continue;
                pf++;
                if (ban.contains(" && { " + script + " '<ip>' ")) withProgram++;
                else System.out.println("         " + jail + "/" + a + ": " + ban.replace("\n", " "));
            }
        }
        check("every running pf ban closes the open connections (" + withProgram + " of " + pf + ")",
                pf >= 5 && withProgram == pf);
        Fail2banManager.JailStatus dovecot = m.getJailStatus("dovecot");
        check("dovecot's status reads its ban as before: the ports not taken from the command",
                dovecot.exists && !dovecot.banUsesPort && dovecot.banCommand.contains("pfctl"));
        Fail2banManager.PfComparison pfc = m.pfCheck.compareBansWithPf();
        int understood = 0;
        for (Fail2banManager.JailPf j : pfc.jails) if (!j.table.isEmpty() && j.rulePresent) understood++;
        check("the pf check finds every jail's table and rule (" + understood + " of " + pfc.jails.size() + ")",
                !pfc.jails.isEmpty() && understood == pfc.jails.size());
    }

    /** What a connection sends back within this time, read as it comes. */
    static String readFor(InputStream in, long millis) throws Exception {
        StringBuilder out = new StringBuilder();
        long end = System.currentTimeMillis() + millis;
        byte[] b = new byte[4096];
        while (System.currentTimeMillis() < end) {
            int n = in.available();
            if (n > 0) out.append(new String(b, 0, in.read(b, 0, Math.min(n, b.length)), StandardCharsets.ISO_8859_1));
            else Thread.sleep(50);
        }
        return out.toString();
    }

    /**
     * A connection's first line (its greeting), as soon as it is there, or what came within this time. Not a fixed
     * window: right after the second stack's interface comes up a connection's first SYN can be lost, and TCP sends it
     * again after 3 s. Until 16/12/2026 the greeting was read for 2 s: once IMAP's came after them, the check failed,
     * and the greeting left on the connection was read after the ban as "an answer" to the command.
     */
    static String firstLine(InputStream in, long millis) throws Exception {
        return readUntil(in, millis, true);
    }

    /** What a connection sends back, as soon as anything is there, or nothing within this time. */
    static String firstBytes(InputStream in, long millis) throws Exception {
        return readUntil(in, millis, false);
    }

    static String readUntil(InputStream in, long millis, boolean wholeLine) throws Exception {
        StringBuilder out = new StringBuilder();
        long end = System.currentTimeMillis() + millis;
        byte[] b = new byte[4096];
        while (System.currentTimeMillis() < end) {
            int n = in.available();
            if (n > 0) {
                out.append(new String(b, 0, in.read(b, 0, Math.min(n, b.length)), StandardCharsets.ISO_8859_1));
                if (!wholeLine || out.indexOf("\n") >= 0) break;
            } else Thread.sleep(50);
        }
        return out.toString();
    }

    /** What is already on a connection, read and left out: a command's answer is only what comes after it. */
    static void drain(InputStream in) throws Exception {
        byte[] b = new byte[4096];
        while (in.available() > 0) in.read(b, 0, Math.min(in.available(), b.length));
    }

    static String states(String peer) {
        StringBuilder out = new StringBuilder();
        for (String l : Shell.run(LIMIT, "pfctl", "-s", "state").output().split("\n"))
            if (l.contains(" <- " + peer + ":")) out.append(l.strip()).append('\n');
        return out.toString();
    }

    /** Until no state from the peer to this port is left, for at most 10 s: true when none is. */
    static boolean goneWithin(String host, int port, String peer) throws Exception {
        for (int i = 0; i < 100; i++) {
            if (!states(peer).contains(host + ":" + port + " <- ")) return true;
            Thread.sleep(100);
        }
        return false;
    }

    static Process connect(String jail, String host, int port) throws Exception {
        return new ProcessBuilder("timeout", "-f", "120", "jexec", jail, "nc", host, String.valueOf(port))
                .redirectErrorStream(true).start();
    }

    static void send(Process p, String text) throws Exception {
        OutputStream o = p.getOutputStream();
        o.write(text.getBytes(StandardCharsets.US_ASCII));
        o.flush();
    }

    static void forReal() throws Exception {
        System.out.println("\n== 5. For real: a second network stack holds connections open, a jail bans it");
        String host = "198.51.100.1";
        String peer = "198.51.100." + ThreadLocalRandom.current().nextInt(10, 250);
        String jail = "f2boc" + ProcessHandle.current().pid();
        if (!Shell.run(LIMIT, "kldstat", "-q", "-m", "if_epair").success()) Shell.run(LIMIT, "kldload", "if_epair");
        String a = Shell.run(LIMIT, "ifconfig", "epair", "create").output().trim();
        if (!a.matches("epair[0-9]+a")) {
            check("an epair made (" + a + ")", false);
            return;
        }
        String b = a.substring(0, a.length() - 1) + "b";
        List<Process> held = new ArrayList<>();
        try {
            Shell.Result j = Shell.run(LIMIT, "jail", "-c", "name=" + jail, "vnet", "persist", "path=/",
                    "vnet.interface=" + b);
            check("a jail of its own with " + b + " (" + j.outputTrim() + ")", j.success());
            Shell.run(LIMIT, "ifconfig", a, "inet", host + "/24", "up");
            Shell.run(LIMIT, "jexec", jail, "ifconfig", "lo0", "up");
            Shell.run(LIMIT, "jexec", jail, "ifconfig", b, "inet", peer + "/24", "up");
            Fail2banClient.run(LIMIT, "unban", peer);

            Process imap = connect(jail, host, 143), ssh = connect(jail, host, 22);
            held.add(imap);
            held.add(ssh);
            check("IMAP answers the second stack", firstLine(imap.getInputStream(), 15000).startsWith("* OK"));
            check("SSH answers it", firstLine(ssh.getInputStream(), 15000).startsWith("SSH-2.0-"));
            String s = states(peer);
            check("pf holds both states (" + s.lines().count() + ")",
                    s.contains(host + ":143 <- " + peer + ":") && s.contains(host + ":22 <- " + peer + ":"));

            Shell.Result ban = Fail2banClient.run(LIMIT, "set", "dovecot", "banip", peer);
            check("dovecot's jail bans it (" + ban.outputTrim() + ")", ban.success());
            check("  the IMAP connection's state gone", goneWithin(host, 143, peer));
            check("  the address in dovecot's table", Shell.run(LIMIT, "pfctl", "-a", "f2b/dovecot",
                    "-t", "f2b-dovecot", "-T", "show").output().contains(peer));
            drain(imap.getInputStream());
            send(imap, "a1 NOOP\r\n");
            check("  a command on it gets no answer", readFor(imap.getInputStream(), 3000).isEmpty());
            check("  the SSH connection's state still there", states(peer).contains(host + ":22 <- " + peer + ":"));
            send(ssh, "SSH-2.0-OpenSSH_10.0\r\n");
            check("  and it answers", !firstBytes(ssh.getInputStream(), 10000).isEmpty());

            Fail2banClient.run(LIMIT, "set", "dovecot", "unbanip", peer);
            Process again = connect(jail, host, 143);
            held.add(again);
            check("unbanned: a new IMAP connection answers",
                    firstLine(again.getInputStream(), 15000).startsWith("* OK"));
            ban = Fail2banClient.run(LIMIT, "set", "recidive", "banip", peer);
            check("recidive (every port) bans it (" + ban.outputTrim() + ")", ban.success());
            check("  the IMAP connection's state gone", goneWithin(host, 143, peer));
            drain(again.getInputStream());
            send(again, "a1 NOOP\r\n");
            check("  a command on it gets no answer", readFor(again.getInputStream(), 3000).isEmpty());
            check("  the SSH connection's state still there", states(peer).contains(host + ":22 <- " + peer + ":"));

            // A ban that closes SSH too (the choice of the Fail2ban page, and every server set up before it): the open
            // session goes on, or whoever got a code wrong five times loses the terminal they would repair it from.
            // Let in again first: on a server set up before 1.1.0 the ban above closes SSH to a new one too.
            Fail2banClient.run(LIMIT, "set", "recidive", "unbanip", peer);
            Process open = connect(jail, host, 22);
            held.add(open);
            check("a new SSH connection answers", firstLine(open.getInputStream(), 15000).startsWith("SSH-2.0-"));
            Path all = Files.createTempFile(Path.of("/var/tmp"), "f2boc-", ".conf");
            Files.writeString(all, "block drop quick proto tcp from " + peer + " to any port 1:65535\n");
            check("banned on every port, SSH's too", Shell.run(LIMIT, "pfctl", "-q", "-a", "f2b/" + jail, "-f", all.toString()).success());
            Files.delete(all);
            send(open, "SSH-2.0-OpenSSH_10.0\r\n");
            check("  the session that was open goes on", !firstBytes(open.getInputStream(), 10000).isEmpty());
            Process late = connect(jail, host, 22);
            held.add(late);
            check("  a new one does not come in", firstLine(late.getInputStream(), 4000).isEmpty());
        } finally {
            Shell.run(LIMIT, "pfctl", "-q", "-a", "f2b/" + jail, "-F", "rules");
            Fail2banClient.run(LIMIT, "unban", peer);
            for (Process p : held) p.destroyForcibly();
            Shell.run(LIMIT, "jail", "-r", jail);
            Shell.run(LIMIT, "ifconfig", a, "destroy");
            // The SSH connection's state, and any other of the test's address: nothing else's
            Shell.run(LIMIT, "pfctl", "-k", peer);
        }
        check("undone: no ban, no jail, no epair, no state", Fail2banClient.run(LIMIT, "banned", peer).outputTrim()
                .equals("[[]]") && !Shell.run(LIMIT, "jls", "name").output().contains(jail)
                && !Shell.run(LIMIT, "ifconfig", "-l").output().contains(a) && states(peer).isEmpty());
    }
}
