package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The connections closed when pf is turned on (PfTurnedOn, 29/12/2026): all but the SSH sessions towards the server and its own with itself. DaemoxCP Web and
 * DaemoxCP Mail have this same class. Live, with a browser that reaches the panel by itself: the kit's pf-on-direct.js.
 */
public class PfTurnedOnTest {

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** What turns pf on, or has it turned on at boot. */
    private static final Pattern TURNS_ON = Pattern.compile("\"[^\"]*sysrc[^\"]*pf_enable=YES|\"pf_enable=YES\"|\"pf\", \"(one)?start\"|service pf (one)?start [2|&]");

    /** Those that close nothing themselves: the menu's and the page's callers do, and for the installation the panel's first start. */
    private static final Set<String> CALLERS_CLOSE = Set.of("Fail2ban.java", "Fail2banRepairs.java", "MailInstallFirewall.java");

    /** Those that only say what the server's firewall is. */
    private static final Set<String> NOT_ALONE = Set.of("InstallCheck.java", "InTheWay.java");

    public static void main(String[] args) throws Exception {
        String listed = """
                tcpdrop 192.0.2.10 22 198.51.100.7 62992
                tcpdrop 192.0.2.10 2222 198.51.100.7 62993
                tcpdrop 192.0.2.10 40112 198.51.100.20 22
                tcpdrop 192.0.2.10 2096 198.51.100.7 51000
                tcpdrop 192.0.2.10 993 198.51.100.8 51001
                tcpdrop 2001:db8::10 443 2001:db8:1::5 51002
                tcpdrop fe80::1%vtnet0 443 fe80::2%vtnet0 51003
                tcpdrop 192.0.2.10 41000 198.51.100.30 25
                tcpdrop 127.0.0.1 3306 127.0.0.1 41001
                tcpdrop ::1 41002 ::1 11334
                tcpdrop 192.0.2.10 443 192.0.2.10 41003
                tcpdrop 2001:db8::10 443 2001:db8::10 41004
                tcpdrop 192.0.2.10 80 198.51.100.9; reboot 51004
                """;
        List<List<String>> all = PfTurnedOn.toClose(listed, Set.of(), Set.of(22, 2222), 0, Set.of("192.0.2.10", "2001:db8:0:0:0:0:0:10%vtnet0"));
        List<String> ports = all.stream().map(c -> c.get(1)).toList();
        check("the panel's, the services' and the server's own towards others: " + ports, ports.equals(List.of("40112", "2096", "993", "443", "443", "41000")));
        check("the SSH sessions towards this server are left alone, on every port it has", all.stream().noneMatch(c -> c.get(1).equals("22") || c.get(1).equals("2222")));
        check("  on 22 too when sshd now listens elsewhere: one may be open since before", PfTurnedOn.toClose(listed, Set.of(), Set.of(2222), 0, Set.of()).stream()
                .noneMatch(c -> c.get(1).equals("22")));
        check("the server's own SSH towards others is closed: no rule lets its answers in", all.contains(List.of("192.0.2.10", "40112", "198.51.100.20", "22")));
        check("the server's with itself too: pf does not look at them", all.stream().noneMatch(c -> c.get(2).startsWith("127.") || c.get(2).equals("::1") || c.get(2).equals("192.0.2.10") || c.get(2).equals("2001:db8::10")));
        check("each with its two addresses and ports", all.get(3).equals(List.of("2001:db8::10", "443", "2001:db8:1::5", "51002")));
        check("a line that is not one is never given to a program", all.stream().noneMatch(c -> c.toString().contains("reboot")));
        check("with somebody's own rules, only the panel's port", PfTurnedOn.toClose(listed, Set.of(), Set.of(22), 2096, Set.of()).equals(
                List.of(List.of("192.0.2.10", "2096", "198.51.100.7", "51000"))));
        check("nothing listed, nothing to close", PfTurnedOn.toClose("", Set.of(), Set.of(22), 0, Set.of()).isEmpty());
        // Those that began after pf are known to it, and go on: on 29/12/2026 the page lost a request that way.
        Set<List<String>> known = PfTurnedOn.known("""
                all tcp 192.0.2.10:2096 <- 198.51.100.7:51000       ESTABLISHED:ESTABLISHED
                all tcp 2001:db8::10[443] <- 2001:db8:1::5[51002]       FIN_WAIT_2:FIN_WAIT_2
                vtnet0 tcp fe80::1[443] <- fe80::2[51003]       ESTABLISHED:ESTABLISHED
                all tcp 192.0.2.10:41000 (10.0.0.5:41000) -> 198.51.100.30:25       SYN_SENT:CLOSED
                all udp 192.0.2.10:993 <- 198.51.100.8:51001       MULTIPLE:MULTIPLE
                """);
        check("the connections pf knows: " + known.size(), known.size() == 4 && known.contains(List.of("2001:db8::10", "443", "2001:db8:1::5", "51002")));
        check("only those pf does not know are closed", PfTurnedOn.toClose(listed, known, Set.of(22, 2222), 0, Set.of("192.0.2.10", "2001:db8::10")).equals(
                List.of(List.of("192.0.2.10", "40112", "198.51.100.20", "22"), List.of("192.0.2.10", "993", "198.51.100.8", "51001"))));
        // Whose a connection is, not which port sshd has now: its sessions go on with sshd stopped, or moved.
        String sockets = """
                USER          COMMAND      PID FD PROTO LOCAL ADDRESS         FOREIGN ADDRESS
                ann           sshd-sessi 22838  7 tcp4  192.0.2.10:2222       198.51.100.7:62993
                root          sshd       27027  6 tcp6  *:22                  *:*
                root          ssh        27100  3 tcp4  192.0.2.10:40112      198.51.100.20:22
                www           nginx       1200  9 tcp6  2001:db8::10:443      2001:db8:1::5:51002
                """;
        check("SSH's ports: sshd's, and those of the sessions open where it no longer listens " + PfTurnedOn.sshHere(sockets), PfTurnedOn.sshHere(sockets).equals(Set.of(22, 2222)));
        check("  sockstat says nothing: not known, and nothing is closed", PfTurnedOn.sshHere("") == null);

        System.out.println("== When ==");
        List<Integer> closed = java.util.Collections.synchronizedList(new ArrayList<>());
        PfTurnedOn.closing = closed::add;
        PfTurnedOn.Hold page = PfTurnedOn.hold();
        PfTurnedOn.closeWhatWasOpen(0);
        Thread.sleep(3000);
        check("a page still at work on the rest: nothing is closed, its own connection would be", closed.isEmpty());
        page.close();
        Thread.sleep(1000);
        check("  nor as soon as it answers", closed.isEmpty());
        Thread.sleep(2000);
        check("  two seconds later it is", closed.equals(List.of(0)));
        PfTurnedOn.closeWhatWasOpen(2096);
        long asked = System.nanoTime();
        PfTurnedOn.atStop();
        check("a program that ends first (an installation) closes before it is gone, without the wait", closed.equals(List.of(0, 2096)) && System.nanoTime() - asked < 1_500_000_000L);

        System.out.println("== In the code ==");
        // ipfw is somebody's choice: whoever turns pf on looks first (on 29/12/2026 a button of DaemoxCP Mail's did not).
        // The same for rules somebody keeps in a file of their own (pf_rules in rc.conf): "service pf start" would load those.
        List<String> found = new ArrayList<>(), blind = new ArrayList<>(), elsewhere = new ArrayList<>(), open = new ArrayList<>(), alone = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path f : (Iterable<Path>) files.filter(x -> x.toString().endsWith(".java"))::iterator) {
                String text = Files.readString(f), name = f.getFileName().toString();
                if (!NOT_ALONE.contains(name)) text.lines().filter(l -> l.contains("InTheWay.ipfw()") && !l.contains("unning") && !l.contains("fActive()") && !l.contains("fEnabled()") && !l.contains("pfOn"))
                        .forEach(l -> alone.add(name + ": " + l.strip()));
                if ((TURNS_ON.matcher(text).find() || text.contains("Fail2ban.install(true")) && !text.contains("closeWhatWasOpen") && !CALLERS_CLOSE.contains(name)) open.add(name);
                if (!TURNS_ON.matcher(text).find()) continue;
                found.add(f.getFileName().toString());
                if (!text.contains("InTheWay.ipfw()") && !text.contains("sysrc -n firewall_enable")) blind.add(f.getFileName().toString());
                if (!text.contains("theirFile()") && !text.contains("sysrc -n pf_rules")) elsewhere.add(f.getFileName().toString());
            }
        }
        check("the classes that turn pf on: " + found, found.size() >= 2);
        check("  each looks first whether ipfw is this server's firewall " + blind, blind.isEmpty());
        check("  and whether pf reads somebody's own file " + elsewhere, elsewhere.isEmpty());
        check("  each closes what was open before, or its callers do, once the page is answered " + open, open.isEmpty());
        check("ipfw is in pf's place only while pf is off: whoever asks looks at both " + alone, alone.isEmpty());
        System.out.println(failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
