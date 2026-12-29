package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The connections closed when pf is turned on (PfTurnedOn, 29/12/2026): all but SSH's and the server's with itself. DaemoxCP Web and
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
                tcpdrop 192.0.2.10 80 198.51.100.9; reboot 51004
                """;
        List<List<String>> all = PfTurnedOn.toClose(listed, Set.of(), Set.of(22, 2222), 0, Set.of("192.0.2.10"));
        List<String> ports = all.stream().map(c -> c.get(1)).toList();
        check("the panel's, the services' and the server's own towards others: " + ports, ports.equals(List.of("2096", "993", "443", "443", "41000")));
        check("SSH's are left alone, on every port it has, and the server's own SSH towards others", all.stream().noneMatch(c -> c.contains("22") || c.contains("2222")));
        check("the server's with itself too: pf does not look at them", all.stream().noneMatch(c -> c.get(2).startsWith("127.") || c.get(2).equals("::1") || c.get(2).equals("192.0.2.10")));
        check("each with its two addresses and ports", all.get(2).equals(List.of("2001:db8::10", "443", "2001:db8:1::5", "51002")));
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
        check("only the one pf does not know is closed", PfTurnedOn.toClose(listed, known, Set.of(22, 2222), 0, Set.of("192.0.2.10")).equals(
                List.of(List.of("192.0.2.10", "993", "198.51.100.8", "51001"))));
        // ipfw is somebody's choice: whoever turns pf on looks first (on 29/12/2026 a button of DaemoxCP Mail's did not).
        List<String> found = new ArrayList<>(), blind = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path f : (Iterable<Path>) files.filter(x -> x.toString().endsWith(".java"))::iterator) {
                String text = Files.readString(f);
                if (!TURNS_ON.matcher(text).find()) continue;
                found.add(f.getFileName().toString());
                if (!text.contains("InTheWay.ipfw()") && !text.contains("sysrc -n firewall_enable")) blind.add(f.getFileName().toString());
            }
        }
        check("the classes that turn pf on: " + found, found.size() >= 2);
        check("  each looks first whether ipfw is this server's firewall " + blind, blind.isEmpty());
        System.out.println(failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
