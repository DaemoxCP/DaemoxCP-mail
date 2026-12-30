package org.daemoxcp.mail.security;

import java.util.List;
import java.util.TreeSet;

/**
 * Which TCP ports a ban closes (BanPorts): the jail's line read and written, pf's rules, and the open connections a ban
 * ends. The same test in DaemoxCP Mail and DaemoxCP Web.
 *
 * java -cp "tests:target/<the panel's jar>" org.daemoxcp.mail.security.BanPortsTest
 */
public class BanPortsTest {

    static int failed = 0, done = 0;

    static void check(String what, boolean ok) {
        done++;
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static TreeSet<Integer> ports(Integer... p) { return new TreeSet<>(List.of(p)); }

    public static void main(String[] args) {
        System.out.println("\n== The line of a jail ==");
        String jail = "[a]\naction = pf[name=a, port=\"1:21,23:65535\"]\n         other-action\n\n[b]\naction = pf[name=b]\n         pf[name=c]\n[d]\nenabled = true\n";
        check("pf's line of the jail asked for", "pf[name=a, port=\"1:21,23:65535\"]".equals(BanPorts.pfLine(jail, "a")));
        check("two of them, none, no jail, no file: null", BanPorts.pfLine(jail, "b") == null && BanPorts.pfLine(jail, "d") == null && BanPorts.pfLine(jail, "e") == null && BanPorts.pfLine(null, "a") == null);
        check("written: every port, by its word or by its numbers", BanPorts.written("a", BanPorts.EVERY, ports()).equals("pf[name=a, actiontype=<allports>]")
                && BanPorts.written("a", BanPorts.EVERY_BY_NUMBER, ports()).equals("pf[name=a, port=\"0:65535\"]"));
        check("  every port but some", BanPorts.written("a", BanPorts.EVERY, ports(22, 2222)).equals("pf[name=a, port=\"1:21,23:2221,2223:65535\"]"));
        check("all but one, but the first, but the last", BanPorts.allBut(ports(22)).equals("1:21,23:65535") && BanPorts.allBut(ports(1)).equals("2:65535")
                && BanPorts.allBut(ports(65535)).equals("1:65534") && BanPorts.allBut(ports()).equals("1:65535"));

        System.out.println("\n== The choice ==");
        TreeSet<Integer> ssh = ports(22);
        check("closed, in both ways", BanPorts.choice("a", "pf[name=a, actiontype=<allports>]", ssh).equals("closed") && BanPorts.choice("a", "pf[name=a,port=\"0:65535\"]", ssh).equals("closed"));
        check("open", BanPorts.choice("a", "pf[name=a, port=\"1:21,23:65535\"]", ssh).equals("open"));
        check("  also when sshd has moved since", BanPorts.choice("a", "pf[name=a, port=\"1:21,23:65535\"]", ports(2222)).equals("open"));
        for (String other : List.of("pf[name=a, port=\"2096\"]", "pf[name=b, port=\"1:21,23:65535\"]", "pf[name=a, port=\"1:21,23:65535\", protocol=udp]", "pf[name=a]"))
            check("somebody's own: " + other, BanPorts.choice("a", other, ssh).equals("other"));
        check("no line: somebody's own too", BanPorts.choice("a", null, ssh).equals("other"));

        System.out.println("\n== The ports left open ==");
        check("the ones the line leaves out", BanPorts.leftOpen("pf[name=a, port=\"1:21,23:65535\"]", ports(2222)).equals(ports(22)));
        check("a line for one port only leaves SSH open", BanPorts.leftOpen("pf[name=a, port=\"2096\"]", ssh).equals(ssh));
        check("  and one that names ssh does not", BanPorts.leftOpen("pf[name=a, port=\"ssh,2096\"]", ssh).isEmpty());
        check("every port, or no line: none", BanPorts.leftOpen("pf[name=a, actiontype=<allports>]", ssh).isEmpty() && BanPorts.leftOpen("pf[name=a, port=\"0:65535\"]", ssh).isEmpty() && BanPorts.leftOpen(null, ssh).isEmpty());

        check("a new installation: SSH, where sshd is, or 22 when it does not say", BanPorts.leftOpenAtFirst(ports(2222)).equals(ports(2222)) && BanPorts.leftOpenAtFirst(ports()).equals(ssh));

        System.out.println("\n== pf's rules ==");
        check("everything", BanPorts.rules("block in quick", "x", ports()).equals(List.of("block in quick from <x>")));
        check("everything but SSH", BanPorts.rules("block drop in quick", "x", ssh).equals(List.of("block drop in quick proto tcp from <x> to any port { 1:21, 23:65535 }",
                "block drop in quick proto { udp, icmp, icmp6 } from <x>")));

        System.out.println("\n== The connections a ban ends ==");
        String states = """
                all tcp 192.0.2.1:443 <- 203.0.113.5:50012       ESTABLISHED:ESTABLISHED
                   [1 + 2]  [3 + 4]
                   age 00:00:10, expires in 23:59:59, 9:9 pkts, 1:1 bytes, rule 1
                   id: aa01000000000000 creatorid: 12345678
                all tcp 192.0.2.1:22 <- 203.0.113.5:50013       ESTABLISHED:ESTABLISHED
                   id: aa02000000000000 creatorid: 12345678
                all tcp 192.0.2.1:443 <- 203.0.113.55:50014       ESTABLISHED:ESTABLISHED
                   id: aa03000000000000 creatorid: 12345678
                all tcp 192.0.2.1:50015 -> 203.0.113.5:443       ESTABLISHED:ESTABLISHED
                   id: aa04000000000000 creatorid: 12345678
                all tcp 2001:db8::1[2096] <- 2001:db8:1:2::9[50016]       ESTABLISHED:ESTABLISHED
                   id: aa05000000000000 creatorid: 12345678
                all icmp 192.0.2.1:8 <- 203.0.113.5:8       0:0
                   id: aa06000000000000 creatorid: 12345678
                all tcp not-an-address:443 <- nor-this:1       ESTABLISHED:ESTABLISHED
                   id: aa07000000000000 creatorid: 12345678
                """;
        check("only its own, only to this server, never SSH's", BanPorts.states(states, BanList.covered("203.0.113.5"), ssh).equals(List.of("aa01000000000000", "aa06000000000000")));
        check("an IPv6 network's", BanPorts.states(states, BanList.covered("2001:db8:1:2::9"), ssh).equals(List.of("aa05000000000000")));
        check("nothing said, nothing to end", BanPorts.states("", BanList.covered("203.0.113.5"), ssh).isEmpty());

        System.out.println("\n" + done + " checks, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
