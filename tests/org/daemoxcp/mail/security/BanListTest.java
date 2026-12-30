package org.daemoxcp.mail.security;

import java.io.PrintStream;
import java.net.InetAddress;
import java.time.Instant;
import java.util.List;

/**
 * The addresses banned by hand (BanList, 28/12/2026): how an address is read, whom it covers, who must not be banned,
 * and the file, which an administrator may write by hand too.
 *
 * What matters here and compiling would not tell:
 *  - one mistaken digit must not shut half the internet out, nor whoever writes it, nor Cloudflare, behind which every
 *    visitor of the panel comes;
 *  - an IPv6 address alone is its /64: whoever has one address has them all;
 *  - a date that cannot be read is a ban that stays, never one that ends when nobody said.
 *
 * java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BanListTest
 */
public class BanListTest {

    static int failed = 0, done = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        done++;
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static void reads(String written, String kept) {
        BanList.Read r = BanList.read(written);
        check(written + " is kept as " + kept + (r.ok() && r.address().equals(kept) ? "" : ": " + r), r.ok() && r.address().equals(kept));
    }

    static void refuses(String written, String why, String hint) {
        BanList.Read r = BanList.read(written);
        check("\"" + written + "\" refused as " + why + (hint.isEmpty() ? "" : " (" + hint + ")") + (why.equals(r.refused()) && hint.equals(r.hint()) ? "" : ": " + r),
                why.equals(r.refused()) && hint.equals(r.hint()));
    }

    static boolean covers(String banned, String address) {
        BanList.Network n = BanList.covered(banned);
        return n != null && n.covers(InetAddress.ofLiteral(address));
    }

    public static void main(String[] args) {
        OUT.println("\n== An address as somebody writes it ==");
        reads("203.0.113.5", "203.0.113.5");
        reads("203.0.113.0/24", "203.0.113.0/24");
        reads("203.0.113.5/32", "203.0.113.5");
        reads("10.1.0.0/16", "10.1.0.0/16");
        reads("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64");
        reads("2001:DB8:1:2::/64", "2001:db8:1:2::/64");
        reads("2001:db8::/32", "2001:db8::/32");
        reads("2001:db8:0:0:1::9", "2001:db8::/64");
        refuses("", "empty", "");
        refuses(null, "empty", "");
        refuses("example.net", "address", "");
        refuses("localhost", "address", "");
        refuses("203.0.113", "address", "");
        refuses("203.0.113.256", "address", "");
        refuses("203.0.113.05", "address", "");
        refuses("3405803781", "address", "");
        refuses(" 203.0.113.5", "address", "");
        refuses("203.0.113.5 ", "address", "");
        refuses("203.0.113.5\n198.51.100.1", "address", "");
        refuses("203.0.113.5;ls", "address", "");
        refuses("fe80::1%em0", "address", "");
        refuses("203.0.113.0/x", "address", "");
        refuses("203.0.113.0/", "address", "");
        refuses("0.0.0.0/0", "prefix", "/16 - /32");
        refuses("203.0.0.0/15", "prefix", "/16 - /32");
        refuses("203.0.113.0/33", "prefix", "/16 - /32");
        refuses("2001:db8::/31", "prefix", "/32 - /64");
        refuses("::/0", "prefix", "/32 - /64");
        refuses("2001:db8::1/128", "prefix", "/32 - /64");
        refuses("203.0.113.5/24", "hostBits", "203.0.113.0/24");
        refuses("2001:db8:1:2::9/64", "hostBits", "2001:db8:1:2::/64");
        refuses("1".repeat(200), "address", "");

        OUT.println("\n== Whom it covers ==");
        check("an IPv4 address covers itself", covers("203.0.113.5", "203.0.113.5"));
        check("and not the one beside it", !covers("203.0.113.5", "203.0.113.6"));
        check("a network covers its first and its last address", covers("203.0.113.0/24", "203.0.113.0") && covers("203.0.113.0/24", "203.0.113.255"));
        check("and not the one after it", !covers("203.0.113.0/24", "203.0.114.0"));
        check("a network whose prefix is not a multiple of 8", covers("203.0.113.128/25", "203.0.113.200") && !covers("203.0.113.128/25", "203.0.113.100"));
        check("an IPv6 address covers its /64", covers("2001:db8:1:2::5", "2001:db8:1:2:ffff::1") && !covers("2001:db8:1:2::5", "2001:db8:1:3::5"));
        check("an IPv4 never covers an IPv6", !covers("0.0.0.0", "::"));
        check("what is not an address covers nobody", BanList.covered("nobody") == null);

        OUT.println("\n== Who must not be banned ==");
        List<String> server = List.of("192.0.2.10", "2001:db8:aaaa::10"), proxies = List.of("173.245.48.0/20", "2400:cb00::/32"), never = List.of("127.0.0.1/8", "198.51.100.0/24");
        for (String[] c : new String[][]{ {"127.0.0.1", "nobodys"}, {"0.0.0.0", "nobodys"}, {"224.0.0.1", "nobodys"}, {"169.254.1.0/24", "nobodys"},
                {"::1", "nobodys"}, {"fe80::1", "nobodys"}, {"ff02::1", "nobodys"},
                {"203.0.113.77", "you"}, {"203.0.113.0/24", "you"}, {"203.0.0.0/16", "you"},
                {"192.0.2.10", "server"}, {"192.0.2.0/24", "server"}, {"2001:db8:aaaa::1", "server"},
                {"173.245.48.5", "proxies"}, {"173.245.0.0/16", "proxies"}, {"2400:cb00:1::1", "proxies"},
                {"198.51.100.9", "never"}, {"198.51.0.0/16", "never"},
                {"203.0.112.1", null}, {"192.0.3.1", null}, {"2001:db8:bbbb::1", null} }) {
            String kept = BanList.read(c[0]).address(), why = BanList.mustNot(kept, "203.0.113.77", server, proxies, never);
            check(c[0] + (c[1] == null ? " may be banned" : " may not: " + c[1]) + (java.util.Objects.equals(why, c[1]) ? "" : ", it said " + why), java.util.Objects.equals(why, c[1]));
        }
        check("your own IPv6 network, from another address of it", "you".equals(BanList.mustNot("2001:db8:1:2::/64", "2001:db8:1:2::77", List.of(), List.of(), List.of())));
        check("without knowing who asks, the rest still counts", "server".equals(BanList.mustNot("192.0.2.10", null, server, proxies, never)));
        check("a network as fail2ban takes it too, with its mask in full", BanList.meet("192.0.2.9", "192.0.2.0/255.255.255.0") && !BanList.meet("192.0.3.9", "192.0.2.0/255.255.255.0")
                && "never".equals(BanList.mustNot("192.0.2.9", null, List.of(), List.of(), List.of("192.0.2.0/255.255.255.0"))) && BanList.meet("2001:db8:1:2::/64", "2001:db8::/ffff:ffff::"));
        for (String wrong : new String[]{"192.0.2.0/255.0.255.0", "192.0.2.0/33", "192.0.2.0/x", "192.0.2.0/", "192.0.2.0/ffff::", "192.0.2.0/99999999999", "example.net", ""})
            check("\"" + wrong + "\" in the never banned ones: nobody's address, and no error", !BanList.meet("192.0.2.9", wrong));
        check("a network inside another", BanList.within("203.0.113.5", "203.0.113.0/24") && !BanList.within("203.0.113.0/24", "203.0.113.5"));
        check("a network is inside itself", BanList.within("203.0.113.0/24", "203.0.113.0/24"));
        check("two networks apart are not one inside the other", !BanList.within("203.0.113.0/24", "198.51.0.0/16"));

        OUT.println("\n== The note ==");
        check("letters, digits, single spaces and . _ @ -", BanList.validNote("tries the sign-in, no".replace(",", "")) && BanList.validNote("a.b_c@d-1"));
        check("no note is a note", BanList.validNote(""));
        for (String bad : new String[]{null, " a", "a ", "a  b", "a;b", "a#b", "a\nb", "\u00e0", "x".repeat(61)}) check("refused: " + (bad == null ? "null" : "\"" + bad.replace("\n", "\\n") + "\""), !BanList.validNote(bad));

        OUT.println("\n== The file ==");
        Instant now = Instant.parse("2026-12-28T10:00:00.123Z");
        String text = BanList.with("", "# head\n", BanList.ban("203.0.113.5", 3600, "tries every night", now));
        text = BanList.with(text, "# head\n", BanList.ban("2001:db8:1:2::/64", 0, "", now));
        check("as its comment shows it, the head once", text.equals("# head\n203.0.113.5  # until 2026-12-28T11:00:00Z; since 2026-12-28T10:00:00Z; tries every night\n"
                + "2001:db8:1:2::/64  # for ever; since 2026-12-28T10:00:00Z\n"));
        List<BanList.Ban> bans = BanList.parse(text);
        check("read again it is the same", bans.equals(List.of(BanList.ban("203.0.113.5", 3600, "tries every night", now), BanList.ban("2001:db8:1:2::/64", 0, "", now))));
        check("on until its last second", BanList.on(bans, Instant.parse("2026-12-28T10:59:59Z")).size() == 2);
        check("ended at that very second, the one for ever still on", BanList.on(bans, Instant.parse("2026-12-28T11:00:00Z")).size() == 1);
        check("a line with the address alone is a ban for ever", BanList.parse("203.0.113.9\n").equals(List.of(new BanList.Ban("203.0.113.9", null, null, ""))));
        check("a date that cannot be read is a ban for ever", BanList.parse("203.0.113.9 # until tomorrow\n").getFirst().until() == null);
        check("a comment of somebody's own is the note", BanList.parse("203.0.113.9 # noisy one (ticket #12), again\n").getFirst().note().equals("noisy one (ticket #12), again"));
        check("comments and empty lines are no bans", BanList.parse("# 203.0.113.9\n\n   \n").isEmpty() && BanList.strange("# x\n\n  \n").isEmpty());
        check("the same address twice counts once, the first", BanList.parse("203.0.113.9 # a\n203.0.113.9 # b\n").equals(List.of(new BanList.Ban("203.0.113.9", null, null, "a"))));
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 1200; i++) many.append("10.1.").append(i / 250).append('.').append(i % 250).append('\n');
        check("a file longer than the page may make is read whole: no ban is lost", BanList.parse(many.toString()).size() == 1200);
        // What pf takes as a space around an address, and what it does not: there it would refuse the whole file.
        check("a tab and a Windows line end are spaces", BanList.parse("\t203.0.113.9\t# until 2026-12-28T11:00:00Z\r\n").getFirst().until() != null);
        for (String around : new String[]{"\u00a0", "\u2003", "\u0001", "\ufeff"}) {
            String line = around + "203.0.113.9\n";
            check("with U+" + String.format("%04X", (int) around.charAt(0)) + " before it, it is said and not taken",
                    BanList.parse(line).isEmpty() && BanList.strange(line).size() == 1 && BanList.tidy(line, now).equals("# not a ban, left out: ?203.0.113.9\n"));
        }
        check("a space of another kind alone on its line too", BanList.strange("\u2003\n").size() == 1);
        check("a comment stuck to the address is not one for pf", BanList.parse("203.0.113.9#him\n").isEmpty() && BanList.strange("203.0.113.9#him\n").size() == 1);
        check("two addresses on a line are said", BanList.strange("203.0.113.9 203.0.113.10\n").size() == 1);

        OUT.println("\n== Changes: the line that changes, and no other ==");
        String hand = "# my own head \u00e9\n\n  203.0.113.9   # a scanner; ticket (12), told them\n# why this one\n203.0.113.5 # until 2026-12-28T11:00:00Z\n\n203.0.113.7";
        check("a file with nothing to change stays byte for byte", BanList.tidy(hand, now).equals(hand));
        check("a ban at the end, after a last line without its end", BanList.with(hand, "# head\n", BanList.ban("203.0.113.8", 0, "", now))
                .equals(hand + "\n203.0.113.8  # for ever; since 2026-12-28T10:00:00Z\n"));
        check("the same address takes the new time in its own place", BanList.with(hand, "", BanList.ban("203.0.113.5", 60, "", now))
                .equals(hand.replace("203.0.113.5 # until 2026-12-28T11:00:00Z", "203.0.113.5  # until 2026-12-28T10:01:00Z; since 2026-12-28T10:00:00Z")));
        check("the same address twice becomes one", BanList.with("203.0.113.9 # a\n# x\n203.0.113.9 # b\n", "", BanList.ban("203.0.113.9", 0, "c", now))
                .equals("203.0.113.9  # for ever; since 2026-12-28T10:00:00Z; c\n# x\n"));
        check("taken away: its line only", BanList.without(hand, "203.0.113.9").equals(hand.replace("  203.0.113.9   # a scanner; ticket (12), told them\n", "")));
        check("  every line of it", BanList.without("203.0.113.9 # a\n203.0.113.7\n203.0.113.9 # b\n", "203.0.113.9").equals("203.0.113.7\n"));
        check("  the last one leaves an empty file", BanList.without("203.0.113.9\n", "203.0.113.9").isEmpty());
        check("  one that is not there changes nothing", BanList.without(hand, "203.0.113.200").equals(hand));
        check("the one that ended goes, its neighbours stay", BanList.tidy(hand, Instant.parse("2026-12-28T11:00:00Z")).equals(hand.replace("203.0.113.5 # until 2026-12-28T11:00:00Z\n", "")));
        String wrong = "203.0.113.300\n203.0.113.9\nexample.net # him\n", tidy = BanList.tidy(wrong, now);
        check("a line that is no ban is said", BanList.strange(wrong).equals(List.of("203.0.113.300", "example.net # him")));
        check("  made a comment where it is, the ban as it was", tidy.equals("# not a ban, left out: 203.0.113.300\n203.0.113.9\n# not a ban, left out: example.net # him\n"));
        check("  still said after that, until a hand takes it away", BanList.strange(tidy).equals(BanList.strange(wrong)) && BanList.tidy(tidy, now).equals(tidy));
        check("  a network wider than one may ban too", BanList.tidy("10.0.0.0/8\n", now).equals("# not a ban, left out: 10.0.0.0/8\n"));
        check("  at most 100 characters of it", BanList.tidy("x".repeat(500), now).equals("# not a ban, left out: " + "x".repeat(100)));
        String own = "# mine\n  2001:DB8:1:2:3::9   # for ever; the neighbour\n203.0.113.9/32\n2001:db8:1:3::/64\n";
        check("an IPv6 address alone becomes the /64 it stands for, as pf will read it at the machine's start", BanList.tidy(own, now)
                .equals("# mine\n  2001:db8:1:2::/64   # for ever; the neighbour\n203.0.113.9\n2001:db8:1:3::/64\n") && BanList.tidy(BanList.tidy(own, now), now).equals(BanList.tidy(own, now)));
        check("no text at all", BanList.tidy("", now).isEmpty() && BanList.tidy(null, now).isEmpty() && BanList.without(null, "203.0.113.9").isEmpty());

        OUT.println(failed == 0 ? "\nALL OK (" + done + " checks)" : "\n" + failed + " FAILED of " + done);
        System.exit(failed == 0 ? 0 : 1);
    }
}
