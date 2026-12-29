package org.daemoxcp.mail.security;

import java.util.List;
import java.util.Map;

/**
 * Where the bans stand among somebody's own pf rules ({@link PfOrder}, 29/12/2026). The rules are printed as
 * {@code pfctl -P -sr} printed them on FreeBSD 15.1. DaemoxCP Web and DaemoxCP Mail have this same test.
 *
 * java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PfOrderTest
 */
public class PfOrderTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String BANS = "anchor \"f2b/*\"";

    static void put(String what, String pfConf, String expected) {
        String got = PfOrder.beforeRules(pfConf, BANS);
        check(what + (got.equals(expected) ? "" : ":\n" + got), got.equals(expected));
    }

    /** What lets anybody in to port 2096 before the bans. */
    static List<String> before(String... rules) {
        return PfOrder.letInBeforeBans(String.join("\n", rules) + "\n", 2096, name -> Map.of("mine", "block drop in all\npass in quick proto tcp from any to any port = 2096 flags S/SA keep state\n",
                "quiet", "pass in quick proto tcp from <friends> to any flags S/SA keep state\n", "deep/*", "").get(name));
    }

    static void lets(String rule, boolean in) {
        check((in ? "lets anybody in: " : "does not:        ") + rule, before(rule, BANS + " all").equals(in ? List.of(rule) : List.of()));
    }

    public static void main(String[] args) {
        System.out.println("== The bans go above the first rule ==");
        put("after what comes before the rules", "ext_if = \"em0\"\nset skip on lo0\ntable <x> persist\npass in quick on $ext_if\nblock in all\n",
                "ext_if = \"em0\"\nset skip on lo0\ntable <x> persist\n" + BANS + "\n\npass in quick on $ext_if\nblock in all\n");
        put("the comment of that rule stays with it", "# my file\n\nset skip on lo0\n# the web\n# and more\npass in quick proto tcp to port 443\n",
                "# my file\n\nset skip on lo0\n" + BANS + "\n\n# the web\n# and more\npass in quick proto tcp to port 443\n");
        put("the comment the file begins with stays first", "# my file\npass\n", "# my file\n" + BANS + "\n\npass\n");
        put("a translation is not a rule, and stays above", "nat on em0 from 10.0.0.0/8 to any -> (em0)\nrdr pass on em0 proto tcp to port 80 -> 10.0.0.2\nantispoof quick for em0\n",
                "nat on em0 from 10.0.0.0/8 to any -> (em0)\nrdr pass on em0 proto tcp to port 80 -> 10.0.0.2\n" + BANS + "\n\nantispoof quick for em0\n");
        put("a line that goes on is not a rule of its own", "nat on em0 \\\n pass from 10.0.0.0/8 to any -> (em0)\nblock all\n", "nat on em0 \\\n pass from 10.0.0.0/8 to any -> (em0)\n" + BANS + "\n\nblock all\n");
        put("a commented rule is none: at the end", "set skip on lo0\n#pass in quick\n", "set skip on lo0\n#pass in quick\n\n" + BANS + "\n");
        put("a file without its last line end", "set skip on lo0", "set skip on lo0\n\n" + BANS + "\n");
        put("an empty file", "", "\n" + BANS + "\n");
        put("somebody's anchor is a rule too", "anchor \"theirs\"\n", BANS + "\n\nanchor \"theirs\"\n");

        System.out.println("\n== Who gets in before the bans are looked at ==");
        lets("pass in quick all flags S/SA keep state", true);
        lets("pass quick all flags S/SA keep state", true);
        lets("pass in quick on em0 proto tcp from any to (em0) port = 2096 flags S/SA keep state", true);
        lets("pass in quick proto tcp from any to any port 2000:3000 flags S/SA keep state", true);
        lets("pass in quick proto tcp from any to any port > 1023 flags S/SA keep state", true);
        lets("pass in quick proto tcp from any to any port != 25 flags S/SA keep state", true);
        lets("pass in quick proto tcp from ! <bad> to any flags S/SA keep state", true);
        lets("pass in quick inet6 all flags S/SA keep state", true);
        lets("pass in quick proto tcp from any port = 53 to any flags S/SA keep state", true);
        lets("pass in quick proto tcp from any to any port = 22 flags S/SA keep state", false);
        lets("pass in quick proto tcp from any to any port 1:1023 flags S/SA keep state", false);
        lets("pass in quick proto tcp from any to any port 2096 >< 3000 flags S/SA keep state", false);
        lets("pass in quick proto tcp from any to any port 2000 <> 3000 flags S/SA keep state", false);
        lets("pass in quick proto udp from any to any port = 2096 keep state", false);
        lets("pass in quick inet proto icmp all keep state", false);
        lets("pass in quick inet proto tcp from 192.0.2.1 to any flags S/SA keep state", false);
        lets("pass in quick from <friends> to any flags S/SA keep state", false);
        lets("pass in quick on lo0 all flags S/SA keep state", false);
        lets("pass out quick all flags S/SA keep state", false);
        lets("pass in all flags S/SA keep state", false);
        lets("block drop in quick all", false);
        check("after the bans it is what the bans leave", before(BANS + " all", "pass in quick all flags S/SA keep state").isEmpty());
        check("in an anchor above them: said, with the anchor's name", before("anchor \"mine\" all", BANS + " all")
                .equals(List.of("anchor \"mine\": pass in quick proto tcp from any to any port = 2096 flags S/SA keep state")));
        check("  an anchor for some addresses, or an empty one: nothing", before("anchor \"quiet\" in on em0 proto tcp all", "anchor \"deep/*\" all", BANS + " all").isEmpty());
        check("  one that cannot be read is said: it could", before("anchor \"unread\" all", BANS + " all").equals(List.of("anchor \"unread\"")));
        check("  one without a name is printed with its rules", before("anchor all {", "  pass quick all flags S/SA keep state", "}", BANS + " all").equals(List.of("pass quick all flags S/SA keep state")));

        System.out.println("\n== pf looks at the bans ==");
        check("with the anchor of fail2ban's", PfOrder.looksAtBans("block drop in all\nanchor \"f2b/*\" all\n"));
        check("not with \"f2b\" alone: each jail has its own rules inside it", !PfOrder.looksAtBans("anchor \"f2b\" all\n") && !PfOrder.looksAtBans("block drop in quick from <f2b> to any\n") && !PfOrder.looksAtBans(""));
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
