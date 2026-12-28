package org.daemoxcp.mail.system;

import java.util.List;

/**
 * Who stands where the mailboxes' user must be (vmail, 5000:5000): said before the installation touches anything, because
 * with another number Dovecot refuses every mailbox.
 *
 * Anywhere: java -cp "tests:target/classes" org.daemoxcp.mail.system.MailUserTest
 */
public class MailUserTest {

    static int failed = 0;

    static void check(String what, List<String> got, List<String> expected) {
        boolean ok = got.equals(expected);
        System.out.println((ok ? "  OK     " : "  FAILED ") + what + (ok ? "" : ": " + got));
        if (!ok) failed++;
    }

    public static void main(String[] args) {
        String root = "root:*:0:0:Charlie &:/root:/bin/sh\n", wheel = "wheel:*:0:root\n";
        String vmail = "vmail:*:5000:5000:Mail:/var/vmail:/usr/sbin/nologin\n", group = "vmail:*:5000:\n";
        check("a new server: nobody in the way", MailUser.inTheWay(root, wheel), List.of());
        check("vmail as the installation makes it", MailUser.inTheWay(root + vmail, wheel + group), List.of());
        check("somebody else has the user's number", MailUser.inTheWay(root + "shop:*:5000:1001::/home/shop:/bin/sh\n", wheel), List.of("user shop (5000)"));
        check("somebody else has the group's number", MailUser.inTheWay(root, wheel + "staff2:*:5000:\n"), List.of("group staff2 (5000)"));
        check("a vmail with other numbers", MailUser.inTheWay(root + "vmail:*:1005:1005::/var/vmail:/usr/sbin/nologin\n", wheel + "vmail:*:1005:\n"),
                List.of("vmail (1005:1005)", "group vmail (1005)"));
        check("a vmail in another group", MailUser.inTheWay(root + "vmail:*:5000:6::/var/vmail:/usr/sbin/nologin\n", wheel), List.of("vmail (5000:6)"));
        check("a number that only begins the same", MailUser.inTheWay(root + "shop:*:50001:50001::/:/bin/sh\n", wheel + "shop:*:50001:\n"), List.of());
        check("no answer from getent: nothing is made up", MailUser.inTheWay("", ""), List.of());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
