package org.daemoxcp.mail.webserver;

import java.util.List;

/**
 * "Who can open this panel" (PanelDoorHandler): when the guide proposes the rule for the panel's name only, that is when
 * the mail, the webmail or a mail domain is in the panel's own domain. Who may ask, and that the check from outside asks
 * for no confirmation because it only reads, is RolesTest's.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.PanelDoorTest
 */
public class PanelDoorTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) {
        System.out.println("== The domain only of the panels, or shared ==");
        String panel = "mail1.example.net";
        check("nothing else: only of the panels", !PanelDoorHandler.shared(panel, List.of()));
        check("mail and webmail of another domain: only of the panels", !PanelDoorHandler.shared(panel, List.of("mail.example.org", "webmail.example.org", "example.org")));
        check("the webmail in the same domain: shared", PanelDoorHandler.shared(panel, List.of("mail.example.org", "webmail.example.net")));
        check("the domain itself has mailboxes: shared", PanelDoorHandler.shared(panel, List.of("example.net")));
        check("  whatever the letters", PanelDoorHandler.shared(panel, List.of("Webmail.Example.NET")));
        check("a name that only ends alike: not shared", !PanelDoorHandler.shared(panel, List.of("myexample.net")));
        check("no name yet, or a name without a domain: nothing said", !PanelDoorHandler.shared("", List.of("example.net", "")) && !PanelDoorHandler.shared("panel", List.of("panel")));
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
