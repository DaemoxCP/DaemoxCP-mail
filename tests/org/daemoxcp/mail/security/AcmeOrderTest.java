package org.daemoxcp.mail.security;

import java.util.List;

/**
 * The records acme.sh's DNS manual mode asks for, read from its output (AcmeOrder): its pairs of lines, each record
 * once, the name in lowercase without the final dot; and the whole order refused when acme's output asks for a name
 * outside the order, a value that is not a challenge's, or breaks a pair. Pure:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeOrderTest
 */
public class AcmeOrderTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String V1 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE", V2 = "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210_-ZyXwV";
    static final List<String> NAMES = List.of("mail.example.com", "mta-sts.example.com");

    static String pair(String name, String value) {
        return "[Sat Dec 12 10:00:00 CET 2026] Domain: '" + name + "'\n[Sat Dec 12 10:00:00 CET 2026] TXT value: '" + value + "'\n";
    }

    static boolean refused(String output) {
        try {
            AcmeOrder.records(output, NAMES);
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    public static void main(String[] args) {
        String out = "[x] Add the following TXT record:\n" + pair("_acme-challenge.mail.example.com", V1)
                + "[x] Please make sure to prepend '_acme-challenge.' to your domain\n"
                + "[x] so that the resulting subdomain is: _acme-challenge.mail.example.com\n"
                + pair("_acme-challenge.mta-sts.example.com", V2);
        List<AcmeOrder.Txt> r = AcmeOrder.records(out, NAMES);
        check("two records, in order, with their values", r.equals(List.of(new AcmeOrder.Txt("_acme-challenge.mail.example.com", V1),
                new AcmeOrder.Txt("_acme-challenge.mta-sts.example.com", V2))));
        check("the same record twice: once", AcmeOrder.records(pair("_acme-challenge.mail.example.com", V1)
                + pair("_acme-challenge.mail.example.com", V1), NAMES).size() == 1);
        check("a name in capitals with the final dot: lowercase, without the dot", AcmeOrder.records(
                pair("_acme-challenge.MAIL.example.com.", V1), NAMES).equals(List.of(new AcmeOrder.Txt("_acme-challenge.mail.example.com", V1))));
        check("the order's names in capitals are the same names", AcmeOrder.records(pair("_acme-challenge.mail.example.com", V1),
                List.of("MAIL.EXAMPLE.COM")).size() == 1);
        check("no pair: no record", AcmeOrder.records("[x] Cert success.\n", NAMES).isEmpty() && AcmeOrder.records(null, NAMES).isEmpty());

        System.out.println("\n== Refused: nothing is written");
        check("a name outside the order", refused(pair("_acme-challenge.other.example.com", V1)));
        check("an order name without the prefix", refused(pair("mail.example.com", V1)));
        check("the prefix twice", refused(pair("_acme-challenge._acme-challenge.mail.example.com", V1)));
        check("a value of 42 characters", refused(pair("_acme-challenge.mail.example.com", V1.substring(1))));
        check("a value with a quote or a space", refused(pair("_acme-challenge.mail.example.com", V1.substring(2) + "\" ")));
        check("a value with a character outside base64url", refused(pair("_acme-challenge.mail.example.com", V1.substring(1) + "+")));
        check("a name without its value", refused("[x] Domain: '_acme-challenge.mail.example.com'\n"));
        check("two names in a row", refused("[x] Domain: '_acme-challenge.mail.example.com'\n" + pair("_acme-challenge.mta-sts.example.com", V2)));
        check("a value without its name", refused("[x] TXT value: '" + V1 + "'\n"));
        check("one good record and one outside: the whole order", refused(pair("_acme-challenge.mail.example.com", V1)
                + pair("_acme-challenge.evil.example.net", V2)));

        System.out.println("\n== A challenge's value");
        check("43 base64url characters", AcmeOrder.challengeValue(V1));
        check("not null, not shorter, not longer", !AcmeOrder.challengeValue(null) && !AcmeOrder.challengeValue(V1.substring(1))
                && !AcmeOrder.challengeValue(V1 + "A"));
        check("what is shown in the log: printable, at most 100 characters", AcmeOrder.shown("a\nbè" + "c".repeat(200)).startsWith("a?b?c")
                && AcmeOrder.shown("x".repeat(200)).length() == 103);

        System.out.println(failed == 0 ? "\nALL OK" : "\nFAILED: " + failed);
        if (failed > 0) System.exit(1);
    }
}
