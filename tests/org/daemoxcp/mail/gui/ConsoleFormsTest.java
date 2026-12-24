package org.daemoxcp.mail.gui;

import org.daemoxcp.mail.i18n.I18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * The console's forms (options 2 and 3) check a value as it was typed. A value with a space at its start or its end is
 * refused with its field's name, never trimmed. Certificate, key and chain: a path follows the same rule; a pasted PEM
 * keeps the line ends around it, which are the PEM's own text. The same rule in DaemoxCP Web.
 *
 * From a folder that links src/:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.ConsoleFormsTest
 */
public class ConsoleFormsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String PORT = "2096", HOST = "panel.example.net", PREFIX = "daemoxcp-mail-";
    static final String PEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

    static String edge(String field) {
        return I18n.tr("console.cfg.edgeSpaces", Map.of("field", I18n.tr(field)));
    }

    /** The one problem, or a text saying there were several or none. */
    static String only(List<String> p) {
        return p.size() == 1 ? p.get(0) : p.size() + " problems: " + p;
    }

    static List<String> panel(String port, String host, String prefix, String cert, String key, String chain) {
        return ModifyData.problems(new ModifyData.Typed(port, host, prefix, cert, key, chain));
    }

    static List<String> webmail(String domain, String port, String cert, String key, String chain) {
        return RoundcubeConfig.problems(new RoundcubeConfig.Typed(domain, port, cert, key, chain));
    }

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        System.out.println("== Option 2, as typed ==");
        check("a form as it should be: nothing to say (" + panel(PORT, HOST, PREFIX, "", "", "") + ")", panel(PORT, HOST, PREFIX, "", "", "").isEmpty());
        for (String how : List.of("end", "start")) {
            check("  the port with a space at its " + how + ": refused with its field's name", only(panel(spaced(PORT, how), HOST, PREFIX, "", "", "")).equals(edge("console.cfg.field.port")));
            check("  the host too", only(panel(PORT, spaced(HOST, how), PREFIX, "", "", "")).equals(edge("console.cfg.field.host")));
            check("  and the prefix", only(panel(PORT, HOST, spaced(PREFIX, how), "", "", "")).equals(edge("console.cfg.field.prefix")));
        }
        for (String port : new String[]{"", "0", "65536", "12a", "123456"}) check("port \"" + port + "\": refused", panel(port, HOST, PREFIX, "", "", "").size() == 1);
        check("everything empty: each one said (" + panel("", "", "", "", "", "").size() + ")", panel("", "", "", "", "", "").size() == 3);

        System.out.println("\n== Certificate, key and chain ==");
        check("a pasted PEM with its line ends around it: nothing to say", panel(PORT, HOST, PREFIX, "\n" + PEM + "\n", PEM + "\n", PEM + "\n\n").isEmpty());
        check("a path with a space at its end: refused with the field's name", only(panel(PORT, HOST, PREFIX, "/root/panel.crt ", "/root/panel.key", "")).equals(edge("console.cfg.certName")));
        check("  the key's at its start, the chain's: the same", only(panel(PORT, HOST, PREFIX, "/root/panel.crt", " /root/panel.key", "")).equals(edge("console.cfg.keyName"))
                && only(panel(PORT, HOST, PREFIX, "", "", "/root/chain.pem\t")).equals(edge("console.cfg.chainName")));
        check("a certificate without its key, a key without its certificate: said", only(panel(PORT, HOST, PREFIX, PEM, "", "")).equals(I18n.tr("console.cfg.keyNeeded"))
                && only(panel(PORT, HOST, PREFIX, "", PEM, "")).equals(I18n.tr("console.cfg.certNeeded")));

        System.out.println("\n== Option 3, as typed ==");
        String name = "webmail.example.net";
        check("a form as it should be, with and without a certificate", webmail(name, "8443", "", "", "").isEmpty()
                && webmail(name, "8443", "/root/webmail.pem", "/root/webmail.key", "/root/chain.pem").isEmpty());
        check("the example's name: not a name", only(webmail("webmail.example.com", "8443", "", "", "")).equals(I18n.tr("console.rc.domainExample")));
        check("no name, no port: both said", webmail("", "", "", "", "").size() == 2);
        check("a certificate without its key and the other way round: said", only(webmail(name, "8443", "/root/webmail.pem", "", "")).equals(I18n.tr("console.rc.keyNeeded"))
                && only(webmail(name, "8443", "", "/root/webmail.key", "")).equals(I18n.tr("console.rc.certNeeded")));
        check("a path with a space: refused", !webmail(name, "8443", "/root/webmail.pem ", "/root/webmail.key", "").isEmpty());

        System.out.println("\n== The sources ==");
        Path src = Path.of("src/main/java/org/daemoxcp/mail/gui");
        for (String form : List.of("ModifyData", "RoundcubeConfig")) {
            String s = Files.readString(src.resolve(form + ".java"));
            check(form + " trims nothing it checks or saves", !s.contains(".trim()") && !s.contains("getText().strip()"));
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static String spaced(String v, String how) {
        return how.equals("end") ? v + " " : " " + v;
    }
}
