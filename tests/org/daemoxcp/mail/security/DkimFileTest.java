package org.daemoxcp.mail.security;

import org.daemoxcp.mail.security.DkimFile.Key;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A new key in a dkim_signing.conf somebody changed by hand (DkimFile, 29/12/2026): only that domain's path and selector change.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.DkimFileTest
 */
public class DkimFileTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String FOLDER = "/var/db/rspamd/dkim";

    static final String THEIRS = """
            # mine: { not a brace that counts
            enabled = true;
            sign_local = true; # "a quote
            domain {
                example.net {
                    path = "/var/db/rspamd/dkim/example.net.a1.key";
                    selector = "a1";
                }
                # an elliptic key of my own
                example.org {
                    selectors [ { path = "/root/keys/org.key"; selector = "own"; } ]
                }
                "example.com" { selector = 'c1'; path = '/var/db/rspamd/dkim/example.com.c1.key'; use_domain = "header"; }
            }
            sign_networks = "/usr/local/etc/rspamd/mine.map";
            """;

    static Map<String, Key> keys(String... all) {
        Map<String, Key> m = new LinkedHashMap<>();
        for (String s : all) {
            String[] p = s.split(" ");
            m.put(p[0], new Key(FOLDER + "/" + p[0] + "." + p[1] + ".key", p[1]));
        }
        return m;
    }

    public static void main(String[] a) {
        Map<String, Key> same = keys("example.net a1", "example.com c1");
        same.put("example.org", new Key("/root/keys/org.key", "own"));
        String out = DkimFile.merged(THEIRS, same, FOLDER);
        check("the keys that are there: the same text, but for the quotes of one value", out != null && out.equals(THEIRS.replace("'c1'", "\"c1\"")
                .replace("'/var/db/rspamd/dkim/example.com.c1.key'", "\"/var/db/rspamd/dkim/example.com.c1.key\"")));

        Map<String, Key> next = new LinkedHashMap<>(same);
        next.putAll(keys("example.net a2"));
        out = DkimFile.merged(THEIRS, next, FOLDER);
        check("a new key of one domain: its path and its selector", out != null && out.contains("example.net.a2.key") && out.contains("selector = \"a2\"") && !out.contains("a1")
                && out.contains("# an elliptic key of my own") && out.contains("use_domain = \"header\"") && out.endsWith("sign_networks = \"/usr/local/etc/rspamd/mine.map\";\n"));

        next.putAll(keys("example.test t1"));
        out = DkimFile.merged(THEIRS, next, FOLDER);
        check("a new domain goes at the end of the list, before its brace", out != null && out.contains("use_domain = \"header\"; }\n    example.test {\n        path = \"" + FOLDER
                + "/example.test.t1.key\";\n        selector = \"t1\";\n    }\n}\nsign_networks"));

        next.remove("example.net");
        next.remove("example.com");
        out = DkimFile.merged(THEIRS, next, FOLDER);
        check("a domain no longer here: its block goes only when it is as the panel writes it", out != null && !out.contains("example.net") && out.contains("\"example.com\" {")
                && out.contains("domain {\n    # an elliptic key"));

        check("a file without the list, with two, or with a brace missing: not touched", DkimFile.merged("enabled = true;\n", same, FOLDER) == null
                && DkimFile.merged(THEIRS + "domain { }\n", same, FOLDER) == null && DkimFile.merged(THEIRS.replace("}\nsign_networks", "sign_networks"), same, FOLDER) == null);
        check("a domain twice, or a block with two paths: not touched", DkimFile.merged(THEIRS.replace("example.org {", "example.net {"), same, FOLDER) == null
                && DkimFile.merged(THEIRS.replace("selector = \"a1\";", "selector = \"a1\"; path = \"/x\";"), same, FOLDER) == null);
        out = DkimFile.merged("domain {\n}\n", keys("example.net a1"), FOLDER);
        check("an empty list takes the first one", ("domain {\n" + DkimFile.block("example.net", keys("example.net a1").get("example.net")) + "}\n").equals(out));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
