package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.AcmeUser;
import org.daemoxcp.mail.security.Fail2banJailSetup;
import org.daemoxcp.mail.security.Fail2banManager;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The Paths page's list on a server with everything installed: every file and folder it names is there (27/12/2026,
 * PanelPaths). Two of Roundcube's logs had a name it does not write, and two entries were of a folder nothing makes: the
 * page showed them as missing on every server. acme.sh comes with the first automatic certificate: on a server without
 * it the page names where it will be, and says that it is not there. And the filter each mail jail has now, which the diagnosis looks for.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelPathsTest     (root, on the VM)
 */
public class PanelPathsTest {

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        if (!Files.isRegularFile(Path.of("/usr/local/etc/fail2ban/jail.d/mail.local"))) {
            System.out.println("NOT RUN HERE: a server without the mail services");
            System.exit(2);
        }
        I18n.setProcessLanguage("en");
        // The panel's own database is in the folder it starts from
        String panel = "/home/panel/database/daemoxcp-mail.db";
        JSONArray categories = PanelPaths.categories(new Fail2banManager().setup);
        int all = 0;
        boolean acme = AcmeUser.layout() != null;
        for (Object c : categories) for (Object o : ((JSONObject) c).getJSONArray("entries")) {
            JSONObject e = (JSONObject) o;
            String path = e.getString("path");
            all++;
            check(e.getString("label") + ": " + e.getString("description"), !e.getString("label").startsWith("server.") && !e.getString("description").startsWith("server."));
            if (path.endsWith("/database/daemoxcp-mail.db")) check("  " + panel, Files.exists(Path.of(panel)));
            // Written at Roundcube's first error: a server without one has the folder, and the name is the one rotated
            else if (path.endsWith("/logs/errors.log") && !e.getBoolean("exists"))
                check("  " + path + ": no error yet, the name the rotation has", Files.readString(Path.of("/usr/local/etc/newsyslog.conf.d/roundcube.conf")).contains(path));
            else if (!acme && java.util.Set.of(AcmeUser.HOME, AcmeUser.SCRIPT, AcmeUser.CERT_HOME).contains(path))
                check("  " + path + ": no acme.sh on this server, and the page says it is not there", !e.getBoolean("exists"));
            else check("  " + path + " is there", e.getBoolean("exists"));
        }
        check("every category (" + categories.length() + ") and entry (" + all + ")", categories.length() == 8 && all >= 33);

        for (String jail : new String[] {"dovecot", "postfix-auth", "roundcube-auth", "rspamd"})
            check(jail + "'s filter: " + Fail2banJailSetup.filterOf(jail), Fail2banJailSetup.filterThere(Fail2banJailSetup.filterOf(jail)));
        check("a filter that is not there", !Fail2banJailSetup.filterThere("not-there"));
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
