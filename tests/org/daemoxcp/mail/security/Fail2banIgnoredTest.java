package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * The always allowed addresses written in a jail's section (Fail2banJailSettings.withIgnored, sameAddress), and what the
 * Fail2ban page says when something did not happen. Until 27/12/2026 10.0.0.1 was not saved when 10.0.0.10 was there, a
 * jail without a section was skipped in silence, and a section's first ignoreip line lost [DEFAULT]'s addresses.
 *
 * <p>It changes nothing on the server.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banIgnoredTest
 */
public class Fail2banIgnoredTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String FILE = "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 198.51.100.7\n\n[dovecot]\nenabled = true\nignoreip = 10.0.0.10\nmaxretry = 5\n\n[postfix-auth]\nenabled = true\n";
    static final List<String> FORCE = List.of("127.0.0.0/8", "::1", "198.51.100.7");

    static String line(String file, String jail) {
        boolean in = false;
        for (String l : file.split("\n")) {
            if (l.startsWith("[")) in = l.equals("[" + jail + "]");
            else if (in && l.startsWith("ignoreip")) return l;
        }
        return "none";
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== The same address, however it is written ==");
        check("a network's own number and an address of it with the same length", Fail2banJailSettings.sameAddress("127.0.0.0/8", "127.0.0.1/8"));
        check("  /32 and /128 are one address", Fail2banJailSettings.sameAddress("10.0.0.1/32", "10.0.0.1") && Fail2banJailSettings.sameAddress("2001:db8::1", "2001:db8::1/128"));
        check("  IPv6 in its two forms", Fail2banJailSettings.sameAddress("2001:db8:0:0::1", "2001:DB8::1") && Fail2banJailSettings.sameAddress("2001:db8::/64", "2001:db8:0:0:5::/64"));
        check("10.0.0.1 is not 10.0.0.10, nor a network of another length, nor the other family",
                !Fail2banJailSettings.sameAddress("10.0.0.10", "10.0.0.1") && !Fail2banJailSettings.sameAddress("10.0.0.0/24", "10.0.0.0/16")
                && !Fail2banJailSettings.sameAddress("10.0.0.0/24", "10.0.0.0") && !Fail2banJailSettings.sameAddress("::1", "127.0.0.1"));

        System.out.println("\n== What fail2ban answers, without its English sentences ==");
        check("nothing ignored: an empty list", Fail2banJailSettings.ignoredIn("No IP address/network is ignored").isEmpty() && Fail2banJailSettings.ignoredIn(null).isEmpty());
        check("  an address, a network and a name", Fail2banJailSettings.ignoredIn("These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n|- ::1\n`- office.example.net")
                .equals(List.of("127.0.0.0/8", "::1", "office.example.net")));
        check("  an answer that failed is shown as it is, not as an empty list", Fail2banLiveState.listed("(error: no answer)", Fail2banJailSettings::ignoredIn).equals("(error: no answer)")
                && Fail2banLiveState.listed("(error: no answer)", Fail2banManager::pathsIn).equals("(error: no answer)"));
        check("  the files, one after the other", Fail2banLiveState.listed("Current monitored log file(s):\n|- /var/log/maillog\n`- /var/log/other.log", Fail2banManager::pathsIn)
                .equals("/var/log/maillog, /var/log/other.log"));

        System.out.println("\n== Added ==");
        String f = Fail2banJailSettings.withIgnored(FILE, "dovecot", "10.0.0.1", true, FORCE);
        check("beside an address that begins with it: " + line(f, "dovecot"), line(f, "dovecot").equals("ignoreip = 10.0.0.10 10.0.0.1"));
        check("  nothing else changed", f.equals(FILE.replace("ignoreip = 10.0.0.10\n", "ignoreip = 10.0.0.10 10.0.0.1\n")));
        check("  a second time: the same file", Fail2banJailSettings.withIgnored(f, "dovecot", "10.0.0.1", true, FORCE).equals(f)
                && Fail2banJailSettings.withIgnored(f, "dovecot", "10.0.0.1/32", true, FORCE).equals(f));
        f = Fail2banJailSettings.withIgnored(FILE, "postfix-auth", "203.0.113.9", true, FORCE);
        check("a section without the line: the addresses in force stay: " + line(f, "postfix-auth"),
                line(f, "postfix-auth").equals("ignoreip = 127.0.0.0/8 ::1 198.51.100.7 203.0.113.9"));
        check("  in its section, [DEFAULT] and the other jail as they were", line(f, "DEFAULT").equals(line(FILE, "DEFAULT")) && line(f, "dovecot").equals("ignoreip = 10.0.0.10"));
        f = Fail2banJailSettings.withIgnored(FILE, "rspamd", "203.0.113.9", true, FORCE);
        check("a jail without a section: one is made at the end", f.startsWith(FILE) && f.endsWith("\n[rspamd]\nignoreip = 127.0.0.0/8 ::1 198.51.100.7 203.0.113.9\n"));
        check("  and in an empty file", Fail2banJailSettings.withIgnored("", "rspamd", "203.0.113.9", true, List.of()).equals("[rspamd]\nignoreip = 203.0.113.9\n"));
        check("a file that ends at the section's name", Fail2banJailSettings.withIgnored("[a]", "a", "10.1.1.1", true, List.of()).equals("[a]\nignoreip = 10.1.1.1"));

        System.out.println("\n== Removed ==");
        String two = FILE.replace("10.0.0.10\n", "10.0.0.10 10.0.0.1, 2001:db8::/64\n");
        f = Fail2banJailSettings.withIgnored(two, "dovecot", "10.0.0.1", false, FORCE);
        check("only that one: " + line(f, "dovecot"), line(f, "dovecot").equals("ignoreip = 10.0.0.10 2001:db8::/64"));
        f = Fail2banJailSettings.withIgnored(FILE, "dovecot", "10.0.0.10", false, FORCE);
        check("the last one: an empty list, so that [DEFAULT]'s does not come back by itself: " + line(f, "dovecot"), line(f, "dovecot").equals("ignoreip = "));
        f = Fail2banJailSettings.withIgnored(FILE, "postfix-auth", "198.51.100.7", false, FORCE);
        check("one that came from [DEFAULT]: the jail gets a list without it: " + line(f, "postfix-auth"), line(f, "postfix-auth").equals("ignoreip = 127.0.0.0/8 ::1"));
        check("one that is not there: the same file", Fail2banJailSettings.withIgnored(FILE, "dovecot", "10.9.9.9", false, FORCE).equals(FILE));

        System.out.println("\n== In the sources: \"done\" only when it is ==");
        Path src = Path.of("src/main/java/org/daemoxcp/mail/security");
        String settings = Files.readString(src.resolve("Fail2banJailSettings.java")), manager = Files.readString(src.resolve("Fail2banManager.java")),
                bans = Files.readString(src.resolve("Fail2banBans.java"));
        check("the values given to every jail leave recidive's", settings.contains("if (jail.equals(\"recidive\")) continue;"));
        check("start and stop look at the service", manager.contains("action.success = isRunning();") && manager.contains("action.success = !isRunning();"));
        check("the end of a ban that is not there is refused, and what still keeps an address out is looked for after it", bans.contains("throw refused(\"notBanned\"")
                && bans.indexOf("return banned().bans()") > bans.indexOf("\"unban\", address"));
        for (String l : List.of("en", "it")) {
            I18n.setCurrent(l);
            check(l + ": the kind of an address in the reader's language", AutoDns.kindWord(new JSONObject().put("type", "alias")).equals(I18n.tr("server.adns.kind.alias"))
                    && AutoDns.kindWord(new JSONObject().put("type", "mailbox")).equals(I18n.tr("server.adns.kind.mailbox"))
                    && !I18n.tr("server.adns.kind.mailbox").equals("server.adns.kind.mailbox"));
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
