package org.daemoxcp.mail.system;

import java.util.List;
import java.util.Map;

/**
 * What fail2ban reads in all of its files ({@code fail2ban-client -d}), read by {@link JailDump}: the lines are the ones
 * fail2ban 1.1.1 printed on 29/12/2026, with other addresses. DaemoxCP Web and DaemoxCP Mail have this same test.
 *
 * java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.JailDumpTest
 */
public class JailDumpTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String DUMP = """
            ['set', 'syslogsocket', 'auto']
            ['set', 'dbpurgeage', '1d']
            ['add', 'dovecot', 'polling']
            ['set', 'dovecot', 'usedns', 'warn']
            ['set', 'dovecot', 'prefregex', '^(?:\\\\[\\\\])?\\\\s*it\\'s <F-CONTENT>.+</F-CONTENT>$']
            ['set', 'dovecot', 'maxretry', 5]
            ['set', 'dovecot', 'findtime', '10m']
            ['set', 'dovecot', 'bantime', '-1']
            ['set', 'dovecot', 'addignoreip', '127.0.0.1/8', '2001:db8:1:2::/64']
            ['set', 'dovecot', 'ignorecommand', '']
            ['add', 'dovecot-more', 'polling']
            ['set', 'dovecot-more', 'maxretry', 7]
            ['set', 'dovecot-more', 'addignoreip', '127.0.0.1/8', '198.51.100.7']
            ['start', 'dovecot']
            """;

    public static void main(String[] args) {
        Map<String, List<String>> d = JailDump.of(DUMP, "dovecot");
        check("a number and a time, as they are written", d != null && d.get("maxretry").equals(List.of("5")) && d.get("findtime").equals(List.of("10m")) && d.get("bantime").equals(List.of("-1")));
        check("the addresses, each apart", d.get("addignoreip").equals(List.of("127.0.0.1/8", "2001:db8:1:2::/64")));
        check("an empty value is there, and is empty", d.get("ignorecommand").equals(List.of("")));
        check("a jail whose name begins like another's is another", JailDump.of(DUMP, "dovecot-more").get("maxretry").equals(List.of("7")));
        check("a jail it does not start: not there", JailDump.of(DUMP, "postfix") == null && JailDump.of("", "dovecot") == null);
        check("the jails", JailDump.jails(DUMP).equals(List.of("dovecot", "dovecot-more")));
        check("the never banned ones of every jail, once each", JailDump.neverBanned(DUMP).equals(List.of("127.0.0.1/8", "2001:db8:1:2::/64", "198.51.100.7")));
        check("  none without a jail", JailDump.neverBanned("['set', 'syslogsocket', 'auto']\n").isEmpty());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
