package org.daemoxcp.mail.system;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What of somebody else's stands in the way of an installation (InTheWay): the programs on the ports it needs, read from
 * sockstat, and the packages FreeBSD would remove, read from what "pkg install -n" says. On FreeBSD the real programs too.
 */
public class InTheWayTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String SOCKSTAT = """
            USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
            www      httpd       2211  4 tcp46  *:443                 *:*
            root     httpd       2210  4 tcp46  *:443                 *:*
            root     sendmail    1100  3 tcp4   127.0.0.1:25          *:*
            _smtpd   smtpd       1300  6 tcp6   ::1:587               *:*
            root     master      1400 13 tcp4   *:465                 *:*
            root     smtpd       1401  6 tcp4   *:465                 *:*
            unbound  local-unbo  900   3 udp4   127.0.0.1:53          *:*
            root     my program  901   ? tcp4   192.0.2.7:3306        *:*
            """;

    static final String PKG = """
            Updating FreeBSD-ports repository catalogue...
            The following 9 package(s) will be affected (of 0 checked):

            Installed packages to be REMOVED:
            \tmariadb114-client: 11.4.9
            \tmariadb114-server: 11.4.9
            \tpostfix: 3.10.6,1

            New packages to be INSTALLED:
            \tmysql84-client: 8.4.7 [FreeBSD-ports]
            \tpostfix-mysql: 3.10.6,1 [FreeBSD-ports]

            Installed packages to be UPGRADED:
            \tcurl: 8.23.0 -> 8.24.0 [FreeBSD-ports]

            Installed packages to be REINSTALLED:
            \tpy311-pip-26.1_2 [FreeBSD-ports] (options changed)

            Number of packages to be removed: 3
            """;

    public static void main(String[] args) {
        List<InTheWay.Need> needs = List.of(new InTheWay.Need(Set.of(443, 8443), Set.of("nginx")), new InTheWay.Need(Set.of(25, 465, 587), Set.of("master", "sendmail")),
                new InTheWay.Need(Set.of(3306, 53), Set.of("mysqld")));
        List<String> taken = InTheWay.ports(SOCKSTAT, needs);
        check("held by others, by name, in order: " + taken, taken.equals(List.of("443 (httpd)", "587 (smtpd)", "3306 (my program)")));
        check("  the installation's own are not, one of them is enough", InTheWay.ports(SOCKSTAT, List.of(new InTheWay.Need(Set.of(443), Set.of("httpd")))).isEmpty());
        check("nothing listens, or nothing was read: nothing in the way", InTheWay.ports("", needs).isEmpty());
        check("pf's rules in another file than /etc/pf.conf (pf_rules in rc.conf): which", "/usr/local/etc/pf.conf".equals(InTheWay.otherRules("/usr/local/etc/pf.conf\n")));
        check("  /etc/pf.conf, however it is written, or nothing: none", InTheWay.otherRules("/etc/pf.conf\n") == null
                && InTheWay.otherRules("/etc//pf.conf") == null && InTheWay.otherRules("") == null);
        String open = SOCKSTAT + """
                root     ntpd         70 20 udp4   *:123                 *:*
                root     syslogd      71  6 udp6   *:514                 *:*
                node     node        800 18 tcp46  *:3000                *:*
                node     node        800 19 tcp4   127.0.0.1:3001        *:*
                redis    redis-serve 801  6 tcp6   [::1]:6379            *:*
                ?        ?             ?  ? udp4   *:51820               *:*
                bind     named       802 21 udp4   192.0.2.7:53          *:*
                bind     named       802 22 tcp4   192.0.2.7:53          *:*
                """;
        List<String> closed = InTheWay.closed(open, Set.of(22, 443, 465, 587, 8443));
        check("what pf keeps the network from reaching: not what answers this server alone, nor who only asks: " + closed,
                closed.equals(List.of("53 (named, named, udp)", "3000 (node)", "3306 (my program)", "51820 (kernel, udp)")));
        check("  a port let in is not among them", !InTheWay.closed(open, Set.of(3000)).toString().contains("node"));
        List<String> gone = InTheWay.removed(PKG);
        check("the packages pkg says it removes: " + gone, gone.equals(List.of("mariadb114-client", "mariadb114-server", "postfix")));
        check("nothing to remove", InTheWay.removed("The following 1 package(s) will be affected (of 0 checked):\n\nNew packages to be INSTALLED:\n\tpv: 1.10.3\n").isEmpty());
        Map<String, String> coming = InTheWay.coming(PKG);
        check("what comes, with its version: new, newer, put in again: " + coming,
                coming.equals(Map.of("mysql84-client", "8.4.7", "postfix-mysql", "3.10.6,1", "curl", "8.24.0", "py311-pip", "26.1_2")));
        Map<String, String> owners = InTheWay.owners("mariadb114-client /usr/local/bin/mysql\ncurl /usr/local/bin/curl\nother /usr/local/share/with a space\n");
        check("the same file in a package that is here: that one would go", InTheWay.sameFiles("/usr/local/bin/mysql\n/usr/local/bin/curl\n/usr/local/lib/new.so\n",
                owners, coming.keySet()).equals(Set.of("mariadb114-client")));
        check("  a name with a space too", InTheWay.sameFiles("/usr/local/share/with a space\n", owners, coming.keySet()).equals(Set.of("other")));
        if (System.getProperty("os.name").equals("FreeBSD")) {
            List<String> ssh = InTheWay.ports(List.of(new InTheWay.Need(Set.of(22), Set.of("nobody's"))));
            check("the real sockstat: who has port 22: " + ssh, ssh.size() == 1 && ssh.get(0).startsWith("22 (sshd"));
            // MySQL and MariaDB hold the same files: with one of them here, the other's installation would remove it.
            if (java.nio.file.Files.exists(java.nio.file.Path.of("/usr/local/libexec/mysqld"))) {
                List<String> real = InTheWay.removed(List.of("mariadb114-server"), p -> false);
                check("the real pkg: MariaDB in place of the MySQL that is here: " + real, real.stream().anyMatch(p -> p.matches("mysql[0-9]+-server")));
                check("  and nothing was removed", java.nio.file.Files.exists(java.nio.file.Path.of("/usr/local/libexec/mysqld")));
                check("the real pkg: a package that stands in nobody's way", InTheWay.removed(List.of("tree"), p -> false).isEmpty());
            }
        }
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
