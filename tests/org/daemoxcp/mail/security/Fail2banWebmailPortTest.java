package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * A ban of the webmail's jail closes the port the webmail listens on (Fail2banJailSetup.withWebmailPorts, 25/12/2026):
 * until then it closed 80 and 443 only, and the webmail is on 8443. The file the panel writes, the file of a server
 * set up before, another port, the ports an administrator chose, a file that is not there. Then, on a server with
 * fail2ban, that the real file and pf's own rule agree. It changes nothing on the server.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banWebmailPortTest
 */
public class Fail2banWebmailPortTest {

    static int failures = 0;

    static final String BEFORE = """
            [postfix-auth]
            port = smtp,465,submission
            action = pf[name=postfix, port="smtp,465,submission"]

            [roundcube-auth]
            enabled = true
            port = http,https
            filter = roundcube-auth
            bantime = 3600
            action = pf[name=roundcube, port="http,https"]

            [rspamd]
            port = http,https
            action = pf[name=rspamd, port="11334"]
            """;

    public static void main(String[] args) throws Exception {
        System.out.println("== The text ==");
        String now = Fail2banJailSetup.withWebmailPorts(BEFORE, "8443");
        check("the webmail's port in both lines", now.contains("port = http,https,8443\nfilter = roundcube-auth")
                && now.contains("action = pf[name=roundcube, port=\"http,https,8443\"]"));
        check("the other jails as they were", now.contains("[rspamd]\nport = http,https\n") && now.contains("port = smtp,465,submission"));
        check("nothing else changed", now.replace(",8443", "").equals(BEFORE));
        check("the second time nothing", Fail2banJailSetup.withWebmailPorts(now, "8443").equals(now));
        check("another port takes the place of the one before", Fail2banJailSetup.withWebmailPorts(now, "2053").equals(now.replace("8443", "2053")));
        check("on 443: the two ports, no third", Fail2banJailSetup.withWebmailPorts(now, "443").equals(BEFORE));
        for (String odd : new String[] {"", "abc", "8443; pass", "844300"})
            check("a port that is not one (" + odd + "): left as it is", Fail2banJailSetup.withWebmailPorts(BEFORE, odd).equals(BEFORE));
        String mine = BEFORE.replace("port = http,https\nfilter", "port = http,https,9000:9100\nfilter")
                .replace("port=\"http,https\"", "port=\"0:65535\"");
        check("ports an administrator chose stay", Fail2banJailSetup.withWebmailPorts(mine, "8443").equals(mine));

        System.out.println("\n== The file, at startup ==");
        Path dir = Files.createTempDirectory("f2b-webmail-");
        Path file = dir.resolve("mail.local");
        try {
            check("no file: none made", !Fail2banJailSetup.refreshWebmailPorts(file, "8443") && !Files.exists(file));
            Files.writeString(file, BEFORE);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
            check("a server set up before: rewritten", Fail2banJailSetup.refreshWebmailPorts(file, "8443") && Files.readString(file).equals(now));
            check("  still rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).equals("rw-r--r--"));
            check("  the second time nothing", !Fail2banJailSetup.refreshWebmailPorts(file, "8443"));
        } finally {
            Files.deleteIfExists(file);
            Files.delete(dir);
        }

        System.out.println("\n== This server ==");
        Path real = Path.of("/usr/local/etc/fail2ban/jail.d/mail.local");
        org.daemoxcp.mail.util.Shell.Result rules = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(10),
                "/sbin/pfctl", "-a", "f2b/roundcube", "-sr");
        if (!Files.isReadable(real) || !rules.success() || rules.outputTrim().isEmpty()) {
            System.out.println("  (no webmail jail at work on this server: nothing to check)");
        } else {
            String text = Files.readString(real);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("name=roundcube, port=\"http,https,([0-9]+)\"").matcher(text);
            check("the real file names the webmail's port", m.find());
            check("  and pf's rule closes it", rules.output().contains("port = " + m.group(1)));
        }

        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }
}
