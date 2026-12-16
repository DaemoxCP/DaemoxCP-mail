package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.daemoxcp.mail.util.Shell;

/**
 * The Postfix filter of the postfix-auth jail, measured with fail2ban-regex (Fail2banJailSetup.POSTFIX_FILTER).
 *
 * Until 16/12/2026 it named postfix/smtpd and postfix/submission/smtpd only, and took the mechanism as \w+: a password
 * guessed again and again on port 465 (postfix/smtps/smtpd) was never counted, nor one with CRAM-MD5 or DIGEST-MD5.
 * And it took the address as the LAST one in brackets on the line: Postfix logs the user name as it was typed
 * (measured on the VM), so a name like "x [198.51.100.7]: SASL LOGIN authentication failed" had the failure counted
 * against 198.51.100.7. Anyone could get any address banned.
 *
 *  1. Postfix's own failure lines, one at a time: ports 25, 587 and 465, the mechanisms LOGIN, PLAIN, CRAM-MD5,
 *     DIGEST-MD5 and NTLM (one the server does not offer), a client with a name, IPv6, a user name that names another
 *     address. Each one counted, with the address fail2ban itself takes (fail2ban-regex -o ip): the client's. Lines
 *     that are no failed password (a lost connection, a name that does not resolve, Dovecot's own failure): none.
 *  2. The old filter on the same lines: port 465 and the mechanisms with a hyphen missed, and the address named in
 *     the user name taken. That is the defect.
 *  3. At startup (refreshPostfixFilter): the panel's earlier filter, with either of its headers, rewritten with its
 *     rights; the second time nothing; a filter the administrator changed, and a missing one, left as they are.
 *  4. This server, with the panel started with this jar: its Postfix filter is not the earlier one any more, and
 *     the running postfix-auth jail has the new line (the start reloaded fail2ban).
 *
 * On the VM (fail2ban-regex is needed), with the panel started with this jar:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banPostfixFilterTest
 */
public class Fail2banPostfixFilterTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String REGEX = "/usr/local/bin/fail2ban-regex";
    static final Pattern LINES = Pattern.compile("Lines: (\\d+) lines, (\\d+) ignored, (\\d+) matched, (\\d+) missed");

    /** The address fail2ban itself takes from one line with that filter (-o ip), or "" if it takes none. */
    static String taken(Path dir, String filterText, String line) throws Exception {
        Path log = dir.resolve("one.log"), filter = dir.resolve("filter.conf");
        Files.writeString(log, line + "\n", StandardCharsets.UTF_8);
        Files.writeString(filter, filterText, StandardCharsets.UTF_8);
        // The summary first, to tell "nothing taken" from "fail2ban-regex did not run"
        Shell.Result sum = Shell.run(Duration.ofSeconds(60), REGEX, log.toString(), filter.toString());
        Matcher m = LINES.matcher(sum.output());
        if (!m.find()) throw new IllegalStateException("fail2ban-regex printed no summary: " + sum.outputTrim());
        if (Integer.parseInt(m.group(3)) == 0) return "";
        Shell.Result ip = Shell.run(Duration.ofSeconds(60), REGEX, "-o", "ip", log.toString(), filter.toString());
        if (!ip.success()) throw new IllegalStateException("fail2ban-regex -o ip failed: " + ip.outputTrim());
        return ip.outputTrim();
    }

    public static void main(String[] a) throws Exception {
        if (!Files.isExecutable(Path.of(REGEX))) {
            System.out.println("NOT RUN HERE: fail2ban-regex is missing (run it on the VM)");
            System.exit(2);
        }
        Path dir = Files.createTempDirectory("postfix-filter-");
        try {
            String day = "Dec 16 21:40:01 mail ";
            // {what, the line after the date and the host name, the address fail2ban must take}
            String[][] failures = {
                {"port 25, LOGIN", "postfix/smtpd[101]: warning: unknown[192.0.2.10]: SASL LOGIN authentication"
                        + " failed: UGFzc3dvcmQ6", "192.0.2.10"},
                {"port 587, PLAIN", "postfix/submission/smtpd[102]: warning: unknown[192.0.2.11]: SASL PLAIN authentication"
                        + " failed: , sasl_username=a@example.test", "192.0.2.11"},
                {"port 465, LOGIN", "postfix/smtps/smtpd[103]: warning: unknown[192.0.2.12]: SASL LOGIN authentication"
                        + " failed: UGFzc3dvcmQ6, sasl_username=a@example.test", "192.0.2.12"},
                {"CRAM-MD5", "postfix/submission/smtpd[104]: warning: unknown[192.0.2.13]: SASL CRAM-MD5 authentication"
                        + " failed: authentication failure", "192.0.2.13"},
                {"DIGEST-MD5 on 465", "postfix/smtps/smtpd[105]: warning: unknown[192.0.2.14]: SASL DIGEST-MD5"
                        + " authentication failed: authentication failure", "192.0.2.14"},
                {"NTLM, not offered", "postfix/submission/smtpd[106]: warning: unknown[192.0.2.15]: SASL NTLM authentication"
                        + " failed: Invalid authentication mechanism: 'NTLM', sasl_username=x", "192.0.2.15"},
                {"a client with a name", "postfix/smtpd[107]: warning: mx-1.example.test[192.0.2.16]: SASL LOGIN"
                        + " authentication failed: UGFzc3dvcmQ6", "192.0.2.16"},
                {"IPv6", "postfix/submission/smtpd[108]: warning: unknown[2001:db8::17]: SASL LOGIN authentication"
                        + " failed: UGFzc3dvcmQ6", "2001:db8::17"},
                // As Postfix logged it on the VM for a name sent as "x [198.51.100.7]: SASL LOGIN authentication failed"
                {"a user name that names another address", "postfix/submission/smtpd[113]: warning: localhost[192.0.2.18]:"
                        + " SASL PLAIN authentication failed: (reason unavailable), sasl_username=x [198.51.100.7]: SASL"
                        + " LOGIN authentication failed", "192.0.2.18"},
            };
            String[][] others = {
                {"a lost connection after AUTH", "postfix/submission/smtpd[109]: lost connection after AUTH from unknown[192.0.2.20]"},
                {"a name that does not resolve", "postfix/smtpd[110]: warning: hostname x.example.test does not resolve to address 192.0.2.21"},
                {"Dovecot's own failure", "dovecot[111]: auth: sql(a@example.test,192.0.2.22): Password mismatch"},
                {"a sign-in that worked", "postfix/submission/smtpd[112]: 4ABC: client=unknown[192.0.2.23], sasl_method=PLAIN, sasl_username=a@example.test"},
            };

            System.out.println("== 1. The filter, line by line ==");
            for (String[] f : failures) {
                String got = taken(dir, Fail2banJailSetup.POSTFIX_FILTER, day + f[1]);
                check(f[0] + ": counted against " + f[2] + (got.equals(f[2]) ? "" : " (fail2ban took [" + got + "])"),
                        got.equals(f[2]));
            }
            for (String[] o : others) check(o[0] + ": not counted", taken(dir, Fail2banJailSetup.POSTFIX_FILTER, day + o[1]).isEmpty());

            System.out.println("\n== 2. The old filter, on the same lines ==");
            String old = "# DaemoxCP Mail - Postfix SASL filter\n" + Fail2banJailSetup.POSTFIX_FILTER_BEFORE;
            check("port 465: missed (the defect)", taken(dir, old, day + failures[2][1]).isEmpty());
            check("CRAM-MD5: missed (the defect)", taken(dir, old, day + failures[3][1]).isEmpty());
            check("port 25 counted, as it always was", taken(dir, old, day + failures[0][1]).equals("192.0.2.10"));
            check("the user name's address taken, not the client's (the defect)",
                    taken(dir, old, day + failures[8][1]).equals("198.51.100.7"));

            System.out.println("\n== 3. At startup ==");
            Path file = dir.resolve("postfix-sasl.conf");
            for (String head : new String[] {"# Mail Panel - Postfix SASL Filter", "# DaemoxCP Mail - Postfix SASL filter"}) {
                Files.writeString(file, head + "\n" + Fail2banJailSetup.POSTFIX_FILTER_BEFORE, StandardCharsets.UTF_8);
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
                boolean changed = Fail2banJailSetup.refreshPostfixFilter(file);
                check("the panel's earlier filter (" + head + "): rewritten", changed
                        && Files.readString(file).equals(Fail2banJailSetup.POSTFIX_FILTER));
                check("  still rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).equals("rw-r--r--"));
                check("  the second time nothing", !Fail2banJailSetup.refreshPostfixFilter(file));
            }
            String mine = "# my filter\n" + Fail2banJailSetup.POSTFIX_FILTER_BEFORE.replace("ignoreregex =", "ignoreregex = 192\\.0\\.2\\.1");
            Files.writeString(file, mine, StandardCharsets.UTF_8);
            check("a filter the administrator changed: left as it is",
                    !Fail2banJailSetup.refreshPostfixFilter(file) && Files.readString(file).equals(mine));
            Files.delete(file);
            check("no filter: none made here (the jails' set-up makes it)",
                    !Fail2banJailSetup.refreshPostfixFilter(file) && !Files.exists(file));

            System.out.println("\n== 4. This server ==");
            Path real = Path.of("/usr/local/etc/fail2ban/filter.d", Fail2banJailSetup.POSTFIX_FILTER_NAME);
            if (!Files.isRegularFile(real)) {
                System.out.println("  (no Postfix filter on this server: nothing to check)");
            } else {
                String now = Files.readString(real, StandardCharsets.UTF_8);
                int end = now.indexOf('\n');
                String body = now.startsWith("#") && end >= 0 ? now.substring(end + 1) : now;
                check("its filter is not the panel's earlier one (the panel's start brings it up to date)",
                        !body.equals(Fail2banJailSetup.POSTFIX_FILTER_BEFORE));
                if (now.equals(Fail2banJailSetup.POSTFIX_FILTER)) {
                    Shell.Result jail = Shell.run(Duration.ofSeconds(30), "/usr/local/bin/fail2ban-client", "get",
                            "postfix-auth", "failregex");
                    check("the running postfix-auth jail has the new line (fail2ban reloaded)",
                            jail.success() && jail.output().contains("postfix(?:/"));
                }
            }
        } finally {
            try (var s = Files.list(dir)) { for (Path p : s.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(dir);
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
