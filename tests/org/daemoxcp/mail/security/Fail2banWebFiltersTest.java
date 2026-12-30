package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What each jail's filter counts, measured with fail2ban-regex on lines as the programs write them. Found on 27/12/2026
 * comparing the page's words with the code: a wrong password tried on the webmail, or on Rspamd's page, was never
 * counted, and Postfix's level "Medium" (postfix[mode=more]) and its "DDoS" (mode=ddos) leave the wrong passwords out.
 *  1. The webmail: every form of Roundcube's failed sign-in counted against the client's own address, whatever the user
 *     name says; a good sign-in and any other line not; the earlier filter took nothing (the defect);
 *  2. Rspamd's page: the same;
 *  3. Postfix and Dovecot: every level the page offers counts a wrong password, and what the page says beside it; the two
 *     that did not are no longer offered;
 *  4. at the start: the webmail's filter written beside the package's, never over it, once; the panel's earlier Rspamd
 *     filter replaced; an administrator's own left; postfix[mode=more] turned into mode=extra in the postfix-auth section
 *     only, once, with a copy of the file; the installation does not bring it back;
 *  5. this server, with the panel started with this jar.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banWebFiltersTest     (on the VM, from the
 *   folder that has src/)
 */
public class Fail2banWebFiltersTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String REGEX = "/usr/local/bin/fail2ban-regex";
    static final Pattern LINES = Pattern.compile("Lines: (\\d+) lines, (\\d+) ignored, (\\d+) matched, (\\d+) missed");

    /**
     * The addresses fail2ban takes from the lines, with a filter's file or a name with its options. A name alone would be
     * looked for among the jails first, and jail.conf has one called postfix, which needs options it does not have here.
     */
    static List<String> taken(Path dir, String filter, String... lines) throws Exception {
        if (!filter.contains("/")) filter = "filter.d/" + filter;
        Path log = dir.resolve("lines.log");
        Files.writeString(log, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
        Shell.Result sum = Shell.run(Duration.ofSeconds(60), REGEX, log.toString(), filter);
        Matcher m = LINES.matcher(sum.output());
        if (!m.find()) throw new IllegalStateException("fail2ban-regex printed no summary: " + sum.outputTrim());
        if (Integer.parseInt(m.group(3)) == 0) return List.of();
        Shell.Result ip = Shell.run(Duration.ofSeconds(60), REGEX, "-o", "ip", log.toString(), filter);
        if (!ip.success()) throw new IllegalStateException("fail2ban-regex -o ip failed: " + ip.outputTrim());
        return new ArrayList<>(ip.outputTrim().lines().map(String::trim).filter(s -> !s.isEmpty()).toList());
    }

    static String file(Path dir, String name, String text) throws Exception {
        Path f = dir.resolve(name);
        Files.writeString(f, text, StandardCharsets.UTF_8);
        return f.toString();
    }

    static final String DAY = "[27-Dec-2026 13:05:35 +0000]: ";
    static final String END = " in session a1b2c3d4e5 (error: 0)";

    static final String[] WEBMAIL_FAILURES = {
            DAY + "<a1b2c3d4> Failed login for u@w.test from 192.0.2.11" + END,
            DAY + "<a1b2c3d4> Failed login for u@w.test from 2001:db8::11" + END,
            DAY + "<a1b2c3d4> Failed login for u@w.test from 192.0.2.12 in session a1b2c3d4e5 (error: -1)",
            // The user name as it was typed: it names somebody else, with the whole end of a line
            DAY + "<a1b2c3d4> Failed login for x from 198.51.100.7 in session z (error: 0) from 192.0.2.14" + END,
            DAY + "<a1b2c3d4> Failed login for x from 198.51.100.7 (X-Real-IP: 198.51.100.7) from 192.0.2.15" + END,
    };
    static final List<String> WEBMAIL_TAKEN = List.of("192.0.2.11", "2001:db8::11", "192.0.2.12", "192.0.2.14", "192.0.2.15");
    /**
     * What a user name with new lines in it writes: a whole false line between the two halves of the true one. Roundcube
     * takes the tags out of a name (strip_tags) and leaves "<" only before a space.
     */
    static final String[] WEBMAIL_FORGED = {
            DAY + "<a1b2c3d4> Failed login for x",
            DAY + "Failed login for y from 198.51.100.7 in session q (error: 0)",
            DAY + "< a1b2c3d4> Failed login for y from 198.51.100.7 in session q (error: 0)",
            "[]: Failed login for y from 198.51.100.7 in session q (error: 0)",
            "z from 192.0.2.17" + END,
    };
    static final String[] WEBMAIL_OTHERS = {
            DAY + "<a1b2c3d4> Successful login for u@w.test (ID: 1) from 192.0.2.21 in session a1b2c3d4e5",
            DAY + "<a1b2c3d4> Successful login for Failed login for x (ID: 1) from 192.0.2.22 in session a1b2c3d4e5",
            "192.0.2.23 - - [27/Dec/2026:13:05:35 +0000] \"POST /?_task=login HTTP/2.0\" 401 1",
    };

    /** The panel's webmail filter until 27/12/2026, word for word. */
    static final String WEBMAIL_BEFORE = """
            # DaemoxCP Mail - Roundcube sign-in filter
            # Catches failed attempts from Roundcube's logs/userlogins file
            [Definition]
            failregex = ^\\[[^\\]]+\\]:\\s*<[^>]*>\\s+Failed login for .* from <HOST>.*$
                        ^.*FAILED login for .* from <HOST>.*$
                        ^.*Login failed for .* from <HOST>.*$
                        ^.*Authentication failed for .* \\[client <HOST>\\].*$

            ignoreregex =
            """;

    static final String RSPAMD = "2026-12-27 13:12:01 #53702(controller) rspamd_controller_check_password: ";
    static final String[] RSPAMD_FAILURES = {
            RSPAMD + "absent or incorrect password has been specified; source ip: 192.0.2.7:10410",
            RSPAMD + "absent or incorrect password has been specified; source ip: [2001:db8::7]:29691",
    };

    static final String MAIL = "Dec 27 13:20:01 mail ";
    /** What the page's words are about: {name, the line, its address}. */
    static final String[][] POSTFIX = {
            {"a wrong password", "postfix/submission/smtpd[101]: warning: unknown[192.0.2.31]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=u@w.test", "192.0.2.31"},
            {"an address that does not exist here", "postfix/smtpd[102]: NOQUEUE: reject: RCPT from unknown[192.0.2.32]: 550 5.1.1 <nobody@w.test>: Recipient address rejected: User unknown in virtual mailbox table; from=<a@x.test> to=<nobody@w.test> proto=ESMTP helo=<x.test>", "192.0.2.32"},
            {"relay not allowed", "postfix/smtpd[103]: NOQUEUE: reject: RCPT from unknown[192.0.2.33]: 454 4.7.1 <a@other.test>: Relay access denied; from=<a@x.test> to=<a@other.test> proto=ESMTP helo=<x.test>", "192.0.2.33"},
            {"commands sent out of turn", "postfix/smtpd[104]: improper command pipelining after EHLO from unknown[192.0.2.34]: QUIT\\r\\n", "192.0.2.34"},
            {"AUTH tried and left", "postfix/submission/smtpd[105]: disconnect from unknown[192.0.2.35] ehlo=1 auth=0/1 quit=1 commands=2/3", "192.0.2.35"},
            {"a connection opened and closed", "postfix/smtpd[106]: lost connection after CONNECT from unknown[192.0.2.36]", "192.0.2.36"},
    };
    static final String[] POSTFIX_GOOD = {
            "postfix/submission/smtpd[107]: 4ABC: client=unknown[192.0.2.41], sasl_method=PLAIN, sasl_username=u@w.test",
            "postfix/submission/smtpd[107]: disconnect from unknown[192.0.2.41] ehlo=2 starttls=1 auth=1 mail=1 rcpt=1 data=1 quit=1 commands=8",
    };

    static final String[][] DOVECOT = {
            {"a wrong password", "dovecot[201]: imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<u@w.test>, method=PLAIN, rip=192.0.2.51, lip=192.0.2.1, TLS, session=<a>", "192.0.2.51"},
            {"a failed TLS handshake", "dovecot[202]: imap-login: Login aborted: Connection closed: SSL_accept() failed: error:0A000416:SSL routines::sslv3 alert certificate unknown (disconnected during TLS handshake) (tls_handshake_not_finished): user=<>, rip=192.0.2.52, lip=192.0.2.1, TLS handshaking, session=<b>", "192.0.2.52"},
            {"a connection closed without a sign-in", "dovecot[203]: imap-login: Login aborted: Connection closed (no auth attempts in 0 secs) (no_auth_attempts): user=<>, rip=192.0.2.53, lip=192.0.2.1, TLS, session=<c>", "192.0.2.53"},
    };

    /** The filters jail-configuration.js offers for a family of jails, in the page's order. */
    static List<String> offered(String family) throws Exception {
        String js = Files.readString(Path.of("src/main/resources/pages/jail-configuration.js"), StandardCharsets.UTF_8);
        int from = js.indexOf(family + ": ["), to = js.indexOf("]\n", js.indexOf("{ value:", from));
        // The block ends at the line that closes the family's array
        Matcher end = Pattern.compile("(?m)^\\s*\\],?\\s*$").matcher(js);
        if (from < 0) throw new IllegalStateException(family + " is not in jail-configuration.js");
        to = end.find(from) ? end.start() : to;
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile("value: '([^']+)'").matcher(js.substring(from, to));
        while (m.find()) out.add(m.group(1));
        return out;
    }

    /** The filter as fail2ban-regex takes it: the panel's own postfix-sasl from the code, the package's by name. */
    static String asArgument(Path dir, String filter) throws Exception {
        return filter.equals("postfix-sasl") ? file(dir, "postfix-sasl.conf", Fail2banJailSetup.POSTFIX_FILTER) : filter;
    }

    public static void main(String[] a) throws Exception {
        if (!Files.isExecutable(Path.of(REGEX))) {
            System.out.println("NOT RUN HERE: fail2ban-regex is missing (run it on the VM)");
            System.exit(2);
        }
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "web-filters-");
        try {
            webmail(dir);
            rspamd(dir);
            levels(dir);
            atTheStart(dir);
            thisServer();
        } finally {
            Shell.run(Duration.ofSeconds(20), "rm", "-r", dir.toString());
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void webmail(Path dir) throws Exception {
        System.out.println("== 1. The webmail's failed sign-ins");
        // Read over the package's own file, as the .local is: the two in a filter.d of the test's own
        Path filters = Files.createDirectories(dir.resolve("etc/filter.d"));
        Shell.run(Duration.ofSeconds(20), "cp", "-Rp", "/usr/local/etc/fail2ban/filter.d/.", filters + "/");
        Files.writeString(filters.resolve(Fail2banWebFilters.WEBMAIL_NAME), Fail2banWebFilters.webmailFilter());
        String now = filters.resolve("roundcube-auth.conf").toString();
        List<String> got = taken(dir, now, WEBMAIL_FAILURES);
        check("every form counted, against the client's own address " + got, got.equals(WEBMAIL_TAKEN));
        check("a good sign-in and other lines: not counted " + taken(dir, now, WEBMAIL_OTHERS), taken(dir, now, WEBMAIL_OTHERS).isEmpty());
        check("a user name with new lines in it, a false line of its own: nobody's address taken " + taken(dir, now, WEBMAIL_FORGED),
                taken(dir, now, WEBMAIL_FORGED).isEmpty());
        String headers = DAY + "<a1b2c3d4> Failed login for u@w.test from 192.0.2.16 (X-Forwarded-For: 198.51.100.7)" + END;
        check("a line with what the client says about its address: nobody's address taken (nginx keeps it back)", taken(dir, now, headers).isEmpty());
        String alone = file(dir, "webmail-alone.conf", Fail2banWebFilters.webmailFilter());
        check("over the panel's earlier roundcube-auth.conf too", taken(dir, alone, WEBMAIL_FAILURES).equals(WEBMAIL_TAKEN));
        String before = file(dir, "webmail-before.conf", WEBMAIL_BEFORE);
        check("the earlier filter counted none of them (the defect)", taken(dir, before, WEBMAIL_FAILURES).isEmpty());
    }

    static void rspamd(Path dir) throws Exception {
        System.out.println("\n== 2. Rspamd's page");
        String now = file(dir, "rspamd-now.conf", Fail2banWebFilters.RSPAMD_FILTER);
        List<String> got = taken(dir, now, RSPAMD_FAILURES);
        check("a wrong password counted, IPv4 and IPv6 " + got, got.equals(List.of("192.0.2.7", "2001:db8::7")));
        String end = "rspamd_controller_check_password: absent or incorrect password has been specified; source ip: 198.51.100.7:1";
        check("a message that says the same words, whoever reads it: not counted", taken(dir, now, "2026-12-27 13:12:01 #53702(normal) <abc>; task; rspamd_message_parse: subject: " + end,
                "2026-12-27 13:12:01 #53702(controller) <abc>; task; rspamd_message_parse: subject: " + end,
                "2026-12-27 13:12:01 #53702(normal) " + end).isEmpty());
        String before = file(dir, "rspamd-before.conf", "# DaemoxCP Mail - Rspamd web UI filter\n" + Fail2banWebFilters.RSPAMD_FILTER_BEFORE);
        check("the earlier filter counted none of them (the defect)", taken(dir, before, RSPAMD_FAILURES).isEmpty());
    }

    static void levels(Path dir) throws Exception {
        System.out.println("\n== 3. The levels the page offers");
        List<String> postfix = offered("postfix");
        check("Postfix's levels: " + postfix, postfix.equals(List.of("postfix-sasl", "postfix[mode=extra]", "postfix[mode=aggressive]")));
        // What each one counts, in the order of POSTFIX: as the page says it
        String[] counts = {"100000", "111100", "111111"};
        for (int i = 0; i < Math.min(postfix.size(), counts.length); i++) {
            String filter = asArgument(dir, postfix.get(i));
            StringBuilder seen = new StringBuilder();
            for (String[] line : POSTFIX) {
                List<String> t = taken(dir, filter, MAIL + line[1]);
                seen.append(t.equals(List.of(line[2])) ? '1' : t.isEmpty() ? '0' : 'x');
            }
            check(postfix.get(i) + " counts a wrong password", seen.charAt(0) == '1');
            check("  and what the page says (" + seen + ", " + String.join(", ", java.util.Arrays.stream(POSTFIX).map(p -> p[0]).toList()) + ")",
                    seen.toString().equals(counts[i]));
            check("  a mail sent after a good sign-in: not counted",
                    taken(dir, filter, MAIL + POSTFIX_GOOD[0], MAIL + POSTFIX_GOOD[1]).isEmpty());
        }
        for (String gone : List.of("postfix[mode=more]", "postfix[mode=ddos]", "postfix"))
            check(gone + " leaves a wrong password out (the defect), and the page does not offer it",
                    taken(dir, gone, MAIL + POSTFIX[0][1]).isEmpty() && !postfix.contains(gone));
        check("fail2ban's own mode=auth counts it: the page gives no warning for it",
                taken(dir, "postfix[mode=auth]", MAIL + POSTFIX[0][1]).equals(List.of(POSTFIX[0][2])));
        List<String> dovecot = offered("dovecot");
        check("Dovecot's levels: " + dovecot, dovecot.equals(List.of("dovecot", "dovecot[mode=aggressive]")));
        String[] seenBy = {"100", "111"};
        for (int i = 0; i < Math.min(dovecot.size(), seenBy.length); i++) {
            StringBuilder seen = new StringBuilder();
            for (String[] line : DOVECOT) {
                List<String> t = taken(dir, dovecot.get(i), MAIL + line[1]);
                seen.append(t.equals(List.of(line[2])) ? '1' : t.isEmpty() ? '0' : 'x');
            }
            check(dovecot.get(i) + " counts what the page says (" + seen + ", " + String.join(", ", java.util.Arrays.stream(DOVECOT).map(p -> p[0]).toList()) + ")",
                    seen.toString().equals(seenBy[i]));
        }
    }

    static void atTheStart(Path dir) throws Exception {
        System.out.println("\n== 4. At the start");
        Path filters = Files.createDirectories(dir.resolve("start/filter.d"));
        Path conf = filters.resolve("roundcube-auth.conf"), local = filters.resolve("roundcube-auth.local"), rspamd = filters.resolve("rspamd.conf");
        Files.writeString(conf, "# the package's\n");
        check("the webmail's written: fail2ban must reload", Fail2banWebFilters.refresh(filters)
                && Files.readString(local).equals(Fail2banWebFilters.webmailFilter()));
        check("  readable by all", PosixFilePermissions.toString(Files.getPosixFilePermissions(local)).equals("rw-r--r--"));
        check("  the package's file as it was", Files.readString(conf).equals("# the package's\n"));
        check("  no Rspamd filter made where there was none", !Files.exists(rspamd));
        check("  the second time nothing", !Fail2banWebFilters.refresh(filters));
        Files.writeString(local, Fail2banWebFilters.marker() + ", older words.\n[Definition]\nfailregex = x <ADDR>\n");
        check("an earlier one of the panel's: rewritten", Fail2banWebFilters.refresh(filters)
                && Files.readString(local).equals(Fail2banWebFilters.webmailFilter()));
        Files.writeString(local, "# mine\n[Definition]\nfailregex = x <ADDR>\n");
        check("an administrator's own: left", !Fail2banWebFilters.refresh(filters) && Files.readString(local).startsWith("# mine\n"));
        for (String head : new String[] {"# Mail Panel - Rspamd Web UI Filter", "# DaemoxCP Mail - Rspamd web UI filter"}) {
            Files.writeString(rspamd, head + "\n" + Fail2banWebFilters.RSPAMD_FILTER_BEFORE);
            check("the panel's earlier Rspamd filter (" + head + "): rewritten, once", Fail2banWebFilters.refresh(filters)
                    && Files.readString(rspamd).equals(Fail2banWebFilters.RSPAMD_FILTER) && !Fail2banWebFilters.refresh(filters));
        }
        String own = "# mine\n" + Fail2banWebFilters.RSPAMD_FILTER_BEFORE.replace("ignoreregex =", "ignoreregex = 192\\.0\\.2\\.1");
        Files.writeString(rspamd, own);
        check("one an administrator changed: left", !Fail2banWebFilters.refresh(filters) && Files.readString(rspamd).equals(own));

        String jails = "[DEFAULT]\nfilter = postfix[mode=more]\n\n[postfix-auth]\nenabled = true\nfilter = postfix[mode=more]\nmaxretry = 5\n\n"
                + "[another]\nfilter = postfix[mode=more]\n";
        String wanted = jails.replace("enabled = true\nfilter = postfix[mode=more]", "enabled = true\nfilter = postfix[mode=extra]");
        check("postfix[mode=more] in the postfix-auth section only: mode=extra", Fail2banJailSetup.withPostfixLevel(jails).equals(wanted));
        for (String same : List.of("postfix-sasl", "postfix[mode=ddos]", "postfix[mode=aggressive]", "postfix", "postfix[mode=more, x=1]"))
            check("  " + same + ": as it is", Fail2banJailSetup.countingPasswords(same).equals(same));
        check("  with spaces inside too", Fail2banJailSetup.countingPasswords("postfix[ mode = more ]").equals("postfix[mode=extra]"));
        Path jail = dir.resolve("start/mail.local");
        Files.writeString(jail, jails);
        Files.setPosixFilePermissions(jail, PosixFilePermissions.fromString("rw-r-----"));
        Path copies = org.daemoxcp.mail.system.ConfigBackups.FAIL2BAN_FOLDER;
        List<Path> before = list(copies);
        check("the file on disk: changed, fail2ban must reload", Fail2banJailSetup.refreshPostfixLevel(List.of(jail, dir.resolve("missing")), new Fail2banManager())
                && Files.readString(jail).equals(wanted));
        check("  its permissions as they were", PosixFilePermissions.toString(Files.getPosixFilePermissions(jail)).equals("rw-r-----"));
        List<Path> made = new ArrayList<>(list(copies));
        made.removeAll(before);
        made.removeIf(p -> !p.getFileName().toString().startsWith("mail.local.bak."));
        check("  a copy of the file as it was, in the panel's folder", made.size() == 1 && Files.readString(made.getFirst()).equals(jails));
        for (Path p : made) Files.delete(p);
        check("  the second time nothing", !Fail2banJailSetup.refreshPostfixLevel(List.of(jail), new Fail2banManager()));
        String fresh = "[postfix-auth]\nenabled = true\nfilter = postfix-sasl\n";
        check("the installation again: mode=more comes back as mode=extra, the attempts as chosen; the sections of somebody's go on", Fail2banJailSetup
                .keepChosen(jails, fresh, n -> n.equals("postfix")).equals("[postfix-auth]\nenabled = true\nmaxretry = 5\nfilter = postfix[mode=extra]\n"
                        + "\n[DEFAULT]\nfilter = postfix[mode=more]\n\n[another]\nfilter = postfix[mode=more]\n"));
    }

    static List<Path> list(Path folder) throws Exception {
        if (!Files.isDirectory(folder)) return List.of();
        try (var s = Files.list(folder)) { return s.sorted().toList(); }
    }

    static void thisServer() throws Exception {
        System.out.println("\n== 5. This server, with the panel started with this jar");
        Path local = Path.of("/usr/local/etc/fail2ban/filter.d", Fail2banWebFilters.WEBMAIL_NAME);
        if (!Files.isRegularFile(local)) {
            check("no jails of the panel here (" + Fail2banAutoSetup.MAIL_JAILS + " missing)", !Files.isRegularFile(Path.of(Fail2banAutoSetup.MAIL_JAILS)));
            return;
        }
        check("the webmail's filter is the panel's of now", Files.readString(local).equals(Fail2banWebFilters.webmailFilter()));
        Shell.Result owner = Shell.run(Duration.ofSeconds(10), "pkg", "which", "-q", "/usr/local/etc/fail2ban/filter.d/roundcube-auth.conf");
        System.out.println("         roundcube-auth.conf is of " + owner.outputTrim());
        String lines = Shell.run(Duration.ofSeconds(30), "/usr/local/bin/fail2ban-client", "get", "roundcube-auth", "failregex").output();
        check("the running roundcube-auth jail has its line, and only that", lines.contains("in session") && lines.contains("[0]:") && !lines.contains("[1]:"));
        String page = Shell.run(Duration.ofSeconds(30), "/usr/local/bin/fail2ban-client", "get", "rspamd", "failregex").output();
        // Rspamd's own line, written now: a wrong password on its page
        Path log = Path.of("/var/log/rspamd/rspamd.log");
        if (Files.isRegularFile(log) && Shell.run(Duration.ofSeconds(15), "service", "rspamd", "status").success()) {
            long from = Files.size(log);
            try (var http = java.net.http.HttpClient.newHttpClient()) {
                int status = http.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:11334/stat")).header("Password", "wrong-on-purpose")
                        .timeout(Duration.ofSeconds(20)).build(), java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode();
                String written = "";
                for (int i = 0; i < 30 && !written.contains("rspamd_controller_check_password"); i++) {
                    Thread.sleep(300);
                    byte[] all = Files.readAllBytes(log);
                    written = new String(all, (int) from, all.length - (int) from, StandardCharsets.UTF_8);
                }
                Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "rspamd-line-");
                try {
                    List<String> ips = taken(dir, "/usr/local/etc/fail2ban/filter.d/rspamd.conf", written.lines().toArray(String[]::new));
                    check("a wrong password on Rspamd's page, for real (" + status + "): counted against who asked " + ips, !ips.isEmpty() && ips.stream().allMatch("127.0.0.1"::equals));
                } finally {
                    Shell.run(Duration.ofSeconds(20), "rm", "-r", dir.toString());
                }
            }
        }
        check("the running rspamd jail has its own", page.contains("rspamd_controller_check_password") && !page.contains("[1]:"));
    }
}
