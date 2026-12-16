package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;

/**
 * The security page's latest bans (Fail2banBans.recentBansIn) read from a fail2ban log of the test's own:
 * <ul>
 * <li>every jail, those with a hyphen in their name too (postfix-auth, roundcube-auth, the panel's, the public one):
 *     until 16/12/2026 the name was read with \w+, and on the production server nearly every ban was theirs;</li>
 * <li>from the whole log, not its last 500 lines: there a line for each failure found pushes the bans out of them
 *     (6 of 1,161 on the production server);</li>
 * <li>newest first, as many as asked; "Restore Ban" (a ban put back at fail2ban's start), "already banned" and a
 *     line whose address is followed by anything else left out;</li>
 * <li>after newsyslog rotated the log (Fail2banLog), its copies too, newest first, when the log holds fewer than
 *     asked: .0 as it is, the older ones compressed (bzip2, gzip, xz, zstd), until there are enough or a copy is
 *     missing or a link. Until 16/12/2026 only .0 was read: the page showed 12 bans of 20 on the VM after a
 *     rotation.</li>
 * </ul>
 * On FreeBSD (its zgrep reads the four compressions through zcat); on the VM with the others:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banRecentBansTest
 */
public class Fail2banRecentBansTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String line(String time, String what) {
        return "2026-12-16 " + time + ",123 fail2ban.actions        [2823]: " + what + "\n";
    }

    /** A copy of the log, as newsyslog leaves it: as it is (no program), or compressed by this program. */
    static void copy(Path dir, String name, String compressor, String text) throws Exception {
        Path f = dir.resolve(name);
        Files.writeString(f, text);
        if (compressor == null) return;
        List<String> cmd = compressor.equals("zstd") ? List.of("zstd", "-q", "--rm", f.toString())
                : List.of(compressor, f.toString());
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30),
                cmd.toArray(String[]::new));
        if (!r.success()) throw new IllegalStateException(compressor + ": " + r.output());
    }

    static String ips(List<Fail2banManager.BanEvent> events) {
        return String.join(" ", events.stream().map(e -> e.ip().substring(e.ip().lastIndexOf('.') + 1)).toList());
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("f2b-recent-");
        Path log = dir.resolve("fail2ban.log");
        StringBuilder s = new StringBuilder();
        s.append(line("10:00:01", "NOTICE  [dovecot] Ban 203.0.113.1"));
        s.append(line("10:00:02", "NOTICE  [postfix-auth] Ban 203.0.113.2"));
        s.append(line("10:00:03", "NOTICE  [roundcube-auth] Ban 2001:DB8::3"));
        s.append(line("10:00:04", "NOTICE  [daemoxcp-mail-auth] Ban 203.0.113.4"));
        s.append(line("10:00:05", "NOTICE  [daemoxcp-mail-public] Unban 203.0.113.5"));
        s.append(line("10:00:06", "NOTICE  [recidive] Restore Ban 203.0.113.6"));
        s.append(line("10:00:07", "NOTICE  [daemoxcp-mail-public] 203.0.113.7 already banned"));
        s.append(line("10:00:08", "NOTICE  [daemoxcp-mail-public] Ban 203.0.113.8; echo"));
        s.append(line("10:00:09", "NOTICE  [daemoxcp-mail-public] Ban 203.0.113.9"));
        // A line for each failure found: 600 of them push the bans out of the log's last 500 lines
        for (int i = 0; i < 600; i++)
            s.append("2026-12-16 10:05:00,000 fail2ban.filter         [2823]: INFO    [daemoxcp-mail-public] Found 198.51.100."
                    + (i % 250 + 1) + " - 2026-12-16 10:05:00\n");
        Files.writeString(log, s.toString());
        try {
            Fail2banManager m = new Fail2banManager();
            List<Fail2banManager.BanEvent> all = m.bans.recentBansIn(log, "grep", 20);
            String seen = String.join(" ", all.stream().map(e -> e.action() + ":" + e.jail() + ":" + e.ip()).toList());
            System.out.println("  read: " + seen);
            check("the six events, newest first, every jail, from beyond the log's last 500 lines", seen.equals(
                    "ban:daemoxcp-mail-public:203.0.113.9 unban:daemoxcp-mail-public:203.0.113.5 ban:daemoxcp-mail-auth:203.0.113.4 "
                    + "ban:roundcube-auth:2001:db8::3 ban:postfix-auth:203.0.113.2 ban:dovecot:203.0.113.1"));
            check("  their time read", !all.isEmpty() && LocalDateTime.of(2026, 12, 16, 10, 0, 9).equals(all.get(0).timestamp()));
            List<Fail2banManager.BanEvent> two = m.bans.recentBansIn(log, "grep", 2);
            check("  as many as asked, the newest", two.size() == 2 && two.get(1).ip().equals("203.0.113.5"));
            check("no events asked: none", m.bans.recentBansIn(log, "grep", 0).isEmpty());
            check("no log: none", m.bans.recentBansIn(dir.resolve("none.log"), "grep", 20).isEmpty());
            Files.writeString(log, line("10:00:01", "INFO    [dovecot] Found 203.0.113.1 - 2026-12-16 10:00:01"));
            check("a log without bans: none", m.bans.recentBansIn(log, "grep", 20).isEmpty());

            // Right after newsyslog rotated the log (Fail2banLog): .0 left as it is, the older ones compressed
            Files.writeString(log, line("11:00:02", "NOTICE  [dovecot] Ban 203.0.113.12"));
            copy(dir, "fail2ban.log.0", null, line("10:59:01", "NOTICE  [dovecot] Ban 203.0.113.21")
                    + line("10:59:02", "NOTICE  [dovecot] Ban 203.0.113.22")
                    + line("10:59:03", "NOTICE  [dovecot] Ban 203.0.113.23"));
            copy(dir, "fail2ban.log.1", "bzip2", line("10:58:01", "NOTICE  [dovecot] Ban 203.0.113.31")
                    + line("10:58:02", "NOTICE  [postfix-auth] Unban 203.0.113.32"));
            copy(dir, "fail2ban.log.2", "gzip", line("10:57:01", "NOTICE  [dovecot] Ban 203.0.113.41"));
            copy(dir, "fail2ban.log.3", "xz", line("10:56:01", "NOTICE  [dovecot] Ban 203.0.113.51"));
            copy(dir, "fail2ban.log.4", "zstd", line("10:55:01", "NOTICE  [dovecot] Ban 203.0.113.61"));
            copy(dir, "fail2ban.log.6", "bzip2", line("10:53:01", "NOTICE  [dovecot] Ban 203.0.113.81"));
            String rotated = ips(m.bans.recentBans(log, 20));
            check("after a rotation: the log's ban, then .0's, then the compressed copies' in turn, newest first;"
                    + " none after the missing .5 (" + rotated + ")", rotated.equals("12 23 22 21 32 31 41 51 61"));
            check("  as many as asked: the log's first, the rest from .0",
                    ips(m.bans.recentBans(log, 3)).equals("12 23 22"));
            check("  and from a compressed copy only as many as still asked",
                    ips(m.bans.recentBans(log, 5)).equals("12 23 22 21 32"));
            check("  the log holds as many: no copy read", ips(m.bans.recentBans(log, 1)).equals("12"));
            Files.delete(dir.resolve("fail2ban.log.2.gz"));
            Files.createSymbolicLink(dir.resolve("fail2ban.log.2.gz"), dir.resolve("fail2ban.log.6.bz2"));
            check("  a copy that is a link: the reading stops there", ips(m.bans.recentBans(log, 20))
                    .equals("12 23 22 21 32 31"));
            Files.delete(dir.resolve("fail2ban.log.0"));
            check("  no .0: the log's alone", m.bans.recentBans(log, 20).size() == 1);
        } finally {
            org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
