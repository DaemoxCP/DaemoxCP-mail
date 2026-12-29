package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The form of a jail on the Fail2ban page (Fail2banJailSettings, 29/12/2026): what it shows is what fail2ban reads, and
 * what it saves goes where it counts, on files of the test's own. Until then a filter with an option,
 * {@code postfix[mode=extra]}, ended the reading of the section, {@code bantime = 1h} was shown as 1 and saved as one
 * second, and a section in jail.d too kept what was there.
 *
 * <p>It changes nothing on the server: fail2ban-client is the test's.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banJailFormTest
 */
public class Fail2banJailFormTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final List<String> ASKED = new ArrayList<>();
    static String dump = "";
    static boolean refuses = false;

    static Shell.Result client(List<String> a) {
        String asked = String.join(" ", a);
        ASKED.add(asked);
        if (asked.equals("-d")) return new Shell.Result(refuses ? 255 : 0, refuses ? "ERROR" : dump, false, List.of());
        Map<String, String> seconds = Map.of("1h", "3600", "10m", "600", "1d 12h", "129600");
        if (asked.startsWith("--str2sec ")) return new Shell.Result(seconds.containsKey(a.get(1)) ? 0 : 1, seconds.getOrDefault(a.get(1), "ERROR") + "\n", false, List.of());
        return new Shell.Result(0, "", false, List.of());
    }

    static String values(Fail2banManager.JailConfig c) {
        return c.found + " " + c.enabled + " " + c.filter + " " + c.maxRetry + " " + c.findTime + " " + c.banTime;
    }

    static final String LOCAL = """
            [DEFAULT]
            bantime = 10m
            # [postfix-auth] is below

            [postfix-auth]
            enabled  = true
            filter   = postfix[mode=extra]
            maxretry = 4
            findtime = 10m
            bantime  = 1h
            logpath  = /var/log/maillog

            [other]
            bantime = 1d 12h ; a day and a half
            """;

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("jail-form");
        Path local = dir.resolve("jail.local"), folder = Files.createDirectory(dir.resolve("jail.d"));
        Fail2banJailSettings.jailLocal = local;
        Fail2banJailSettings.jailFolder = folder;
        Fail2banJailSettings.client = Fail2banJailFormTest::client;
        Fail2banManager m = new Fail2banManager();
        I18n.setCurrent("en");
        Files.writeString(local, LOCAL);

        System.out.println("== What the form shows ==");
        refuses = true;
        check("the section whole, the times in seconds: " + values(m.settings.getJailConfig("postfix-auth")),
                values(m.settings.getJailConfig("postfix-auth")).equals("true true postfix[mode=extra] 4 600 3600"));
        check("a comment after a value is not part of it", m.settings.getJailConfig("other").banTime == 129600);
        check("a jail that is nowhere: not found", !m.settings.getJailConfig("nobody").found);
        refuses = false;
        dump = "['add', 'postfix-auth', 'polling']\n['set', 'postfix-auth', 'maxretry', 9]\n['set', 'postfix-auth', 'findtime', '1h']\n['set', 'postfix-auth', 'bantime', '-1']\n"
                + "['add', 'dovecot', 'polling']\n['set', 'dovecot', 'maxretry', 3]\n['set', 'dovecot', 'findtime', '600']\n['set', 'dovecot', 'bantime', '1d 12h']\n";
        check("what fail2ban makes of all its files wins: " + values(m.settings.getJailConfig("postfix-auth")),
                values(m.settings.getJailConfig("postfix-auth")).equals("true true postfix[mode=extra] 9 3600 -1"));
        check("a jail of the package's own file, with no section here: " + values(m.settings.getJailConfig("dovecot")), values(m.settings.getJailConfig("dovecot")).equals("true true null 3 600 129600"));

        System.out.println("\n== What it saves ==");
        check("the three values in their places, the rest byte for byte", m.settings.persistJailConfig("postfix-auth", 5, 900, 7200)
                && Files.readString(local).equals(LOCAL.replace("maxretry = 4", "maxretry = 5").replace("findtime = 10m\nbantime  = 1h", "findtime = 900\nbantime  = 7200")));
        check("  and fail2ban reads its files again", ASKED.getLast().equals("reload"));
        String before = Files.readString(local);
        Files.writeString(folder.resolve("a.local"), "[postfix-auth]\nbantime = 60\n");
        Files.writeString(folder.resolve("z.conf"), "[postfix-auth]\nbantime = 70\n");
        check("a section in jail.d's .local too: that is the one that counts, and is changed", m.settings.persistJailConfig("postfix-auth", 6, 901, 7201)
                && Files.readString(folder.resolve("a.local")).equals("[postfix-auth]\nmaxretry = 6\nfindtime = 901\nbantime = 7201\n") && Files.readString(local).equals(before)
                && Files.readString(folder.resolve("z.conf")).equals("[postfix-auth]\nbantime = 70\n"));
        Files.delete(folder.resolve("a.local"));
        check("  in a .conf of jail.d: jail.local comes after it, and wins", m.settings.persistJailConfig("postfix-auth", 7, 902, 7202) && Files.readString(local).contains("bantime  = 7202"));
        check("a jail without a section: one in jail.local", m.settings.persistJailConfig("dovecot", 3, 600, 3600)
                && Files.readString(local).endsWith("\n[dovecot]\nmaxretry = 3\nfindtime = 600\nbantime = 3600\nenabled = true\n"));
        Files.delete(local);
        Files.delete(folder.resolve("z.conf"));
        check("  and in a new file", m.settings.persistJailConfig("dovecot", 3, 600, 3600) && Files.readString(local).startsWith("# Generated by the panel\n\n[dovecot]\n"));

        System.out.println("\n== The addresses never banned ==");
        for (String[] bad : new String[][]{ {"0.0.0.0/0", "prefix"}, {"198.51.100.7/24", "hostBits"}, {"example.net", "address"}, {"", "empty"}, {"198.51.100.300", "address"} }) {
            Fail2banManager.BanAction a = m.settings.addIgnoreIp("no-such-jail-here", bad[0]);
            check("\"" + bad[0] + "\" refused: " + a.message, !a.success && a.message.equals(I18n.tr("server.guard.address." + bad[1], Map.of("hint", BanList.read(bad[0]).hint()))));
        }
        if (m.isInstalled()) {
            dump = "['add', 'other', 'polling']\n['set', 'other', 'maxretry', 3]\n['set', 'other', 'addignoreip', '198.51.100.0/255.255.255.0', '2001:db8:1:2::/64']\n";
            for (String never : List.of("198.51.100.9", "2001:db8:1:2:3::4")) check(never + ", never banned by one of the jails, is not banned by hand", said(() -> m.bans.ban(never, 60, "", "203.0.113.1", List.of()))
                    .equals(I18n.tr("server.guard.not.never", Map.of("address", BanList.read(never).address()))));
            refuses = true;
            check("fail2ban cannot read its files: nobody is banned, and it is said", said(() -> m.bans.ban("198.51.101.9", 60, "", "203.0.113.1", List.of())).equals(I18n.tr("server.guard.neverNotRead")));
        } else System.out.println("         (no fail2ban here: the bans by hand not tried)");
        try (var s = Files.walk(dir)) { s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete()); }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    interface Ask { void run() throws Exception; }

    static String said(Ask a) {
        try {
            a.run();
            return "done";
        } catch (Exception e) {
            return String.valueOf(e.getMessage());
        }
    }
}
