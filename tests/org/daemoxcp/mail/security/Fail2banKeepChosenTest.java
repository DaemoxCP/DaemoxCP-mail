package org.daemoxcp.mail.security;

import java.lang.reflect.Method;
import java.util.function.Predicate;

/**
 * The mail jails written again keep what an administrator set on them (Fail2banJailSetup.keepChosen, 27/12/2026): until
 * then "Install the mail jails" and the repairs of the Fail2ban page put the default attempts and times back and
 * emptied the always allowed addresses, so the owner's own address could be banned.
 *
 * <p>On the panel's own file, the one it writes now: attempts, times, allowed addresses and filter of each jail kept, for
 * that jail only; paths, ports and actions the new ones; a value fail2ban would not take, a filter that is not there, a
 * section that is missing: the default; an address list on several lines kept whole; the second time nothing changes.
 * It changes nothing on the server.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banKeepChosenTest
 */
public class Fail2banKeepChosenTest {

    static int failures = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }

    /** The part of the file that belongs to a jail. */
    static String of(String file, String jail) {
        int from = file.indexOf("\n[" + jail + "]\n") + 1, to = file.indexOf("\n[", from);
        return file.substring(from, to < 0 ? file.length() : to + 1);
    }

    static String set(String file, String jail, String key, String value) {
        String s = of(file, jail);
        return file.replace(s, s.replaceFirst("(?m)^" + key + " = .*$", key + " = " + java.util.regex.Matcher.quoteReplacement(value)));
    }

    public static void main(String[] args) throws Exception {
        Method template = Fail2banJailSetup.class.getDeclaredMethod("generateMailJailsConfigImpl", String.class);
        template.setAccessible(true);
        Fail2banJailSetup setup = new Fail2banManager().setup;
        String fresh = (String) template.invoke(setup, "/usr/local/www/roundcube/logs/userlogins.log");
        Predicate<String> there = name -> java.util.List.of("dovecot", "postfix-sasl", "postfix", "roundcube-auth", "rspamd", "recidive").contains(name);

        String five = BanPlaces.jails("[" + String.join("]\n[", Fail2banJailSetup.JAILS) + "]");
        check("the file the panel writes has its five jails", five.split("\n").length == 5 && five.equals(BanPlaces.jails(fresh)));
        check("  another number, a comment, a jail of one's own: still the five", five.equals(BanPlaces.jails(set(fresh, "dovecot", "maxretry", "9") + "# mine\n[my-own]\nenabled = true\n")));
        check("  one taken away: seen", !five.equals(BanPlaces.jails(fresh.replace(of(fresh, "recidive"), ""))) && BanPlaces.jails(null) == null);

        check("nothing set: the new file as it is", Fail2banJailSetup.keepChosen(fresh, fresh, there).equals(fresh));

        String mine = set(set(set(fresh, "dovecot", "maxretry", "9"), "dovecot", "bantime", "2h"), "postfix-auth", "findtime", "1200");
        mine = set(mine, "postfix-auth", "filter", "postfix[mode=aggressive]");
        mine = set(mine, "recidive", "bantime", "-1");
        mine = mine.replace("[dovecot]\nenabled = true\n", "[dovecot]\nenabled = true\nignoreip = 127.0.0.1/8 ::1 198.51.100.7 2001:db8::/64\n");
        String old = set(set(mine, "rspamd", "logpath", "/var/log/elsewhere.log"), "postfix-auth", "action", "pf[name=postfix]");
        String kept = Fail2banJailSetup.keepChosen(old, fresh, there);
        String dovecot = of(kept, "dovecot"), postfix = of(kept, "postfix-auth");
        check("attempts and ban time of dovecot kept", dovecot.contains("\nmaxretry = 9\n") && dovecot.contains("\nbantime = 2h\n"));
        check("its always allowed addresses kept, in its own section", dovecot.contains("\nignoreip = 127.0.0.1/8 ::1 198.51.100.7 2001:db8::/64\n")
                && kept.indexOf("ignoreip") == kept.lastIndexOf("ignoreip"));
        check("the time and the filter of postfix-auth kept", postfix.contains("\nfindtime = 1200\n") && postfix.contains("\nfilter = postfix[mode=aggressive]\n"));
        check("a ban for ever kept", of(kept, "recidive").contains("\nbantime = -1\n"));
        check("the path and the action are the new ones", !kept.contains("/var/log/elsewhere.log") && !kept.contains("action = pf[name=postfix]\n")
                && of(kept, "rspamd").equals(of(fresh, "rspamd")));
        check("the jails nobody changed are the new ones", of(kept, "roundcube-auth").equals(of(fresh, "roundcube-auth")));
        check("nothing else than those lines", kept.equals(mine));
        check("the second time nothing changes", Fail2banJailSetup.keepChosen(kept, fresh, there).equals(kept));

        String more = mine.replace("[dovecot]\nenabled = true\n", "[dovecot]\nenabled = true\nusedns = no\n") + "\n# my own\n[my-jail]\nenabled = true\nfilter = mine\nport = 8080\n";
        String all = Fail2banJailSetup.keepChosen(more, fresh, there);
        check("a jail of somebody's in the same file goes on, whole", of(all, "my-jail").contains("\nenabled = true\nfilter = mine\nport = 8080\n"));
        check("  and a setting of theirs in a jail of the panel's", of(all, "dovecot").contains("\nusedns = no\n") && of(all, "dovecot").contains("\nmaxretry = 9\n"));
        check("  once: the second time nothing changes", Fail2banJailSetup.keepChosen(all, fresh, there).equals(all));

        String odd = set(set(set(fresh, "dovecot", "maxretry", "many"), "dovecot", "findtime", "0"), "dovecot", "bantime", "3600; pass");
        check("values fail2ban would not take: the defaults", Fail2banJailSetup.keepChosen(odd, fresh, there).equals(fresh));
        check("a filter that is not there: the default", Fail2banJailSetup.keepChosen(set(fresh, "dovecot", "filter", "gone"), fresh, there).equals(fresh));
        String lines = fresh.replace("[rspamd]\nenabled = true\n", "[rspamd]\nenabled = true\nignoreip = 127.0.0.1/8\n    198.51.100.7\n    203.0.113.0/24\n");
        check("addresses on several lines: all of them", of(Fail2banJailSetup.keepChosen(lines, fresh, there), "rspamd")
                .contains("\nignoreip = 127.0.0.1/8 198.51.100.7 203.0.113.0/24\n"));
        check("a file without one of the jails, or empty: the new one", Fail2banJailSetup.keepChosen(fresh.replace(of(fresh, "rspamd"), ""), fresh, there).equals(fresh)
                && Fail2banJailSetup.keepChosen("", fresh, there).equals(fresh));

        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
