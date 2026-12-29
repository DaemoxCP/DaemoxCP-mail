package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;

/**
 * Whether a ban closes SSH too (SshAndBans): left out in a new installation, closed on a server of before until somebody
 * chooses; the choice in the panel's jail, followed by the jail of the repeated bans and by pf.conf's rule for the bans by
 * hand; everything as it was when fail2ban or pf refuses it; what somebody wrote by hand never changed.
 *
 * <p>fail2ban is a stand-in that says what its files hold; pfctl too, and it checks the text with the real one. Files in a
 * folder of the test's own. On FreeBSD:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.SshAndBansTest
 */
public class SshAndBansTest {

    static int failed = 0, passed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (ok) passed++; else failed++;
    }

    static final String CLOSED = "port=\"0:65535\"", OPEN = "port=\"1:21,23:65535\"";
    /** As the versions until 1.0.9 wrote it, below something of the administrator's. */
    static final String JAIL_OF_1_0_9 = """
            [DEFAULT]
            ignoreip = 198.51.100.9

            # Written by DaemoxCP Mail: the values can be changed freely, the panel does not
            # rewrite this section once it is there.
            [daemoxcp-mail-auth]
            enabled  = true
            filter   = daemoxcp-mail-auth
            logpath  = /var/log/daemoxcp-mail-auth.log
            maxretry = 5
            findtime = 600
            bantime  = 3600
            action   = pf[name=daemoxcp-mail-auth, port="0:65535"]
            """;
    static final String REPEATED = """
            [dovecot]
            enabled = true
            action = pf[name=dovecot, port="143,993"]

            [recidive]
            enabled = true
            bantime = 7d
            # why
            action = pf[name=recidive, port="0:65535"]
            """;
    static final String OWN_PF = "# mine\nset skip on lo0\ntable <permaban> persist file \"/var/db/daemoxcp-mail/permaban.list\"\n  block in quick from  <permaban>\npass all\n";

    static Path dir;
    static final TreeSet<Integer> SSH = new TreeSet<>(List.of(22));
    static final List<String> ASKED = new ArrayList<>();
    static boolean running = true, badFiles = false, elsewhere = false, badReload = false, refusePf = false;

    static String jail() throws Exception { return Files.readString(SshAndBans.jailLocal); }
    static String others() throws Exception { return Files.readString(SshAndBans.mailJails); }
    static String pf() throws Exception { return Files.readString(PfConfFile.path()); }

    static void before(String jail, String others, String pf) throws Exception {
        Files.writeString(SshAndBans.jailLocal, jail);
        Files.writeString(SshAndBans.mailJails, others);
        Files.writeString(PfConfFile.path(), pf);
        ASKED.clear();
    }

    static Shell.Result fail2ban(List<String> a) {
        ASKED.add(String.join(" ", a));
        return switch (a.getFirst()) {
            case "ping" -> new Shell.Result(running ? 0 : 255, "", false, a);
            case "-d" -> {
                if (badFiles) yield new Shell.Result(255, "ERROR   No section: 'x'", false, a);
                String text;
                try { text = jail(); } catch (Exception e) { throw new IllegalStateException(e); }
                String port = elsewhere ? "port=\"2096\"" : text.contains(CLOSED) ? CLOSED : "port=\"" + text.replaceAll("(?s).*daemoxcp-mail-auth, port=\"([^\"]*)\".*", "$1") + "\"";
                yield new Shell.Result(0, "['add', 'daemoxcp-mail-auth', 'polling']\n['multi-set', 'daemoxcp-mail-auth', 'action', 'pf', [['actionstart', 'echo\\n" + port + "; if']]]\n", false, a);
            }
            default -> new Shell.Result(badReload && a.getLast().equals("recidive") ? 255 : 0, badReload ? "NOK: recidive" : "OK", false, a);
        };
    }

    static String refusal(boolean closed) throws Exception {
        try {
            SshAndBans.set(closed);
            return "";
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    static String text(String key, Map<String, ?> values) { return I18n.tr("server.guard." + key, values); }

    public static void main(String[] args) throws Exception {
        dir = Files.createTempDirectory("ssh-and-bans-");
        try {
            SshAndBans.jailLocal = dir.resolve("jail.local");
            SshAndBans.mailJails = dir.resolve("mail.local");
            SshAndBans.sshPorts = () -> new TreeSet<>(SSH);
            SshAndBans.client = SshAndBansTest::fail2ban;
            SshAndBans.pfOn = () -> true;
            PfConfFile.conf = dir.resolve("pf.conf");
            Path stand = dir.resolve("pfctl");
            Files.writeString(stand, "#!/bin/sh\ncase \"$1\" in\n  -nf) exec /sbin/pfctl -nf \"$2\" ;;\n"
                    + "  -f) echo load >> " + dir + "/loads; if [ -f " + dir + "/refuse ]; then echo 'pfctl: DIOCADDRULE: Invalid argument'; exit 1; fi ;;\n"
                    + "  -s) echo 'Status: Enabled for 0 days' ;;\nesac\n");
            Files.setPosixFilePermissions(stand, PosixFilePermissions.fromString("rwx------"));
            PfConfFile.pfctl = stand.toString();
            atFirst();
            changed();
            refused();
            byHand();
            ofThePanel();
        } finally {
            Shell.run(java.time.Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK (" + passed + " checks)" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void atFirst() throws Exception {
        System.out.println("== 1. A new installation, and a server of before");
        check("the jail is born with SSH left out", Fail2banAutoSetup.jailBlock().endsWith("action   = pf[name=daemoxcp-mail-auth, " + OPEN + "]\n"));
        SSH.clear();
        check("  also while sshd is not running: port 22", Fail2banAutoSetup.jailBlock().contains(OPEN));
        SSH.add(2222);
        check("  and with sshd on another port", Fail2banAutoSetup.jailBlock().contains("port=\"1:2221,2223:65535\""));
        SSH.clear();
        SSH.add(22);
        before(JAIL_OF_1_0_9, REPEATED, OWN_PF);
        check("a jail of before: SSH closed too, as it was", SshAndBans.status().getString("ssh").equals("closed") && SshAndBans.leftOpen().isEmpty());
        Files.writeString(SshAndBans.jailLocal, Fail2banAutoSetup.jailBlock());
        check("a jail of today: SSH left out", SshAndBans.status().getString("ssh").equals("open") && SshAndBans.leftOpen().equals(SSH) && SshAndBans.status().getJSONArray("leftOpen").toList().equals(List.of(22)));
        var made = Fail2banJailSetup.class.getDeclaredMethod("generateMailJailsConfigImpl", String.class);
        made.setAccessible(true);
        Object setup = new Fail2banManager().setup;
        check("  the jail of the repeated bans is written the same way", ((String) made.invoke(setup, "/x")).contains("action = pf[name=recidive, " + OPEN + "]\n"));
        Files.writeString(SshAndBans.jailLocal, JAIL_OF_1_0_9);
        check("  and on a server of before as before", ((String) made.invoke(setup, "/x")).contains("action = pf[name=recidive, " + CLOSED + "]\n"));
        Files.delete(SshAndBans.jailLocal);
        check("no jail.local: said, and a ban by hand closes everything", SshAndBans.status().getString("ssh").equals("other") && !SshAndBans.status().getBoolean("jail") && SshAndBans.leftOpen().isEmpty());
    }

    static void changed() throws Exception {
        System.out.println("\n== 2. The choice");
        before(JAIL_OF_1_0_9, REPEATED, OWN_PF);
        check("left out", refusal(false).isEmpty() && SshAndBans.status().getString("ssh").equals("open"));
        check("  in the panel's jail: its line, and the comment that said nobody changes it", jail().equals(JAIL_OF_1_0_9.replace(CLOSED, OPEN)
                .replace("freely, the panel does not\n# rewrite this section once it is there.", "freely. The panel\n# changes only what is chosen on its Fail2ban page.")));
        check("  in the jail of the repeated bans: its line only", others().equals(REPEATED.replace("recidive, " + CLOSED, "recidive, " + OPEN)));
        check("  in somebody's own pf.conf: the rule of the bans by hand only", pf().equals(OWN_PF.replace("  block in quick from  <permaban>",
                "block in quick proto tcp from <permaban> to any port { 1:21, 23:65535 }\nblock in quick proto { udp, icmp, icmp6 } from <permaban>")));
        check("  the files checked before, both jails started again after", ASKED.equals(List.of("-d", "ping", "reload --restart daemoxcp-mail-auth", "reload --restart recidive")));
        SSH.clear();
        SSH.add(2222);
        check("sshd moved: the page can say so", SshAndBans.status().getJSONArray("leftOpen").toList().equals(List.of(22)) && SshAndBans.status().getJSONArray("sshPorts").toList().equals(List.of(2222)));
        check("  and follow it", refusal(false).isEmpty() && jail().contains("port=\"1:2221,2223:65535\"") && pf().contains("{ 1:2221, 2223:65535 }"));
        SSH.clear();
        SSH.add(22);
        check("closed again: one rule, the jails as they were", refusal(true).isEmpty() && pf().equals(OWN_PF.replace("  block in quick from  <", "block in quick from <")) && others().equals(REPEATED) && jail().contains(CLOSED));
        running = false;
        before(JAIL_OF_1_0_9, REPEATED, "pass all\n");
        check("fail2ban stopped, a pf.conf without the rule: the files only", refusal(false).isEmpty() && ASKED.equals(List.of("-d", "ping")) && pf().equals("pass all\n") && jail().contains(OPEN));
        running = true;
        before(JAIL_OF_1_0_9, REPEATED, OWN_PF);
        Files.delete(SshAndBans.mailJails);
        check("without the mail's jails: the panel's alone", refusal(false).isEmpty() && ASKED.getLast().equals("reload --restart daemoxcp-mail-auth") && !Files.exists(SshAndBans.mailJails));
    }

    static void untouched(String what, String said, String expected) throws Exception {
        check(what + " (" + said.lines().findFirst().orElse("") + ")", said.equals(expected));
        check("  every file as it was", jail().equals(JAIL_OF_1_0_9) && others().equals(REPEATED) && pf().equals(OWN_PF));
    }

    static void refused() throws Exception {
        System.out.println("\n== 3. Refused: everything as it was");
        before(JAIL_OF_1_0_9, REPEATED, OWN_PF);
        badFiles = true;
        untouched("fail2ban does not read its files", refusal(false), text("fileRefused", Map.of("said", "ERROR   No section: 'x'")));
        badFiles = false;
        elsewhere = true;
        untouched("another file wins over the panel's", refusal(false), text("elsewhere", Map.of("jail", "daemoxcp-mail-auth")));
        elsewhere = false;
        badReload = true;
        untouched("fail2ban does not take it", refusal(false), text("notTaken", Map.of("said", "NOK: recidive")));
        badReload = false;
        Files.writeString(dir.resolve("refuse"), "");
        untouched("pf does not take it", refusal(false), text("pfRefused", Map.of("said", "pfctl: DIOCADDRULE: Invalid argument")));
        Files.delete(dir.resolve("refuse"));
        SSH.clear();
        untouched("sshd's port not known", refusal(false), text("noSshd", Map.of()));
        check("  closing it does not need it", refusal(true).isEmpty());
        SSH.add(22);
        Files.writeString(SshAndBans.jailLocal, "[dovecot]\nenabled = true\n");
        check("no jail of the panel's", refusal(false).equals(text("noJail", Map.of("file", SshAndBans.jailLocal.toString()))) && jail().equals("[dovecot]\nenabled = true\n"));
    }

    static void byHand() throws Exception {
        System.out.println("\n== 4. Written by hand: never changed");
        String mine = JAIL_OF_1_0_9.replace(CLOSED, "port=\"2096\"");
        before(mine, REPEATED, OWN_PF);
        check("the panel's jail", SshAndBans.status().getString("ssh").equals("other") && SshAndBans.status().getString("action").equals("pf[name=daemoxcp-mail-auth, port=\"2096\"]")
                && refusal(true).equals(text("ownAction", Map.of("file", SshAndBans.jailLocal.toString()))) && jail().equals(mine));
        String others = REPEATED.replace("recidive, " + CLOSED, "recidive, port=\"25\"");
        before(JAIL_OF_1_0_9, others, OWN_PF);
        check("the repeated bans': the rest follows, it stays", refusal(false).isEmpty() && others().equals(others) && jail().contains(OPEN) && ASKED.getLast().equals("reload --restart daemoxcp-mail-auth"));
        String pf = "set skip on lo0\nblock in log quick from <permaban>\ntable <permaban> persist\npass all\n";
        before(JAIL_OF_1_0_9, REPEATED, pf);
        check("pf.conf's rule in words of its own: it stays", refusal(false).isEmpty() && pf().equals(pf));
    }

    static void ofThePanel() throws Exception {
        System.out.println("\n== 5. The panel's own pf.conf");
        PfPolicy.Ports today = new PfPolicy.Ports(new TreeSet<>(List.of(22)), new TreeSet<>(List.of(2096, 8443)));
        int[] written = {0};
        SshAndBans.pfConf = () -> {
            try {
                written[0]++;
                if (refusePf) return;
                String next = PfPolicy.transform(pf(), today);
                PfWritten.add(next);
                Files.writeString(PfConfFile.path(), next);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        Files.writeString(SshAndBans.jailLocal, JAIL_OF_1_0_9);
        String panels = PfPolicy.transform(PfPolicy.OLD_HEADERS.getFirst() + "\nset skip on lo\npass\nanchor \"f2b/*\"\n", today);
        before(JAIL_OF_1_0_9, REPEATED, panels);
        PfWritten.add(panels);
        check("written again whole, by the panel's own way", refusal(false).isEmpty() && written[0] == 1 && pf().contains("{ 1:21, 23:65535 }") && pf().contains("everything but SSH"));
        check("  closed again: byte for byte the one of before", refusal(true).isEmpty() && pf().equals(panels));
        refusePf = true;
        check("not written: said, and the jails go back", refusal(false).equals(text("pfRefused", Map.of("said", ""))) && !jail().contains(OPEN) && others().equals(REPEATED));
    }
}
