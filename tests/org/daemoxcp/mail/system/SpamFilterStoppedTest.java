package org.daemoxcp.mail.system;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

/**
 * What the mail does while Rspamd is stopped (SpamFilterStopped).
 *  1. what applies: the general action, or the one in Rspamd's own braces; the words of other milters do not count;
 *  2. what a choice writes: only the values that change; the server's own mail leaves, unless somebody wrote that value;
 *  3. a new installation waits, and no start of the panel writes the choice;
 *  4. with -De2e.vm=yes, on the TEST machine with its real Postfix and Rspamd, as root: Rspamd stopped, port 25 puts the
 *     message off or takes it, as chosen, and the server's own mail leaves both ways; a value written by hand is shown as
 *     it is and stays; the comments and the other lines of main.cf stay; a configuration that Postfix refuses goes back as
 *     it was. At the end main.cf and Rspamd are as before.
 *   java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SpamFilterStoppedTest
 */
public class SpamFilterStoppedTest {

    static final Path MAIN = Path.of("/usr/local/etc/postfix/main.cf");
    static final Path MASTER = Path.of("/usr/local/etc/postfix/master.cf");
    static final String M = SpamFilterStopped.MILTER;
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String sh(String command) {
        return Shell.runShell(Duration.ofSeconds(60), command).outputTrim();
    }

    /** Port 25's answer to one recipient, waiting for each answer as a server does. */
    static String deliver() throws Exception {
        try (Socket s = new Socket("127.0.0.1", 25)) {
            s.setSoTimeout(30_000);
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            String last = answer(in);
            for (String line : List.of("EHLO probe.example.net", "MAIL FROM:<probe@example.net>", "RCPT TO:<postmaster>")) {
                if (!last.startsWith("2")) break;
                s.getOutputStream().write((line + "\r\n").getBytes(StandardCharsets.US_ASCII));
                last = answer(in);
            }
            return last;
        }
    }

    static String answer(BufferedReader in) throws Exception {
        String line;
        while ((line = in.readLine()) != null) if (line.length() < 4 || line.charAt(3) != '-') return line;
        return "";
    }

    /** The server's own mail, as the panel sends its codes: sent within ten seconds? */
    static boolean ownLeaves() throws Exception {
        String id = "own-" + System.nanoTime();
        sh("printf 'Subject: probe\\nMessage-ID: <" + id + "@probe.example.net>\\n\\nx\\n' | /usr/local/sbin/sendmail -t -i -f root root");
        for (int i = 0; i < 20; i++) {
            String queue = sh("grep -F 'message-id=<" + id + "' /var/log/maillog | sed -E 's/.*cleanup[^:]*: ([^:]+): .*/\\1/' | tail -1");
            if (!queue.isEmpty() && sh("grep -F '" + queue + ": to=' /var/log/maillog").contains("status=sent")) return true;
            Thread.sleep(500);
        }
        return false;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. What applies");
        check("Postfix's general action", SpamFilterStopped.inForce(M, "accept").equals("accept") && SpamFilterStopped.inForce(M, " tempfail\n").equals("tempfail"));
        check("Rspamd's own, in its braces, wins", SpamFilterStopped.inForce("{ " + M + ", default_action=tempfail }", "accept").equals("tempfail")
                && SpamFilterStopped.inForce("{" + M + ", connect_timeout=10s, default_action = accept}", "tempfail").equals("accept"));
        check("another milter's does not count", SpamFilterStopped.inForce("{ inet:127.0.0.1:8891, default_action=reject } " + M, "accept").equals("accept"));
        check("Rspamd asked: alone, in a list, in braces", Stream.of(M, "inet:127.0.0.1:8891, " + M, "{ " + M + ", default_action=accept }", "{" + M + "}").allMatch(SpamFilterStopped::asked));
        check("not asked: nothing, another port, a longer one", Stream.of("", "inet:127.0.0.1:8891", M + "0").noneMatch(SpamFilterStopped::asked) && !SpamFilterStopped.asked(null));

        String warning = "/usr/local/sbin/postconf: warning: unmatched request: \"*/*/smtpd_milters\"";
        check("master.cf's own values, without postconf's warnings", SpamFilterStopped.own(warning, "smtpd_milters").isEmpty()
                && SpamFilterStopped.own(warning + "\nsmtp/inet/smtpd_milters =\n127.0.0.1:10026/inet/smtpd_milters = " + M, "smtpd_milters")
                .equals(List.of("smtp/inet/smtpd_milters =", "127.0.0.1:10026/inet/smtpd_milters = " + M)));

        System.out.println("\n== 2. What a choice writes");
        check("wait, from the installation of before: the action, and the server's own mail that leaves", SpamFilterStopped.toWrite("tempfail", "accept", M, M)
                .equals(List.of("milter_default_action=tempfail", "non_smtpd_milters=" + SpamFilterStopped.OWN_LEAVES)));
        check("the same choice again: nothing", SpamFilterStopped.toWrite("tempfail", "tempfail", M, SpamFilterStopped.OWN_LEAVES).isEmpty());
        check("pass: only the action", SpamFilterStopped.toWrite("accept", "tempfail", M, SpamFilterStopped.OWN_LEAVES).equals(List.of("milter_default_action=accept")));
        check("a value written by hand for the server's own mail stays", SpamFilterStopped.toWrite("tempfail", "accept", M, "inet:127.0.0.1:8891, " + M)
                .equals(List.of("milter_default_action=tempfail")));
        check("Rspamd's own action changes in its braces, the rest of the value stays", SpamFilterStopped.toWrite("tempfail", "accept",
                "inet:127.0.0.1:8891, { " + M + ", connect_timeout=10s, default_action=accept }", "")
                .equals(List.of("smtpd_milters=inet:127.0.0.1:8891, { " + M + ", connect_timeout=10s, default_action=tempfail }")));

        System.out.println("\n== 3. Where it is written");
        String installer = new org.daemoxcp.mail.scripts.FullMailServerScript().getScriptContent();
        check("a new installation waits, and its own mail leaves", installer.contains("\nmilter_default_action = tempfail\n")
                && installer.contains("\nsmtpd_milters = " + M + "\n") && installer.contains("\nnon_smtpd_milters = " + SpamFilterStopped.OWN_LEAVES + "\n"));
        String callers;
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            callers = String.join(" ", s.filter(f -> f.toString().endsWith(".java")).filter(f -> {
                try { return Files.readString(f).contains("SpamFilterStopped.choose("); } catch (Exception e) { throw new IllegalStateException(e); }
            }).map(f -> f.getFileName().toString()).toList());
        }
        check("only the page's button writes it (" + callers + ")", callers.equals("SettingsHandlers.java"));

        if (!"yes".equals(System.getProperty("e2e.vm"))) System.out.println("\n  (part 4 skipped: it stops the TEST machine's Rspamd, turned on with -De2e.vm=yes)");
        else real();
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void real() throws Exception {
        System.out.println("\n== 4. The real Postfix, with Rspamd stopped");
        String before = Files.readString(MAIN), master = Files.readString(MASTER);
        String mark = "# a line of the administrator's own, " + System.nanoTime();
        try {
            Files.writeString(MAIN, before + mark + "\n");
            sh("service rspamd onestop");
            check("wait: chosen", SpamFilterStopped.choose(true) == null);
            JSONObject now = SpamFilterStopped.status(false);
            check("  the page's values: " + now, now.getString("action").equals("tempfail") && now.getString("own").equals("accept") && now.getBoolean("asked") && now.getJSONArray("master").isEmpty());
            String said = deliver();
            check("  another server is told to come back (" + said + ")", said.startsWith("451 4.7.1"));
            check("  the server's own mail leaves", ownLeaves());
            check("pass: chosen", SpamFilterStopped.choose(false) == null);
            said = deliver();
            check("  another server's message is taken (" + said + ")", said.startsWith("250") && SpamFilterStopped.status(false).getString("action").equals("accept"));
            check("  the server's own mail leaves", ownLeaves());
            check("the administrator's own line is still there", Files.readString(MAIN).contains("\n" + mark + "\n"));

            sh("postconf -P 'submission/inet/smtpd_milters='");
            check("a value of master.cf is told", SpamFilterStopped.status(false).getJSONArray("master").toString().contains("submission"));
            Files.writeString(MASTER, master);

            sh("postconf -e milter_default_action=quarantine && postfix reload");
            check("a value written by hand is shown as it is", SpamFilterStopped.status(false).getString("action").equals("quarantine"));

            String own = Files.readString(MAIN);
            Files.writeString(MAIN, own + "inet_interfaces = 192.0.2.77\nmynetworks_style = nonsense\nalias_maps = \nmail_owner = nobody-here\n");
            String broken = Files.readString(MAIN), problem = SpamFilterStopped.choose(true);
            check("Postfix refuses its configuration: said, and main.cf as it was, byte for byte (" + problem + ")", problem != null && Files.readString(MAIN).equals(broken));
            Files.writeString(MAIN, own);
        } finally {
            Files.writeString(MAIN, before);
            Files.writeString(MASTER, master);
            sh("service rspamd onestart; postfix reload");
        }
        String said = "";
        for (int i = 0; i < 20 && !said.startsWith("250"); i++) { Thread.sleep(500); said = deliver(); }
        check("main.cf and Rspamd as before, the mail goes in (" + said + ")", said.startsWith("250") && Files.readString(MAIN).equals(before) && sh("service rspamd onestatus").contains("is running"));
    }
}
