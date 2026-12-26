package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A check made right after Dovecot's reload waits for the configuration to be the new one (26/12/2026). For about 40 ms
 * after "service dovecot reload" the authentication of before still answers: DovecotHome looked once in that moment, found
 * the home of before and put a good change back. A wrong answer that stays is still a refusal, with its reason.
 * And every class of the panel that reloads Dovecot is known here, with how it waits: a new one has to be looked at.
 *
 * Run it from the folder with src/:   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AfterReloadTest
 */
public class AfterReloadTest {

    static int ok = 0, failed = 0;

    static void check(String what, boolean good) {
        System.out.println((good ? "  OK     " : "  FAILED ") + what);
        if (good) ok++; else failed++;
    }

    static Shell.Result says(int exit, String text) { return new Shell.Result(exit, text, false, List.of("doveadm")); }

    /** Answers one after the other; the last one stays. */
    static Function<String, Shell.Result> answers(Shell.Result... all) {
        Deque<Shell.Result> d = new ArrayDeque<>(List.of(all));
        return m -> d.size() > 1 ? d.poll() : d.peek();
    }

    public static void main(String[] args) throws Exception {
        AfterReload.pauseMs = 1;
        System.out.println("== 1. The check asked again until it settles ==");
        int[] n = {0};
        check("good at once: asked once", AfterReload.settled(() -> { n[0]++; return null; }) == null && n[0] == 1);
        n[0] = 0;
        check("the configuration of before, twice, then the new one: good", AfterReload.settled(() -> ++n[0] < 3 ? "old" : null) == null && n[0] == 3);
        n[0] = 0;
        check("wrong every time: the last reason, after " + AfterReload.TIMES + " times",
                ("wrong " + AfterReload.TIMES).equals(AfterReload.settled(() -> "wrong " + ++n[0])) && n[0] == AfterReload.TIMES);

        System.out.println("== 2. The home Dovecot gives ==");
        List<String> one = List.of("alice@example.test");
        Shell.Result before = says(0, "/var/vmail/example.test/alice\n"), now = says(0, "/var/vmail/example.test/alice/home\n"),
                nobody = says(75, "auth-master: userdb lookup: Disconnected unexpectedly");
        Function<String, Shell.Result> race = answers(before, nobody, now);
        check("the home of before, nobody, then the new one: the change stays", AfterReload.settled(() -> DovecotHome.asked(one, race)) == null);
        String refused = AfterReload.settled(() -> DovecotHome.asked(one, answers(before)));
        check("the home of before every time: refused, and says which: " + refused,
                "doveadm user -u alice@example.test gives the home /var/vmail/example.test/alice, not /var/vmail/example.test/alice/home".equals(refused));
        String silent = AfterReload.settled(() -> DovecotHome.asked(one, answers(nobody)));
        check("nobody answers: not checked, and said", silent != null && silent.startsWith("UNVERIFIED alice@example.test: "));
        check("a leftover folder of a removed mailbox does not decide", DovecotHome.asked(List.of("gone@example.test", "alice@example.test"),
                m -> m.startsWith("gone") ? says(67, "user not found") : now) == null);

        System.out.println("== 3. Every class that reloads Dovecot ==");
        // How each one waits, as written in its source; "" = it asks Dovecot nothing after the reload
        Map<String, String> known = new TreeMap<>(Map.ofEntries(
                Map.entry("AcmeInstalled", "attempt < 15"), Map.entry("DovecotAuthWorker", "for (int i = 0; i < 10; i++)"),
                Map.entry("DovecotHome", "AfterReload.settled("), Map.entry("DovecotPrivilegedGroup", "for (int i = 0; i < 10; i++)"),
                Map.entry("LmtpSocket", "i < seconds * 2"), Map.entry("MailDbUsers", "for (int i = 0; i < 10; i++)"),
                Map.entry("MysqlRename", "AfterReload.settled("), Map.entry("SieveStorage", "AfterReload.settled("),
                Map.entry("SpamLearning", "for (int i = 0; i < 20; i++)"), Map.entry("SpecialFolders", "for (int i = 0; i < 20; i++)"),
                Map.entry("ConfigJobs", ""), Map.entry("ConfigRegeneratorScript", ""), Map.entry("DataFolderRename", ""), Map.entry("SettingsHandlers", "")));
        Pattern reload = Pattern.compile("\"dovecot\"\\s*,\\s*\"(?:one)?reload\"|service dovecot (?:one)?reload|\"doveadm\"\\s*,\\s*\"reload\"|reloadChecked\\(\"Dovecot\"");
        TreeSet<String> found = new TreeSet<>();
        try (Stream<Path> w = Files.walk(Path.of("src/main/java").toRealPath())) {
            for (Path p : w.filter(x -> x.toString().endsWith(".java")).toList()) {
                String source = Files.readString(p), name = p.getFileName().toString().replace(".java", "");
                if (!reload.matcher(source.replaceAll("(?m)^\\s*(\\*|//).*$", "")).find()) continue;
                found.add(name);
                if (!known.getOrDefault(name, "").isEmpty()) check(name + " waits", source.contains(known.get(name)));
            }
        }
        check("the ones known, no more: " + found, found.equals(known.keySet()));

        System.out.println("\n" + ok + " OK, " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
