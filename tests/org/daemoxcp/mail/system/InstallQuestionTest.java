package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

import org.daemoxcp.mail.i18n.I18n;

/**
 * What the terminal menu asks before option 4: on a server without a mail server, what it installs; with one, the
 * domains whose mail would be deleted, by name, and whether the server of now can be had back. In both languages,
 * on a mail folder of its own.
 *
 *   java -cp tests:target/daemoxcp-mail.jar org.daemoxcp.mail.system.InstallQuestionTest
 */
public class InstallQuestionTest {

    static int passed, failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (ok) passed++; else failed++;
    }

    static Path base;

    static void mailbox(String domain, String user) throws Exception {
        Files.createDirectories(base.resolve("vmail").resolve(domain).resolve(user).resolve("cur"));
    }

    public static void main(String[] args) throws Exception {
        base = Files.createTempDirectory("install-question");
        try {
            InstallQuestion.vmail = base.resolve("vmail");
            InstallQuestion.installed = base.resolve("mysql-virtual-domains.cf");
            boolean[] whole = {true};
            InstallQuestion.wayBack = () -> whole[0];
            boolean[] halfway = {false};
            PackageWayBack.Copy[] kept = {null};
            InstallQuestion.halfway = () -> halfway[0];
            InstallQuestion.kept = () -> kept[0];
            ReinstallJob.dir = base.resolve("logs");
            for (String lang : new String[]{"en", "it"}) {
                I18n.setCurrent(lang);
                String way = I18n.t(lang, "console.menu.installAgain.way"), no = I18n.t(lang, "console.menu.installAgain.noWay");
                System.out.println("== " + lang + " ==");
                clean(base.resolve("vmail"));
                Files.deleteIfExists(InstallQuestion.installed);
                whole[0] = true;
                String q = InstallQuestion.text();
                check("a new server: what it installs, no word about deleting", q.equals(I18n.t(lang, "console.menu.installAsk")));

                Files.writeString(InstallQuestion.installed, "");
                q = InstallQuestion.text();
                check("installed, or halfway, without mail: said, with the way back", q.contains(way) && !q.contains(no) && !q.contains("{"));

                mailbox("example.net", "anna");
                q = InstallQuestion.text();
                check("one domain with mail: its name", q.contains("  example.net\n") && q.contains(way) && !q.contains("{") && !q.contains(" 1 "));
                Files.delete(InstallQuestion.installed);
                check("mail without Postfix's files (an installation cut halfway): named all the same", InstallQuestion.text().contains("  example.net\n"));

                Files.createDirectories(base.resolve("vmail/empty.example"));
                Files.createDirectories(base.resolve("vmail/.hidden.example/x"));
                Files.createSymbolicLink(base.resolve("vmail/link.example"), base.resolve("vmail/example.net"));
                Files.writeString(base.resolve("vmail/file.example"), "");
                check("not a domain without mailboxes, a hidden folder, a link, a file: " + InstallQuestion.domains(), InstallQuestion.domains().equals(List.of("example.net")));

                for (String d : new String[]{"zeta.example", "alfa.example", "b.example", "c.example", "d.example"}) mailbox(d, "x");
                q = InstallQuestion.text();
                check("six domains: counted, four by name in order, the others by number", q.contains("6") && q.contains("  alfa.example\n  b.example\n  c.example\n  d.example\n  ")
                        && q.contains(I18n.t(lang, "console.menu.installAgain.more").replace("{n}", "2")) && !q.contains("zeta"));
                whole[0] = false;
                q = InstallQuestion.text();
                check("where the copy cannot hold everything: said that what is deleted is lost, no way back promised", q.contains(no) && !q.contains(way));

                whole[0] = true;
                clean(base.resolve("vmail"));
                check("nothing stopped halfway: nothing to say when the menu opens", InstallQuestion.attention().isEmpty());
                halfway[0] = true;
                String copy = "reinstall-before-2026-01-01-100005";
                kept[0] = new PackageWayBack.Copy(copy, false, PackageWayBack.NOTHING);
                q = InstallQuestion.text();
                String at = InstallQuestion.attention();
                check("the first installation stopped halfway: started again, nothing is lost", q.equals(I18n.t(lang, "console.menu.installHalfway"))
                        && at.contains("4)") && !at.contains("6)") && !at.contains("{"));
                for (String holds : new String[]{"mail-3", "mail-0", ""}) {
                    kept[0] = new PackageWayBack.Copy(copy, false, holds);
                    q = InstallQuestion.text();
                    at = InstallQuestion.attention();
                    check("one on a server with mail (\"" + holds + "\"): the copy that has it, and that this makes an empty one",
                            q.equals(I18n.t(lang, "console.menu.installHalfway.kept")) && at.contains("6)") && at.contains(copy) && at.contains("4)") && !at.contains("{"));
                }
                kept[0] = null;
                q = InstallQuestion.text();
                at = InstallQuestion.attention();
                check("no copy at all: no option 6 promised", q.equals(I18n.t(lang, "console.menu.installAsk")) && !at.contains("6)") && at.contains("4)") && !at.contains("{"));
                halfway[0] = false;
            }
            clean(base.resolve("vmail"));
            I18n.setCurrent("en");
            check("no mail folder at all: a new server", InstallQuestion.text().equals(I18n.t("en", "console.menu.installAsk")));
            System.out.println("  (this system's own answer: a whole way back " + InstallQuestion.wholeWayBack() + ")");
        } finally {
            clean(base);
        }
        System.out.println(passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void clean(Path p) throws Exception {
        if (!Files.exists(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
        try (Stream<Path> all = Files.walk(p)) {
            for (Path x : all.sorted(Comparator.reverseOrder()).toList()) Files.delete(x);
        }
    }
}
