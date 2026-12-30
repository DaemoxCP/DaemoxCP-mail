package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

import org.daemoxcp.mail.i18n.I18n;

/**
 * What the terminal menu asks before an installation: on a server without a mail server, nothing; with one, the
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
            InstallQuestion.etc = base.resolve("etc");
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
                check("a new server: nothing to lose, nothing to ask", q.isEmpty());

                Path etc = InstallQuestion.etc;
                for (String f : new String[]{"dovecot/dovecot.conf.sample", "rspamd/local.d/module.conf.example", "nginx/nginx.conf", "nginx/nginx.conf-dist", "php.ini-production"}) {
                    Files.createDirectories(etc.resolve(f).getParent());
                    Files.writeString(etc.resolve(f), "the package's\n");
                }
                check("only what the packages put there: nothing to ask", InstallQuestion.text().isEmpty() && !InstallQuestion.othersHere());
                Files.createDirectories(etc.resolve("postfix"));
                Files.writeString(etc.resolve("postfix/main.cf"), "myhostname = mail.example.net\n");
                Files.writeString(etc.resolve("dovecot/local.conf"), "by hand\n");
                q = InstallQuestion.text();
                check("a mail server made by hand: what is deleted, by name, and the way back", q.contains("  " + etc.resolve("postfix/main.cf") + "\n  " + etc.resolve("dovecot") + "/\n")
                        && !q.contains("nginx") && !q.contains("rspamd") && q.contains(way) && !q.contains("{") && InstallQuestion.othersHere());
                Files.writeString(etc.resolve("nginx/nginx.conf"), "changed\n");
                Files.createDirectories(base.resolve("vmail"));
                Files.writeString(base.resolve("vmail/box"), "");
                q = InstallQuestion.text();
                check("  nginx's configuration changed by hand and files in the mail folder: named too", q.contains(etc.resolve("nginx/nginx.conf") + "\n") && q.contains(base.resolve("vmail") + "/\n"));
                Files.writeString(etc.resolve("postfix/transport.cf"), "");
                java.util.List<Path> files = InstallQuestion.files().stream().filter(f -> f.toString().matches(".*\\.(conf|cnf|ini|cf|php)")).toList();
                for (Path f : files) {
                    Files.createDirectories(f.getParent());
                    Files.writeString(f, "somebody's\n");
                }
                String all = InstallQuestion.text();
                check("  every file the installation writes in its place: named, " + files.size(), files.size() == 13 && files.stream().allMatch(f -> all.contains(f + "\n")));
                check("  the webmail's, and every one of Postfix's, too", all.contains("/www/roundcube/config/config.inc.php\n") && all.contains("/postfix/transport.cf\n"));
                String script = new org.daemoxcp.mail.scripts.FullMailServerScript().getScriptContent();
                int from = script.indexOf("for f in ", script.indexOf("[KEEP]")) + 9;
                java.util.List<String> archived = java.util.List.of(script.substring(from, script.indexOf(';', from)).split(" "));
                java.util.List<String> inPlace = files.stream().map(f -> "usr/local/" + etc.getParent().relativize(f)).toList();
                check("  and each of them is in the archive made before", inPlace.stream().allMatch(f -> archived.stream().anyMatch(p -> f.equals(p) || f.startsWith(p + "/"))));
                // Whatever the script writes: named by itself, or with the folder it is in.
                java.util.TreeSet<String> written = new java.util.TreeSet<>();
                java.util.regex.Matcher w = java.util.regex.Pattern.compile("(?:>|\\btee(?: -a)?) ?\"?/(usr/local/[A-Za-z0-9_./-]+)").matcher(script);
                while (w.find()) if (!w.group(1).contains("/daemoxcp-")) written.add(w.group(1));
                written.removeIf(p -> inPlace.contains(p) || p.matches("usr/local/etc/(postfix/[^/]+\\.cf|dovecot/.+|rspamd/local\\.d/.+|ssl/mail/.+)"));
                check("  and nothing else is written over: " + written, written.isEmpty());
                for (String d : new String[]{"shop.example.net", "b.example", "c.example", "d.example", "e.example"}) mailbox(d, "anna");
                q = InstallQuestion.text();
                check("  with its mail in folders like the panel's: still somebody's, its domains named", InstallQuestion.othersHere() && q.contains("main.cf\n")
                        && q.contains(base.resolve("vmail") + "/ (b.example, c.example, d.example, e.example, \u2026)\n"));
                halfway[0] = true;
                check("  left by an installation of the panel's that stopped halfway: not said to be somebody's", !InstallQuestion.othersHere() && !InstallQuestion.text().contains("main.cf"));
                halfway[0] = false;
                clean(etc);
                clean(base.resolve("www"));
                clean(base.resolve("vmail"));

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
                        && at.toLowerCase().contains(option(lang, 3)) && !at.toLowerCase().contains(option(lang, 7)) && !at.contains("{"));
                for (String holds : new String[]{"mail-3", "mail-0", ""}) {
                    kept[0] = new PackageWayBack.Copy(copy, false, holds);
                    q = InstallQuestion.text();
                    at = InstallQuestion.attention();
                    check("one on a server with mail (\"" + holds + "\"): the copy that has it, and that this makes an empty one",
                            q.equals(I18n.t(lang, "console.menu.installHalfway.kept")) && at.toLowerCase().contains(option(lang, 7)) && at.contains(copy) && at.toLowerCase().contains(option(lang, 3)) && !at.contains("{"));
                }
                kept[0] = null;
                q = InstallQuestion.text();
                at = InstallQuestion.attention();
                check("no copy at all: no option 7 promised", q.isEmpty() && !at.toLowerCase().contains(option(lang, 7)) && at.toLowerCase().contains(option(lang, 3)) && !at.contains("{"));
                halfway[0] = false;
            }
            clean(base.resolve("vmail"));
            I18n.setCurrent("en");
            check("no mail folder at all: a new server", InstallQuestion.text().isEmpty());
            System.out.println("  (this system's own answer: a whole way back " + InstallQuestion.wholeWayBack() + ")");
        } finally {
            clean(base);
        }
        System.out.println(passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** How the texts name one of the menu's entries: the word of the first text that names one, taken from the panel's own. */
    static String option(String lang, int n) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\S+) 7").matcher(I18n.t(lang, "console.menu.installAgain.way"));
        if (!m.find()) throw new IllegalStateException("the way back names no entry of the menu");
        return m.group(1).replaceAll(".*'", "") + " " + n;
    }

    static void clean(Path p) throws Exception {
        if (!Files.exists(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
        try (Stream<Path> all = Files.walk(p)) {
            for (Path x : all.sorted(Comparator.reverseOrder()).toList()) Files.delete(x);
        }
    }
}
