package org.daemoxcp.mail.content;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The README says everything the panel writes on a server, and every address it connects to. Whoever distrusts a panel
 * reads that part first, and one place left out is enough not to believe the rest. A list kept by hand is wrong at the
 * first change, so here the code is read and compared with it:
 *
 *  1. every path of the system named in the sources is in the README's table, in both languages, or in the list below of
 *     what is only read, run or temporary, with the reason;
 *  2. every host named in the sources is in the README's table of the connections, or is only a link of a page;
 *  3. nothing in the lists below is there for nothing;
 *  4. the project's public key is the same in the README, in SECURITY.md and in the update's program.
 *
 * Anywhere (it reads the sources): java -cp "tests:target/classes" org.daemoxcp.mail.content.WhatItTouchesTest
 */
public class WhatItTouchesTest {

    /** Named in the code and not written by the panel on the server, by reason. A name covers what is under it. */
    static final Map<String, List<String>> NOT_WRITTEN = Map.of(
            "programs it runs, and what comes with a package", List.of("/usr/local/bin", "/usr/local/lib", "/usr/local/libexec/dovecot", "/usr/local/libexec/mysqld", "/usr/local/share",
                    "/usr/local/openjdk", "/usr/local/www/roundcubemail", "/usr/local/sbin/acme.sh", "/usr/local/sbin/clamd", "/usr/local/sbin/dovecot", "/usr/local/sbin/nginx",
                    "/usr/local/sbin/php-fpm", "/usr/local/sbin/pkg", "/usr/local/sbin/postalias", "/usr/local/sbin/postcat", "/usr/local/sbin/postconf", "/usr/local/sbin/postfix",
                    "/usr/local/sbin/postmap", "/usr/local/sbin/postqueue", "/usr/local/sbin/postsuper", "/usr/local/sbin/sendmail", "/usr/local/sbin/unbound",
                    "/usr/local/etc/rc.d/clamav_clamd", "/usr/local/etc/newsyslog.conf.d/acme.sh.conf", "/usr/local/etc/fail2ban/jail.conf", "/var/db/clamav", "/var/spool/postfix/pid"),
            "somebody else's, only looked for or copied aside", List.of("/usr/local/etc/letsencrypt", "/usr/local/etc/my.cnf", "/usr/local/www/apache24"),
            "only the beginning of names the table has, or the end of a copy's", List.of("/etc/pf", "/usr/local/etc/php", "/etc/dovecot.conf"),
            "FreeBSD's, only read", List.of("/boot", "/etc/crontab", "/etc/defaults", "/etc/freebsd-update.conf", "/etc/fstab", "/etc/newsyslog.conf", "/etc/newsyslog.conf.d", "/etc/pkg/FreeBSD.conf",
                    "/etc/rc", "/etc/rc.d", "/etc/rc.subr", "/etc/ssl", "/etc/syslog.conf", "/etc/syslog.d", "/usr/local/etc/syslog.d", "/etc/periodic", "/usr/local/etc/periodic", "/var/cron", "/var/spool/cron",
                    "/var/spool/dma"),
            "FreeBSD's own programs write it when the panel runs them", List.of("/var/db/freebsd-update", "/var/db/pkg", "/var/db/zoneinfo", "/etc/master.passwd", "/etc/pwd.db", "/etc/spwd.db", "/etc/shadow"),
            "logs of the system and of the services, only read", List.of("/var/log/acme.sh.log", "/var/log/clamav", "/var/log/dovecot.log", "/var/log/dovecot-info.log",
                    "/var/log/fail2ban.log", "/var/log/maillog", "/var/log/maillog.0", "/var/log/maillog.0.bz2", "/var/log/messages"),
            "gone at the next start of the server, or at the end of the work", List.of("/var/run", "/var/tmp"),
            "where the panel and acme.sh kept their things before", List.of("/root/.acme.sh", "/usr/local/etc/rc.d/mailpanel", "/var/db/mailpanel", "/var/log/mail-panel-auth.log"));

    /** Folders others write in too: here it is not enough that the folder is in the table, the name must be. */
    static final Set<String> SHARED = Set.of("/etc/", "/usr/local/etc/", "/usr/local/sbin/", "/usr/local/etc/rc.d/", "/usr/local/etc/cron.d/", "/usr/local/etc/newsyslog.conf.d/",
            "/usr/local/etc/fail2ban/", "/etc/jail.conf.d/", "/var/log/", "/var/db/", "/var/cron/", "/home/", "/root/", "/var/mail/");

    /** Hosts that are only links of a page (the documentation, the author, the lists' own sites), or examples: nobody connects to them. */
    static final Pattern ONLY_LINKS = Pattern.compile("(man\\.freebsd|doc\\.dovecot|www\\.postfix|nginx|docs\\.rspamd|openssl-library|bugs\\.php|www\\.php|dev\\.mysql|redis)\\..*"
            + "|t\\.me|apache\\.org|xml\\.org|www\\.apple\\.com|www\\.ovh\\.com|.*\\.(paypal|patreon)\\.com|buymeacoffee\\.com|daemoxcp\\.github\\.io|.*\\.invalid|mta-sts\\..*|domain|mail\\.example\\.com|console\\.hetzner\\.cloud|cloud\\.digitalocean\\.com");

    /** The block lists' own sites, only links of a page: the lists are asked by DNS, and the table says so. */
    static final String LISTS = "BlacklistChecker.java";

    /** Hosts asked by FreeBSD's programs when the panel runs them: the sources do not name them. */
    static final Map<String, String> THROUGH_PROGRAMS = Map.of("\"audit\", \"-F\"", "vuxml.freebsd.org");

    static final Pattern PATHS = Pattern.compile("(?<![A-Za-z0-9_.}$/-])/(?:etc|boot|var|usr/local|home|root)/[A-Za-z0-9_@%.+-]+(?:/[A-Za-z0-9_@%.+-]+)*");
    static final Pattern HOSTS = Pattern.compile("https?://([A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*)");
    static final Pattern CODE = Pattern.compile("`([^`]+)`");

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The code without its comments: a comment may name a path of another program. */
    static String code(Path file) throws IOException {
        String t = Files.readString(file, StandardCharsets.UTF_8);
        if (file.toString().endsWith(".java")) t = t.replaceAll("(?s)/\\*.*?\\*/", "");
        StringBuilder out = new StringBuilder();
        for (String l : t.split("\n")) if (!l.matches("\\s*(//|#).*")) out.append(l).append('\n');
        return out.toString();
    }

    static String part(String text, String from, String to) {
        int a = text.indexOf("\n" + from + "\n"), b = text.indexOf("\n" + to + "\n", a + 1);
        return a < 0 || b < 0 ? "" : text.substring(a, b);
    }

    /** What the table says is written: the names in the first column, and those of the second under a shared folder. */
    static Set<String> written(String table) {
        Set<String> out = new TreeSet<>();
        for (String row : table.split("\n")) {
            if (!row.startsWith("| ")) continue;
            String[] cell = row.split(" \\| ", 2);
            List<String> folders = new ArrayList<>();
            for (Matcher m = CODE.matcher(cell[0]); m.find(); ) {
                if (!m.group(1).startsWith("/")) continue;
                out.add(m.group(1));
                if (m.group(1).endsWith("/")) folders.add(m.group(1));
            }
            for (Matcher m = CODE.matcher(cell.length > 1 ? cell[1] : ""); m.find(); ) {
                String name = m.group(1);
                if (name.startsWith("/")) out.add(name);
                else for (String f : folders) out.add(f + name);
            }
        }
        return out;
    }

    static boolean covered(String path, Set<String> written) {
        for (String w : written) {
            if (path.equals(w) || (path + "/").equals(w) || w.startsWith(path + "/")) return true;
            if (!SHARED.contains(w) && path.startsWith(w.endsWith("/") ? w : w + "/")) return true;
            int hole = Math.max(w.indexOf('<'), w.indexOf('\u2026'));   // <name>, or a name that goes on
            if (hole > 0 && path.startsWith(w.substring(0, hole))) return true;
        }
        return false;
    }

    static String notWritten(String path) {
        for (List<String> names : NOT_WRITTEN.values()) for (String n : names) if (path.equals(n) || path.startsWith(n + "/")) return n;
        return null;
    }

    /** The headings of a README, those in its examples left out. */
    static List<String> headings(String file) throws IOException {
        return Files.readString(Path.of(file)).replaceAll("(?sm)^```.*?^```", "").lines().filter(l -> l.matches("#+ .*")).toList();
    }

    /** The file, then its headings that stand where these stand in README.md: the two READMEs have the same parts in the same order. */
    static String[] named(String file, String... english) throws IOException {
        List<String> first = headings("README.md"), here = headings(file), out = new ArrayList<>(List.of(file));
        if (first.size() != here.size()) throw new IllegalStateException(file + ": " + here.size() + " headings, README.md " + first.size());
        for (String e : english) {
            if (!first.contains(e)) throw new IllegalStateException("README.md has no \"" + e + "\"");
            out.add(here.get(first.indexOf(e)));
        }
        return out.toArray(new String[0]);
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> paths = new TreeMap<>(), hosts = new TreeMap<>();
        List<Path> sources;
        try (Stream<Path> s = Files.walk(Path.of("src/main"))) {
            sources = s.filter(p -> p.toString().matches(".*\\.(java|sh|conf|py|php)")).sorted().toList();
        }
        for (Path f : sources) {
            String text = code(f);
            for (Matcher m = PATHS.matcher(text); m.find(); ) paths.putIfAbsent(m.group().replaceAll("(\\.X{6}|[.%])+$", ""), f.getFileName().toString());
            for (Map.Entry<String, String> p : THROUGH_PROGRAMS.entrySet()) if (text.contains(p.getKey())) hosts.putIfAbsent(p.getValue(), f.getFileName().toString());
            for (Matcher m = HOSTS.matcher(text); m.find(); ) hosts.putIfAbsent(m.group(1).toLowerCase(java.util.Locale.ROOT), f.getFileName().toString());
        }
        check("the sources read: " + sources.size() + " files, " + paths.size() + " paths, " + hosts.size() + " hosts", sources.size() > 200 && paths.size() > 100 && hosts.size() > 7);

        Set<String> used = new TreeSet<>();
        String[] parts = {"### What it changes", "### Your own firewall rules", "### What it connects to", "### Removing the panel, keeping the mail"};
        for (String[] g : new String[][]{named("README.md", parts), named("README.it.md", parts)}) {
            String readme = Files.readString(Path.of(g[0]));
            Set<String> written = written(part(readme, g[1], g[2]));
            check(g[0] + ": its table names " + written.size() + " places", written.size() > 60);
            List<String> missing = new ArrayList<>();
            for (Map.Entry<String, String> e : paths.entrySet()) {
                String n = notWritten(e.getKey());
                if (n != null) used.add(n);
                else if (!covered(e.getKey(), written)) missing.add(e.getKey() + " (" + e.getValue() + ")");
            }
            check(g[0] + ": every place the code names is in the table " + missing, missing.isEmpty());
            String table = part(readme, g[3], g[4]).toLowerCase(java.util.Locale.ROOT);
            List<String> unsaid = new ArrayList<>();
            for (Map.Entry<String, String> e : hosts.entrySet()) {
                String h = e.getKey();
                if (e.getValue().equals(LISTS) || ONLY_LINKS.matcher(h).matches() || h.equals("localhost") || h.matches("127\\..*")) continue;
                if (!table.contains("`" + h + "`")) unsaid.add(h + " (" + e.getValue() + ")");
            }
            check(g[0] + ": every host the code names is in the table of the connections " + unsaid, unsaid.isEmpty());
        }
        List<String> idle = new ArrayList<>();
        for (List<String> names : NOT_WRITTEN.values()) for (String n : names) if (!used.contains(n)) idle.add(n);
        check("nothing in the list of what is not written is there for nothing " + idle, idle.isEmpty());

        // The net itself: a place that is not said must be seen.
        check("a place the table does not name is seen", !covered("/etc/ntp.conf", written(part(Files.readString(Path.of("README.md")), "### What it changes", "### Your own firewall rules")))
                && notWritten("/etc/ntp.conf") == null);

        Matcher key = Pattern.compile("BEGIN PUBLIC KEY-----\\s+([A-Za-z0-9+/=]{40,})\\s+-----END").matcher(Files.readString(Path.of("src/main/resources/upgrade/daemoxcp-mail-update.sh")));
        check("the update's program has the project's public key", key.find());
        for (String f : List.of("README.md", "README.it.md", "SECURITY.md", "SECURITY.it.md"))
            check(f + ": the same key", Files.readString(Path.of(f)).contains(key.group(1)));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
