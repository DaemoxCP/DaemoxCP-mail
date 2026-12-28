package org.daemoxcp.mail.system;

import org.daemoxcp.mail.scripts.FullMailServerScript;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The comments damaged by the renames made on the text are put right at start
 * (CommentRepair.repair), in a temporary folder, and then go to English (EnglishComments.migrate):
 * the right lines of the data file are the Italian ones the code wrote before 22/11/2026.
 *
 * The "old" files are built from those today's code writes, putting back the damaged lines taken
 * from the data file in place of their English: the test writes no damaged line. After the repair
 * and the move to English every file must be identical byte for byte to today's, with the same
 * permissions; a second pass must find nothing; the administrator's lines, a file that is not there
 * and a damaged line that is not a comment stay as they are. The effect on the real files is
 * measured by the test on the VM (findings).
 *
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.system.CommentRepairTest
 */
public class CommentRepairTest {

    /**
     * Roundcube's nginx file as the retired component script (install_roundcube.sh) wrote it in its last version: no
     * code writes it any more, but a server installed with that script still has it, and CommentRepair repairs it.
     */
    static final String RETIRED_ROUNDCUBE_CONF = """
        server {
            listen 443 ssl;
            server_name webmail.* mail.*;

            ssl_certificate /usr/local/etc/ssl/mail/fullchain.pem;
            ssl_certificate_key /usr/local/etc/ssl/mail/privkey.pem;

            root /usr/local/www/roundcube;
            index index.php;

            location / {
                try_files $uri $uri/ /index.php?$args;
            }

            # Roundcube 1.7 serves its assets as /static.php/path/to/file.css: a PHP script
            # with a path attached. A location that wants .php at the end of the URI does not catch it,
            # and the style sheet comes back as an HTML page: the webmail opens without its look.
            # Configuration from Roundcube's official wiki (Installation page).
            location ~ \\.php {
                include fastcgi_params;
                fastcgi_index index.php;
                fastcgi_split_path_info ^(.+\\.php)(/.+)$;
                fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
                fastcgi_param PATH_INFO $fastcgi_path_info;
                fastcgi_pass unix:/var/run/php-fpm/roundcube.sock;
            }

            location ~ /\\. {
                deny all;
            }

            location ~ ^/(config|temp|logs)/ {
                deny all;
            }
        }
        """;

    /** The comment of the list of the bans by hand until 28/12/2026: the panel puts today's in its place (AddressBans). */
    static final String RETIRED_BANS_HEAD = "# Permaban list \u2014 managed by DaemoxCP Mail\n# The IPs in here are loaded into the pf table <permaban>\n"
            + "# and blocked with the rule: block in quick from <permaban>\n\n";

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The body of a here-document of the script: what ends up in the file on the server. */
    static String heredoc(String script, String end) {
        int start = script.indexOf("<< '" + end + "'\n");
        if (start < 0) start = script.indexOf("<< " + end + "\n");
        start = script.indexOf('\n', start) + 1;
        int stop = script.indexOf("\n" + end + "\n", start);
        if (stop < 0) throw new IllegalStateException("here-document " + end + " not found");
        return script.substring(start, stop + 1);
    }

    /** The old text: the English of every right line, with its indentation, goes back to the damaged one. */
    static String damaged(String today, Map<String, String> pairs) {
        Map<String, String> back = new LinkedHashMap<>();
        pairs.forEach((bad, good) -> back.put(EnglishComments.english(good), bad));
        return CommentRepair.repaired(today, back);
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> pairs = CommentRepair.pairs();
        String full = new FullMailServerScript().getScriptContent();

        System.out.println("\n== The data file ==");
        check("damagedComments: " + pairs.size() + " lines, all damaged comment -> different comment",
                pairs.size() == LegacyNames.pairs(CommentRepair.SECTION).size() && pairs.size() > 20
                        && pairs.entrySet().stream().allMatch(e -> !e.getKey().equals(e.getValue())));
        String today = full + RETIRED_ROUNDCUBE_CONF + RETIRED_BANS_HEAD;
        List<String> missing = new ArrayList<>(), stillThere = new ArrayList<>();
        pairs.forEach((bad, good) -> {
            if (!today.lines().map(String::strip).toList().contains(EnglishComments.english(good))) missing.add(good);
            if (today.lines().map(String::strip).toList().contains(bad)) stillThere.add(bad);
        });
        missing.forEach(x -> System.out.println("        not written by the code: " + x));
        stillThere.forEach(x -> System.out.println("        still written by the code: " + x));
        check("every right line, in English, is the one today's code writes", missing.isEmpty());
        check("no damaged line is still written by the code", stillThere.isEmpty());

        // The files as today's code writes them, with the names they have on the server.
        Map<String, String> files = new LinkedHashMap<>();
        files.put("php.ini", heredoc(full, "PHPINIEOF"));
        files.put("php-errors.conf", heredoc(full, "PHPLOGEOF"));
        files.put("nginx.conf", heredoc(full, "NGINX_CONF"));
        files.put("roundcube.conf", RETIRED_ROUNDCUBE_CONF);
        files.put("permaban.list", RETIRED_BANS_HEAD + "203.0.113.7\n");
        files.put("install_mail_server.sh", full);

        System.out.println("\n== A server installed before ==");
        Path dir = Files.createTempDirectory("comment-repair");
        List<Path> paths = new ArrayList<>();
        int damagedFiles = 0;
        for (Map.Entry<String, String> e : files.entrySet()) {
            Path p = dir.resolve(e.getKey());
            String before = damaged(e.getValue(), pairs);
            if (!before.equals(e.getValue())) damagedFiles++;
            Files.writeString(p, before);
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r-----"));
            paths.add(p);
        }
        check("the old files really have the damaged lines (" + damagedFiles + " of " + files.size() + ")",
                damagedFiles == files.size());

        // php.ini: the administrator added a line and a comment of their own; the file is a link.
        Path realIni = dir.resolve("php.ini.real");
        String adminIni = Files.readString(dir.resolve("php.ini")) + "; my comment\nmemory_limit = 512M\n";
        Files.writeString(realIni, adminIni);
        Files.setPosixFilePermissions(realIni, PosixFilePermissions.fromString("rw-r-----"));
        Files.delete(dir.resolve("php.ini"));
        Files.createSymbolicLink(dir.resolve("php.ini"), realIni.getFileName());

        // A damaged line that is not a comment: an echo that prints it.
        String bad = pairs.keySet().iterator().next();
        Path echo = dir.resolve("echo.sh");
        Files.writeString(echo, "echo \"" + bad + "\"\n");
        paths.add(echo);
        paths.add(dir.resolve("does-not-exist.conf"));

        List<String> problems = new ArrayList<>();
        List<String> done = CommentRepair.repair(paths, problems);
        problems.forEach(x -> System.out.println("        " + x));
        check("repaired " + done.size() + " files, without errors", done.size() == files.size() && problems.isEmpty());
        EnglishComments.Report english = EnglishComments.migrate(paths);
        english.problems().forEach(x -> System.out.println("        " + x));
        check("then in English: " + english.done().size() + " files, without errors",
                english.done().size() == files.size() && english.problems().isEmpty());
        for (Map.Entry<String, String> e : files.entrySet()) {
            if (e.getKey().equals("php.ini")) continue;
            Path p = dir.resolve(e.getKey());
            check("  " + e.getKey() + " identical to today's, permissions rw-r-----",
                    Files.readString(p).equals(e.getValue())
                            && PosixFilePermissions.toString(Files.getPosixFilePermissions(p)).equals("rw-r-----"));
        }
        check("php.ini: the real file fixed, the administrator's lines stay, the link stays",
                Files.isSymbolicLink(dir.resolve("php.ini"))
                        && Files.readString(realIni).equals(files.get("php.ini") + "; my comment\nmemory_limit = 512M\n")
                        && PosixFilePermissions.toString(Files.getPosixFilePermissions(realIni)).equals("rw-r-----"));
        check("a damaged line outside a comment is not touched",
                Files.readString(echo).equals("echo \"" + bad + "\"\n"));
        try (var s = Files.list(dir)) {
            check("no temporary file left", s.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")));
        }

        System.out.println("\n== At the second start ==");
        List<String> again = CommentRepair.repair(paths, problems);
        check("a second pass finds nothing", again.isEmpty() && problems.isEmpty()
                && EnglishComments.migrate(paths).done().isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }
}
