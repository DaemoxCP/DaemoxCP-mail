package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Whether the configuration on the server is ready for the next versions of Dovecot, MySQL, Postfix, Rspamd and the
 * webmail: the settings they no longer accept, the compatibility level of Postfix raised, Rspamd's timeouts.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class CompatibilityChecks {

    private CompatibilityChecks() {}

    private static final String MYCNF = "/usr/local/etc/mysql/my.cnf";

    /**
     * Constructs that Dovecot 2.4 no longer accepts. Columns: regular expression to look for
     * in the configuration files, description, what to put in its place.
     *
     * Taken from the official 2.3 -> 2.4 upgrade notes, not from memory: here a wrong entry
     * means telling an administrator that they can update when they cannot.
     */
    private static final String[][] DOVECOT_24_BREAKS = {
        {"^[[:space:]]*mail_location[[:space:]]*=", "mail_location",
         "server.um.maintenancePreview.2"},
        {"^[[:space:]]*passdb[[:space:]]*\\{", "server.um.dovecot24.passdbNoName",
         "server.um.maintenancePreview.3"},
        {"^[[:space:]]*userdb[[:space:]]*\\{", "server.um.dovecot24.userdbNoName",
         "server.um.maintenancePreview.4"},
        {"^[[:space:]]*ssl_dh[[:space:]]*=", "ssl_dh",
         "server.um.maintenancePreview.5"},
        {"^[[:space:]]*default_fields[[:space:]]*=", "default_fields",
         "server.um.maintenancePreview.6"},
        {"^[[:space:]]*override_fields[[:space:]]*=", "override_fields",
         "server.um.maintenancePreview.6"},
        {"^[[:space:]]*service_count[[:space:]]*=", "service_count",
         "server.um.maintenancePreview.7"},
        {"^[[:space:]]*idle_kill[[:space:]]*=", "idle_kill",
         "server.um.dovecot24.idleKill"},
        {"fts[-_]lucene|fts[-_]squat", "server.um.maintenancePreview.8",
         "server.um.maintenancePreview.9"},
        {"imap[-_]zlib", "server.um.dovecot24.imapZlib",
         "server.um.maintenancePreview.10"},
        {"old[-_]stats", "server.um.dovecot24.oldStats", "server.um.dovecot24.removed"},
        {"^[[:space:]]*((director|replicator)[[:space:]]*\\{|director_servers)", "director / replicator",
         "server.um.maintenancePreview.11"},
        {"driver[[:space:]]*=[[:space:]]*checkpassword", "passdb checkpassword", "server.um.maintenancePreview.12"},
    };

    /**
     * The 2.3 single-letter variables (%u, %d, %n, %2.256Nu) outside comments. Before, they were looked for in
     * the whole line, and the panel's 2.4 configuration, which in a comment explains "%d -> %{user | domain}",
     * came out as not ready for 2.4 on a 2.4 that worked (finding 213). The new syntax, %{...}, does not match.
     */
    static final String SINGLE_LETTER_VARS = "^[^#]*%[0-9.]*[A-Za-z]([^{A-Za-z]|$)";

    /** Options of the live my.cnf that MySQL 8.4 has removed: with just one of these the server does not start. */
    private static final String[][] MYCNF_REMOVED_84 = {
        {"default_authentication_plugin", "authentication_policy"},
        {"expire_logs_days",              "server.um.minorVersion.1"},
        {"master_info_repository",        "server.um.minorVersion.2"},
        {"relay_log_info_repository",     "server.um.minorVersion.2"},
        {"slave_rows_search_algorithms",  "server.um.minorVersion.2"},
        {"transaction_write_set_extraction", "server.um.minorVersion.2"},
        {"binlog_transaction_dependency_tracking", "server.um.minorVersion.3"},
        {"log_bin_use_v1_events",         "server.um.minorVersion.2"},
        {"skip_host_cache",               "host_cache_size = 0"},
        {"character_set_client_handshake", "server.um.minorVersion.2"},
    };

    /**
     * Rspamd changes by degrees, and the changes that matter are not of syntax but of
     * BEHAVIOR: an option that disappears, a default that flips, a symbol that
     * changes name. A file that stays valid can therefore produce different results.
     *
     * The entries below come one by one from the official 4.0 and 4.1 release notes.
     */
    private static final String[][] RSPAMD_CONSTRUCTS = {
        {"(^|[^A-Za-z0-9_])ssl[[:space:]]*=[[:space:]]*true", "server.um.levelNumber.1",
         "server.um.levelNumber.2", "broken"},
        {"include_content_urls", "include_content_urls",
         "server.um.levelNumber.3", "behavior"},
        {"token_bucket", "server.um.levelNumber.4",
         "server.um.levelNumber.5", "behavior"},
        {"senderscore_reputation", "senderscore_reputation",
         "server.um.levelNumber.6", "behavior"},
        {"MX_NXDOMAIN|MX_MISSING", "server.um.rspamd4.mxSymbols",
         "server.um.levelNumber.7", "behavior"},
    };

    /**
     * The files that Dovecot ACTUALLY reads. The difference is not a detail: under
     * /usr/local/etc/dovecot the port also leaves example-config/, a tree of
     * sample configurations that Dovecot never opens. Scanning it means
     * reporting problems in files nobody uses -- and making an update look blocking
     * because of an LDAP example that is not even active.
     *
     * The set is rebuilt the way Dovecot builds it: start from dovecot.conf and
     * follow the !include directives that are NOT commented out, plus the .conf.ext named in the args.
     */
    private static List<String> fileDovecot() { return fileDovecotIn(UpdateManager.DOVECOT_DIR); }

    /** As above, but on any folder: it is the only way to test it without an installed Dovecot. */
    static List<String> fileDovecotIn(String dir) {
        java.util.LinkedHashSet<String> alive = new java.util.LinkedHashSet<>();
        String root = dir + "/dovecot.conf";
        if (!UpdateManager.ok("test -f " + root, 10)) return new ArrayList<>();
        alive.add(root);

        // The conf.d/*.conf files come in only if dovecot.conf really includes them: a
        // commented-out "#!include" line brings nothing in, and treating it as active
        // would reintroduce the same mistake as the examples.
        if (UpdateManager.ok("grep -qE '^[[:space:]]*!include[[:space:]]+conf\\.d/\\*\\.conf' " + root, 10)) {
            for (String f : UpdateManager.sh("ls -1 " + dir + "/conf.d/*.conf 2>/dev/null", 15).split("\n")) {
                if (validDovecotPath(dir, f.trim())) alive.add(f.trim());
            }
        }

        // The .conf.ext files are not included by a glob: they come in only if named explicitly,
        // by an active !include or by an args = of passdb/userdb.
        for (int round = 0; round < 3; round++) {   // three levels are enough and prevent an infinite loop
            int before = alive.size();
            String list = String.join(" ", alive);
            // -H and not -h: we need to know FROM WHICH file each reference comes, because a
            // relative include is resolved against the folder of the file that contains it.
            // "!include auth-sql.conf.ext" inside conf.d/10-auth.conf means
            // conf.d/auth-sql.conf.ext, not a file in the root: resolving it from the root
            // means not finding it, and not finding it means declaring compatible a
            // configuration that is not -- precisely the file that contains the passdb entries.
            // Commented-out lines stay out: a disabled include brings nothing in.
            // The grep casts a wide net and the comment filtering is done here: expressing
            // "non-commented line that contains args" in a single POSIX expression is possible
            // but fragile, and an oversight there means not following a reference -- that is,
            // declaring compatible a configuration that is not.
            String references = UpdateManager.sh("grep -HE '^[[:space:]]*(!include(_try)?[[:space:]]|.*args[[:space:]]*=)' "
                    + list + " 2>/dev/null", 20);
            for (String line : references.split("\n")) {
                int c = line.indexOf(':');
                if (c <= 0) continue;
                String source = line.substring(0, c);
                String content = line.substring(c + 1);
                if (content.trim().startsWith("#")) continue;   // include or args disabled
                String base = source.contains("/") ? source.substring(0, source.lastIndexOf('/')) : dir;
                Matcher m = Pattern.compile("([A-Za-z0-9._/-]*[A-Za-z0-9._-]+\\.conf(\\.ext)?)").matcher(content);
                while (m.find()) {
                    String ref = m.group(1);
                    String absolute = ref.startsWith("/") ? ref : base + "/" + ref;
                    if (validDovecotPath(dir, absolute) && UpdateManager.ok("test -f " + absolute, 10)) alive.add(absolute);
                }
            }
            if (alive.size() == before) break;
        }
        return new ArrayList<>(alive);
    }

    /**
     * A path ends up inside a command: it must be under the Dovecot folder, have a
     * harmless shape, and NOT come from the examples tree.
     */
    static boolean validDovecotPath(String dir, String p) {
        return p.startsWith(dir + "/")
                && !p.contains("/example-config/")
                && p.matches("[A-Za-z0-9._/-]{1,256}");
    }

    /**
     * The check that really matters: not "what version do I have" but "does MY configuration
     * survive the next version?". The very question that a version number
     * cannot represent.
     */
    public static JSONObject dovecotCompatibility() {
        JSONObject r = new JSONObject();
        // The package can be called dovecot, dovecot-mysql or dovecot-pgsql depending on the
        // flavor chosen: they are the same port and exclude each other, so on a system with
        // the MySQL flavor the name "dovecot" is NOT installed and the query would return nothing.
        // The binary is the most direct answer; the port origin is the exact fallback.
        // First the PACKAGE, then the binary. It is not irrelevant: "dovecot --version" gives the
        // upstream version (2.3.21.1) while pkg gives the port's one with the FreeBSD revision
        // (2.3.21.1_3). Putting the binary first ends up comparing two numbers of a different
        // nature, and the card shows an available update that does not exist.
        // The query by ORIGIN works with the flavors too, where the name "dovecot" is not
        // installed at all: that is the reason why the binary had become the first.
        // After the guided switch (finding 213) the package is the 2.4 one, a separate port (mail/dovecot24): the
        // installed and available versions are asked of its origin, or the card would say "installed 2.4.5,
        // available 2.3".
        String origin = UpdateManager.sh("pkg query -e '%o = \"mail/dovecot24\"' %o 2>/dev/null | head -1", 20).trim();
        if (!"mail/dovecot24".equals(origin)) origin = "mail/dovecot";
        String installed = UpdateManager.sh("pkg query -e '%o = \"" + origin + "\"' %v 2>/dev/null | head -1", 20);
        if (installed.isEmpty()) {
            installed = UpdateManager.sh("dovecot --version 2>/dev/null | awk '{print $1}'", 20);
        }
        String available = UpdateManager.sh("pkg rquery -U -e '%o = \"" + origin + "\"' %v 2>/dev/null | head -1", 30);
        if (available.isEmpty() && "mail/dovecot".equals(origin)) available = UpdateManager.sh("pkg rquery -U %v dovecot 2>/dev/null", 30);
        r.put("installed", installed).put("available", available).put("origin", origin);

        // Which Dovecot packages the repository offers. It is not curiosity: if 2.4 were a
        // DIFFERENT PACKAGE (like mysql80 and mysql84) then no pkg upgrade could ever
        // get there, and the risk would not be "an update breaks the mail" but "a
        // deliberate migration". They are two opposite scenarios and they change what must be built.
        JSONArray offered = new JSONArray();
        for (String line : UpdateManager.sh("pkg rquery -U -g '%n %v' 'dovecot*' 2>/dev/null", 30).split("\n")) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            int sp = t.indexOf(' ');
            if (sp <= 0) continue;
            offered.put(new JSONObject().put("name", t.substring(0, sp)).put("version", t.substring(sp + 1).trim()));
        }
        r.put("repoPackages", offered);

        // Dovecot's own judgement on the configuration. Until now the panel wrote the
        // files and restarted without ever asking the server whether it accepted them: a syntax
        // error would have been found with the service already stopped. doveconf -n is the
        // equivalent of "mysqld --validate-config", and it applies today, regardless of 2.4.
        Shell.Result dc = Shell.runShell(Duration.ofSeconds(30), "doveconf -n 2>&1 >/dev/null");
        r.put("doveconfAvailable", !dc.outputTrim().contains("not found"));
        String errors = dc.outputTrim();
        r.put("doveconfOk", dc.success() && errors.isEmpty());
        r.put("doveconfOutput", errors.length() > 3000 ? errors.substring(0, 3000) : errors);

        int majorInstalled = majorVersion(installed), majorAvailable = majorVersion(available);
        int minInst = minorVersion(installed), minorAvailable = minorVersion(available);
        // 2.3 -> 2.4 is a MINOR version jump in the numbers but a total break in practice:
        // comparing only the major digit would let it pass as harmless.
        boolean jumpTo24 = majorAvailable > majorInstalled || (majorAvailable == majorInstalled && minorAvailable > minInst);
        r.put("breakingUpgradeAvailable", jumpTo24 && !installed.isEmpty() && !available.isEmpty());
        r.put("on24", majorInstalled > 2 || (majorInstalled == 2 && minInst >= 4));

        List<String> file = fileDovecot();
        r.put("configFilesScanned", file.size());
        JSONArray issues = new JSONArray();
        if (file.isEmpty()) {
            r.put("scanned", false);
            r.put("note", I18n.tr("server.um.dovecotCompatibility.1", java.util.Map.of("dovecotDir", String.valueOf(UpdateManager.DOVECOT_DIR))));
        } else {
            r.put("scanned", true);
            String list = String.join(" ", file);
            for (String[] rot : DOVECOT_24_BREAKS) {
                String found = UpdateManager.sh("grep -lE \"" + outsideComments(rot[0]) + "\" " + list + " 2>/dev/null", 20);
                if (found.isEmpty()) continue;
                List<String> where = new ArrayList<>();
                for (String f : found.split("\n")) if (!f.trim().isEmpty()) where.add(f.trim());
                issues.put(new JSONObject().put("construct", I18n.tr(rot[1])).put("replacement", I18n.tr(rot[2]))
                        .put("files", new JSONArray(where)));
            }
            // Single-letter variables: %u %d %n %h and the forms with modifiers (%2.256Nu).
            // The new syntax is %{...}, which does not match this expression.
            String var = UpdateManager.sh("grep -lE '" + SINGLE_LETTER_VARS + "' " + list + " 2>/dev/null", 20);
            if (!var.isEmpty()) {
                List<String> where = new ArrayList<>();
                for (String f : var.split("\n")) if (!f.trim().isEmpty()) where.add(f.trim());
                issues.put(new JSONObject()
                        .put("construct", I18n.tr("server.um.x.singleLetterVars"))
                        .put("replacement", I18n.tr("server.um.dovecotCompatibility.4"))
                        .put("files", new JSONArray(where)));
            }
            // In 2.4 this directive is mandatory and must be the first: its absence
            // is in itself the proof that the configuration is still in 2.3 format.
            if (UpdateManager.sh("grep -lE '^[[:space:]]*dovecot_config_version' " + list + " 2>/dev/null", 20).isEmpty()) {
                issues.put(new JSONObject()
                        .put("construct", I18n.tr("server.um.x.noConfigVersion"))
                        .put("replacement", I18n.tr("server.um.dovecotCompatibility.6"))
                        .put("files", new JSONArray()));
            }
            if (UpdateManager.sh("grep -lE '^[[:space:]]*dovecot_storage_version' " + list + " 2>/dev/null", 20).isEmpty()) {
                issues.put(new JSONObject()
                        .put("construct", I18n.tr("server.um.x.noStorageVersion"))
                        .put("replacement", I18n.tr("server.um.dovecotCompatibility.8"))
                        .put("files", new JSONArray()));
            }
        }
        r.put("issues", issues);
        r.put("compatible24", issues.length() == 0);
        r.put("source", I18n.tr("server.um.dovecotCompatibility.9"));
        r.put("success", true);
        return r;
    }

    /** A construct looked for only outside comments: those already anchored at line start are so by themselves. */
    static String outsideComments(String re) {
        return re.startsWith("^") ? re : "^[^#]*(" + re + ")";
    }

    private static int majorVersion(String v) {
        Matcher m = Pattern.compile("^([0-9]+)").matcher(v == null ? "" : v);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    private static int minorVersion(String v) {
        Matcher m = Pattern.compile("^[0-9]+\\.([0-9]+)").matcher(v == null ? "" : v);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    public static JSONObject mysqlCompatibility() {
        JSONObject r = new JSONObject();
        String pkgServer = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^mysql[0-9]+-server$' | head -1", 20);
        r.put("package", pkgServer);
        if (pkgServer.isEmpty()) {
            return r.put("success", true).put("present", false)
                    .put("note", I18n.tr("server.um.mysqlCompatibility.1"));
        }
        if (!UpdateManager.isValidName(pkgServer)) {
            return r.put("success", false).put("error", I18n.tr("server.um.mysqlCompatibility.2"));
        }
        r.put("present", true).put("version", UpdateManager.sh("pkg query %v " + pkgServer, 20));
        // 8.0 is at end of life: it must be said even when everything works, because the moment when
        // it would stop working does not come with advance notice.
        r.put("eol", pkgServer.startsWith("mysql80"));
        JSONArray issues = new JSONArray();
        if (Files.exists(Paths.get(MYCNF))) {
            for (String[] o : MYCNF_REMOVED_84) {
                // In my.cnf '_' and '-' are equivalent, and some options are switches
                // written without '=': looking only for "name =" would miss some of them.
                String v = o[0].replaceAll("[_-]", "[_-]");
                if (UpdateManager.ok("grep -qE '^[[:space:]]*" + v + "[[:space:]]*(=|$)' " + MYCNF + " 2>/dev/null", 15)) {
                    issues.put(new JSONObject().put("option", o[0]).put("replacement", I18n.tr(o[1])));
                }
            }
            r.put("mycnfPresent", true);
        } else {
            r.put("mycnfPresent", false);
        }
        r.put("issues", issues);
        return r.put("success", true);
    }

    /**
     * PHP, webmail and panel must name the same PHP version. It is a coupling that
     * is not visible anywhere until it breaks: the roundcube package carries the
     * version in its name, the panel scripts write it in the paths and in the php-fpm socket.
     */
    public static JSONObject webmailCompatibility() {
        JSONObject r = new JSONObject();
        String php = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^php[0-9]+$' | head -1", 20);
        String roundcube = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^roundcube' | head -1", 20);
        if (!php.isEmpty() && !UpdateManager.isValidName(php)) php = "";
        if (!roundcube.isEmpty() && !UpdateManager.isValidName(roundcube)) roundcube = "";
        r.put("php", php).put("roundcube", roundcube);
        r.put("phpVersion", php.isEmpty() ? "" : UpdateManager.sh("pkg query %v " + php, 20));
        r.put("roundcubeVersion", roundcube.isEmpty() ? "" : UpdateManager.sh("pkg query %v " + roundcube, 20));

        JSONArray note = new JSONArray();
        Matcher mp = Pattern.compile("^php([0-9]+)$").matcher(php);
        Matcher mr = Pattern.compile("^roundcube-php([0-9]+)$").matcher(roundcube);
        String vPhp = mp.find() ? mp.group(1) : "";
        String vRc = mr.find() ? mr.group(1) : "";
        if (!vPhp.isEmpty() && !vRc.isEmpty() && !vPhp.equals(vRc)) {
            note.put(I18n.tr("server.um.webmailCompatibility.1", java.util.Map.of("vRc", String.valueOf(vRc), "vPhp", String.valueOf(vPhp))));
        }
        // What the panel names in its own scripts: if it diverges from what is installed, the
        // next generated script would point to a path that does not exist.
        if (!vPhp.isEmpty() && !("84".equals(vPhp))) {
            note.put(I18n.tr("server.um.webmailCompatibility.2", java.util.Map.of("vPhp", String.valueOf(vPhp))));
        }
        r.put("notes", note);
        r.put("consistent", note.length() == 0);
        return r.put("success", true);
    }

    /**
     * Content of the configuration files that Dovecot actually reads, read-only.
     *
     * It is needed for a precise reason: the panel has THREE Dovecot configuration generators
     * that have diverged from each other over time (userdb static versus userdb sql, Sieve present
     * or absent, different protocols). To unify them one must know which variant is
     * actually in service, and the only honest way is to read it, not to deduce it from the code.
     *
     * The credentials are masked BEFORE leaving here: dovecot-sql.conf contains the
     * password of the mailbox database, and this text ends up in a web page.
     */
    public static JSONObject dumpDovecotConfig() {
        JSONArray files = new JSONArray();
        for (String f : fileDovecot()) {
            String content = UpdateManager.sh("cat " + f + " 2>/dev/null", 20);
            content = maskCredentials(content);
            if (content.length() > 20000) content = content.substring(0, 20000) + "\n... " + I18n.tr("server.um.x.truncated");
            files.put(new JSONObject().put("path", f).put("content", content)
                    .put("lines", content.isEmpty() ? 0 : content.split("\n").length));
        }
        return new JSONObject().put("success", true).put("files", files).put("count", files.length());
    }

    /**
     * Removes every password from the text. Deliberately coarse: better to mask something
     * harmless than to let a credential through into a web page.
     */
    static String maskCredentials(String text) {
        if (text == null) return "";
        return text
                .replaceAll("(?i)(password\\s*=\\s*)\\S+", "$1********")
                .replaceAll("(?i)(password=)[^\\s;]+", "$1********")
                .replaceAll("(?i)(pass\\s*=\\s*)\\S+", "$1********")
                .replaceAll("(?i)(secret\\s*=\\s*)\\S+", "$1********");
    }

    /**
     * Postfix has no announced break like Dovecot 2.4: it has a different, and
     * declared, mechanism called compatibility_level.
     *
     * Since 3.0, when Postfix changes a default value in an incompatible way, it does NOT
     * apply it: it keeps using the old one and writes in the log "using backwards-compatible
     * default setting name=value". The safety net is removed by raising
     * compatibility_level to the version number. So the right question for Postfix is not
     * "what will break?" but "which old settings am I relying on right now?",
     * and Postfix itself writes the answer.
     *
     * Source: https://www.postfix.org/COMPATIBILITY_README.html and postconf(5).
     */
    // What changes at each Postfix compatibility level: in PostfixLevels, which the installation also reads.

    /**
     * Postfix has no announced break like Dovecot 2.4: it has a different, and
     * declared, mechanism called compatibility_level.
     *
     * Since 3.0, when a default value changes in an incompatible way, Postfix does NOT
     * apply it: it keeps using the old one until the administrator raises the level.
     * So the right question is not "what will break?" but "how far behind am I, and what
     * would change if I caught up?".
     *
     * The first version of this check decided based on whether "postfix check"
     * printed something, and produced the absurd sentence "it is using 0 old settings,
     * listed below" with no list. The right comparison is between the level set and
     * the one Postfix itself indicates in its own message.
     */
    public static JSONObject postfixCompatibility() {
        JSONObject r = new JSONObject().put("success", true);
        String pkg = UpdateManager.sh("pkg query %n 2>/dev/null | grep -E '^postfix(-[a-z]+)?$' | head -1", 20).trim();
        if (pkg.isEmpty() || !UpdateManager.isValidName(pkg))
            return r.put("present", false).put("note", I18n.tr("server.um.postfixCompatibility.1"));
        r.put("present", true).put("package", pkg)
         .put("version", UpdateManager.sh("pkg query %v " + pkg, 20))
         .put("repoVersion", UpdateManager.sh("pkg rquery -U %v " + pkg + " 2>/dev/null", 30));

        if (!UpdateManager.ok("command -v postconf >/dev/null 2>&1", 15))
            return r.put("readable", false)
                    .put("note", I18n.tr("server.um.postfixCompatibility.2"));
        r.put("readable", true);

        String set = UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim();
        r.put("level", set)
         .put("explicitLevel", UpdateManager.ok("postconf -n 2>/dev/null | grep -q '^compatibility_level'", 20));

        String check = UpdateManager.sh("postfix check 2>&1", 60);
        // The field had been lost in the rewrite, and the interface showed the heading
        // "postfix check:" followed by nothing: a title without content looks like a fault.
        r.put("check", check.isBlank() ? "" : check).put("cleanCheck", check.isBlank());

        // The level Postfix itself says to raise to, taken from its message.
        String recommended = "";
        Matcher mc = Pattern.compile("compatibility_level=([0-9.]+)").matcher(check);
        if (mc.find()) recommended = mc.group(1);
        r.put("recommended", recommended);

        // What would change: only the levels STRICTLY between the one set and the one indicated.
        JSONArray changes = new JSONArray();
        double from = levelNumber(set), to = levelNumber(recommended);
        if (to > from) {
            String written = UpdateManager.sh("postconf -n 2>/dev/null | sed -E 's/[[:space:]]*=.*//'", 30);
            java.util.Set<String> decided = new java.util.HashSet<>();
            for (String x : written.split("\n")) if (!x.isBlank()) decided.add(x.trim());
            for (String[] l : PostfixLevels.ALL) {
                double n = levelNumber(l[0]);
                if (!(n > from && n <= to)) continue;
                JSONArray pieces = new JSONArray();
                int open = 0;
                for (String entry : l[2].split("\\s+")) {
                    if (entry.isBlank()) continue;
                    // "name@gate=value": the parameter counts only if the gate has that value.
                    String name = entry, gate = "", expected = "";
                    int at = entry.indexOf('@');
                    if (at > 0) {
                        name = entry.substring(0, at);
                        String g = entry.substring(at + 1);
                        int eq = g.indexOf('=');
                        if (eq > 0) { gate = g.substring(0, eq); expected = g.substring(eq + 1); }
                    }
                    if (!UpdateManager.isValidName(name)) continue;
                    boolean already = decided.contains(name);
                    String gateValue = gate.isEmpty() || !UpdateManager.isValidName(gate) ? ""
                            : UpdateManager.sh("postconf -h " + gate + " 2>/dev/null", 15).trim();
                    boolean relevant = gate.isEmpty() || expected.equalsIgnoreCase(gateValue);
                    if (!already && relevant) open++;
                    JSONObject o = new JSONObject().put("name", name).put("alreadyDecided", already)
                            .put("value", already ? UpdateManager.sh("postconf -h " + name + " 2>/dev/null", 15).trim() : "")
                            .put("relevant", relevant);
                    if (!gate.isEmpty())
                        o.put("gate", gate).put("gateValue", gateValue).put("expectedGate", expected);
                    pieces.put(o);
                }
                changes.put(new JSONObject().put("level", l[0]).put("change", l[1])
                        .put("parameters", pieces).put("openHere", open));
            }
        }
        r.put("changes", changes);

        String warnings = UpdateManager.sh("grep -hE 'using backwards-compatible default setting [a-z0-9_]+=' "
                + "/var/log/maillog /var/log/maillog.[0-9] 2>/dev/null "
                + "| sed -E 's/.*using backwards-compatible default setting //' "
                + "| sed -E 's/[[:space:]]*(to|;).*//' | sort -u | head -40", 60);
        JSONArray lines = new JSONArray();
        for (String l : warnings.split("\n")) if (!l.isBlank()) lines.put(l.trim());
        r.put("supports", lines);

        boolean back = to > from;
        r.put("back", back);
        r.put("verdict", back ? "LEVEL_BEHIND" : "ALIGNED");
        r.put("explanation", back
                ? I18n.tr("server.um.postfixCompatibility.4", java.util.Map.of("configured", String.valueOf(set), "recommended", String.valueOf(recommended)))
                : (set.isBlank()
                   ? I18n.tr("server.um.postfixCompatibility.5")
                   : I18n.tr("server.um.postfixCompatibility.6", java.util.Map.of("configured", String.valueOf(set)))));
        int openTotal = 0;
        for (int i = 0; i < changes.length(); i++) openTotal += changes.getJSONObject(i).getInt("openHere");
        r.put("openHere", openTotal);
        r.put("effectHere", !back ? ""
                : (openTotal == 0
                   ? I18n.tr("server.um.postfixCompatibility.7")
                   : (openTotal == 1
                      ? I18n.tr("server.um.x.pfOpen.one")
                      : I18n.tr("server.um.x.pfOpen.other", java.util.Map.of("n", String.valueOf(openTotal))))));
        r.put("howToRaise", back
                ? I18n.tr("server.um.postfixCompatibility.10", java.util.Map.of("recommended", String.valueOf(recommended)))
                : "");
        r.put("source", I18n.tr("server.um.postfixCompatibility.11"));
        return r;
    }

    /**
     * The maximum analysis time of a message, and whether that limit has ever been reached.
     *
     * rspamadm configtest warns that task_timeout (8s) is lower than the theoretical maximum of the
     * symbols cache (10s). It is a consistency check ADDED in 4.1.0, not a fault
     * that has appeared now, and the documentation calls it informational. Those 10 seconds
     * are the sum of the limits of the individual symbols: for them to be really reached, each
     * one would have to use up its own time on the same message.
     *
     * Raising a timeout because a warning names it would be a choice made on a theory.
     * Here we look at whether it has EVER happened: if rspamd has never interrupted an analysis,
     * there is nothing to fix; if it has, we see how many times and when.
     */
    public static JSONObject rspamdTimeoutDiagnostics() {
        JSONObject r = new JSONObject().put("success", true);
        if (!UpdateManager.ok("pkg info -e rspamd", 20))
            return r.put("present", false).put("note", I18n.tr("server.um.rspamdTimeoutDiagnostics.1"));
        r.put("present", true);

        String ct = UpdateManager.ok("command -v rspamadm >/dev/null 2>&1", 15)
                ? UpdateManager.sh("rspamadm configtest 2>&1", 60) : "";
        r.put("configtest", ct);
        Matcher m = Pattern.compile("task_timeout ([0-9.]+) is less than maximum symbols cache timeout ([0-9.]+)")
                .matcher(ct);
        if (m.find()) r.put("taskTimeout", m.group(1)).put("theoreticalMax", m.group(2)).put("warns", true);
        else r.put("warns", false);

        JSONArray symbols = new JSONArray();
        Matcher ms = Pattern.compile("([A-Z0-9_]+)\\(([0-9.]+)\\)").matcher(ct);
        while (ms.find())
            symbols.put(new JSONObject().put("name", ms.group(1)).put("seconds", ms.group(2)));
        r.put("symbols", symbols);

        // The proof, if there is any, is in the log. I do not look for a precise sentence -- I do not
        // know it, and inventing it would give zero results that would look like good news. I look for
        // the word and show what is there, grouped.
        String log = "/var/log/rspamd/rspamd.log";
        boolean logC = UpdateManager.ok("test -r " + log, 15);
        r.put("log", log).put("logReadable", logC);
        // A single reader for the whole history, compressed files included.
        String reader = "for f in " + log + " /var/log/rspamd/rspamd.log.*; do "
                + "[ -f \"$f\" ] || continue; case \"$f\" in "
                + "*.bz2) bzip2 -dc \"$f\" 2>/dev/null;; *.gz) gzip -dc \"$f\" 2>/dev/null;; "
                + "*.xz) xz -dc \"$f\" 2>/dev/null;; *.zst) zstd -dc \"$f\" 2>/dev/null;; "
                + "*) cat \"$f\" 2>/dev/null;; esac; done";
        if (logC) {
            // The first line in rspamd's format, not the newsyslog marker.
            r.put("since", UpdateManager.sh("(" + reader + ") | grep -m1 -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}' "
                    + "| cut -c1-19", 120).trim());
            r.put("until", UpdateManager.sh("grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}' " + log
                    + " 2>/dev/null | tail -1 | cut -c1-19", 60).trim());
            String rot = UpdateManager.sh("ls /var/log/rspamd/rspamd.log.* 2>/dev/null | wc -l", 30).trim().replaceAll("[^0-9]", "");
            int rotations = rot.isEmpty() ? 0 : Integer.parseInt(rot);
            String compressed = UpdateManager.sh("ls /var/log/rspamd/rspamd.log.*.[bg]z* 2>/dev/null | wc -l", 30)
                    .trim().replaceAll("[^0-9]", "");
            r.put("rotations", rotations)
             .put("compressedRotations", compressed.isEmpty() ? 0 : Integer.parseInt(compressed));
            String lines = UpdateManager.sh("(" + reader + ") | grep -i 'timeout' "
                    + "| sed -E 's/^[^;]*; //' | sed -E 's/[0-9a-f]{8,}/<id>/g' "
                    + "| sed -E 's/[0-9]+\\.[0-9]+/<n>/g' | sort | uniq -c | sort -rn | head -15", 300);
            JSONArray groups = new JSONArray();
            int realOnes = 0, warning = 0;
            for (String l : lines.split("\n")) {
                String t = l.trim();
                int sp = t.indexOf(' ');
                if (sp <= 0) continue;
                try {
                    int times = Integer.parseInt(t.substring(0, sp));
                    String msg = t.substring(sp + 1).trim();
                    // rspamd_worker_check_and_adjust_timeout is the consistency check that
                    // rspamd runs at startup: it is the warning, not one of its effects.
                    boolean isWarning = msg.contains("check_and_adjust_timeout")
                            || msg.contains("symbols cache timeout")
                            || msg.contains("symbols by execution time");
                    if (isWarning) warning += times; else realOnes += times;
                    groups.put(new JSONObject().put("times", times).put("messageText", msg)
                            .put("isWarning", isWarning));
                } catch (NumberFormatException ignored) { }
            }
            r.put("inLog", groups).put("interruptions", realOnes).put("warningRepeats", warning);
            String tot = UpdateManager.sh("(" + reader + ") | grep -ci 'timeout'", 300).trim().replaceAll("[^0-9]", "");
            r.put("occurrences", tot.isEmpty() ? 0 : Integer.parseInt(tot));
            String totalLines = UpdateManager.sh("(" + reader + ") | wc -l", 300).trim().replaceAll("[^0-9]", "");
            r.put("logLines2", totalLines.isEmpty() ? 0 : Integer.parseInt(totalLines));
            String onlyCurrent = UpdateManager.sh("wc -l < " + log + " 2>/dev/null", 60).trim().replaceAll("[^0-9]", "");
            r.put("currentLines", onlyCurrent.isEmpty() ? 0 : Integer.parseInt(onlyCurrent));
        }

        int occ = r.optInt("occurrences", -1);
        int logLines2 = r.optInt("logLines2", 0);
        // A small sample does not entitle anyone to say "never". The threshold is not a magic number:
        // below a thousand lines a mail log typically covers a few hours, and in a few hours
        // the slow message that would trigger the case may simply not have come through.
        boolean wideSample = logLines2 >= 1000;
        String period = r.optString("since", "").isEmpty() ? ""
                : " " + I18n.tr("server.um.x.rsLogSpan", java.util.Map.of("since", String.valueOf(r.optString("since")), "until", String.valueOf(r.optString("until"))));
        String rotate = r.optInt("rotations", 0) > 0
                ? " " + (r.optInt("compressedRotations", 0) > 0
                     ? I18n.tr("server.um.x.rsRotZ", java.util.Map.of("n", String.valueOf(r.optInt("rotations")), "z", String.valueOf(r.optInt("compressedRotations")), "lines", String.valueOf(r.optInt("currentLines", 0))))
                     : I18n.tr("server.um.x.rsRot", java.util.Map.of("n", String.valueOf(r.optInt("rotations")), "lines", String.valueOf(r.optInt("currentLines", 0)))))
                : I18n.tr("server.um.rspamdTimeoutDiagnostics.2");
        r.put("wideSample", wideSample);
        int interruptions = r.optInt("interruptions", occ);
        r.put("verdict", !logC ? "LOG_UNREADABLE"
                : (interruptions > 0 ? "SCANS_INTERRUPTED"
                                    : (wideSample ? "NO_SCAN_INTERRUPTED"
                                                     : "NO_TRACE_SHORT_LOG")));
        String decomposition = occ == 0 ? ""
                : " " + I18n.tr("server.um.x.rsSplit", java.util.Map.of("occurrences", String.valueOf(occ), "warnings", String.valueOf(r.optInt("warningRepeats", 0)), "interruptions", String.valueOf(interruptions)));
        r.put("explanation", !logC
                ? I18n.tr("server.um.rspamdTimeoutDiagnostics.7", java.util.Map.of("log", String.valueOf(log)))
                : (interruptions == 0
                   ? (occ == 0
                        ? I18n.tr("server.um.rspamdTimeoutDiagnostics.8", java.util.Map.of("logLines", String.valueOf(logLines2)))
                        : I18n.tr("server.um.rspamdTimeoutDiagnostics.9", java.util.Map.of("logLines", String.valueOf(logLines2), "breakdown", String.valueOf(decomposition))))
                     + period + rotate
                     + (wideSample
                        ? I18n.tr("server.um.rspamdTimeoutDiagnostics.10")
                        : I18n.tr("server.um.rspamdTimeoutDiagnostics.11", java.util.Map.of("logLines", String.valueOf(logLines2))))
                     + " " + I18n.tr("server.um.x.rsTheoretical")
                   : I18n.tr("server.um.rspamdTimeoutDiagnostics.12", java.util.Map.of("interruptions", String.valueOf(interruptions), "logLines", String.valueOf(logLines2), "breakdown", String.valueOf(decomposition), "period", String.valueOf(period), "rotate", String.valueOf(rotate)))));
        r.put("ifNeeded", I18n.tr("server.um.rspamdTimeoutDiagnostics.13"));
        r.put("source", I18n.tr("server.um.rspamdTimeoutDiagnostics.14"));
        return r;
    }

    /**
     * Raises the Postfix compatibility level, from the panel.
     *
     * It is not a command pasted into a button: it is the same thing one would do by hand,
     * plus the three things that get forgotten by hand -- the copy of main.cf before touching
     * it, the check that the value has REALLY changed, and the automatic rollback if
     * something does not add up.
     *
     * The outcome is told by the system, not by the exit code of postconf: the value is read
     * again, Postfix is asked whether it is still up, and "postfix check" is run again to see
     * whether the warning has actually gone.
     */
    public static JSONObject raisePostfixCompatibilityLevel(String target) {
        JSONObject r = new JSONObject().put("pkgName", "postfix");
        if (target == null || !target.matches("[0-9]+(\\.[0-9]+)?"))
            return r.put("success", false).put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.1", java.util.Map.of("target", String.valueOf(target))));
        if (!UpdateManager.ok("command -v postconf >/dev/null 2>&1", 15))
            return r.put("success", false).put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.2"));

        StringBuilder log = new StringBuilder();
        String before = UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim();
        log.append(I18n.tr("server.um.x.pfLevelBefore", java.util.Map.of("v", String.valueOf(before)))).append("\n");
        if (before.equals(target))
            return r.put("success", true).put("alreadyAtLevel", true).put("before", before).put("after", before)
                    .put("log", log.toString())
                    .put("note", I18n.tr("server.um.raisePostfixCompatibilityLevel.3", java.util.Map.of("target", String.valueOf(target))));

        if (levelNumber(target) < levelNumber(before))
            return r.put("success", false).put("before", before)
                    .put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.4", java.util.Map.of("before", String.valueOf(before), "target", String.valueOf(target))));

        // The copy comes before everything: it is what makes the rest reversible.
        String mainCf = UpdateManager.sh("postconf -h config_directory 2>/dev/null", 20).trim();
        if (mainCf.isEmpty()) mainCf = "/usr/local/etc/postfix";
        mainCf = mainCf + "/main.cf";
        if (!UpdateManager.ok("test -f " + mainCf, 15))
            return r.put("success", false).put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.5", java.util.Map.of("mainCf", String.valueOf(mainCf))));
        String copy = "/var/db/daemoxcp-mail/main.cf-" + UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15).trim();
        UpdateManager.sh("mkdir -p /var/db/daemoxcp-mail && cp -p " + mainCf + " " + copy, 30);
        boolean copyOk = UpdateManager.ok("test -s " + copy, 15);
        r.put("copy", copy).put("copyOk", copyOk);
        log.append(copyOk ? I18n.tr("server.um.raisePostfixCompatibilityLevel.6", java.util.Map.of("copy", String.valueOf(copy)))
                           : I18n.tr("server.um.raisePostfixCompatibilityLevel.7"));
        if (!copyOk)
            return r.put("success", false).put("log", log.toString())
                    .put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.8"));

        log.append("--- ").append(I18n.tr("server.um.x.pfWrite")).append(" ---\n")
           .append(UpdateManager.sh("postconf -e compatibility_level=" + target + " 2>&1", 60)).append("\n");

        String after = UpdateManager.sh("postconf -h compatibility_level 2>/dev/null", 20).trim();
        log.append(I18n.tr("server.um.x.pfLevelAfter", java.util.Map.of("v", String.valueOf(after)))).append("\n");
        r.put("before", before).put("after", after);
        if (!after.equals(target)) {
            UpdateManager.sh("cp -p " + copy + " " + mainCf, 30);
            log.append(I18n.tr("server.um.x.pfUnchanged")).append("\n");
            return r.put("success", false).put("log", log.toString())
                    .put("error", I18n.tr("server.um.raisePostfixCompatibilityLevel.9", java.util.Map.of("after", String.valueOf(after))));
        }

        log.append("--- ").append(I18n.tr("server.um.x.pfReload")).append(" ---\n")
           .append(UpdateManager.sh("postfix reload 2>&1", 60)).append("\n");

        // Is Postfix still up? The question is not rhetorical: a main.cf accepted by
        // postconf may still not be to the master's liking.
        boolean active = UpdateManager.ok("service postfix status", 30);
        r.put("active", active);
        log.append(active ? I18n.tr("server.um.x.pfUpAfter") : I18n.tr("server.um.x.pfDownAfter")).append("\n");
        if (!active) {
            UpdateManager.sh("cp -p " + copy + " " + mainCf, 30);
            UpdateManager.sh("service postfix start 2>&1 || postfix start 2>&1", 60);
            boolean climbed = UpdateManager.ok("service postfix status", 30);
            log.append(I18n.tr("server.um.x.pfRestored", java.util.Map.of("outcome", String.valueOf(climbed ? I18n.tr("server.um.x.pfBackUp") : I18n.tr("server.um.raisePostfixCompatibilityLevel.10"))))).append("\n");
            return r.put("success", false).put("log", log.toString())
                    .put("error", climbed
                            ? I18n.tr("server.um.x.pfDownBack")
                            : I18n.tr("server.um.x.pfDownStill"));
        }

        String check = UpdateManager.sh("postfix check 2>&1", 60);
        boolean warningVia = !check.contains("backwards-compatible");
        r.put("check", check).put("warningVia", warningVia);
        log.append("--- postfix check ---\n").append(check.isBlank() ? I18n.tr("server.um.x.noMessage") : check).append("\n");

        return r.put("success", true).put("log", log.toString())
                .put("note", warningVia
                        ? I18n.tr("server.um.x.pfRaisedClean", java.util.Map.of("before", String.valueOf(before), "after", String.valueOf(after), "copy", String.valueOf(copy)))
                        : I18n.tr("server.um.x.pfRaisedWarn", java.util.Map.of("before", String.valueOf(before), "after", String.valueOf(after), "copy", String.valueOf(copy))));
    }

    /** "3.11" -> 3.11, "2" -> 2. It only serves to order the levels among themselves. */
    private static double levelNumber(String v) {
        if (v == null) return -1;
        Matcher m = Pattern.compile("^([0-9]+)(?:\\.([0-9]+))?").matcher(v.trim());
        if (!m.find()) return -1;
        double n = Double.parseDouble(m.group(1));
        if (m.group(2) != null) n += Double.parseDouble(m.group(2)) / 100.0;
        return n;
    }

    public static JSONObject rspamdCompatibility() {
        JSONObject r = new JSONObject().put("success", true);
        if (!UpdateManager.ok("pkg info -e rspamd", 20))
            return r.put("present", false).put("note", I18n.tr("server.um.rspamdTimeoutDiagnostics.1"));
        r.put("present", true)
         .put("version", UpdateManager.sh("pkg query %v rspamd", 20))
         .put("repoVersion", UpdateManager.sh("pkg rquery -U %v rspamd 2>/dev/null", 30));

        String etc = "/usr/local/etc/rspamd";
        boolean c = UpdateManager.ok("test -d " + etc, 15);
        r.put("configPresent", c);
        JSONArray issues = new JSONArray();
        int filesRead = 0;
        if (c) {
            String n = UpdateManager.sh("grep -rIl '' " + etc + " 2>/dev/null | wc -l", 60).trim().replaceAll("[^0-9]", "");
            filesRead = n.isEmpty() ? 0 : Integer.parseInt(n);
            for (String[] k : RSPAMD_CONSTRUCTS) {
                String where = UpdateManager.sh("grep -rIlE '" + k[0] + "' " + etc + " 2>/dev/null | head -20", 60);
                if (where.isBlank()) continue;
                JSONArray yours = new JSONArray(), ofPackage = new JSONArray();
                for (String f : where.split("\n")) {
                    String t = f.trim();
                    if (t.isEmpty()) continue;
                    if (!t.matches("[A-Za-z0-9_./+-]{1,256}")) continue;
                    boolean ownedByPkg = !UpdateManager.sh("pkg which -q " + t + " 2>/dev/null", 20).trim().isEmpty();
                    (ownedByPkg ? ofPackage : yours).put(t);
                }
                if (yours.length() == 0 && ofPackage.length() == 0) continue;
                issues.put(new JSONObject().put("construct", I18n.tr(k[1])).put("whatChanges", I18n.tr(k[2]))
                        .put("type", yours.length() > 0 ? k[3] : "default")
                        .put("files", yours).put("packageFiles", ofPackage));
            }
        }
        r.put("filesRead", filesRead).put("issues", issues);

        // rspamadm configtest is the equivalent of doveconf -n: rspamd says so, not me.
        if (UpdateManager.ok("command -v rspamadm >/dev/null 2>&1", 15)) {
            String t = UpdateManager.sh("rspamadm configtest 2>&1", 60);
            r.put("configtest", t).put("configtestOk", t.toLowerCase().contains("syntax ok"));
        } else {
            r.put("configtest", I18n.tr("server.um.rspamdCompatibility.1")).put("configtestOk", false);
        }

        // The Bayes recalculation concerns ONLY installations with Redis split across several
        // servers: saying so avoids scaring those who are not in that case.
        int redis = 0;
        if (c) {
            String rr = UpdateManager.sh("grep -rhoE 'servers[[:space:]]*=[[:space:]]*\"[^\"]+\"' " + etc
                    + "/local.d/redis.conf 2>/dev/null | head -1", 20);
            redis = rr.isBlank() ? 1 : rr.split(",").length;
        }
        r.put("redisServer", redis)
         .put("bayes", redis > 1
                ? I18n.tr("server.um.rspamdCompatibility.2")
                : I18n.tr("server.um.rspamdCompatibility.3"));

        int broken = 0, yoursTotal = 0, packageOnly = 0;
        for (int i = 0; i < issues.length(); i++) {
            JSONObject q = issues.getJSONObject(i);
            int nYours = q.getJSONArray("files").length();
            yoursTotal += nYours;
            if (nYours == 0) packageOnly++;
            if (nYours > 0 && "broken".equals(q.getString("type"))) broken++;
        }
        r.put("yours", yoursTotal).put("packageOnly", packageOnly);
        r.put("verdict", broken > 0 ? "INVALID_CONSTRUCT"
                : (yoursTotal > 0 ? "BEHAVIOR_DIFFS"
                               : "NOTHING_TO_REPORT"));
        r.put("explanation", broken > 0
                ? I18n.tr("server.um.rspamdCompatibility.7", java.util.Map.of("broken", String.valueOf(broken)))
                : (yoursTotal > 0
                   ? I18n.tr("server.um.rspamdCompatibility.8")
                   : I18n.tr("server.um.x.rsClean")
                     + (packageOnly > 0
                        ? " " + I18n.tr("server.um.x.rsOnlyPkg", java.util.Map.of("n", String.valueOf(packageOnly)))
                        : "")));
        r.put("source", I18n.tr("server.um.rspamdCompatibility.9"));
        return r;
    }

    /** The checks together: it is what one looks at before pressing "update". */
    public static JSONObject compatibilityReport() {
        return new JSONObject().put("success", true)
                .put("dovecot", dovecotCompatibility())
                .put("postfix", postfixCompatibility())
                .put("rspamd", rspamdCompatibility())
                .put("mysql", mysqlCompatibility())
                .put("webmail", webmailCompatibility());
    }
}
