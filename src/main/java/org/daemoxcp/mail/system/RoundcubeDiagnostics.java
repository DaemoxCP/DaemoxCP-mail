package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Whether the webmail answers as it should after an update (its pages, its style sheets, the web server's
 * PATH_INFO), and the repair of the web server's configuration when it does not.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class RoundcubeDiagnostics {

    private RoundcubeDiagnostics() {}

    /**
     * Queries the webmail ON THE ORIGIN, not through whatever stands in front of it.
     *
     * On 2026-08-31 the final test failed a successful upgrade because it asked port
     * 443 while nginx listens on 8443: Cloudflare answered, with a 403 of its own, and nothing
     * appeared in the nginx log because the request had never reached the server.
     * Here the port is read from the real server block, and the name is resolved to 127.0.0.1
     * to bypass whatever stands in front. If despite everything a CDN answers, that is said
     * instead of mistaking its answer for the server's.
     */
    static JSONObject testWebmailOrigin() {
        JSONObject r = new JSONObject().put("ok", false);
        JSONArray roots = RoundcubeUpdate.nginxRoundcubeRoots();
        if (roots.length() == 0) return r.put("error", I18n.tr("server.um.testWebmailOrigin.1"));
        String file = roots.getJSONObject(0).getString("file");
        int line = roots.getJSONObject(0).getInt("line");
        // listen and server_name are in the same block, a few lines above the root.
        int from = Math.max(1, line - 10);
        String head = UpdateManager.sh("sed -n \"$1\" \"$2\" 2>/dev/null", 30, from + "," + line + "p", file);
        String port = "", name = "";
        for (String l : head.split("\n")) {
            Matcher mp = Pattern.compile("^\\s*listen\\s+([0-9]{1,5})\\b").matcher(l);
            if (mp.find()) port = mp.group(1);
            Matcher mn = Pattern.compile("^\\s*server_name\\s+([A-Za-z0-9._-]+)\\s*;").matcher(l);
            if (mn.find() && !"_".equals(mn.group(1))) name = mn.group(1);
        }
        if (port.isEmpty()) return r.put("error", I18n.tr("server.um.testWebmailOrigin.2"));
        if (name.isEmpty()) {
            try { name = org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain(); } catch (Exception ignored) {}
        }
        if (name == null || !name.matches("[A-Za-z0-9._-]{1,255}"))
            return r.put("error", I18n.tr("server.um.testWebmailOrigin.3"));
        // --resolve sets right both the name in the Host header and the one in TLS,
        // but sends the request to the local address: it is the way to talk to the server and nothing else.
        String url = "https://" + name + ":" + port + "/";
        String out = UpdateManager.sh("curl -sk -m 20 -D - -o /dev/null --resolve \"$1\" \"$2\" 2>&1", 60,
                name + ":" + port + ":127.0.0.1", url);
        Matcher mc = Pattern.compile("HTTP/[0-9.]+\\s+([0-9]{3})").matcher(out);
        String code = mc.find() ? mc.group(1) : "";
        boolean cdn = out.toLowerCase().contains("cf-ray") || out.toLowerCase().contains("server: cloudflare");
        return r.put("ok", code.startsWith("2") || code.startsWith("3"))
                .put("code", code.isEmpty() ? I18n.tr("server.um.testWebmailOrigin.4") : code)
                .put("url", url).put("viaCdn", cdn).put("headers", out.trim());
    }

    /**
     * What PHP REALLY receives when the request goes through nginx.
     *
     * It is the last unknown left: static.php resolves the file with
     * realpath(INSTALL_PATH . PATH_INFO), the file is there, the permissions are there, and it
     * answers 404 anyway. So either PATH_INFO does not arrive as I think, or it arrives empty --
     * and "empty" is not the same as "absent", because the PHP ?? operator does not fall back on
     * an empty string and static.php would end up with a null path.
     *
     * A probe with an unpredictable name is written, it gets a single request and it is deleted
     * at once, even if something goes wrong. It prints only the six variables that are needed,
     * not the whole environment.
     */
    public static JSONObject probePathInfo() {
        String name = "rc-probe-" + Long.toHexString(System.nanoTime()) + ".php";
        String file = UpdateManager.RC_DIR + "/public_html/" + name;
        try {
            Files.writeString(Paths.get(file),
                "<?php header('Content-Type: text/plain');\n"
              + "foreach (['PATH_INFO','PATH_TRANSLATED','ORIG_PATH_INFO','SCRIPT_FILENAME',\n"
              + "          'SCRIPT_NAME','REQUEST_URI'] as $k) {\n"
              + "    echo $k, ' = ', array_key_exists($k, $_SERVER)\n"
              + "        ? '[' . $_SERVER[$k] . ']' : '(not set)', \"\\n\";\n"
              + "}\n"
              + "echo 'cgi.fix_pathinfo = ', ini_get('cgi.fix_pathinfo'), \"\\n\";\n");
            UpdateManager.ok("chmod 644 \"$1\"", 15, file);
            JSONObject pw = testWebmailOrigin();
            String url = pw.optString("url", "");
            if (url.isEmpty()) return new JSONObject().put("ok", false).put("error", I18n.tr("server.um.probePathInfo.2"));
            String n = url.replaceAll("^https://", "").replaceAll(":.*$", "");
            String port = url.replaceAll(".*:", "").replaceAll("/.*$", "");
            String u = "https://" + n + ":" + port + "/" + name + "/skins/elastic/deps/bootstrap.min.css";
            String out = UpdateManager.sh("curl -sk -m 20 --resolve \"$1\" \"$2\" 2>&1 | head -c 1200", 60,
                    n + ":" + port + ":127.0.0.1", u);
            return new JSONObject().put("ok", true).put("url", u).put("output", out.trim());
        } catch (Exception e) {
            return new JSONObject().put("ok", false).put("error", org.daemoxcp.mail.util.ErrorText.detail("RoundcubeDiagnostics", e));
        } finally {
            // The probe disappears in any case: no PHP file must remain in the web root.
            UpdateManager.ok("rm -f \"$1\"", 20, file);
        }
    }

    /**
     * An output CSS is 160 KB of text: printing it in full hides the answer instead of
     * showing it. Here we say what came out, we do not pour it out.
     */
    static String summarizeOutput(String out) {
        if (out == null) return I18n.tr("server.um.x.nothing");
        String t = out.trim();
        if (t.isEmpty()) return I18n.tr("server.um.summarizeOutput.1");
        String first = t.length() > 200 ? t.substring(0, 200) : t;
        boolean looksLikeCss = t.contains("{") && (t.contains(";") || t.contains("}"));
        boolean looksLikeError = t.toLowerCase().contains("not found") || t.toLowerCase().contains("404")
                || t.toLowerCase().contains("fatal") || t.toLowerCase().contains("warning");
        return (looksLikeError ? I18n.tr("server.um.summarizeOutput.2") : looksLikeCss ? I18n.tr("server.um.summarizeOutput.3") : I18n.tr("server.um.x.output"))
                + " " + I18n.tr("server.um.x.charsPlus", java.util.Map.of("n", String.valueOf(t.length()))) + "\n" + first.replace("\n", " ");
    }

    /**
     * Really downloads a stylesheet and looks at what it is like.
     *
     * It is the only test that tells "the webmail answers" apart from "the webmail shows": in 1.7
     * the assets go through static.php with the path INSIDE the URI, and if nginx does not notice
     * every CSS comes back as an HTML page -- the page opens, and there is nothing.
     */
    private static JSONObject testCssAsset(String name, String port) {
        JSONObject r = new JSONObject().put("ok", false);
        String base = "https://" + name + ":" + port;
        String html = UpdateManager.sh("curl -sk -m 20 --resolve \"$1\" \"$2\"/ 2>/dev/null | head -80", 60,
                name + ":" + port + ":127.0.0.1", base);
        Matcher m = Pattern.compile("href=\"([^\"]*\\.css[^\"]*)\"").matcher(html);
        if (!m.find()) return r.put("error", I18n.tr("server.um.testCssAsset.1"));
        String css = m.group(1).replace("&amp;", "&");
        // The link is relative ("static.php/skins/..."): it must be made absolute, otherwise curl
        // has no URL to call and answers 000 -- which would look like a server fault.
        String url = css.startsWith("http") ? css
                   : css.startsWith("/") ? base + css
                   : base + "/" + css;
        // The link is the webmail's page's, written by Roundcube's PHP (its skins, its plugins): it reaches curl as an
        // argument of its own. Before, it went between single quotes in a text run by sh as root, and a quote in the
        // link (a.css'$(id)') ended them. Only the webmail's own address is asked for: root does not fetch, and show the
        // headers of, whatever address the page names. So the link starts with https:// and curl cannot take it for an
        // option.
        if (!url.startsWith(base + "/"))
            return r.put("url", url).put("error", I18n.tr("server.um.testCssAsset.2", java.util.Map.of("url", url)));
        String resolve = name + ":" + port + ":127.0.0.1";
        String out = Shell.run(Duration.ofSeconds(60), "curl", "-sk", "-m", "20", "-o", "/dev/null",
                "-w", "%{http_code} %{content_type}", "--resolve", resolve, url).output().trim();
        // The full headers say WHO answered: "X-Powered-By: PHP" means that the
        // request reached PHP and the problem is inside the application; its absence
        // means that nginx stopped it, and then the problem is in the routing.
        String head = Shell.run(Duration.ofSeconds(60), "curl", "-sk", "-m", "20", "-D", "-", "-o", "/dev/null",
                "--resolve", resolve, url).output().trim();
        boolean good = out.startsWith("200") && out.contains("text/css");
        return r.put("ok", good).put("url", url).put("answer", out)
                .put("headers", head)
                .put("fromPhp", head.toLowerCase().contains("x-powered-by: php"));
    }

    /**
     * Teaches nginx to serve the Roundcube 1.7 assets.
     *
     * The problem in one line: 1.7 asks for the stylesheets as
     *   /static.php/skins/elastic/deps/bootstrap.min.css
     * that is a PHP script followed by a path. A "location ~ \.php$" does not catch it,
     * because that URI ends in .css and not in .php: it ends up in "location /", which sends it to
     * index.php, which answers HTML. The page opens and has neither graphics nor JavaScript.
     *
     * The cure is a location that recognizes the script even when it has a path attached, and
     * that passes the separate path to PHP (PATH_INFO), which is how static.php knows which file
     * to deliver. Nothing else: the configuration is the one from the official wiki, without additions.
     * I had put a "try_files $fastcgi_script_name =404" in it to stop automated probes
     * before PHP, and that line was the cause of the fault: its internal redirect rewrites
     * the URI to the script name alone, PATH_INFO arrives empty and every asset becomes a 404.
     * If one day that protection were wanted, the form that does NOT break the path is
     *   if (!-f $document_root$fastcgi_script_name) { return 404; }
     * verified with real nginx and PHP. But it is not in the documentation, so it is not here.
     *
     * fastcgi_pass is NOT invented: it is taken from the block that is there, because on another
     * installation it could be a TCP address instead of a socket.
     */
    public static JSONObject repairNginxPathInfo(boolean run) {
        JSONObject r = new JSONObject();
        try {
            JSONArray roots = RoundcubeUpdate.nginxRoundcubeRoots();
            if (roots.length() == 0)
                return r.put("success", false).put("error", I18n.tr("server.um.testWebmailOrigin.1"));
            String file = roots.getJSONObject(0).getString("file");
            int rootLine = roots.getJSONObject(0).getInt("line");
            java.util.List<String> lines = FileText.lines(Paths.get(file));

            // The PHP location inside this server block.
            int start = -1;
            for (int i = rootLine; i < Math.min(lines.size(), rootLine + 60); i++) {
                String t = lines.get(i);
                if (t.contains("location") && t.contains(".php") && t.contains("{")) { start = i; break; }
            }
            if (start < 0)
                return r.put("success", false).put("error",
                        I18n.tr("server.um.repairNginxPathInfo.1"));
            // Already in place? The WHOLE block is looked at, not the next line: after a previous
            // repair the second line may be the rewrite for the secure URLs, and by looking
            // only there the panel would repair a second time what is already repaired.
            boolean haSplit = false, haTryFiles = false;
            for (int i = start; i < Math.min(lines.size(), start + 25); i++) {
                if (lines.get(i).contains("fastcgi_split_path_info")) haSplit = true;
                // This line CANCELS the previous one: it is there but it is not enough, in fact it breaks things.
                if (lines.get(i).contains("try_files") && lines.get(i).contains("fastcgi_script_name"))
                    haTryFiles = true;
                if (lines.get(i).trim().equals("}")) break;
            }
            if (haSplit && !haTryFiles)
                return r.put("success", true).put("alreadyOk", true)
                        .put("note", I18n.tr("server.um.repairNginxPathInfo.2"));
            if (haSplit && haTryFiles)
                r.put("reason", I18n.tr("server.um.repairNginxPathInfo.3"));

            // Braces inside quotes are NOT blocks: the rewrite line for the secure
            // URLs contains "{16}", and counting it would close the block in the wrong place,
            // rewriting half the configuration. The text after # is also a comment, not code.
            int braces = 0, end = -1;
            for (int i = start; i < lines.size(); i++) {
                boolean quotes = false;
                for (char c : lines.get(i).toCharArray()) {
                    if (c == '"') { quotes = !quotes; continue; }
                    if (quotes) continue;
                    if (c == '#') break;
                    if (c == '{') braces++;
                    else if (c == '}') braces--;
                }
                if (braces == 0) { end = i; break; }
            }
            if (end < 0)
                return r.put("success", false).put("error", I18n.tr("server.um.repairNginxPathInfo.4"));

            // use_secure_urls puts a 16-character prefix in front of every URL: if it is on
            // the rewrite line is needed, in BOTH blocks, otherwise nothing matches any more.
            // It is not presumed: it is read from Roundcube's configuration.
            boolean safeUrls = UpdateManager.ok("grep -qE \"^[^/]*.use_secure_urls.*=.*(true|1)\" \"$1\"/config/config.inc.php", 20, UpdateManager.RC_DIR);
            r.put("safeUrls", safeUrls);

            String passes = "";
            for (int i = start; i <= end; i++) {
                Matcher mp = Pattern.compile("fastcgi_pass\\s+([^;]+);").matcher(lines.get(i));
                if (mp.find()) passes = mp.group(1).trim();
            }
            if (passes.isEmpty())
                return r.put("success", false).put("error",
                        I18n.tr("server.um.repairNginxPathInfo.5"));

            String ind = lines.get(start).replaceAll("[^ \t].*$", "");
            String i2 = ind + "    ";
            // Modeled on the example of the official Roundcube wiki (Installation page),
            // WITHOUT additions. I had put a "try_files $fastcgi_script_name =404" in it to
            // prevent automated probes from reaching PHP: that line does an internal
            // redirect that rewrites the URI to the script name alone, and from that
            // moment $fastcgi_path_info is recomputed on a URI that no longer has the
            // path. Result: PATH_INFO reaches static.php EMPTY, and since the PHP ??
            // operator does not fall back on an empty string, every stylesheet becomes a 404.
            // Reproduced with real nginx and PHP: it is exactly the fault of 2026-08-31.
            java.util.List<String> fresh = new ArrayList<>(java.util.List.of(
                ind + "# Roundcube 1.7 serves its assets as /static.php/path/to/file.css:",
                ind + "# a PHP script with a path attached. A location that wants .php",
                ind + "# at the end of the URI does not catch it, and the style sheet comes back as HTML.",
                ind + "# Configuration from Roundcube's official wiki (Installation page).",
                ind + "location ~ \\.php {"));
            if (safeUrls) fresh.add(i2 + "rewrite \"^/[a-zA-Z0-9]{16}/(.*)$\" /$1;");
            fresh.addAll(java.util.List.of(
                i2 + "include fastcgi_params;",
                i2 + "fastcgi_index index.php;",
                i2 + "fastcgi_split_path_info ^(.+\\.php)(/.+)$;",
                i2 + "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;",
                i2 + "fastcgi_param PATH_INFO $fastcgi_path_info;"));
            for (String line : NginxMain.NOT_PASSED_ON) fresh.add(i2 + line);
            fresh.addAll(java.util.List.of(
                i2 + "fastcgi_pass " + passes + ";",
                ind + "}"));

            r.put("success", true).put("file", file).put("from", start + 1).put("to", end + 1)
             .put("current", String.join("\n", lines.subList(start, end + 1)))
             .put("proposed", String.join("\n", fresh));
            if (!run) return r.put("executed", false);

            String ts = UpdateManager.sh("date '+%Y%m%d-%H%M%S'", 15);
            if (!ts.matches("[0-9]{8}-[0-9]{6}"))
                return r.put("success", false).put("error", I18n.tr("server.um.repairNginxPathInfo.10"));
            String bk = "/var/db/daemoxcp-mail/nginx/" + ts;
            UpdateManager.ok("mkdir -p \"$1\"", 30, bk);
            if (!UpdateManager.ok("cp -p \"$1\" \"$2\"/nginx.conf && fsync \"$2\"/nginx.conf", 30, file, bk))
                return r.put("success", false).put("error", I18n.tr("server.um.repairNginxPathInfo.11", java.util.Map.of("file", String.valueOf(file))));

            java.util.List<String> out = new ArrayList<>(lines.subList(0, start));
            out.addAll(fresh);
            out.addAll(lines.subList(end + 1, lines.size()));
            WholeFile.write(Paths.get(file), out);

            String test = UpdateManager.sh("nginx -t 2>&1", 60).toLowerCase();
            if (!(test.contains("syntax is ok") && test.contains("test is successful"))) {
                UpdateManager.ok("cp -p \"$1\"/nginx.conf \"$2\"", 30, bk, file);
                return r.put("success", false).put("executed", false)
                        .put("error", I18n.tr("server.um.x.nginxRejected", java.util.Map.of("out", String.valueOf(UpdateManager.sh("nginx -t 2>&1", 60).replace("\n", " ")))));
            }
            String svc = PackageFamilies.realServiceName("nginx");
            if (svc == null || !UpdateManager.ok("service \"$1\" reload", 60, svc)) {
                UpdateManager.ok("cp -p \"$1\"/nginx.conf \"$2\"", 30, bk, file);
                if (svc != null) UpdateManager.ok("service \"$1\" reload", 60, svc);
                return r.put("success", false).put("executed", false)
                        .put("error", I18n.tr("server.um.repairNginxPathInfo.12"));
            }

            // The test that counts: does the CSS come back as CSS?
            JSONObject pw = testWebmailOrigin();
            String name = pw.optString("url", "").replaceAll("^https://", "").replaceAll(":.*$", "");
            String port = pw.optString("url", "").replaceAll(".*:", "").replaceAll("/.*$", "");
            JSONObject css = name.isEmpty() ? new JSONObject().put("ok", false).put("error", I18n.tr("server.um.probePathInfo.2"))
                                            : testCssAsset(name, port);
            r.put("executed", true).put("backup", bk + "/nginx.conf").put("css", css);
            if (!css.optBoolean("ok")) {
                r.put("caution", I18n.tr("server.um.x.cssStillWrong", java.util.Map.of("r", String.valueOf(css.optString("answer", css.optString("error"))), "file", String.valueOf(bk + "/nginx.conf"))));
            }
            return r;
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("repairNginxPathInfo", e));
        }
    }

    /**
     * Why the webmail does not answer. Read-only.
     *
     * A 403 is not guessed: nginx writes the exact reason in its error log, and the two
     * possible reasons lead to opposite remedies -- "Permission denied" is a problem of
     * permissions on the file, "directory index of ... is forbidden" means that nginx finds
     * no index file to serve. Confusing them means fixing the wrong thing.
     */
    public static JSONObject roundcubeDiagnostics() {
        JSONObject r = new JSONObject();
        JSONArray entries = new JSONArray();
        try {
            // 1. Where nginx points now
            JSONArray roots = RoundcubeUpdate.nginxRoundcubeRoots();
            String root = roots.length() > 0 ? roots.getJSONObject(0).getString("root") : UpdateManager.RC_DIR;
            String file = roots.length() > 0 ? roots.getJSONObject(0).getString("file") : "?";
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.1"))
                    .put("text", I18n.tr("server.um.roundcubeDiagnostics.2", java.util.Map.of("root", String.valueOf(root), "file", String.valueOf(file)))));

            // 2. The error log: that is where nginx says WHY
            String logPath = UpdateManager.sh("grep -hE '^[[:space:]]*error_log' /usr/local/etc/nginx/nginx.conf "
                    + "2>/dev/null | head -1 | awk '{print $2}' | tr -d ';'", 30).trim();
            if (!logPath.matches("/[A-Za-z0-9._/-]{1,200}")) logPath = "/var/log/nginx/error.log";
            String log = UpdateManager.sh("tail -25 \"$1\" 2>&1", 30, logPath);
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.3", java.util.Map.of("logPath", String.valueOf(logPath))))
                    .put("text", log.isEmpty() ? I18n.tr("server.um.x.empty") : log));

            // 3. Permissions along the whole path: a single non-traversable folder is enough
            StringBuilder perm = new StringBuilder();
            String[] pieces = root.split("/");
            StringBuilder acc = new StringBuilder();
            for (String piece : pieces) {
                if (piece.isEmpty()) continue;
                acc.append('/').append(piece);
                perm.append(UpdateManager.sh("ls -ld \"$1\" 2>&1", 20, acc.toString())).append('\n');
            }
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.4"))
                    .put("text", perm.toString().trim()));

            // 4. What is really in the served folder
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.5", java.util.Map.of("root", String.valueOf(root))))
                    .put("text", UpdateManager.sh("ls -la \"$1\" 2>&1 | head -25", 30, root)));

            // 5. Which user nginx runs as: it is the one that must be able to read
            String user = UpdateManager.sh("grep -hE '^[[:space:]]*user[[:space:]]' /usr/local/etc/nginx/nginx.conf "
                    + "2>/dev/null | head -1 | awk '{print $2}' | tr -d ';'", 20).trim();
            String proc = UpdateManager.sh("ps -axo user,command 2>/dev/null | grep '[n]ginx: worker' | head -2", 30);
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.7"))
                    .put("text", I18n.tr("server.um.x.nginxUserDeclared", java.util.Map.of("u", String.valueOf(user.isEmpty() ? I18n.tr("server.um.x.nginxUserNobody") : user)))
                            + "\n" + (proc.isEmpty() ? I18n.tr("server.um.x.noWorker") : proc)));

            // 6. The SERVER's answer, bypassing whatever stands in front
            JSONObject pw = testWebmailOrigin();
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.8"))
                    .put("text", pw.optBoolean("ok")
                            ? I18n.tr("server.um.x.urlAnswers", java.util.Map.of("url", String.valueOf(pw.optString("url")), "code", String.valueOf(pw.optString("code")))) + "\n\n"
                              + pw.optString("headers")
                            : I18n.tr("server.um.x.noAnswer", java.util.Map.of("r", String.valueOf(pw.optString("code", pw.optString("error")))))
                              + (pw.optBoolean("viaCdn") ? "  " + I18n.tr("server.um.x.cdnAnswered") : "")
                              + "\n\n" + pw.optString("headers")));

            // 6b. The .htaccess says how Roundcube wants to be served: it is the authoritative source
            entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.9", java.util.Map.of("root", String.valueOf(root))))
                    .put("text", UpdateManager.sh("cat \"$1\"/.htaccess 2>&1", 30, root)));

            // 6c. The assets: in 1.7 they go through static.php, and that is where nginx usually gets it wrong.
            if (pw.optBoolean("ok")) {
                String u = pw.optString("url");
                String hName = u.replaceAll("^https://", "").replaceAll(":.*$", "");
                String hPort = u.replaceAll(".*:", "").replaceAll("/.*$", "");
                JSONObject css = testCssAsset(hName, hPort);
                entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.10"))
                        .put("text", css.optString("url", I18n.tr("server.um.x.noLinkFound")) + "\n  -> "
                            + css.optString("answer", css.optString("error"))
                            + (css.optBoolean("ok") ? "   " + I18n.tr("server.um.x.correct")
                               : I18n.tr("server.um.roundcubeDiagnostics.11"))
                            + "\n\n" + I18n.tr("server.um.x.whoAnswered") + " " + (css.optBoolean("fromPhp")
                                ? I18n.tr("server.um.roundcubeDiagnostics.12")
                                : I18n.tr("server.um.roundcubeDiagnostics.13"))
                            + "\n\n" + css.optString("headers", "")));

                // Does the file static.php should serve really exist on disk?
                String pathInfo = css.optString("url", "").replaceAll(".*/static\\.php", "").replaceAll("\\?.*$", "");
                if (!pathInfo.isEmpty() && pathInfo.matches("/[A-Za-z0-9._/-]{1,200}")) {
                    String expected = UpdateManager.RC_DIR + pathInfo;
                    entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.14"))
                            .put("text", "PATH_INFO: " + pathInfo + "\n"
                                + UpdateManager.sh("ls -l \"$1\" 2>&1", 20, expected) + "\n"
                                + UpdateManager.sh("ls -d \"$1\"/skins/*/ 2>&1 | head -5", 20, UpdateManager.RC_DIR)));
                }

                // The experiment that separates the two possibilities: static.php run by hand,
                // with a known PATH_INFO and no web server in between. If the file comes out
                // here, the application works and the problem is in what nginx sends it; if
                // it fails here too, the problem is inside static.php or its paths.
                if (!pathInfo.isEmpty() && pathInfo.matches("/[A-Za-z0-9._/-]{1,200}")) {
                    String reqUri = "/static.php" + pathInfo;
                    String withPathInfo = UpdateManager.sh("cd \"$1\"/public_html && env PATH_INFO=\"$2\" "
                            + "REQUEST_URI=\"$3\" REQUEST_METHOD=GET php static.php 2>&1 | head -c 400", 60,
                            UpdateManager.RC_DIR, pathInfo, reqUri);
                    String withoutPathInfo = UpdateManager.sh("cd \"$1\"/public_html && env -u PATH_INFO "
                            + "REQUEST_URI=\"$2\" REQUEST_METHOD=GET php static.php 2>&1 | head -c 400", 60,
                            UpdateManager.RC_DIR, reqUri);
                    entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.15"))
                            .put("text",
                                "--- " + I18n.tr("server.um.x.withPathInfo", java.util.Map.of("v", String.valueOf(pathInfo))) + " ---\n"
                                + summarizeOutput(withPathInfo)
                                + "\n\n--- " + I18n.tr("server.um.x.withoutPathInfo", java.util.Map.of("v", String.valueOf(reqUri))) + " ---\n"
                                + summarizeOutput(withoutPathInfo)));
                }

                // What PHP receives going through nginx: it is the other half of the bisection.
                JSONObject probe = probePathInfo();
                entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.16"))
                        .put("text", probe.optBoolean("ok")
                            ? I18n.tr("server.um.x.testRequest", java.util.Map.of("url", String.valueOf(probe.optString("url")))) + "\n\n"
                              + probe.optString("output")
                            : I18n.tr("server.um.x.notSucceeded", java.util.Map.of("e", String.valueOf(probe.optString("error"))))));

                // The real code installed on THIS server, not the one in the upstream repository.
                entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.17"))
                        .put("text", UpdateManager.sh("head -45 \"$1\"/public_html/static.php 2>&1", 30, UpdateManager.RC_DIR)));

                // PHP may be confined: if it is not allowed to go outside public_html,
                // static.php does not reach the skins and answers 404 while working.
                entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.18"))
                        .put("text", UpdateManager.sh("grep -rhnE '^[^;]*(open_basedir|chroot|chdir)' "
                            + "/usr/local/etc/php.ini /usr/local/etc/php-fpm.conf "
                            + "/usr/local/etc/php-fpm.d/ /usr/local/etc/php/ 2>/dev/null | head -12", 30)
                            .trim().isEmpty()
                            ? I18n.tr("server.um.roundcubeDiagnostics.19")
                            : UpdateManager.sh("grep -rhnE '^[^;]*(open_basedir|chroot|chdir)' "
                                + "/usr/local/etc/php.ini /usr/local/etc/php-fpm.conf "
                                + "/usr/local/etc/php-fpm.d/ /usr/local/etc/php/ 2>/dev/null | head -12", 30)));
            }

            // 7. The server block, as it is now on disk
            if (!"?".equals(file)) {
                int line = roots.getJSONObject(0).getInt("line");
                int from = Math.max(1, line - 12), a2 = line + 22;
                entries.put(new JSONObject().put("title", I18n.tr("server.um.roundcubeDiagnostics.20", java.util.Map.of("line", String.valueOf(line))))
                        .put("text", UpdateManager.sh("sed -n \"$1\" \"$2\" 2>&1", 30, from + "," + a2 + "p", file)));
            }
            return r.put("success", true).put("entries", entries);
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("roundcubeDiagnostics", e));
        }
    }
}
