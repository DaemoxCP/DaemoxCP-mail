package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * nginx.conf from one source (NginxMain). Found on 20/11/2026 installing from the README on a clean VM: the installer
 * and the panel wrote two different files (the installer's without the default_server that answers 444 to other
 * names); the panel's rewrite dropped the include of the public surface on 443 (MTA-STS) and wrote without nginx -t;
 * both said nginx's version, and the webmail had no HSTS, nosniff or Referrer-Policy.
 *  1. the file: default_server 444 first, server_tokens off in http, the three headers in the webmail's block and no
 *     add_header in any location (it would cancel the block's);
 *  2. the repair of an existing file: the installer's old file gets server_tokens, the default_server block (with the
 *     webmail's listen lines and certificate) and the headers, once; a file that has its default_server keeps one; the
 *     panel's own file needs nothing; a file whose webmail block already has headers keeps them; a file without the webmail's
 *     name is not touched; every one gets, once, the visitor's address behind Cloudflare, the refusal of a banned one in
 *     the webmail's block and, before fastcgi_pass, the two lines that keep back what a client says of its address;
 *  3. the include of the public surface survives a rewrite, and is not doubled;
 *  4. the installer writes the same file: its shell fragment, run for real with paths full of & | and \, gives exactly
 *     what the panel writes with the same values.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NginxMainTest
 */
public class NginxMainTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The installer's nginx.conf of 0.9.0 build 786, as found on the clean VM. */
    static final String OLD_INSTALLER = """
            worker_processes auto;
            error_log /var/log/nginx/error.log;
            pid /var/run/nginx.pid;

            events {
                worker_connections 1024;
            }

            http {
                include mime.types;
                default_type application/octet-stream;
                sendfile on;
                keepalive_timeout 65;
                client_max_body_size 50M;

                server {
                    listen 8443 ssl;
                    server_name webmail.example.com;
                    root /usr/local/www/roundcube/public_html;
                    index index.php;

                    ssl_certificate /usr/local/etc/ssl/webmail/webmail-origin.pem;
                    ssl_certificate_key /usr/local/etc/ssl/webmail/webmail-origin.key;

                    location / {
                        try_files $uri $uri/ /index.php?$args;
                    }
                    location ~ /\\. { deny all; }
                }
            }
            """;

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The file");
        String c = NginxMain.content("webmail.example.com", "8443", "/etc/c.pem", "/etc/k.pem", "/usr/local/www/roundcube/public_html",
                "unix:/var/run/php-fpm-roundcube.sock");
        int def = c.indexOf("listen 8443 ssl default_server;"), web = c.indexOf("server_name webmail.example.com;");
        check("default_server answers 444, before the webmail's block", def > 0 && c.indexOf("return 444;") > def && def < web);
        check("server_tokens off in http", c.indexOf("server_tokens off;") > c.indexOf("http {") && c.indexOf("server_tokens off;") < def);
        String block = c.substring(web);
        check("HSTS, nosniff and Referrer-Policy in the webmail's block, with always",
                block.contains("add_header Strict-Transport-Security \"max-age=31536000\" always;")
                && block.contains("add_header X-Content-Type-Options \"nosniff\" always;")
                && block.contains("add_header Referrer-Policy \"same-origin\" always;"));
        check("no add_header inside a location", !inLocation(c, "add_header"));
        check("no CSP and no X-Frame-Options (Roundcube sends its own)", !c.contains("Content-Security-Policy") && !c.contains("X-Frame-Options"));
        int refused = block.indexOf("if (-f /var/db/daemoxcp-mail/banned/webmail/$visitor_ban) { return 403; }");
        check("the visitor's address behind Cloudflare and the ban's name in http, before the blocks",
                c.indexOf("include /usr/local/etc/nginx/daemoxcp-mail-realip*.conf;") > c.indexOf("http {")
                && c.indexOf("map $remote_addr $visitor_ban {") < def);
        check("a banned address, or network, refused in the webmail's block, before any location, and only there", refused > 0
                && block.indexOf("if ($banned_network) { return 403; }") > refused && block.lastIndexOf("return 403;") < block.indexOf("location ")
                && c.indexOf("return 403;") > web && c.split("return 403;", -1).length == 3);
        check("  the networks in http: nobody until the panel writes its file", c.indexOf("geo $banned_network { default 0; }") > c.indexOf("http {")
                && c.indexOf("include /var/db/daemoxcp-mail/banned/networks*.conf;") > c.indexOf("geo $banned_network") && c.indexOf("networks*.conf") < def);
        check("what a client says of its address does not reach PHP", block.indexOf("fastcgi_param HTTP_X_FORWARDED_FOR \"\";") > block.indexOf("include fastcgi_params;")
                && block.indexOf("fastcgi_param HTTP_X_REAL_IP \"\";") < block.indexOf("fastcgi_pass "));
        check("the PHP pool and the root as given", c.contains("fastcgi_pass unix:/var/run/php-fpm-roundcube.sock;")
                && c.contains("root /usr/local/www/roundcube/public_html;"));

        System.out.println("\n== 1b. The webmail's name and certificate in a file of somebody's");
        String mine = c.replace("http {", "http {\n    client_max_body_size 99m;   # mine").replace("server_name webmail.example.com;", "server_name webmail.example.com alias.example.com;")
                + "\n# server { root /usr/local/www/roundcube; }\n";
        String moved = NginxMain.withWebmail(mine, "webmail.example.com", "posta.example.com", "/etc/new.pem", "/etc/new.key");
        check("the name, the certificate and its key change where they are, in the block for the other names too", moved != null && moved.equals(mine
                .replace("server_name webmail.example.com alias", "server_name posta.example.com alias").replace("/etc/c.pem", "/etc/new.pem").replace("/etc/k.pem", "/etc/new.key")));
        String other = mine.replaceFirst("(?s)(return 444;.*?\\n    \\}\\n)", "$1    server {\n        listen 8080;\n        server_name shop.example.net;\n        ssl_certificate /etc/c.pem;\n    }\n");
        String beside = NginxMain.withWebmail(other, "webmail.example.com", "posta.example.com", "/etc/new.pem", "/etc/new.key");
        check("a site of somebody's in the same file is not touched", beside != null && beside.contains("server_name shop.example.net;\n        ssl_certificate /etc/c.pem;"));
        check("no block of the webmail's, two of them, or a name that is another: not written", NginxMain.withWebmail("http { }", "a", "b", "c", "k") == null
                && NginxMain.withWebmail(c + c.substring(c.indexOf("    server {")), "webmail.example.com", "b.example.com", "c", "k") == null
                && NginxMain.withWebmail(mine, "gone.example.com", "posta.example.com", "c", "k") == null);

        System.out.println("\n== 2. The repair of an existing file");
        String fixed = NginxMain.harden(OLD_INSTALLER, "webmail.example.com");
        check("the installer's old file gets server_tokens off and the three headers", fixed != null && fixed.contains("server_tokens off;")
                && fixed.contains("add_header X-Content-Type-Options \"nosniff\" always;"));
        check("  and the default_server block, before the webmail's, with its listen and its certificate", fixed != null
                && fixed.contains("    server {\n        listen 8443 ssl default_server;\n        server_name _;\n\n"
                        + "        ssl_certificate /usr/local/etc/ssl/webmail/webmail-origin.pem;\n"
                        + "        ssl_certificate_key /usr/local/etc/ssl/webmail/webmail-origin.key;\n\n        return 444;\n    }\n")
                && fixed.indexOf("return 444;") < fixed.indexOf("server_name webmail.example.com;"));
        check("  once: a second pass finds nothing", fixed != null && NginxMain.harden(fixed, "webmail.example.com") == null);
        check("  the rest of the file is the same", fixed != null && fixed.replace(NginxMain.VISITORS.stripTrailing(), "")
                .replace(NginxMain.BANNED.stripTrailing(), "").replace(NginxMain.BANNED_NETWORK.stripTrailing(), "").replace(NginxMain.NETWORKS.stripTrailing(), "").replaceAll("(?s)    # Default server.*?return 444;\\n    }\\n\\n", "")
                .replaceAll("(?m)^\\s*(# .*|server_tokens off;|add_header .*)\\n", "")
                .replaceAll("\\n{2,}", "\n").equals(OLD_INSTALLER.replaceAll("\\n{2,}", "\n")));
        String dual = OLD_INSTALLER.replace("listen 8443 ssl;", "listen 8443 ssl;\n        listen [::]:8443 ssl;");
        String dualFixed = NginxMain.harden(dual, "webmail.example.com");
        check("IPv4 and IPv6: the default_server listens on both", dualFixed != null && dualFixed.contains(
                "listen 8443 ssl default_server;\n        listen [::]:8443 ssl default_server;\n"));
        String withDefault = c.replace("    server_tokens off;\n", "").replaceAll("(?m)^\\s*add_header .*\\n", "");
        String prodFixed = NginxMain.harden(withDefault, "webmail.example.com");
        check("a file that already has its default_server (the real server's) gets only server_tokens and the headers",
                prodFixed != null && prodFixed.indexOf("default_server") == prodFixed.lastIndexOf("default_server")
                && prodFixed.contains("server_tokens off;") && prodFixed.contains("nosniff"));
        // The file the panel wrote until 27/12/2026: the same without the three parts
        String until = c.replace("\n" + NginxMain.VISITORS, "").replace("\n" + NginxMain.NETWORKS, "").replace("\n" + NginxMain.BANNED + NginxMain.BANNED_NETWORK + "\n", "");
        for (String line : NginxMain.NOT_PASSED_ON) until = until.replace("            " + line + "\n", "");
        check("the file the panel wrote before: none of the three parts", !until.contains("banned") && !until.contains("realip") && !until.contains("X_REAL_IP")
                && until.contains("fastcgi_pass "));
        String now = NginxMain.harden(until, "webmail.example.com");
        check("  after the repair it is the file of now, blank lines and the order of the two parts apart", now != null
                && lines(now).equals(lines(c)) && now.contains("            fastcgi_param HTTP_X_REAL_IP \"\";\n            fastcgi_pass "));
        check("  once", now != null && NginxMain.harden(now, "webmail.example.com") == null);
        // The file of 27/12/2026 (1.0.9): the addresses' lines, not yet the networks'
        String before = c.replace("\n" + NginxMain.NETWORKS, "").replace(NginxMain.BANNED_NETWORK, "");
        String after = NginxMain.harden(before, "webmail.example.com");
        check("the file of the version before: only the networks' lines are added", !before.contains("banned_network") && after != null && lines(after).equals(lines(c))
                && after.contains(NginxMain.BANNED + NginxMain.BANNED_NETWORK) && NginxMain.harden(after, "webmail.example.com") == null);
        check("the panel's own file needs nothing", NginxMain.harden(c, "webmail.example.com") == null);
        String own = OLD_INSTALLER.replace("server_name webmail.example.com;", "server_name webmail.example.com;\n        add_header X-Frame-Options DENY;");
        String ownFixed = NginxMain.harden(own, "webmail.example.com");
        check("a webmail block with headers of its own keeps them, only server_tokens is added",
                ownFixed != null && ownFixed.contains("server_tokens off;") && !ownFixed.contains("nosniff"));
        String changed = c.replace("max-age=31536000", "max-age=60").replaceFirst("\\n[^\\n]*X-Content-Type-Options[^\\n]*", "");
        check("a header changed by hand, and one taken away: shown beside the panel's", !changed.equals(c) && NginxMain.harden(changed, "webmail.example.com") == null
                && NginxMain.headers(changed, "webmail.example.com").equals(c) && NginxMain.headers(c, "webmail.example.com").equals(c));
        check("  another site's are not looked at", NginxMain.headers(changed, "other.example.com").equals(changed));
        check("a file without the webmail's name is not touched", NginxMain.harden(OLD_INSTALLER, "other.example.com") == null);

        System.out.println("\n== 3. The include of the public surface");
        String include = "include " + WebProtection.PROPOSED_FOLDER + "/*.conf;";
        String withInclude = WebProtection.withInclude(OLD_INSTALLER, WebProtection.PROPOSED_FOLDER);
        check("  inside http, once", withInclude.indexOf(include) > withInclude.indexOf("http {") && withInclude.indexOf(include) == withInclude.lastIndexOf(include));
        String renamed = NginxMain.withWebmail(withInclude, "webmail.example.com", "posta.example.com", "/etc/new.pem", "/etc/new.key");
        check("another name for the webmail keeps it", renamed != null && renamed.contains(include) && renamed.contains("server_name posta.example.com;"));

        System.out.println("\n== 4. The installer writes the same file");
        String script = new org.daemoxcp.mail.scripts.FullMailServerScript().getScriptContent();
        int from = script.indexOf("cat > /usr/local/etc/nginx/nginx.conf << 'NGINX_CONF'");
        int to = script.indexOf("still has a placeholder", from);
        check("the installer's fragment is there", from > 0 && to > from);
        if (from > 0 && to > from) {
            String fragment = script.substring(from, script.indexOf("fi\n", to) + 3);
            check("  it writes NginxMain's template", fragment.contains(NginxMain.template()));
            if (System.getProperty("os.name", "").toLowerCase().contains("freebsd")) {
                Path dir = Files.createTempDirectory("nginx-main-");
                Path out = dir.resolve("nginx.conf");
                String cert = "/etc/ssl/a&b|c\\d.pem", key = "/etc/ssl/k&|\\.key";
                String sh = "ROUNDCUBE_DOMAIN='webmail.example.com'; ROUNDCUBE_PORT='8443'; RC_SSL_CERT='" + cert + "'; RC_SSL_KEY='" + key
                        + "'; RED=''; NC=''\n" + fragment.replace("/usr/local/etc/nginx/nginx.conf", out.toString());
                Process p = new ProcessBuilder("sh", "-c", sh).redirectErrorStream(true).start();
                String said = new String(p.getInputStream().readAllBytes());
                int rc = p.waitFor();
                String root = Files.isDirectory(Path.of("/usr/local/www/roundcube/public_html"))
                        ? "/usr/local/www/roundcube/public_html" : "/usr/local/www/roundcube";
                String expected = NginxMain.content("webmail.example.com", "8443", cert, key, root, "unix:" + RoundcubeUser.SOCKET);
                String got = Files.readString(out);
                check("  run with paths full of & | and \\: exactly the panel's file (exit " + rc + ")",
                        rc == 0 && got.equals(expected) && !said.contains("placeholder"));
                Files.deleteIfExists(out);
                Files.deleteIfExists(dir);
            } else {
                System.out.println("  (the run of the fragment needs FreeBSD's sed: skipped here)");
            }
        }

        System.out.println("\n== 5. After a change: what it adds and what was true, no more");
        String panels = "http {\n    server_tokens off;\n    server {\n        listen 8443 ssl default_server;\n        return 444;\n    }\n"
                + "    server {\n        add_header X-Content-Type-Options \"nosniff\" always;\n    }\n}\n", more = panels + "# more\n";
        NginxMain.Answer all = new NginxMain.Answer(true, true, true, true), told = new NginxMain.Answer(true, true, false, true);
        check("the panel's own file: all of it", NginxMain.wanted(panels, more, all).equals(all));
        String on = more.replace("server_tokens off", "server_tokens on");
        check("who has chosen to tell nginx's version: it is not asked to be silent", NginxMain.wanted(on, on + "# x\n", told).equals(told)
                && NginxMain.missing(NginxMain.wanted(on, on + "# x\n", told), told, "8443") == null);
        String none = more.replaceAll("(?m)^.*(server_tokens|add_header).*\n", "");
        NginxMain.Answer bare = new NginxMain.Answer(true, false, false, true);
        check("  or taken the two lines away: nor for the header", NginxMain.missing(NginxMain.wanted(none, none + "# x\n", bare), bare, "8443") == null);
        check("the lines come back: both are asked for", NginxMain.wanted(none, more, bare).equals(all)
                && "nginx still says its version".equals(NginxMain.missing(NginxMain.wanted(none, more, bare), told, "8443")));
        check("  a comment is not a line", NginxMain.wanted(none, none + "# server_tokens off;\n", bare).equals(new NginxMain.Answer(true, false, false, true)));
        check("another name answered now, and not before: a fault", NginxMain.missing(all, new NginxMain.Answer(true, true, true, false), "8443") != null);
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** The file's lines that are not blank, sorted: what is in it, wherever it is. */
    static java.util.List<String> lines(String conf) {
        return conf.lines().map(String::strip).filter(l -> !l.isEmpty()).sorted().toList();
    }

    /** True when a line starting with the word is inside a location block. */
    static boolean inLocation(String conf, String word) {
        int depth = 0, location = -1;
        for (String l : conf.split("\n")) {
            String t = l.trim();
            if (t.startsWith("#")) continue;
            if (location >= 0 && depth > location && t.startsWith(word)) return true;
            if (location < 0 && t.startsWith("location ")) location = depth;
            for (char ch : t.toCharArray()) { if (ch == '{') depth++; if (ch == '}') depth--; }
            if (location >= 0 && depth <= location) location = -1;
        }
        return false;
    }
}
