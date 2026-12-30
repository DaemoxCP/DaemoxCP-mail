package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.logging.Logger;

/**
 * The main nginx file (/usr/local/etc/nginx/nginx.conf): a single source.
 *
 * Installing from the README on a clean VM on 2026-11-20 there were two different templates: the installer's
 * (FullMailServerScript) without the default_server block, so 8443 answered with Roundcube to any name and to the
 * bare address; and the panel's (change of domain or of webmail certificates), which rewrote the file from scratch,
 * deleting the include line of the public surface on 443 (WebProtection: MTA-STS and the Thunderbird
 * configuration), without nginx -t first and without a copy. Both showed the nginx version (Server: nginx/1.30.6,
 * against rule r19) and the webmail lacked HSTS, nosniff and Referrer-Policy (r15).
 *
 * Here there is one content: it is used by the installer (with placeholders the script fills in), by the panel when
 * it changes the webmail, and by the boot repair of servers installed before, which adds only the missing lines.
 * The headers are in the webmail block and no location adds others: in nginx an add_header in a location cancels
 * those of the block above. X-Frame-Options is already sent by Roundcube (sameorigin), and a CSP broke Roundcube,
 * which has inline code: they are not set.
 */
public final class NginxMain {

    private static final Logger LOGGER = Logger.getLogger(NginxMain.class.getName());

    static Path conf = Path.of("/usr/local/etc/nginx/nginx.conf");

    /** The webmail security headers, with always: also on error responses. */
    static final String HEADERS = """
                    # Webmail security (r15): HTTPS only for a year, no guessing of file types, and
                    # the webmail's address does not leak to the sites opened from messages.
                    add_header Strict-Transport-Security "max-age=31536000" always;
                    add_header X-Content-Type-Options "nosniff" always;
                    add_header Referrer-Policy "same-origin" always;
            """;

    static final String TOKENS = """
                # nginx's version is told to nobody (r19).
                server_tokens off;
            """;

    /** The file with Cloudflare's ranges (NginxRealIp). With the star nginx starts without it too. */
    static final String REAL_IP = "include " + NginxRealIp.INCLUDE + ";";

    /** The visitor's own address behind Cloudflare, and the name a ban on it has (BannedVisitors): in the http block. */
    static final String VISITORS = """
                # The visitor's own address behind Cloudflare's proxy: the panel writes the file.
                """ + REAL_IP + """

                # The name of the file a ban on it has (below, in the webmail's block): for IPv6 its /64, whose zeros
                # nginx writes short: 2001:db8:1::7 is of 2001:db8:1:0.
                map $remote_addr $visitor_ban {
                    default $remote_addr;
                    "~^(?<net4>(?:[0-9a-f]+:){3}[0-9a-f]+):" $net4;
                    "~^(?<net3>(?:[0-9a-f]+:){2}[0-9a-f]+)::" "$net3:0";
                    "~^(?<net2>[0-9a-f]+:[0-9a-f]+)::" "$net2:0:0";
                    "~^(?<net1>[0-9a-f]+)::(?<last>[0-9a-f]+)(?::[0-9a-f]+){4}$" "$net1:0:0:$last";
                    "~^(?<net0>[0-9a-f]+)::" "$net0:0:0:0";
                }
            """;

    /** The networks banned by hand (BannedVisitors.NETWORKS): the file is there only while there are any. */
    static final String NETWORKS = """
                # Who comes from a network banned by hand from the Fail2ban page: the panel writes the file.
                geo $banned_network { default 0; }
                include /var/db/daemoxcp-mail/banned/networks*.conf;
            """;

    /** An address a ban keeps out of the webmail, in its block: behind Cloudflare's proxy pf never sees it. */
    static final String BANNED = """
                    # An address fail2ban or a ban by hand keeps out: behind Cloudflare's proxy pf never sees it.
                    if (-f /var/db/daemoxcp-mail/banned/webmail/$visitor_ban) { return 403; }
            """, BANNED_NETWORK = """
                    if ($banned_network) { return 403; }
            """;

    /** Whether the webmail refuses a banned network: only then a change of the list needs nginx to read it again. */
    public static boolean refusesNetworks() {
        try {
            return Files.isRegularFile(conf) && FileText.read(conf).contains("if ($banned_network)");
        } catch (java.io.IOException e) {
            return false;
        }
    }

    /** What a client says about its own address does not reach Roundcube, which writes it in the log fail2ban reads. */
    public static final java.util.List<String> NOT_PASSED_ON = java.util.List.of(
            "# What a client writes about its own address stays out of the log fail2ban reads.",
            "fastcgi_param HTTP_X_FORWARDED_FOR \"\";",
            "fastcgi_param HTTP_X_REAL_IP \"\";");

    private NginxMain() {}

    /**
     * The whole file. The arguments are already checked by the caller (name, port, paths); the PHP pool is
     * Roundcube's (RoundcubeUser.fastcgiPass).
     */
    public static String content(String domain, String port, String cert, String key, String rcRoot, String fastcgiPass) {
        return """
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
__TOKENS__
__VISITORS__
    # Default server: reject requests on non-matching hostnames
    server {
        listen %s ssl default_server;
        server_name _;

        ssl_certificate %s;
        ssl_certificate_key %s;

        return 444;
    }

    # Roundcube webmail: responds ONLY to the configured domain
    server {
        listen %s ssl;
        server_name %s;
        root %s;
        index index.php;

        ssl_certificate %s;
        ssl_certificate_key %s;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers HIGH:!aNULL:!MD5;
__HEADERS__
__BANNED__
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
__NOT_PASSED_ON__
            fastcgi_pass %s;
        }

        location ~ /\\. { deny all; }
    }
}
""".replace("__TOKENS__\n", "\n" + TOKENS).replace("__VISITORS__\n", "\n" + VISITORS + "\n" + NETWORKS)
                .replace("__HEADERS__\n", "\n" + HEADERS).replace("__BANNED__\n", "\n" + BANNED + BANNED_NETWORK + "\n")
                .replace("__NOT_PASSED_ON__\n", "            " + String.join("\n            ", NOT_PASSED_ON) + "\n")
                .formatted(port, cert, key, port, domain, rcRoot, cert, key, fastcgiPass);
    }

    /**
     * The webmail's certificate and key in use, as nginx's file says: sites-enabled/roundcube.conf where there is one
     * (written by the retired install_roundcube.sh), otherwise nginx.conf. Two empty texts when it is not known.
     */
    public static String[] webmailCertificate() {
        Path old = conf.resolveSibling("sites-enabled").resolve("roundcube.conf"), file = Files.exists(old) ? old : conf;
        try {
            return Files.exists(file) ? certificateIn(FileText.read(file)) : new String[]{"", ""};
        } catch (java.io.IOException e) {
            LOGGER.warning("[NginxMain] the webmail's certificate could not be read in " + file + ": " + e.getMessage());
            return new String[]{"", ""};
        }
    }

    /** The certificate and the key named last in an nginx text (the webmail's block is after the one for other names). Pure. */
    static String[] certificateIn(String text) {
        String[] found = {"", ""};
        for (String line : text.split("\n")) {
            String t = line.trim();
            if (!t.endsWith(";")) continue;
            if (t.startsWith("ssl_certificate ")) found[0] = t.substring(16, t.length() - 1).trim();
            else if (t.startsWith("ssl_certificate_key ")) found[1] = t.substring(20, t.length() - 1).trim();
        }
        return found;
    }

    /** The installer's placeholders: the script replaces them with the values of its arguments. */
    public static final String P_DOMAIN = "__RC_DOMAIN__", P_PORT = "__RC_PORT__", P_CERT = "__RC_CERT__",
            P_KEY = "__RC_KEY__", P_ROOT = "__RC_ROOT__";

    /** The file for the installer, with the placeholders. */
    public static String template() {
        return content(P_DOMAIN, P_PORT, P_CERT, P_KEY, P_ROOT, "unix:" + RoundcubeUser.SOCKET);
    }

    /**
     * nginx.conf with the webmail's name and certificate, and every other line as it is: in the server block that serves the
     * webmail, and the certificate also where the panel's block for the other names has the same. Null when there is no such
     * block, or more than one, or it has a name the panel does not know what to do with. Pure.
     */
    public static String withWebmail(String current, String before, String name, String cert, String key) {
        if (current == null) return null;
        String[] lines = current.split("\n", -1);
        int from = -1, to = -1;
        java.util.List<int[]> blocks = new java.util.ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            if (!lines[i].trim().matches("server\\s*\\{.*")) continue;
            int depth = 0, end = i;
            for (; end < lines.length; end++) {
                String l = lines[end].trim().startsWith("#") ? "" : lines[end];
                depth += count(l, '{') - count(l, '}');
                if (depth == 0) break;
            }
            if (end == lines.length) return null;
            blocks.add(new int[]{i, end});
            for (int k = i; k <= end; k++) if (lines[k].trim().matches("root\\s+\\S*/roundcube(mail)?(/public_html)?/?\\s*;.*")) {
                if (from >= 0 && from != i) return null;
                from = i;
                to = end;
            }
            i = end;
        }
        if (from < 0) return null;
        String oldCert = null, oldKey = null;
        boolean named = false;
        for (int i = from; i <= to; i++) {
            String t = lines[i].trim();
            java.util.regex.Matcher m = DIRECTIVE.matcher(lines[i]);
            if (t.startsWith("#") || !m.matches()) continue;
            switch (m.group(2)) {
                case "server_name" -> {
                    java.util.List<String> names = new java.util.ArrayList<>(java.util.List.of(m.group(3).split("\\s+")));
                    int at = names.size() == 1 ? 0 : names.contains(name) ? names.indexOf(name) : names.indexOf(before);
                    if (named || at < 0) return null;
                    names.set(at, name);
                    named = true;
                    lines[i] = m.group(1) + "server_name " + String.join(" ", names) + ";" + m.group(4);
                }
                case "ssl_certificate" -> { oldCert = m.group(3); lines[i] = m.group(1) + "ssl_certificate " + cert + ";" + m.group(4); }
                case "ssl_certificate_key" -> { oldKey = m.group(3); lines[i] = m.group(1) + "ssl_certificate_key " + key + ";" + m.group(4); }
                default -> { }
            }
        }
        if (!named || oldCert == null || oldKey == null) return null;
        for (int[] b : blocks) {
            if (b[0] == from || java.util.Arrays.stream(lines, b[0], b[1] + 1).noneMatch(l -> l.trim().equals("server_name _;"))) continue;
            for (int i = b[0]; i <= b[1]; i++) {
                java.util.regex.Matcher m = DIRECTIVE.matcher(lines[i]);
                if (!m.matches() || lines[i].trim().startsWith("#")) continue;
                if (m.group(2).equals("ssl_certificate") && m.group(3).equals(oldCert)) lines[i] = m.group(1) + "ssl_certificate " + cert + ";" + m.group(4);
                if (m.group(2).equals("ssl_certificate_key") && m.group(3).equals(oldKey)) lines[i] = m.group(1) + "ssl_certificate_key " + key + ";" + m.group(4);
            }
        }
        return String.join("\n", lines);
    }

    private static final java.util.regex.Pattern DIRECTIVE =
            java.util.regex.Pattern.compile("(\\s*)(server_name|ssl_certificate|ssl_certificate_key)\\s+([^;{}]+?)\\s*;(.*)");

    /**
     * The lines missing from a panel file already on the server: server_tokens off in the http block; the
     * default_server block that answers 444 to other names, if no listen of the webmail port already is one (with the
     * same listen lines and the same certificate as the webmail block); the headers in the webmail block, if it does
     * not have them already; the visitor's address behind Cloudflare and a ban on it (27/12/2026), a ban on a network
     * (28/12/2026), and in the location that asks PHP the two lines that keep back what a client says about its
     * address. Null if there is nothing to add, or if the file does not have the shape the panel writes (an http block
     * and a server with the webmail name). Pure function.
     */
    static String harden(String current, String webmailDomain) { return harden(current, webmailDomain, true, true); }

    /** The same, with only the lines the panel added up to 1.0.9 too (first), or only those that came after it (visitorsToo). */
    private static String harden(String current, String webmailDomain, boolean first, boolean visitorsToo) {
        if (current == null || webmailDomain == null || webmailDomain.isBlank()) return null;
        String[] lines = current.split("\n", -1);
        String nameLine = "server_name " + webmailDomain + ";";
        // The webmail block: from the "server {" line that opens it to the brace that closes it.
        int name = -1;
        for (int i = 0; i < lines.length; i++) if (lines[i].trim().equals(nameLine)) { name = i; break; }
        if (name < 0 || !current.matches("(?s).*(^|\\n)\\s*http\\s*\\{.*")) return null;
        int open = -1;
        for (int i = name; i >= 0; i--) if (lines[i].trim().matches("server\\s*\\{")) { open = i; break; }
        if (open < 0) return null;
        int depth = 0, close = -1;
        for (int i = open; i < lines.length; i++) {
            depth += count(lines[i], '{') - count(lines[i], '}');
            if (depth == 0) { close = i; break; }
        }
        if (close < 0) return null;
        java.util.List<String> listens = new java.util.ArrayList<>();
        String cert = null, key = null;
        boolean headers = false, banned = false, bannedNetwork = false, notPassedOn = false;
        int passes = -1;
        for (int i = open; i <= close; i++) {
            String t = lines[i].trim();
            if (t.startsWith("#")) continue;
            if (t.contains("/banned/webmail/")) banned = true;
            if (t.contains("$banned_network")) bannedNetwork = true;
            if (t.startsWith("fastcgi_param HTTP_X_FORWARDED_FOR ")) notPassedOn = true;
            if (passes < 0 && t.startsWith("fastcgi_pass ")) passes = i;
            if (t.startsWith("listen ")) listens.add(t);
            if (t.startsWith("ssl_certificate ")) cert = t;
            if (t.startsWith("ssl_certificate_key ")) key = t;
            if (t.startsWith("add_header")) headers = true;
        }
        boolean tokens = current.matches("(?s).*(^|\\n)\\s*server_tokens\\s.*");
        boolean visitors = current.contains("$visitor_ban {"), networks = current.contains("geo $banned_network ");
        boolean defaultServer = false;
        for (String l : lines) {
            String t = l.trim();
            if (t.startsWith("listen ") && t.contains("default_server")) defaultServer = true;
        }
        boolean addDefault = first && !defaultServer && !listens.isEmpty() && cert != null && key != null;
        tokens |= !first;
        headers |= !first;
        if (!visitorsToo) visitors = networks = banned = bannedNetwork = notPassedOn = true;
        if (tokens && headers && !addDefault && visitors && networks && banned && bannedNetwork && (notPassedOn || passes < 0)) return null;

        StringBuilder out = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i], t = l.trim();
            if (i == open && addDefault) {
                out.append("    # Default server: reject requests on non-matching hostnames\n    server {\n");
                for (String li : listens) out.append("        ").append(li.replaceAll("\\s*;\\s*$", "")).append(" default_server;\n");
                out.append("        server_name _;\n\n        ").append(cert).append("\n        ").append(key)
                   .append("\n\n        return 444;\n    }\n\n");
            }
            if (i == passes && !notPassedOn) {
                String indent = l.substring(0, l.length() - l.stripLeading().length());
                for (String line : NOT_PASSED_ON) out.append(indent).append(line).append("\n");
            }
            out.append(l);
            if (i < lines.length - 1) out.append("\n");
            if (t.startsWith("#")) continue;
            if (t.equals("http {") || t.equals("http{")) {
                if (!tokens) out.append("\n").append(TOKENS.stripTrailing()).append("\n");
                if (!visitors) out.append("\n").append(VISITORS.stripTrailing()).append("\n");
                if (!networks) out.append("\n").append(NETWORKS.stripTrailing()).append("\n");
                tokens = visitors = networks = true;
            }
            if (!headers && i == name) {
                out.append("\n").append(HEADERS.stripTrailing()).append("\n");
                headers = true;
            }
            if (!banned && i == name) {
                out.append("\n").append(BANNED.stripTrailing()).append("\n");
                if (!bannedNetwork) out.append(BANNED_NETWORK.stripTrailing()).append("\n");
                banned = bannedNetwork = true;
            }
            // Written by the version before 28/12/2026: the line of the networks goes after the one of the addresses.
            if (!bannedNetwork && banned && i > open && i < close && t.contains("/banned/webmail/")) {
                out.append(BANNED_NETWORK.stripTrailing()).append("\n");
                bannedNetwork = true;
            }
        }
        return out.toString();
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    /**
     * Puts the file in place only if nginx accepts it: it is written alongside (relative includes such as mime.types
     * are resolved from the same folder), tested with nginx -t -c, and only then moved, keeping a copy of the old one
     * (ConfigBackups). It does not reload: the caller does. Null if it went well, otherwise what is wrong.
     */
    public static String write(String next) {
        try {
            // Tried in nginx's folder also when nginx.conf is a link: what it includes is looked for from there.
            Path candidate = conf.resolveSibling(".nginx.conf.panel-new");
            Files.write(candidate, FileText.bytes(next));
            Files.setPosixFilePermissions(candidate, PosixFilePermissions.fromString("rw-r--r--"));
            Shell.Result test = Shell.run(Duration.ofSeconds(30), "nginx", "-t", "-c", candidate.toString());
            if (!test.success()) {
                Files.deleteIfExists(candidate);
                return "nginx -t refuses it: " + firstLine(test.outputTrim());
            }
            if (Files.exists(conf)) ConfigBackups.copy(conf, StandardCopyOption.COPY_ATTRIBUTES);
            if (Files.isSymbolicLink(conf)) {
                Files.delete(candidate);
                WholeFile.write(conf, next);
            } else Files.move(candidate, conf, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            return null;
        } catch (Exception e) {
            return "nginx.conf not written: " + e.getMessage();
        }
    }

    /**
     * On servers installed before: the missing lines, then reload and the live test (the headers arrive and the
     * version is absent). If something does not match, the previous file and another reload.
     */
    public static void ensureAtBoot() {
        ensure(true);
        ensure(false);
    }

    /** nginx.conf with the lines the panel adds: those of up to 1.0.9 (first), or those that came after. The same text when none is missing. */
    static String hardened(String current, boolean first) {
        String domain = org.daemoxcp.mail.Main.dbManager == null ? null : org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain();
        String next = domain == null || !domain.matches("[A-Za-z0-9.-]{1,253}") ? null : harden(current, domain, first, !first);
        return next == null ? current : next;
    }

    /** nginx.conf with those lines, and the panel's in place of the same ones changed by hand: the version told, the webmail's headers. */
    static String panels(String current) {
        String next = HandEdits.replaced(hardened(current, true), null, "server_tokens\\s.*", "server_tokens\\s+off\\s*;.*", "server_tokens off;");
        String domain = org.daemoxcp.mail.Main.dbManager == null ? null : org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain();
        return domain == null ? next : headers(next, domain);
    }

    /** The webmail's block with the panel's headers: another value of one gives way to the panel's, one that is missing comes back. Pure. */
    static String headers(String text, String domain) {
        java.util.List<String> lines = new java.util.ArrayList<>(java.util.List.of(text.split("\n", -1)));
        int name = -1, close = -1, depth = 0;
        for (int i = 0; i < lines.size() && name < 0; i++) if (lines.get(i).trim().equals("server_name " + domain + ";")) name = i;
        if (name < 0) return text;
        for (int i = name; i < lines.size() && close < 0; i++) {
            depth += count(lines.get(i), '{') - count(lines.get(i), '}');
            if (depth < 0) close = i;
        }
        if (close < 0) return text;
        int last = name;
        for (String h : HEADERS.lines().filter(l -> l.strip().startsWith("add_header ")).toList()) {
            String starts = h.strip().substring(0, h.strip().indexOf(' ', 11) + 1).toLowerCase(java.util.Locale.ROOT);
            int at = -1;
            for (int i = name; i < close; i++) if (lines.get(i).strip().toLowerCase(java.util.Locale.ROOT).startsWith(starts)) at = i;
            if (at < 0) { lines.add(at = last + 1, h); close++; }
            else if (!lines.get(at).strip().equals(h.strip())) lines.set(at, h);
            last = at;
        }
        return String.join("\n", lines);
    }

    /** The administrator asked for the panel's lines in place of those written by hand. */
    static void takeOver() throws Exception {
        String current = FileText.read(conf), next = panels(current);
        if (next.equals(current)) return;
        String problem = apply(current, next, org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain(), org.daemoxcp.mail.Main.dbManager.getRoundcubePort().trim());
        if (problem != null) throw new java.io.IOException(problem);
    }

    /** Written, read by nginx and tried; put back as it was with a problem, which it says. */
    private static String apply(String current, String next, String domain, String port) throws Exception {
        Answer before = ask(domain, port);
        String problem = write(next);
        if (problem != null) return problem + ": nothing changed";
        String check = reloadAndCheck(domain, port, wanted(current, next, before));
        if (check == null) return null;
        WholeFile.write(conf, current);
        NginxReload.run(Duration.ofSeconds(30), "reload");
        return check + "; nginx.conf put back as it was";
    }

    static void ensure(boolean first) {
        try {
            if (!Files.isRegularFile(conf) || org.daemoxcp.mail.Main.dbManager == null) return;
            String domain = org.daemoxcp.mail.Main.dbManager.getRoundcubeDomain();
            String port = org.daemoxcp.mail.Main.dbManager.getRoundcubePort();
            if (port == null || !port.trim().matches("[0-9]{1,5}")) return;
            String current = FileText.read(conf);
            String next = hardened(current, first);
            if (next.equals(current)) return;
            if (!Shell.run(Duration.ofSeconds(15), "service", "nginx", "status").success()) {
                LOGGER.info("[NginxMain] nginx is not running: nginx.conf left as it is, retrying at the next start");
                return;
            }
            String problem = apply(current, next, domain, port.trim());
            if (problem != null) {
                LOGGER.warning("[NginxMain] ROLLED_BACK: " + problem);
                return;
            }
            LOGGER.info("[NginxMain] DONE: " + (first ? "nginx no longer says its version, other names get no answer on the webmail's"
                    + " port, and the webmail sends HSTS, nosniff and Referrer-Policy"
                    : "the webmail refuses the banned addresses behind Cloudflare too") + " (" + conf + ")");
        } catch (Throwable t) {
            LOGGER.warning("[NginxMain] ensureAtBoot exception: " + t.getMessage());
        }
    }

    /** What nginx answers on the webmail's port: at all, with nosniff, without its version, and nothing to another name. */
    record Answer(boolean there, boolean nosniff, boolean quiet, boolean othersRefused) {}

    private static Answer ask(String domain, String port) {
        String h = headers(domain, port, domain);
        return new Answer(h.startsWith("http/"), h.contains("x-content-type-options: nosniff"), !h.matches("(?s).*\\nserver: nginx/[0-9].*"),
                // Another name on the same port: the default_server block closes without an answer (444), no Roundcube.
                !headers("not-the-webmail.invalid", port, "not-the-webmail.invalid").startsWith("http/"));
    }

    private static String headers(String name, String port, String host) {
        return Shell.run(Duration.ofSeconds(15), "curl", "-skI", "--max-time", "8", "--resolve", name + ":" + port + ":127.0.0.1",
                "https://" + host + ":" + port + "/").output().toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * What must be true after the change: what was true before it and what it adds, not all that the panel would write. Who has chosen to
     * tell nginx's version, or taken a header away, keeps it so: until 30/12/2026 the panel's next change in the file was undone for it,
     * and an update of the panel went back (found by the trial of the update). Pure.
     */
    static Answer wanted(String current, String next, Answer before) {
        return new Answer(before.there, wanted(current, next, before.nosniff, "add_header\\s+X-Content-Type-Options\\s.*"),
                wanted(current, next, before.quiet, "server_tokens\\s+off\\s*;.*") && !says(next, "server_tokens\\s+(on|build)\\s*;.*"),
                wanted(current, next, before.othersRefused, "return\\s+444\\s*;.*"));
    }

    private static boolean wanted(String current, String next, boolean before, String line) {
        return says(next, line) && (before || !says(current, line));
    }

    private static boolean says(String text, String line) { return text.lines().anyMatch(l -> l.strip().matches(line)); }

    /** Reload, then a real request to the webmail: what is wanted is there. */
    private static String reloadAndCheck(String domain, String port, Answer wanted) throws InterruptedException {
        if (!NginxReload.run(Duration.ofSeconds(30), "reload").success()) return "service nginx reload failed";
        if (!wanted.there) return null;   // it did not answer before either: nginx has read the file, and there is nothing to compare
        String last = null;
        for (int i = 0; i < 10; i++) {
            Thread.sleep(500);
            last = missing(wanted, ask(domain, port), port);
            if (last == null) return null;
        }
        return last;
    }

    /** What is wanted and is not there, or null. Pure. */
    static String missing(Answer wanted, Answer now, String port) {
        if (!now.there) return "the webmail did not answer";
        if (wanted.nosniff && !now.nosniff) return "the webmail's answer has no nosniff header";
        if (wanted.quiet && !now.quiet) return "nginx still says its version";
        return wanted.othersRefused && !now.othersRefused ? "another name still gets an answer on port " + port : null;
    }

    private static String firstLine(String s) {
        if (s == null) return "";
        int i = s.indexOf('\n');
        return i < 0 ? s : s.substring(0, i);
    }
}
