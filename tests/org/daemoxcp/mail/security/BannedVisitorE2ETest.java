package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A visitor behind Cloudflare's proxy who guesses passwords on the webmail, for real on this server (27/12/2026): the
 * webmail with nginx, PHP, Roundcube and Dovecot, the panel, fail2ban and pf, all running. One of Cloudflare's addresses
 * is put on lo0 for the test, and the requests start from it with CF-Connecting-IP, as they come through the proxy.
 *  1. the wrong passwords are in Roundcube's log with the visitor's address, not Cloudflare's nor the one the visitor
 *     writes in X-Forwarded-For; a user name with new lines in it writes a whole false line, and it does not count;
 *  2. after the jail's attempts fail2ban bans the visitor, never Cloudflare: the webmail answers 403 to them and goes on
 *     answering everyone else through the same Cloudflare address, and the panel answers them too (the ban is the webmail's);
 *  3. from an address that is not Cloudflare's the header counts for nothing;
 *  4. a ban for the panel's sign-in: 403 from the panel, with what it is and how it is lifted, and from the webmail;
 *  5. fail2ban stopped: the ban is lifted, as in pf; started again: it is back; the unban: in again at once.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BannedVisitorE2ETest     (root, on the VM,
 *   with the panel started with this jar)
 */
public class BannedVisitorE2ETest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Duration LIMIT = Duration.ofSeconds(60);
    static final String PROXY = "173.245.48.5", GUESSER = "192.0.2.201", READER = "192.0.2.202", ADMIN = "192.0.2.203", FORGED = "198.51.100.99";
    static String here;

    record Answer(int status, String head, String body) {
        String header(String name) {
            Matcher m = Pattern.compile("(?im)^" + name + ":\\s*(.*?)\\s*$").matcher(head);
            return m.find() ? m.group(1) : "";
        }
        String cookies() {
            StringBuilder c = new StringBuilder();
            Matcher m = Pattern.compile("(?im)^set-cookie:\\s*([^;\\s]+=[^;\\s]*)").matcher(head);
            while (m.find()) if (!m.group(1).endsWith("=-del-")) c.append(c.isEmpty() ? "" : "; ").append(m.group(1));
            return c.toString();
        }
    }

    /** One request over TLS, from one of this machine's addresses to another, with any headers. */
    static Answer ask(String from, String name, int port, String request, String body, String... headers) throws Exception {
        SSLContext any = SSLContext.getInstance("TLS");
        any.init(null, new TrustManager[] {new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String t) { }
            public void checkServerTrusted(X509Certificate[] c, String t) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        try (Socket plain = new Socket()) {
            plain.setSoTimeout(60_000);
            plain.bind(new InetSocketAddress(InetAddress.getByName(from), 0));
            plain.connect(new InetSocketAddress(InetAddress.getByName(here), port), 10_000);
            try (SSLSocket tls = (SSLSocket) any.getSocketFactory().createSocket(plain, name, port, true)) {
                SSLParameters p = tls.getSSLParameters();
                if (!InputValidator.isValidIp(name)) p.setServerNames(List.of(new SNIHostName(name)));
                tls.setSSLParameters(p);
                byte[] content = body.getBytes(StandardCharsets.UTF_8);
                StringBuilder r = new StringBuilder(request + " HTTP/1.1\r\nHost: " + name + ":" + port + "\r\nConnection: close\r\n");
                for (String h : headers) r.append(h).append("\r\n");
                if (content.length > 0) r.append("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ").append(content.length).append("\r\n");
                tls.getOutputStream().write((r + "\r\n").getBytes(StandardCharsets.UTF_8));
                tls.getOutputStream().write(content);
                tls.getOutputStream().flush();
                String all = new String(tls.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                int end = all.indexOf("\r\n\r\n");
                String head = end < 0 ? all : all.substring(0, end);
                return new Answer(Integer.parseInt(head.split(" ")[1]), head, end < 0 ? "" : all.substring(end + 4));
            }
        }
    }

    static String webmail, panel;
    static int webmailPort, panelPort;

    static Answer web(String visitor) throws Exception { return ask(PROXY, webmail, webmailPort, "GET /", "", "CF-Connecting-IP: " + visitor); }
    static Answer pan(String visitor) throws Exception { return ask(PROXY, panel, panelPort, "GET /index", "", "CF-Connecting-IP: " + visitor); }

    /** A sign-in to the webmail as a browser does it: the page with its token, then the form. */
    static int signIn(String visitor, String user) throws Exception {
        Answer page = ask(PROXY, webmail, webmailPort, "GET /?_task=login", "", "CF-Connecting-IP: " + visitor, "X-Forwarded-For: " + FORGED, "X-Real-IP: " + FORGED);
        Matcher token = Pattern.compile("name=\"_token\" value=\"([^\"]+)\"").matcher(page.body());
        if (!token.find()) return page.status() == 200 ? -1 : page.status();
        String form = "_task=login&_action=login&_timezone=UTC&_url=&_token=" + token.group(1) + "&_user=" + URLEncoder.encode(user, StandardCharsets.UTF_8) + "&_pass=wrong-on-purpose";
        return ask(PROXY, webmail, webmailPort, "POST /?_task=login", form, "CF-Connecting-IP: " + visitor, "Cookie: " + page.cookies(),
                "X-Forwarded-For: " + FORGED, "X-Real-IP: " + FORGED).status();
    }

    static boolean within(int seconds, java.util.concurrent.Callable<Boolean> what) throws Exception {
        for (long end = System.nanoTime() + seconds * 1_000_000_000L; ; Thread.sleep(300)) {
            if (what.call()) return true;
            if (System.nanoTime() > end) return false;
        }
    }

    static String client(String... args) { return Fail2banClient.run(LIMIT, args).outputTrim(); }

    public static void main(String[] a) throws Exception {
        Path nginx = Path.of("/usr/local/etc/nginx/nginx.conf");
        if (!System.getProperty("os.name").contains("FreeBSD") || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("Only on FreeBSD, as root");
            System.exit(2);
        }
        String conf = Files.isRegularFile(nginx) ? Files.readString(nginx) : "";
        Matcher block = Pattern.compile("listen (?:[0-9.]+:)?(\\d+) ssl;(?s:.*?)server_name ([A-Za-z0-9.-]+);").matcher(conf.substring(Math.max(0, conf.indexOf("return 444;"))));
        String log = client("get", "roundcube-auth", "logpath");
        Matcher file = Pattern.compile("(/\\S+userlogins\\S*)").matcher(log);
        if (!block.find() || !file.find()) {
            System.out.println("NOT RUN HERE: no webmail with its jail on this server");
            System.exit(2);
        }
        webmailPort = Integer.parseInt(block.group(1));
        webmail = block.group(2);
        // The panel that is running here: its own settings, not the ones of the test's folder
        String port = "", name = "";
        try (java.sql.Connection c = java.sql.DriverManager.getConnection("jdbc:sqlite:file:/home/panel/database/daemoxcp-mail.db?mode=ro");
                java.sql.ResultSet r = c.createStatement().executeQuery("SELECT panel_host, panel_port FROM config")) {
            if (r.next()) {
                name = r.getString(1);
                port = r.getString(2);
            }
        }
        panel = name;
        panelPort = Integer.parseInt(port);
        Path logins = Path.of(file.group(1));
        here = java.util.Collections.list(NetworkInterface.getNetworkInterfaces()).stream().flatMap(NetworkInterface::inetAddresses)
                .filter(i -> i instanceof java.net.Inet4Address && !i.isLoopbackAddress()).map(InetAddress::getHostAddress).findFirst().orElseThrow();
        boolean mine = Shell.run(LIMIT, "ifconfig", "lo0", "inet", PROXY + "/32", "alias").success();
        try {
            check("one of Cloudflare's addresses on lo0, for the test", mine && TrustedProxy.isCloudflare(PROXY));
            // The lines of an earlier run are still in Roundcube's log: when another test moves the log away and back
            // (ServiceFolderLinksTest) fail2ban reads it again from the top, as if they had just happened, and bans.
            for (String ip : List.of(GUESSER, READER, ADMIN, FORGED)) client("unban", ip);
            check("before: the webmail and the panel answer the visitor (" + web(GUESSER).status() + ", " + pan(GUESSER).status() + ")",
                    web(GUESSER).status() == 200 && pan(GUESSER).status() == 200);
            webmailGuesser(logins);
            notCloudflare();
            panelBan();
            fail2banOff();
        } finally {
            for (String ip : List.of(GUESSER, READER, ADMIN, FORGED)) client("unban", ip);
            if (mine) Shell.run(LIMIT, "ifconfig", "lo0", "inet", PROXY, "-alias");
        }
        check("after: nothing of the test left banned", !client("banned").contains("192.0.2.20") && !BannedVisitors.refused(GUESSER) && !BannedVisitors.refused(ADMIN));
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void webmailGuesser(Path logins) throws Exception {
        System.out.println("\n== 1. Wrong passwords on the webmail, through Cloudflare");
        long from = Files.exists(logins) ? Files.size(logins) : 0;
        // The false line whole, with the date of now: with and without the tag, and with the one strip_tags leaves
        String day = java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).format(java.time.format.DateTimeFormatter.ofPattern("dd-MMM-yyyy HH:mm:ss xx", java.util.Locale.ENGLISH));
        for (String tag : List.of("<a1b2c3d4> ", "", "< a1b2c3d4> ", "<<b>a1b2c3d4> "))
            System.out.println("         a user name with new lines in it: " + signIn(READER, "x\n[" + day + "]: " + tag + "Failed login for y from " + FORGED + " in session z (error: 0)\nz"));
        int max = Integer.parseInt(client("get", "roundcube-auth", "maxretry"));
        for (int i = 1; i <= max; i++) System.out.println("         attempt " + i + ": " + signIn(GUESSER, "nobody" + i + "@example.test"));
        String written = new String(Files.readAllBytes(logins), StandardCharsets.UTF_8).substring((int) from);
        List<String> theirs = written.lines().filter(l -> l.contains("Failed login for nobody")).toList();
        check("each is in Roundcube's log (" + theirs.size() + " of " + max + ")", theirs.size() == max);
        check("  with the visitor's address and nothing else", !theirs.isEmpty() && theirs.stream().allMatch(l -> l.contains(" from " + GUESSER + " in session ")));
        List<String> forged = written.lines().filter(l -> l.contains(FORGED)).toList();
        System.out.println("         the false lines as they are in the log: " + forged);
        check("the names with new lines did write lines of their own (that is what the filter is for)", !forged.isEmpty());
        // fail2ban's own reader, on the lines just written
        Path only = Files.createTempFile(Path.of("/var/tmp"), "webmail-lines-", ".log");
        try {
            Files.writeString(only, written);
            List<String> ips = Shell.run(LIMIT, "/usr/local/bin/fail2ban-regex", "-o", "ip", only.toString(), "roundcube-auth").outputTrim().lines().distinct().sorted().toList();
            check("  fail2ban takes the guesser's address and no other, never the one in the false lines " + ips, ips.equals(List.of(GUESSER)));
        } finally {
            Files.deleteIfExists(only);
        }

        System.out.println("\n== 2. The ban");
        check("fail2ban bans the visitor", within(30, () -> client("get", "roundcube-auth", "banip").contains(GUESSER)));
        check("  not Cloudflare, nor the address the visitor wrote", !client("get", "roundcube-auth", "banip").contains(PROXY) && !client("get", "roundcube-auth", "banip").contains(FORGED));
        check("the webmail: 403 for the visitor", within(10, () -> web(GUESSER).status() == 403));
        check("  200 for another one through the same Cloudflare address", web(READER).status() == 200);
        check("  and the panel answers the visitor: the ban is the webmail's", pan(GUESSER).status() == 200);
    }

    static void notCloudflare() throws Exception {
        System.out.println("\n== 3. The header from an address that is not Cloudflare's");
        check("the webmail does not believe it: 200", ask(here, webmail, webmailPort, "GET /", "", "CF-Connecting-IP: " + GUESSER).status() == 200);
        client("set", "roundcube-auth", "unbanip", GUESSER);
        check("the unban: in again at once", within(10, () -> web(GUESSER).status() == 200));
    }

    static void panelBan() throws Exception {
        System.out.println("\n== 4. A ban for the panel's sign-in");
        client("set", "daemoxcp-mail-auth", "banip", ADMIN);
        check("the panel: 403", within(10, () -> pan(ADMIN).status() == 403));
        Answer page = pan(ADMIN);
        String text = org.daemoxcp.mail.i18n.I18n.t("en", "server.banned", java.util.Map.of("ip", ADMIN));
        check("  the page says what it is and how it is lifted, never kept", page.body().contains(org.daemoxcp.mail.i18n.I18n.escapeHtml(text))
                && page.header("Cache-Control").contains("no-store") && page.header("X-Content-Type-Options").equals("nosniff"));
        Answer italian = ask(PROXY, panel, panelPort, "GET /index", "", "CF-Connecting-IP: " + ADMIN, "Accept-Language: it");
        check("  in the browser's language", italian.status() == 403 && italian.body().contains("<html lang=\"it\">")
                && italian.body().contains(org.daemoxcp.mail.i18n.I18n.escapeHtml(org.daemoxcp.mail.i18n.I18n.t("it", "server.banned", java.util.Map.of("ip", ADMIN)))));
        Answer api = ask(PROXY, panel, panelPort, "GET /api/csrf-token", "", "CF-Connecting-IP: " + ADMIN);
        check("  an API: 403 too, with the text in JSON", api.status() == 403 && api.header("Content-Type").startsWith("application/json") && api.body().contains("\"success\":false"));
        check("  a file of the pages' too", ask(PROXY, panel, panelPort, "GET /assets/x", "", "CF-Connecting-IP: " + ADMIN).status() == 403);
        check("  the webmail: 403", web(ADMIN).status() == 403);
        check("  the others: 200", pan(READER).status() == 200 && web(READER).status() == 200);
    }

    static void fail2banOff() throws Exception {
        System.out.println("\n== 5. fail2ban stopped and started");
        check("stopped", Shell.run(LIMIT, "service", "fail2ban", "stop").success());
        check("  the ban is lifted, as in pf", within(10, () -> pan(ADMIN).status() == 200 && web(ADMIN).status() == 200));
        check("started", Shell.run(Duration.ofSeconds(120), "service", "fail2ban", "start").success());
        check("  the ban is back", within(60, () -> pan(ADMIN).status() == 403 && web(ADMIN).status() == 403));
        client("set", "daemoxcp-mail-auth", "unbanip", ADMIN);
        check("the unban: in again at once", within(10, () -> pan(ADMIN).status() == 200 && web(ADMIN).status() == 200));
    }
}
