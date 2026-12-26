package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The panel and the webmail on other ports than the ones proposed (26/12/2026).
 *  1. a port is refused when a program of this server has it, saying which and what to use instead;
 *  2. nginx asks the panel for the mail programs' settings on the panel's port (it was always 2096), and the files of
 *     servers installed before are put right;
 *  3. the webmail on 443 and the public addresses on 443 together: nginx takes them (they were two defaults for a port);
 *  4. no other place has the panel's port or the webmail's written in: the few that may are listed here, with why.
 * From a folder that links src/; with nginx (as root) point 3 asks nginx itself:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PortsTest
 */
public class PortsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String panel(int port, String... listening) { return OwnPorts.problem("panel", port, 2096, 8443, p -> listening.length > 0 ? listening[0] : null); }
    static String webmail(int port, String... listening) { return OwnPorts.problem("webmail", port, 8443, 2096, p -> listening.length > 0 ? listening[0] : null); }

    static String taken(int port, String program, String free) {
        return I18n.tr("console.port.taken", Map.of("port", String.valueOf(port), "program", program, "free", free));
    }

    /** The lines where a source says 2096 or 8443 outside its comments. */
    static List<String> fixed(String source) {
        List<String> out = new ArrayList<>();
        for (String l : source.split("\n")) {
            String t = l.strip();
            if (t.startsWith("*") || t.startsWith("//") || t.startsWith("/*")) continue;
            int comment = t.indexOf(" // ");
            if (comment > 0) t = t.substring(0, comment);
            if (Pattern.compile("(?<![0-9])(2096|8443)(?![0-9])").matcher(t).find()) out.add(t);
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        for (String l : new String[]{"en", "it"}) {
            I18n.setCurrent(l);
            System.out.println("== 1. " + l + ": the ports that can be chosen");
            String forPanel = "2053, 2083, 2087, 2096", forWebmail = "443, 2053, 2083, 2087, 8443";
            for (int port : new int[]{2053, 2083, 2087, 2096, 8444, 1024, 65535}) check("panel on " + port + ": nothing to say", panel(port) == null);
            for (int port : new int[]{443, 2053, 2083, 2087, 8443, 8080}) check("webmail on " + port + ": nothing to say", webmail(port) == null);
            for (int port : new int[]{1, 22, 80, 443, 1023}) check("panel on " + port + ": refused, only root may listen there", I18n.tr("console.cfg.portRange").equals(panel(port)));
            check("panel on MySQL's port: refused, saying whose it is", taken(3306, "MySQL", forPanel).equals(panel(3306)));
            check("webmail on Postfix's: the same", taken(25, "Postfix", forWebmail).equals(webmail(25)));
            for (int port : new int[]{22, 53, 80, 110, 143, 465, 587, 993, 995, 4190, 6379, 11332, 11333, 11334, 33060}) check("webmail on " + port + ": refused", webmail(port) != null);
            check("panel on the webmail's, webmail on the panel's: refused", taken(8443, I18n.tr("console.port.webmail"), forPanel).equals(panel(8443))
                    && taken(2096, I18n.tr("console.port.panel"), forWebmail).equals(webmail(2096)));
            check("another program listens there: refused with its name", taken(9000, "grafana", forPanel).equals(panel(9000, "grafana")));
            check("the panel itself, still on the port of before: nothing to say", panel(2087, "java") == null && webmail(2083, "nginx") == null);
            check("  but nginx on the panel's new port, and java on the webmail's: refused", panel(2083, "nginx") != null && webmail(2087, "java") != null);
            check("the port it has already is not asked again", OwnPorts.problem("panel", 443, 443, 8443, p -> "java") == null);
            JSONObject texts = new JSONObject(Files.readString(Path.of("src/main/resources/lang/" + l + ".json")));
            for (String k : new String[]{"console.rc.portExamples", "console.cfg.portHint"}) {
                boolean good = true;
                for (Matcher m = Pattern.compile("[0-9]{2,5}").matcher(texts.getString(k)); m.find(); ) {
                    int port = Integer.parseInt(m.group());
                    if (port == 1024 || port == 65535) continue;
                    good &= OutsideCheck.HTTPS_PORTS.contains(port) && OwnPorts.problem(k.contains(".rc.") ? "webmail" : "panel", port, -1, -1, p -> null) == null;
                }
                check(k + ": every port proposed can be chosen and goes through Cloudflare (" + texts.getString(k) + ")", good);
            }
        }
        check("a port typed", OwnPorts.number("2087") == 2087 && OwnPorts.number("0") == -1 && OwnPorts.number("70000") == -1 && OwnPorts.number("") == -1 && OwnPorts.number(null) == -1);

        System.out.println("\n== 2. What nginx asks the panel");
        String now = WebProtection.configuration("/c.pem", "/k.pem", 2087, false);
        check("the public addresses ask the panel's port", now.contains("proxy_pass https://127.0.0.1:2087/autoconfig/mail/config-v1.1.xml;") && !now.contains("2096"));
        String old = WebProtection.configuration("/c.pem", "/k.pem", 2096, false);
        check("a file of before: only that line changes", PanelProxy.on(old, 2087).equals(now) && PanelProxy.on(now, 2087).equals(now));
        String webmails = "proxy_pass https://127.0.0.1:2096/mta-sts/policy;\nproxy_pass https://127.0.0.1:2096/other;\nproxy_pass http://127.0.0.1:2096/mta-sts/policy;\n";
        check("  the policy's in the webmail's block too, and nobody else's", PanelProxy.on(webmails, 2087).equals(webmails.replace("https://127.0.0.1:2096/mta-sts", "https://127.0.0.1:2087/mta-sts")));
        Path d = Files.createTempDirectory("ports-test");
        Path a = Files.writeString(d.resolve("public.conf"), old), b = Files.writeString(d.resolve("nginx.conf"), "http {}\n");
        Map<Path, String> wrong = PanelProxy.wrong("# configuration file " + b + ":\nhttp {}\n# configuration file " + a + ":\n" + old + "\n# configuration file /gone.conf:\n", 2087);
        check("the files nginx reads: only the wrong one", wrong.equals(Map.of(a, now)));
        check("  and none when the port is right", PanelProxy.wrong("# configuration file " + a + ":\n", 2096).isEmpty());

        System.out.println("\n== 3. The webmail on 443 beside the public addresses");
        String beside = WebProtection.configuration("/c.pem", "/k.pem", 2087, true);
        check("by name, and no default of its own", beside.contains("server_name mta-sts.* autoconfig.*;") && !beside.contains("listen 443 ssl default_server") && !beside.contains("listen [::]:443 ssl default_server"));
        check("  the same for the rest", beside.replace("server_name mta-sts.* autoconfig.*;", "server_name _;").replaceAll("(?m)(listen \\S+ ssl);", "$1 default_server;").equals(now));
        if (org.daemoxcp.mail.util.Shell.resolve("nginx") != null && "root".equals(System.getProperty("user.name"))) {
            check("nginx takes the two together", nginx(d, true).isEmpty());
            check("  and does not with two defaults, as it was", nginx(d, false).contains("duplicate default server"));
        }

        System.out.println("\n== 4. Ports written in");
        check("the search finds one (" + fixed("  // 2096\n   * 8443\n  x(\"https://127.0.0.1:2096/\"); // y\n  y = 20961;").size() + ")",
                fixed("  // 2096\n   * 8443\n  x(\"https://127.0.0.1:2096/\"); // y\n  y = 20961;").equals(List.of("x(\"https://127.0.0.1:2096/\");")));
        // The port each has when nothing else is known: first installation, a configuration that cannot be read.
        Map<String, String> may = Map.ofEntries(Map.entry("SqlCatalog.java", "the columns' defaults"), Map.entry("dataBaseManager.java", "the first configuration"),
                Map.entry("Fail2banJailSetup.java", "no webmail port in the configuration"), Map.entry("InstallCheck.java", "no port in the configuration"),
                Map.entry("PanelProxy.java", "no port in the configuration"), Map.entry("OutsideCheck.java", "Cloudflare's list"),
                Map.entry("WebmailHandlers.java", "no webmail port in the configuration"), Map.entry("MailInstallOpening.java", "no webmail port among the arguments"),
                Map.entry("RoundcubeConfig.java", "the one proposed"), Map.entry("ModifyData.java", "the one proposed"), Map.entry("ServerInstallation.java", "no port in the configuration"));
        TreeSet<String> found = new TreeSet<>();
        try (Stream<Path> w = Files.walk(Path.of("src/main/java").toRealPath())) {
            for (Path p : w.filter(f -> f.toString().endsWith(".java")).toList()) if (!fixed(Files.readString(p)).isEmpty()) found.add(p.getFileName().toString());
        }
        check("only where there is nothing to read it from: " + found, found.equals(new TreeSet<>(may.keySet())));
        try (Stream<Path> w = Files.walk(Path.of("src/main/resources/pages").toRealPath())) {
            List<String> pages = w.filter(f -> f.toString().matches(".*\\.(js|html)")).filter(f -> {
                try { return !fixed(Files.readString(f)).isEmpty(); } catch (java.io.IOException e) { return true; }
            }).map(f -> f.getFileName().toString()).toList();
            check("none in the pages " + pages, pages.isEmpty());
        }
        for (String l : new String[]{"en", "it"}) {
            JSONObject texts = new JSONObject(Files.readString(Path.of("src/main/resources/lang/" + l + ".json")));
            TreeSet<String> say = new TreeSet<>();
            for (String k : texts.keySet()) if (Pattern.compile("(?<![0-9])(2096|8443)(?![0-9])").matcher(texts.getString(k)).find()) say.add(k);
            // Where one is proposed, not where one is said to be in use.
            check(l + ": in the texts only where one is proposed " + say, say.equals(new TreeSet<>(List.of("console.rc.portExamples", "console.cfg.portHint", "server.outside.wrongPort.fix", "server.installCheck.webmailPort.fix"))));
        }

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** nginx -t of the webmail's file on 443 with the public addresses beside it: empty when it takes them, or what it says. */
    static String nginx(Path d, boolean byName) throws Exception {
        org.daemoxcp.mail.security.PanelCertificate.Pair own = org.daemoxcp.mail.security.PanelCertificate.generate("webmail.example.org");
        Path c = Files.writeString(d.resolve("c.pem"), own.certificate()), k = Files.writeString(d.resolve("k.pem"), own.key());
        Path inc = Files.createDirectories(d.resolve("conf.d"));
        Files.writeString(inc.resolve("public.conf"), WebProtection.configuration(c.toString(), k.toString(), 2087, byName));
        String main = NginxMain.content("webmail.example.org", "443", c.toString(), k.toString(), d.toString(), "unix:/nonexistent.sock")
                .replace("include mime.types;", "include /usr/local/etc/nginx/mime.types;\n    include " + inc + "/*.conf;")
                .replace("include fastcgi_params;", "include /usr/local/etc/nginx/fastcgi_params;")
                .replace("pid /var/run/nginx.pid;", "pid " + d + "/nginx.pid;");
        Path f = Files.writeString(d.resolve("main.conf"), main);
        org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "nginx", "-t", "-c", f.toString());
        return r.success() ? "" : r.outputTrim();
    }
}
