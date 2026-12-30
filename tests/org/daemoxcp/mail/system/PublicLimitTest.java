package org.daemoxcp.mail.system;

import org.daemoxcp.mail.security.PanelCertificate;
import org.daemoxcp.mail.util.Shell;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;

/**
 * Whoever floods the public port 443 is counted by its jail. Until 27/12/2026 nginx answered them its own 503, and the
 * jail (WebProtection.filter) counts 404, 405 and 429: the comment said "banned", nobody was.
 *
 * <ol>
 *   <li>The file written today says 429, for the panel's any port and beside the webmail.</li>
 *   <li>A file of before gets those lines and nothing else (what the panel does at its start), once; another file none;
 *       of the files nginx reads, only the panel's own.</li>
 *   <li>As root with nginx and fail2ban: the panel's file, served by an nginx of this test on a port of its own. A
 *       mail server that asks now and then is never refused; a flood gets 429, never 503, and fail2ban-regex matches
 *       exactly those lines with the jail's filter. The old file: 503, and no line matches.</li>
 * </ol>
 * The server's own nginx and fail2ban are not touched.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PublicLimitTest
 */
public class PublicLimitTest {

    static int failed = 0;
    static final int PORT = 18443;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** As the panel wrote it until 1.0.9. */
    static String before(String now) {
        return now.replaceAll("(?m)^ *# Said as 429, .*\\R *limit_req_status .*\\R *limit_conn_status .*\\R", "");
    }

    /** The policy senders read is a file: it follows the mode and the name chosen in the panel. */
    static void policy() throws Exception {
        Path folder = Files.createTempDirectory("mta-sts"), file = folder.resolve("mta-sts.txt");
        check("no policy there (MTA-STS never turned on): none made", WebProtection.policyFollows(folder, file, "mail.example.org", "enforce") == null && !Files.exists(file));
        Files.writeString(file, MtaSts.policy("mail.example.org", "testing", MtaSts.recommendedMaxAge("testing")));
        check("the same already: left alone", WebProtection.policyFollows(folder, file, "mail.example.org", "testing") == null);
        check("no name known: left alone", WebProtection.policyFollows(folder, file, "", "enforce") == null && WebProtection.policyFollows(folder, file, null, "enforce") == null);
        for (String[] c : new String[][] {{"mail.example.org", "enforce", "604800"}, {"mx.example.org", "enforce", "604800"}, {"mx.example.org", "none", "86400"}}) {
            var r = WebProtection.policyFollows(folder, file, c[0], c[1]);
            List<String> now = Files.readAllLines(file);
            check(c[0] + ", " + c[1] + ": the file says so, for everybody to read", r != null && r.getBoolean("success") && now.contains("mx: " + c[0]) && now.contains("mode: " + c[1])
                    && now.contains("max_age: " + c[2]) && java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).equals("rw-r--r--"));
            check("  and what answers is right for that, wrong for another", MtaSts.fault(Files.readString(file), c[0], c[1]).isEmpty()
                    && !MtaSts.fault(Files.readString(file), c[0], "testing").isEmpty() && !MtaSts.fault(Files.readString(file), "ail." + c[0], c[1]).isEmpty());
        }
        check("a page of something else: not a policy", !MtaSts.fault("<html>mode: none</html>", "mx.example.org", "none").isEmpty());
        String j = "src/main/java/org/daemoxcp/mail/";
        for (String f : List.of("system/MtaSts.java", "webserver/DnsHandlers.java", "webserver/SettingsHandlers.java")) {
            String s = Files.readString(Path.of(j + f));
            java.util.regex.Matcher follows = java.util.regex.Pattern.compile("WebProtection\\.policy(?:Follows|Renamed)\\(").matcher(s);
            check(f + ": whoever changes the mode or the name has the policy follow", follows.find() && follows.start() > s.indexOf("mailDatabase.setSetting("));
        }
    }

    public static void main(String[] args) throws Exception {
        policy();
        System.out.println("== 1. The file ==");
        String now = WebProtection.configuration("/c.pem", "/k.pem", 2096, false), beside = WebProtection.configuration("/c.pem", "/k.pem", 2087, true);
        check("over the limits: 429, which the jail counts", now.contains("limit_req_status  429;") && now.contains("limit_conn_status 429;")
                && beside.contains("limit_req_status  429;") && WebProtection.filter().contains("(404|405|429)"));

        System.out.println("\n== 2. A file of before ==");
        String old = before(now);
        check("(it has no such lines)", !old.contains("_status") && !old.equals(now));
        check("only those lines change, beside the webmail too", WebProtection.overLimitSaid(old).equals(now) && WebProtection.overLimitSaid(before(beside)).equals(beside));
        check("  once", WebProtection.overLimitSaid(now).equals(now));
        check("  a file without those limits: as it is", WebProtection.overLimitSaid("http {\n    limit_conn other 8;\n}\n").equals("http {\n    limit_conn other 8;\n}\n"));
        Path d = Files.createTempDirectory("public-limit");
        d.toFile().setExecutable(true, false);
        try {
            Path mine = Files.writeString(d.resolve(WebProtection.FILE_NAME), old), other = Files.writeString(d.resolve("copy.conf"), old);
            Map<Path, String> wrong = NginxFiles.wrong("# configuration file " + mine + ":\n" + old + "\n# configuration file " + other + ":\n" + old,
                    (file, text) -> file.getFileName().toString().equals(WebProtection.FILE_NAME) ? WebProtection.overLimitSaid(text) : text);
            check("  of the files nginx reads, the panel's own only", wrong.equals(Map.of(mine, now)));

            if (Shell.resolve("nginx") == null || !"root".equals(System.getProperty("user.name")) || !Files.isExecutable(Path.of("/usr/local/bin/fail2ban-regex"))) {
                System.out.println("\n== 3. NOT TRIED HERE: needs root, nginx and fail2ban ==");
            } else {
                System.out.println("\n== 3. A real nginx, a real flood ==");
                flood(d, now, "429", true);
                flood(d, old, "503", false);
            }
        } finally {
            try (var s = Files.walk(d)) { s.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete()); }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void flood(Path d, String conf, String over, boolean counted) throws Exception {
        PanelCertificate.Pair own = PanelCertificate.generate("mta-sts.example.org");
        Path c = Files.writeString(d.resolve("c.pem"), own.certificate()), k = Files.writeString(d.resolve("k.pem"), own.key());
        Path policy = Files.writeString(d.resolve("mta-sts.txt"), "version: STSv1\nmode: testing\nmx: mail.example.org\nmax_age: 86400\n");
        policy.toFile().setReadable(true, false);
        Path log = d.resolve("access.log"), pid = d.resolve("nginx.pid");
        Files.deleteIfExists(log);
        String site = conf.replace("/c.pem", c.toString()).replace("/k.pem", k.toString()).replace(WebProtection.ACCESS_LOG, log.toString())
                .replace(WebProtection.POLICY_FILE, policy.toString()).replace("listen 443 ssl", "listen 127.0.0.1:" + PORT + " ssl").replaceAll("(?m)^.*listen \\[::].*\\R", "");
        Path f = Files.writeString(d.resolve("nginx.conf"), "user www;\npid " + pid + ";\nerror_log " + d.resolve("error.log") + ";\nevents {}\nhttp {\n" + site + "}\n");
        Shell.Result start = Shell.run(Duration.ofSeconds(20), "nginx", "-c", f.toString());
        if (!start.success()) {
            check("nginx starts with it: " + start.outputTrim(), false);
            return;
        }
        try {
            // Another server that asks for the policy: six times in three seconds.
            Map<Integer, Integer> slow = new TreeMap<>(), fast = new TreeMap<>();
            for (int i = 0; i < 6; i++) {
                slow.merge(ask().join(), 1, Integer::sum);
                Thread.sleep(500);
            }
            check(over + ": who asks now and then always gets the policy " + slow, slow.equals(Map.of(200, 6)));
            List<CompletableFuture<Integer>> many = new ArrayList<>();
            for (int i = 0; i < 60; i++) many.add(ask());
            for (CompletableFuture<Integer> m : many) fast.merge(m.join(), 1, Integer::sum);
            int refused = fast.getOrDefault(Integer.parseInt(over), 0);
            check(over + ": a flood of 60 is let in by the burst and then refused " + fast, refused >= 30 && fast.size() == 2 && fast.getOrDefault(200, 0) >= 10);
            Path filter = Files.writeString(d.resolve("jail.conf"), WebProtection.filter());
            Shell.Result r = Shell.run(Duration.ofSeconds(60), "/usr/local/bin/fail2ban-regex", log.toString(), filter.toString());
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("Lines: (\\d+) lines, \\d+ ignored, (\\d+) matched").matcher(r.output());
            boolean read = m.find();
            check(over + ": of " + (read ? m.group(1) : "?") + " lines the jail counts " + (read ? m.group(2) : "?") + (counted ? ", the refused ones" : ": none, as it was"),
                    read && Integer.parseInt(m.group(1)) == 66 && Integer.parseInt(m.group(2)) == (counted ? refused : 0));
        } finally {
            Shell.run(Duration.ofSeconds(20), "nginx", "-c", f.toString(), "-s", "stop");
            for (int i = 0; i < 50 && Files.exists(pid); i++) Thread.sleep(100);
        }
    }

    static HttpClient client;

    static CompletableFuture<Integer> ask() throws Exception {
        if (client == null) {
            javax.net.ssl.SSLContext any = javax.net.ssl.SSLContext.getInstance("TLS");
            any.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509ExtendedTrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a, java.net.Socket s) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a, java.net.Socket s) { }
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            }}, null);
            client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).sslContext(any).build();
        }
        return client.sendAsync(HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + PORT + "/.well-known/mta-sts.txt")).timeout(Duration.ofSeconds(20)).build(),
                HttpResponse.BodyHandlers.discarding()).thenApply(HttpResponse::statusCode);
    }
}
