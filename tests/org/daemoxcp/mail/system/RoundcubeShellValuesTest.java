package org.daemoxcp.mail.system;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.FileInputStream;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.json.JSONObject;

/**
 * What the webmail gives the panel's root commands: the link of its page's stylesheet and the database user, database
 * and host of its config.inc.php.
 *
 * <p>The webmail's stylesheet check of the Updates page (RoundcubeDiagnostics.testCssAsset, run by roundcube_diag with
 * system.view): it reads the webmail's page, takes the first stylesheet link and asks for it. The page is written by
 * Roundcube's PHP, its skins and its plugins, not by root. Until 14/12/2026 the link went between single quotes in a text
 * run by sh as root, so a link with a quote, {@code a.css';touch FILE;'}, ran touch as root. Now it reaches curl as an
 * argument of its own.
 *
 * <p>A small HTTPS server of the test, on 127.0.0.1 with a certificate made for it by keytool, plays the webmail: first a
 * page whose link is a stylesheet it serves (the check says yes, with the code and type curl saw), then links to other
 * addresses (not asked for: root does not fetch whatever address the page names), then links that hold a command. Only testCssAsset is used, so the test runs the same on the sources before: there the link's
 * command runs.
 *
 * <p>The webmail's database user, database and host went into mysqldump's command text. The real copy (rcDump) checked
 * them, the test copy of the Roundcube update's preflight (testCopy) did not: both ask RoundcubeUpdate.dsnRefusal now,
 * and since 16/12/2026 the names reach mysqldump as arguments of their own (RoundcubeCopyTest).
 *
 * <p>On the VM (curl, keytool):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeShellValuesTest
 */
public class RoundcubeShellValuesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static volatile String page = "";
    static final java.util.concurrent.atomic.AtomicInteger cssAsked = new java.util.concurrent.atomic.AtomicInteger();

    static JSONObject dsn(String user, String db, String host) {
        return new JSONObject().put("ok", true).put("user", user).put("db", db).put("host", host).put("pass", "x");
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("css-link-");
        Path cwd = Path.of("").toAbsolutePath();
        String mark = "css-mark-" + Long.toHexString(System.nanoTime());
        Path ks = dir.resolve("ks.p12");
        Process kt = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", ks.toString(), "-storetype", "PKCS12", "-storepass", "test-pass",
                "-keyalg", "EC", "-alias", "k", "-dname", "CN=css.bench.test", "-validity", "1")
                .redirectErrorStream(true).redirectOutput(dir.resolve("keytool.out").toFile()).start();
        check("keytool made the test server's certificate", kt.waitFor() == 0 && Files.exists(ks));

        KeyStore store = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(ks.toFile())) { store.load(in, "test-pass".toCharArray()); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, "test-pass".toCharArray());
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(kmf.getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ssl));
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getRawPath();
            boolean css = path.endsWith(".css");
            if (css) cssAsked.incrementAndGet();
            byte[] body = (css ? "body{}" : page).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", css ? "text/css" : "text/html; charset=utf-8");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        String port = String.valueOf(server.getAddress().getPort());
        Method test = RoundcubeDiagnostics.class.getDeclaredMethod("testCssAsset", String.class, String.class);
        test.setAccessible(true);
        try {
            System.out.println("== 1. A stylesheet the webmail serves");
            page = "<html><head><link rel=\"stylesheet\" href=\"skins/elastic/styles.css?s=1\"></head></html>";
            JSONObject good = (JSONObject) test.invoke(null, "css.bench.test", port);
            check("yes: " + good.optString("answer"), good.optBoolean("ok") && good.optString("answer").equals("200 text/css")
                    && good.optString("url").equals("https://css.bench.test:" + port + "/skins/elastic/styles.css?s=1"));
            check("the answer's headers came from the server", good.optString("headers").startsWith("HTTP/1.1 200"));
            page = "<html><head><link rel=\"stylesheet\" href=\"https://css.bench.test:" + port + "/skins/b.css\"></head></html>";
            JSONObject whole = (JSONObject) test.invoke(null, "css.bench.test", port);
            check("a whole link to the webmail's own address: yes too", whole.optBoolean("ok"));

            System.out.println("\n== 2. A link to another address is not asked for");
            int before = cssAsked.get();
            // Another address that answers: the test's server itself, by its number
            page = "<html><head><link rel=\"stylesheet\" href=\"https://127.0.0.1:" + port + "/x.css\"></head></html>";
            JSONObject other = (JSONObject) test.invoke(null, "css.bench.test", port);
            check("no, with the address in the answer: " + other.optString("error"), !other.optBoolean("ok")
                    && other.optString("error").contains("https://127.0.0.1:" + port + "/x.css"));
            page = "<html><head><link rel=\"stylesheet\" href=\"http://css.bench.test:" + port + "/y.css\"></head></html>";
            JSONObject plain = (JSONObject) test.invoke(null, "css.bench.test", port);
            check("nor the webmail's name without https", !plain.optBoolean("ok") && !plain.optString("error").isEmpty());
            check("and curl asked for neither (" + (cssAsked.get() - before) + " requests)", cssAsked.get() == before);

            System.out.println("\n== 3. A link that holds a command");
            String[] links = { "a.css';touch " + mark + "-1;'", "b.css'$(touch " + mark + "-2)'", "c.css'`touch " + mark + "-3`'" };
            for (int i = 0; i < links.length; i++) {
                page = "<html><head><link rel=\"stylesheet\" href=\"" + links[i] + "\"></head></html>";
                JSONObject bad = (JSONObject) test.invoke(null, "css.bench.test", port);
                Path m = cwd.resolve(mark + "-" + (i + 1));
                check("link " + (i + 1) + ": asked for as it is, nothing run (" + bad.optString("answer") + ")",
                        !Files.exists(m) && bad.optString("url").equals("https://css.bench.test:" + port + "/" + links[i]));
                Files.deleteIfExists(m);
            }
        } finally {
            server.stop(0);
            try (var s = Files.list(dir)) { for (Path p : s.toList()) Files.deleteIfExists(p); }
            Files.deleteIfExists(dir);
        }

        System.out.println("\n== 4. The webmail's database names");
        check("plain names, with a port, go", RoundcubeUpdate.dsnRefusal(dsn("roundcube", "roundcube", "localhost:3306")) == null);
        check("a semicolon in the user does not", RoundcubeUpdate.dsnRefusal(dsn("rc;id", "roundcube", "localhost")) != null);
        check("$( ) in the host does not", RoundcubeUpdate.dsnRefusal(dsn("roundcube", "roundcube", "h$(id)")) != null);
        check("a space in the database does not", RoundcubeUpdate.dsnRefusal(dsn("roundcube", "round cube", "localhost")) != null);
        check("an empty user does not", RoundcubeUpdate.dsnRefusal(dsn("", "roundcube", "localhost")) != null);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
