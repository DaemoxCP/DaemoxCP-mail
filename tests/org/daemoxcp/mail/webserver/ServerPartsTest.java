package org.daemoxcp.mail.webserver;

import org.daemoxcp.mail.security.AuthStore;
import org.daemoxcp.mail.util.Shell;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * What the parts split out of SSLMailServer (CLASS-SPLIT.md, stage 4l) guard by themselves, behind the filters of the
 * routes, which no test of a whole request can reach:
 * <ol>
 * <li>the audit line (AuditFile.auditLine): a line break, a tab or a quote in any field never writes a second line,
 *     which Fail2ban would read as an event of its own (a forged LOGIN_FAILURE bans the address it names);</li>
 * <li>a page (PageServing.handleProtectedPage): without a session, sent to /index; with one, a path that is not a
 *     route declared as a page (a public route, an API, nothing) answers 404, never the page's file;</li>
 * <li>the files of /fa and /vendor (PageServing.handleStatic): only the names of their closed list, never a folder
 *     of the jar nor a path with "..";</li>
 * <li>the panel's TLS from PEM (PanelTls): every certificate of the chain given is presented, the intermediate
 *     too, without which a client that does not have it refuses the panel; and it speaks through the panel's log
 *     only, one line, never on the terminal (before: a block of debug lines at every start, a stack trace);</li>
 * <li>the root channel's exchange (ForwardedExchange) takes the client's address as a literal only: a name is
 *     refused, never looked up in DNS (before 16/12/2026: InetAddress.getByName, and "localhost" became 127.0.0.1).</li>
 * </ol>
 * The handlers are called with the root channel's exchange (ForwardedExchange), as the root part calls them, and the
 * answer read back as the web part reads it. No database, no port of the panel; openssl makes the certificates.
 * Root on the FreeBSD VM:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.ServerPartsTest
 */
public class ServerPartsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
            System.out.println("This test makes certificates with openssl: it must be run as root on the FreeBSD VM.");
            System.exit(2);
        }
        Path dir = Files.createTempDirectory("server-parts-");
        try {
            auditLine();
            Pem leaf = certificates(dir);
            SSLMailServer server = new SSLMailServer(0, leaf.chain, leaf.key, SSLMailServer.Mode.ROOT_PART);
            pages(server);
            staticFiles(server);
            tls(leaf);
            clientAddress();
        } finally {
            Shell.run(Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void clientAddress() throws Exception {
        System.out.println("\n== 5. The client's address of the root channel's exchange");
        RootChannel.Request ok = new RootChannel.Request("index", "GET", "/index", null, Map.of(), "2001:db8::9", "en", 0, 0, null);
        check("a literal address: the exchange's remote address",
                new ForwardedExchange(ok, new ByteArrayOutputStream()).getRemoteAddress().getAddress().getHostAddress().equals("2001:db8:0:0:0:0:0:9"));
        boolean refused;
        try {
            RootChannel.Request name = new RootChannel.Request("index", "GET", "/index", null, Map.of(), "localhost", "en", 0, 0, null);
            new ForwardedExchange(name, new ByteArrayOutputStream());
            refused = false;
        } catch (IllegalArgumentException | java.io.IOException e) {
            refused = true;
        }
        check("a name (\"localhost\"): refused, never looked up", refused);
    }

    static void auditLine() {
        System.out.println("\n== 1. The audit line");
        String forged = "x\r\n2026-12-16T00:00:00Z [LOGIN_FAILURE] ip=198.51.100.66 user=admin details=\"\"";
        String line = AuditFile.auditLine("LOGIN_FAILURE\n[X]", "203.0.113.9\n198.51.100.66", "ad\"min\nx",
                "passkey\trefused \"" + forged);
        check("one line, ending with its line break (" + line.replace("\n", "\\n").replace("\r", "\\r") + ")",
                line.endsWith("\n") && line.indexOf('\n') == line.length() - 1 && line.indexOf('\r') < 0);
        check("  the details between their two quotes, none inside", line.substring(line.indexOf("details=\"") + 9,
                line.length() - 2).indexOf('"') < 0 && line.endsWith("\"\n"));
        check("  the address without the space or break that would start another field", line.contains(" ip=203.0.113.9198.51.100.66 "));
        check("  the user without quote or break", line.contains(" user=ad_min_x "));
        check("  a plain line as Fail2ban's filter reads it", AuditFile.auditLine("LOGIN_FAILURE", "203.0.113.9", "admin", "code refused")
                .matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ \\[LOGIN_FAILURE\\] ip=203\\.0\\.113\\.9 user=admin details=\"code refused\"\n"));
    }

    static void pages(SSLMailServer server) throws Exception {
        System.out.println("\n== 2. The pages");
        Answer none = call(server, "/home", "/home", false, ex -> server.pages.handleProtectedPage(ex));
        check("no session: sent to /index (" + none.status + " " + none.location + ")", none.status == 302 && "/index".equals(none.location));
        for (String[] p : new String[][]{{"/index", "a public route"}, {"/api/domains", "an API"}, {"/nothing-here", "no route"}}) {
            Answer a = call(server, p[0], p[0], true, ex -> server.pages.handleProtectedPage(ex));
            check("a session, " + p[1] + " (" + p[0] + "): 404 (" + a.status + ")", a.status == 404);
        }
    }

    static void staticFiles(SSLMailServer server) throws Exception {
        System.out.println("\n== 3. The files of /fa and /vendor");
        Answer css = call(server, "/fa", "/fa/css/all.min.css", false, ex -> server.pages.handleStatic(ex));
        check("a file of the list: served as CSS (" + css.status + ", " + css.body.length + " bytes)", css.status == 200 && css.body.length > 1000
                && String.valueOf(css.type).startsWith("text/css"));
        for (String path : new String[]{"/fa/css", "/fa/webfonts", "/fa/css/../css/all.min.css", "/fa/other/all.min.css",
                "/vendor/fa/css/all.min.css", "/vendor/"}) {
            Answer a = call(server, path.startsWith("/fa") ? "/fa" : "/vendor", path, false, ex -> server.pages.handleStatic(ex));
            check("not of the list, " + path + ": 404 (" + a.status + ")", a.status == 404);
        }
    }

    static void tls(Pem pem) throws Exception {
        System.out.println("\n== 4. The panel's TLS from PEM");
        SSLContext context = new PanelTls(null).createSSLContextFromPEM(pem.chain, pem.key);
        try (SSLServerSocket listen = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> accepted = CompletableFuture.runAsync(() -> {
                try (SSLSocket s = (SSLSocket) listen.accept()) {
                    s.setSoTimeout(10_000);
                    s.startHandshake();
                    s.getInputStream().read();
                } catch (Exception ignored) {
                    // the client closes after the handshake
                }
            });
            SSLContext trustAll = SSLContext.getInstance("TLS");
            trustAll.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, new SecureRandom());
            Certificate[] seen;
            try (SSLSocket client = (SSLSocket) trustAll.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), listen.getLocalPort())) {
                client.setSoTimeout(10_000);
                client.startHandshake();
                seen = client.getSession().getPeerCertificates();
            }
            accepted.get(15, TimeUnit.SECONDS);
            check("the chain presented whole: " + seen.length + " certificates", seen.length == 2);
            check("  the panel's name first, then its issuer", seen.length == 2
                    && ((X509Certificate) seen[0]).getSubjectX500Principal().getName().contains("CN=panel.test")
                    && ((X509Certificate) seen[1]).getSubjectX500Principal().getName().contains("CN=Server Parts Test CA"));
        }
        // What it says: the panel's log only. The log's console handler was made before (the server's own start), with
        // the terminal of then: what is printed while System.out and System.err are swapped is printed by the code.
        java.util.List<java.util.logging.LogRecord> said = new java.util.ArrayList<>();
        java.util.logging.Handler keep = new java.util.logging.Handler() {
            public void publish(java.util.logging.LogRecord r) { said.add(r); }
            public void flush() { }
            public void close() { }
        };
        java.io.ByteArrayOutputStream printed = new java.io.ByteArrayOutputStream();
        java.io.PrintStream out = System.out, err = System.err;
        boolean refused = false;
        SSLMailServer.LOGGER.addHandler(keep);
        try {
            System.setOut(new java.io.PrintStream(printed, true));
            System.setErr(new java.io.PrintStream(printed, true));
            new PanelTls(null).createSSLContextFromPEM(pem.chain, pem.key);
            try {
                new PanelTls(null).createSSLContextFromPEM("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n", pem.key);
            } catch (Exception e) {
                refused = true;
            }
        } finally {
            System.setOut(out);
            System.setErr(err);
            SSLMailServer.LOGGER.removeHandler(keep);
        }
        check("nothing on the terminal, for a chain that reads and one that does not (" + printed.size() + " bytes)", printed.size() == 0);
        check("  the chain: one line of the panel's log, with what it holds", said.size() >= 1
                && said.get(0).getLevel() == java.util.logging.Level.INFO
                && "SSL context created from PEM content: 2 certificate(s), key RSA".equals(said.get(0).getMessage()));
        check("  the one that does not read: refused, said once as a warning", refused && said.size() == 2
                && said.get(1).getLevel() == java.util.logging.Level.WARNING
                && said.get(1).getMessage().startsWith("The panel's certificate (PEM) is not readable: "));
    }

    record Pem(String chain, String key) {}

    /** A CA and a certificate it signs, with openssl (in FreeBSD's base): the chain is the leaf, then the CA. */
    static Pem certificates(Path dir) throws Exception {
        String d = dir.toString();
        Duration limit = Duration.ofSeconds(60);
        boolean ok = Shell.run(limit, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=Server Parts Test CA", "-keyout", d + "/ca.key", "-out", d + "/ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign").success()
                && Shell.run(limit, "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=panel.test",
                "-keyout", d + "/leaf.key", "-out", d + "/leaf.csr").success()
                && Shell.run(limit, "openssl", "x509", "-req", "-in", d + "/leaf.csr", "-CA", d + "/ca.pem", "-CAkey", d + "/ca.key",
                "-CAcreateserial", "-days", "2", "-out", d + "/leaf.pem").success();
        check("a CA and a certificate it signs, made with openssl", ok);
        if (!ok) throw new IllegalStateException("openssl did not make the certificates");
        return new Pem(Files.readString(dir.resolve("leaf.pem")) + Files.readString(dir.resolve("ca.pem")),
                Files.readString(dir.resolve("leaf.key")));
    }

    interface Handler { void handle(ForwardedExchange ex) throws Exception; }

    record Answer(int status, String location, String type, byte[] body) {}

    /**
     * The handler called with the root channel's exchange for this route and path (with a session of an
     * administrator when asked), and the answer read back as the web part reads it.
     */
    static Answer call(SSLMailServer server, String route, String path, boolean session, Handler handler) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        RootChannel.Request r = new RootChannel.Request(route, "GET", path, null, Map.of(), "203.0.113.9", "en", 0, 0, null);
        ForwardedExchange ex = new ForwardedExchange(r, out);
        try {
            if (session) {
                AuthStore.Admin admin = new AuthStore.Admin(1, "admin", "admin", true, "", "", null, null);
                SSLMailServer.CURRENT_SESSION.set(new Object[]{ex, Optional.of(new WebSessions.Current(1, "token", admin, null))});
            }
            handler.handle(ex);
            ex.finish();
        } finally {
            SSLMailServer.forgetCurrentSession();
        }
        InputStream in = new ByteArrayInputStream(out.toByteArray());
        RootChannel.ResponseHead head = RootChannel.readResponseHead(in);
        String location = null, type = null;
        for (String[] h : head.headers()) {
            if (h[0].equalsIgnoreCase("Location")) location = h[1];
            if (h[0].equalsIgnoreCase("Content-Type")) type = h[1];
        }
        return new Answer(head.status(), location, type, in.readAllBytes());
    }
}
