package org.daemoxcp.mail.integration;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

/**
 * What the panel asks Rspamd's controller (RspamdManager), and the time limits of every HTTP call of the panel.
 *
 * <p>Until 15/12/2026 RspamdManager opened its connections with no limit (an HttpURLConnection waits for ever by
 * default), and its training counted only a 200 while the controller answers 204 when it has learned. The training,
 * the scan and the fuzzy calls had no page and were removed; the statistics page counts what SpamLearner teaches.
 *
 * <pre>
 * javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/integration/RspamdControllerCallsTest.java
 * java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.integration.RspamdControllerCallsTest
 * </pre>
 */
public class RspamdControllerCallsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
        if (!ok) failed++;
    }

    /** A server on 127.0.0.1 that answers each connection with {@code answer} (null: accepts and says nothing). */
    static final class Fake implements AutoCloseable {
        final ServerSocket server;
        final AtomicReference<String> lastRequest = new AtomicReference<>("");
        final List<Socket> held = new ArrayList<>();

        Fake(byte[] answer) throws Exception {
            server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress());
            Thread t = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        if (answer == null) { synchronized (held) { held.add(s); } continue; }
                        try (s) {
                            InputStream in = s.getInputStream();
                            StringBuilder head = new StringBuilder();
                            int c;
                            while ((c = in.read()) >= 0) {
                                head.append((char) c);
                                if (head.toString().endsWith("\r\n\r\n")) break;
                            }
                            lastRequest.set(head.toString());
                            OutputStream out = s.getOutputStream();
                            out.write(answer);
                            out.flush();
                        }
                    } catch (Exception e) {
                        return;
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        String base() { return "http://127.0.0.1:" + server.getLocalPort(); }

        @Override public void close() throws Exception {
            server.close();
            synchronized (held) { for (Socket s : held) s.close(); }
        }
    }

    static final Object STUCK = "(still waiting after 8 s)";

    /** The call, given up by the test itself after 8 s: STUCK then, so a call with no limit fails rather than hangs. */
    static Object within(java.util.concurrent.Callable<Object> call) throws Exception {
        java.util.concurrent.FutureTask<Object> task = new java.util.concurrent.FutureTask<>(call);
        Thread t = new Thread(task);
        t.setDaemon(true);
        t.start();
        try {
            return task.get(8, java.util.concurrent.TimeUnit.SECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            return STUCK;
        }
    }

    static byte[] http(int code, String body) {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 " + code + " X\r\nContent-Type: application/json\r\nContent-Length: " + b.length
                + "\r\nConnection: close\r\n\r\n";
        byte[] h = head.getBytes(StandardCharsets.US_ASCII);
        byte[] all = new byte[h.length + b.length];
        System.arraycopy(h, 0, all, 0, h.length);
        System.arraycopy(b, 0, all, h.length, b.length);
        return all;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The statistics ==");
        String stat = "{\"scanned\":200,\"learned\":7,\"spam_count\":50,\"ham_count\":150,\"uptime\":3600,\"version\":\"3.13.2\"}";
        try (Fake f = new Fake(http(200, stat))) {
            RspamdManager.RspamdStats s = RspamdManager.statistics(f.base(), "the-password", 1000, 2000);
            check("read: scanned, learned, spam, ham, version", s != null && s.scanned == 200 && s.learned == 7
                    && s.spamCount == 50 && s.hamCount == 150 && "3.13.2".equals(s.version));
            check("the spam share worked out (" + (s == null ? "-" : s.spamPercent) + ")", s != null && Math.abs(s.spamPercent - 25.0) < 1e-9);
            check("asked for /stat, with the controller's password", f.lastRequest.get().startsWith("GET /stat ")
                    && f.lastRequest.get().contains("Password: the-password\r\n"));
        }
        try (Fake f = new Fake(http(200, stat))) {
            RspamdManager.statistics(f.base(), "", 1000, 2000);
            check("no password yet: no Password header", !f.lastRequest.get().toLowerCase().contains("password:"));
        }
        try (Fake f = new Fake(http(403, "{\"error\":\"Unauthorized\"}"))) {
            check("refused (403): none, not zeros", RspamdManager.statistics(f.base(), "wrong", 1000, 2000) == null);
        }
        try (Fake f = new Fake(http(200, "not json"))) {
            check("an answer that is not JSON: none", RspamdManager.statistics(f.base(), "", 1000, 2000) == null);
        }
        try (Fake f = new Fake(null)) {
            long t0 = System.nanoTime();
            Object s = within(() -> RspamdManager.statistics(f.base(), "", 500, 1000));
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check("a controller that accepts and says nothing: given up after the read limit (" + ms + " ms)",
                    s == null && ms >= 900 && ms < 5000);
        }
        int port;
        try (ServerSocket gone = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) { port = gone.getLocalPort(); }
        check("nothing listening: none", RspamdManager.statistics("http://127.0.0.1:" + port, "", 500, 1000) == null);
        check("the limits are seconds, not for ever (" + RspamdManager.CONNECT_MS + ", " + RspamdManager.READ_MS + " ms)",
                RspamdManager.CONNECT_MS > 0 && RspamdManager.CONNECT_MS <= 5000 && RspamdManager.READ_MS > 0 && RspamdManager.READ_MS <= 15000);

        System.out.println("\n== 2. Is it running ==");
        try (Fake f = new Fake(http(200, "{\"pong\":true}"))) {
            check("the ping answered: running", RspamdManager.running(f.base(), 1000, 2000) && f.lastRequest.get().startsWith("GET /ping "));
        }
        try (Fake f = new Fake(null)) {
            long t0 = System.nanoTime();
            Object r = within(() -> RspamdManager.running(f.base(), 500, 1000));
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check("silent: not running, after the read limit (" + ms + " ms)", Boolean.FALSE.equals(r) && ms >= 900 && ms < 5000);
        }

        System.out.println("\n== 3. In the sources ==");
        String manager = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/integration/RspamdManager.java"));
        for (String gone : List.of("learnspam", "learnham", "checkv2", "fuzzyadd", "fuzzydel", "trainSpam", "scanMessage", "printStackTrace"))
            check("RspamdManager without " + gone, !manager.contains(gone));
        String filters = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/FilterHandlers.java"));
        check("/api/rspamd without train_spam, train_ham and scan", !filters.contains("case \"train_spam\"")
                && !filters.contains("case \"train_ham\"") && !filters.contains("case \"scan\""));
        int from = filters.indexOf("void handleApiRspamd(");
        int to = from < 0 ? -1 : filters.indexOf("\n    }\n", from);
        String handler = to < 0 ? "" : filters.substring(from, to);
        // In the handler itself: in the LEGACY mode (one process) there is no root part's list in front of it
        check("/api/rspamd: anything but GET is 405, in the handler itself", handler.contains(
                "if (!\"GET\".equals(exchange.getRequestMethod())) {\n            server.sendJsonError(exchange, 405,"));
        String server = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/SSLMailServer.java"));
        check("its route: reading, with the security view only", server.contains(
                "context(\"/api/rspamd\", Access.api(SECURITY_VIEW), filterHandlers::handleApiRspamd);"));
        String script = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/scripts/FullMailServerScript.java"));
        check("the installation script's rspamd_training: trained_by may be empty, as in the panel's schema",
                script.contains("CREATE TABLE rspamd_training (") && script.contains("    trained_by INT NULL,\n")
                        && !script.contains("trained_by INT NOT NULL"));
        String gate = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/RootGate.java"));
        check("the root part's list: GET only", gate.contains("Map.entry(\"/api/rspamd\", GET)"));

        // Every HTTP call of the panel has its limits: an HttpURLConnection and an HttpRequest wait for ever without
        List<String> without = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path p : files.filter(x -> x.toString().endsWith(".java")).toList()) {
                String[] lines = Files.readString(p).split("\n", -1);
                for (int i = 0; i < lines.length; i++) {
                    String near = String.join("\n", List.of(lines).subList(i, Math.min(lines.length, i + 9)));
                    if (lines[i].contains("openConnection()") && !(near.contains("setConnectTimeout(") && near.contains("setReadTimeout(")))
                        without.add(p.getFileName() + ":" + (i + 1));
                    String request = String.join("\n", List.of(lines).subList(i, Math.min(lines.length, i + 5)));
                    if (lines[i].contains("HttpRequest.newBuilder") && !request.contains(".timeout("))
                        without.add(p.getFileName() + ":" + (i + 1));
                }
            }
        }
        check("every openConnection() with both limits, every HttpRequest with its timeout" + (without.isEmpty() ? "" : " (not: " + without + ")"),
                without.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
