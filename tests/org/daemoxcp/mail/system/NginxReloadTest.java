package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * nginx's reload is over when the new configuration answers (26/12/2026). On a real nginx of the test's own, with its
 * folder and its port: an answer asked right after the reload is always the new one, twenty times out of twenty; a
 * configuration that nginx cannot take, because another program has the port, is a reload that failed, with the reason,
 * and the one of before still answers. And no other code of the panel reloads nginx by itself.
 *
 * Run it from the folder with src/ (the real nginx only where there is one):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NginxReloadTest
 */
public class NginxReloadTest {

    static int ok = 0, failed = 0;

    static void check(String what, boolean good) {
        System.out.println((good ? "  OK     " : "  FAILED ") + what);
        if (good) ok++; else failed++;
    }

    static int free() throws Exception {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) { return s.getLocalPort(); }
    }

    static String conf(Path d, int port, String says, String more) {
        String user = "root".equals(System.getProperty("user.name")) ? "user nobody;\n" : "";
        return user + "worker_processes 2;\npid " + d + "/nginx.pid;\nerror_log " + d + "/error.log;\nevents { worker_connections 64; }\nhttp {\n"
                + "  access_log off;\n  server { listen 127.0.0.1:" + port + "; return 200 \"" + says + "\"; }\n" + more + "}\n";
    }

    /** The answer on a connection of its own: one kept open would be with a worker of before. */
    static String ask(int port) {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write("GET / HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            String all = new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
            return all.substring(all.indexOf("\r\n\r\n") + 4);
        } catch (Exception e) {
            return e.getClass().getSimpleName();
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The workers ==");
        String ps = """
                    1 61617 nginx: master process /usr/local/sbin/nginx
                61617  8169 nginx: worker process (nginx)
                61617  8642 nginx: worker process is shutting down (nginx)
                61617  9000 nginx: worker process (nginx)
                70000  9100 nginx: worker process (nginx)
                    1   333 grep nginx: worker process
                """;
        Set<Long> now = NginxReload.workers(ps, "61617");
        check("the ones of this nginx that take new connections: " + now, now.equals(new TreeSet<>(List.of(8169L, 9000L))));
        check("the ones of before, or none: not taken", !NginxReload.taken(Set.of(8169L), now) && !NginxReload.taken(Set.of(1L), Set.of()));
        check("every one new: taken", NginxReload.taken(Set.of(1L, 2L), now));
        check("the last reason nginx wrote, without its numbers", NginxReload.reason("""
                2026/12/26 13:40:01 [notice] 5#0: signal process started
                2026/12/26 13:40:01 [emerg] 61617#100123: bind() to 0.0.0.0:80 failed (48: Address already in use)
                2026/12/26 13:40:01 [emerg] 61617#100123: still could not bind()
                2026/12/26 13:40:02 [notice] 5#0: exit
                """).equals("bind() to 0.0.0.0:80 failed (48: Address already in use)"));
        check("no reason written: nothing invented", NginxReload.reason("2026/12/26 13:40:01 [notice] 5#0: start").isEmpty());

        System.out.println("== 2. A real nginx ==");
        if (Shell.resolve("nginx") == null) {
            System.out.println("  no nginx on this machine: not tried");
        } else {
            Path d = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")).toRealPath(), "nginx-reload-test"), c = d.resolve("nginx.conf");
            int port = free();
            Files.writeString(c, conf(d, port, "answer 0", ""));
            NginxReload.pid = d.resolve("nginx.pid");
            NginxReload.errors = d.resolve("error.log");
            NginxReload.signal = (limit, how) -> Shell.run(limit, "nginx", "-c", c.toString(), "-s", how);
            check("it starts", Shell.run(Duration.ofSeconds(30), "nginx", "-c", c.toString()).success());
            try {
                for (int i = 0; i < 50 && !"answer 0".equals(ask(port)); i++) Thread.sleep(100);
                int right = 0;
                long slowest = 0;
                for (int i = 1; i <= 20; i++) {
                    Files.writeString(c, conf(d, port, "answer " + i, ""));
                    long from = System.nanoTime();
                    boolean good = NginxReload.run(Duration.ofSeconds(30), "reload").success();
                    slowest = Math.max(slowest, (System.nanoTime() - from) / 1_000_000);
                    if (good && ask(port).equals("answer " + i)) right++;
                }
                check("asked right after the reload, the new one answers: " + right + " of 20 (the slowest " + slowest + " ms)", right == 20);
                try (ServerSocket other = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                    Files.writeString(c, conf(d, port, "never", "  server { listen 127.0.0.1:" + other.getLocalPort() + "; return 200 x; }\n"));
                    check("a port another program has: nginx -t lets it through", Shell.run(Duration.ofSeconds(30), "nginx", "-t", "-c", c.toString()).success());
                    Shell.Result r = NginxReload.run(Duration.ofSeconds(30), "reload");
                    check("  the reload failed, with the reason: " + r.output(), !r.success() && r.output().contains(String.valueOf(other.getLocalPort())));
                    check("  and the one of before answers", ask(port).equals("answer 20"));
                }
                Files.writeString(c, conf(d, port, "again", ""));
                check("with the port left out it goes again", NginxReload.run(Duration.ofSeconds(30), "reload").success() && ask(port).equals("again"));
            } finally {
                Shell.run(Duration.ofSeconds(30), "nginx", "-c", c.toString(), "-s", "stop");
            }
            for (int i = 0; i < 50 && Files.exists(NginxReload.pid); i++) Thread.sleep(100);
            check("stopped at the end", !Files.exists(NginxReload.pid));
            check("an nginx that does not run: the reload fails at once", !NginxReload.run(Duration.ofSeconds(30), "reload").success());
            try (Stream<Path> w = Files.walk(d)) {
                for (Path p : w.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }

        System.out.println("== 3. The one place that reloads nginx ==");
        Pattern direct = Pattern.compile("\"nginx\"\\s*,\\s*\"(?:one)?reload\"|service nginx (?:one)?reload\"");
        TreeSet<String> found = new TreeSet<>();
        try (Stream<Path> w = Files.walk(Path.of("src/main/java").toRealPath())) {
            for (Path p : w.filter(x -> x.toString().endsWith(".java")).toList())
                if (direct.matcher(Files.readString(p).replaceAll("executeServiceCommand\\([^)]*\\)", "")).find()) found.add(p.getFileName().toString());
        }
        check("NginxReload, which sends the signal: " + found, found.equals(new TreeSet<>(List.of())));

        System.out.println("\n" + ok + " OK, " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
