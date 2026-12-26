package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiFunction;

/**
 * nginx's graceful reload, over only when the new configuration is the one that answers (26/12/2026).
 *
 * <p>{@code service nginx reload} only sends the signal: the workers of before go on for some hundredths of a second, and
 * an answer asked at once is theirs. The public addresses were
 * tried right after it, and the page said that they did not answer while they did.
 *
 * <p>And nginx says yes to the signal even when it cannot take the configuration: {@code nginx -t} lets through a port
 * another program has, then the workers of before stay. Here that is a reload that failed, with nginx's own reason.
 */
public final class NginxReload {

    /** The nginx of the server; a test puts its own. */
    static Path pid = Path.of("/var/run/nginx.pid"), errors = Path.of("/var/log/nginx/error.log");
    static BiFunction<Duration, String, Shell.Result> signal = (limit, how) -> Shell.run(limit, "service", "nginx", how);
    /** How long the new workers are waited for. Measured on the VM: under a tenth of a second. */
    static final Duration TAKEN = Duration.ofSeconds(10);

    private NginxReload() {}

    /** The reload ({@code how}: reload, or onereload for an nginx rc.conf does not start), and the new workers in place. */
    public static Shell.Result run(Duration limit, String how) {
        Set<Long> before = workers();
        Shell.Result r = signal.apply(limit, how);
        if (!r.success() || before.isEmpty()) return r;
        long until = System.nanoTime() + TAKEN.toNanos();
        while (!taken(before, workers())) {
            if (System.nanoTime() > until)
                return new Shell.Result(1, "nginx went on with the configuration it had. " + reason(tail(errors)), false, r.command());
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return r;
            }
        }
        return r;
    }

    private static Set<Long> workers() {
        try {
            String master = Files.readString(pid).strip();
            return workers(Shell.run(Duration.ofSeconds(10), "/bin/ps", "-ax", "-o", "ppid=", "-o", "pid=", "-o", "command=").output(), master);
        } catch (IOException e) {
            return Set.of();
        }
    }

    /** The workers of this master that take new connections: one shutting down only ends those it has. Pure. */
    static Set<Long> workers(String ps, String master) {
        Set<Long> out = new TreeSet<>();
        for (String line : ps.split("\n")) {
            String[] c = line.strip().split("\\s+", 3);
            if (c.length == 3 && c[0].equals(master) && c[1].matches("[0-9]+") && c[2].startsWith("nginx: worker process")
                    && !c[2].contains("shutting down")) out.add(Long.parseLong(c[1]));
        }
        return out;
    }

    /** The workers are new ones, every one. Pure. */
    static boolean taken(Set<Long> before, Set<Long> now) {
        return !now.isEmpty() && Collections.disjoint(before, now);
    }

    /** nginx's last reason, from the end of its error log (its closing "still could not bind()" names no port); empty when it wrote none. Pure. */
    static String reason(String log) {
        List<String> said = log.lines().filter(l -> l.contains("[emerg]") && !l.contains("still could not bind()")).toList();
        return said.isEmpty() ? "" : said.get(said.size() - 1).replaceFirst("^.*?\\[emerg\\]\\s*[0-9#]*:?\\s*", "").strip();
    }

    private static String tail(Path file) {
        try (RandomAccessFile f = new RandomAccessFile(file.toFile(), "r")) {
            f.seek(Math.max(0, f.length() - 8192));
            byte[] b = new byte[8192];
            int n = f.read(b);
            return n <= 0 ? "" : new String(b, 0, n, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }
}
