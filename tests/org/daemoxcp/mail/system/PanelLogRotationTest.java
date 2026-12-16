package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.daemoxcp.mail.util.Shell;

/**
 * The panel's two logs are set aside while it runs (PanelLogRotation): until 15/12/2026 only the next start did it,
 * past 10 MB, so a panel running for months, or a task failing every minute, let panel.log and panel-web.log grow
 * without an end.
 *  1. the check can fail: a writer that does not append (it writes at its own position) leaves a hole of zero bytes
 *     in the emptied log, and the test sees it;
 *  2. rotate() on files of the test's own: below the limit nothing changes; a missing log is nothing to do; a link and
 *     a FIFO are refused without touching what they are; past the limit the copy holds the whole log, replaces the
 *     earlier copy, is root's own (0600) and the log is emptied; no temporary file is left;
 *  3. a real daemon(8), as the rc script starts the panel, writes numbered lines while the log is set aside again and
 *     again: the copies and the log, one after the other, hold the lines in order, with no zero byte and no broken
 *     line, none missing inside a copy, and a median of a few lines lost at a truncation;
 *  4. tick() goes through every log: one past the limit is set aside, a missing one is skipped, a refused one does not
 *     stop the others;
 *  5. the sources: the service's panel starts it (RootPartStart), not every SSLMailServer a test builds; the logs are
 *     the rc script's and the web part's; the limit is the start's.
 * Part 3 needs FreeBSD's daemon(8): it runs on the VM.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelLogRotationTest
 */
public class PanelLogRotationTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static boolean hasZeroByte(byte[] b) {
        for (byte x : b) if (x == 0) return true;
        return false;
    }

    static void write(Path p, int bytes) throws IOException {
        byte[] b = new byte[bytes];
        for (int i = 0; i < bytes; i++) b[i] = (byte) (i % 64 == 63 ? '\n' : 'a' + i % 26);
        Files.write(p, b);
    }

    static List<String> leftovers(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".tmp")).toList();
        }
    }

    static boolean refused(Path log, long limit) {
        try {
            PanelLogRotation.rotate(log, limit);
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    public static void main(String[] a) throws Exception {
        Path dir = Files.createTempDirectory("logrot");
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        try {
            run(dir);
        } finally {
            try (Stream<Path> s = Files.walk(dir)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void run(Path dir) throws Exception {
        System.out.println("== 1. The check can fail");
        Path naive = dir.resolve("naive.log");
        try (FileChannel w = FileChannel.open(naive, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
            byte[] text = new byte[100_000];
            java.util.Arrays.fill(text, (byte) 'x');
            w.write(ByteBuffer.wrap(text));
            PanelLogRotation.rotate(naive, 64 * 1024);
            w.write(ByteBuffer.wrap("after\n".getBytes(StandardCharsets.US_ASCII)));
        }
        byte[] after = Files.readAllBytes(naive);
        check("a writer at its own position leaves zero bytes in the emptied log (" + after.length + " bytes), and they are seen",
                after.length > 100_000 && hasZeroByte(after));

        System.out.println("\n== 2. rotate() on the test's own files");
        Path log = dir.resolve("panel.log");
        Path copy = PanelLogRotation.copyOf(log);
        check("the copy is NAME.1, next to the log", copy.equals(dir.resolve("panel.log.1")));
        check("a missing log: nothing to do", !PanelLogRotation.rotate(log, 1000));
        write(log, 1000);
        check("at the limit: nothing to do", !PanelLogRotation.rotate(log, 1000));
        check("  the log is whole and there is no copy", Files.size(log) == 1000 && !Files.exists(copy));

        Path target = dir.resolve("target");
        write(target, 5000);
        Path link = dir.resolve("link.log");
        Files.createSymbolicLink(link, target);
        check("a link is refused", refused(link, 1000));
        check("  what it points to is untouched, the link stays, no copy",
                Files.size(target) == 5000 && Files.isSymbolicLink(link) && !Files.exists(PanelLogRotation.copyOf(link)));

        Path fifo = dir.resolve("fifo.log");
        Shell.Result mk = Shell.run(Duration.ofSeconds(10), "mkfifo", fifo.toString());
        if (mk.success()) {
            FutureTask<Boolean> t = new FutureTask<>(() -> refused(fifo, 0));
            Thread.ofVirtual().start(t);
            Boolean r = null;
            try { r = t.get(8, TimeUnit.SECONDS); } catch (java.util.concurrent.TimeoutException e) { t.cancel(true); }
            check("a FIFO is refused at once, without opening it (" + (r == null ? "STUCK" : r) + ")", Boolean.TRUE.equals(r));
            check("  the FIFO stays, no copy", Files.exists(fifo) && !Files.exists(PanelLogRotation.copyOf(fifo)));
        } else {
            check("mkfifo works here: " + mk.outputTrim(), false);
        }

        Files.writeString(copy, "the earlier copy\n");
        write(log, 3000);
        byte[] before = Files.readAllBytes(log);
        boolean setAside;
        try {
            setAside = PanelLogRotation.rotate(log, 1000);
        } catch (IOException e) {
            System.out.println("    " + e);
            setAside = false;
        }
        check("past the limit: set aside, an earlier copy there", setAside);
        check("  the copy holds the whole log, in place of the earlier copy",
                java.util.Arrays.equals(Files.readAllBytes(copy), before));
        check("  the log is emptied, still a file of its own", Files.size(log) == 0 && Files.isRegularFile(log)
                && !Files.isSymbolicLink(log));
        check("  the copy is readable by its owner only: " + PosixFilePermissions.toString(Files.getPosixFilePermissions(copy)),
                PosixFilePermissions.toString(Files.getPosixFilePermissions(copy)).equals("rw-------"));
        check("  the copy belongs to whoever sets it aside (" + Files.getOwner(copy).getName() + ")",
                Files.getOwner(copy).getName().equals(System.getProperty("user.name")));
        check("  no temporary file left " + leftovers(dir), leftovers(dir).isEmpty());

        System.out.println("\n== 3. A real daemon(8) writing while the log is set aside");
        if (!Files.isExecutable(Path.of("/usr/sbin/daemon"))) {
            check("daemon(8) is here (FreeBSD): run this test on the VM", false);
        } else {
            daemonWriter(dir);
        }

        System.out.println("\n== 4. tick() goes through every log");
        Path big = dir.resolve("big.log"), missing = dir.resolve("missing.log"), bad = dir.resolve("bad.log");
        write(big, (int) PanelLogRotation.LIMIT + 1);
        Files.createSymbolicLink(bad, target);
        List<Path> real = PanelLogRotation.logs;
        PanelLogRotation.logs = List.of(bad, missing, big);
        try {
            PanelLogRotation.tick();
        } finally {
            PanelLogRotation.logs = real;
        }
        check("the one past " + (PanelLogRotation.LIMIT >> 20) + " MB is set aside, after a refused and a missing one",
                Files.size(big) == 0 && Files.size(PanelLogRotation.copyOf(big)) == PanelLogRotation.LIMIT + 1);
        check("  the refused one is left as it is, the missing one is not created",
                Files.isSymbolicLink(bad) && Files.size(target) == 5000 && !Files.exists(missing));

        System.out.println("\n== 5. The sources");
        String start = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/RootPartStart.java"));
        // the server and the parts made with it (CLASS-SPLIT.md, stage 4l)
        StringBuilder serverAndParts = new StringBuilder();
        for (String f : List.of("SSLMailServer", "PanelTls", "PartsRelay", "PageServing", "AuditFile"))
            serverAndParts.append(Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/" + f + ".java")));
        String server = serverAndParts.toString();
        String boot = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/BootSequence.java"));
        check("the service's panel starts it (RootPartStart), after its server",
                start.indexOf("PanelLogRotation.start()") > start.indexOf("server.start();") && start.contains("server.start();"));
        check("SSLMailServer, its parts and its boot sequence, which the tests build, do not", !server.contains("PanelLogRotation")
                && !boot.contains("PanelLogRotation"));
        check("the logs are the rc script's and the web part's", real.equals(List.of(Path.of(PanelRcScript.LOG), PanelSeparation.webLog))
                && real.get(0).toString().equals("/var/db/daemoxcp-mail/panel.log")
                && real.get(1).toString().equals("/var/db/daemoxcp-mail/panel-web.log"));
        check("the limit is the start's: 10485760 bytes, as in the rc script",
                PanelLogRotation.LIMIT == 10485760L && PanelRcScript.text("/d", "/j", "/x.jar", "").contains("-gt 10485760"));
        check("a look every ten minutes", PanelLogRotation.PERIOD_SECONDS == 600);
    }

    /**
     * daemon(8) runs a shell that prints 1, 2, 3... into a log of the test's own; the log is set aside whenever it
     * passes 64 KB, each copy kept. The shell stops by itself after its last number; the supervisor is killed by its
     * pid if it is still there.
     *
     * <p>Lines can be lost only at a truncation, so they are counted at each boundary between a copy and what follows
     * it, and a gap inside a copy is a fault of its own. The median of the boundaries is what is checked: a pause of the
     * VM between the last look at the size and the truncation can make one boundary lose hundreds (measured on
     * 15/12/2026: medians of 2 to 7 lines with the second copy, about 80 without it).
     */
    static void daemonWriter(Path dir) throws Exception {
        Path log = dir.resolve("daemon.log"), pid = dir.resolve("daemon.pid");
        int last = 400_000;
        Shell.Result r = Shell.run(Duration.ofSeconds(20), "/usr/sbin/daemon", "-f", "-P", pid.toString(), "-o", log.toString(),
                "/bin/sh", "-c", "i=0; while [ $i -lt " + last + " ]; do i=$((i+1)); echo $i; done");
        check("daemon(8) started", r.success());
        List<byte[]> pieces = new java.util.ArrayList<>();
        long began = System.nanoTime(), end = began + TimeUnit.SECONDS.toNanos(120), ended;
        try {
            for (int i = 0; i < 50 && !Files.exists(pid); i++) Thread.sleep(100);
            int supervisor = Integer.parseInt(Files.readString(pid).trim());
            while (System.nanoTime() < end && ProcessHandle.of(supervisor).map(ProcessHandle::isAlive).orElse(false)) {
                if (PanelLogRotation.rotate(log, 64 * 1024)) pieces.add(Files.readAllBytes(PanelLogRotation.copyOf(log)));
                Thread.sleep(20);
            }
            ended = System.nanoTime();
            ProcessHandle.of(supervisor).ifPresent(p -> {
                if (p.isAlive()) {
                    p.destroy();
                    check("the writer had ended by itself", false);
                }
            });
        } finally {
            Thread.sleep(300);
        }
        int rotations = pieces.size();
        pieces.add(Files.readAllBytes(log));
        check("the log was set aside " + rotations + " times while daemon(8) wrote", rotations >= 10);
        boolean zero = false, whole = true, inside = true;
        List<Integer> gaps = new java.util.ArrayList<>();
        int previous = 0, count = 0;
        for (byte[] piece : pieces) {
            zero |= hasZeroByte(piece);
            String text = new String(piece, StandardCharsets.US_ASCII);
            if (text.isEmpty()) continue;
            if (!text.endsWith("\n")) whole = false;
            boolean first = true;
            for (String line : text.split("\n")) {
                int n;
                try {
                    n = Integer.parseInt(line);
                } catch (NumberFormatException e) {
                    whole = false;
                    continue;
                }
                if (first) {
                    if (previous > 0) gaps.add(n - previous - 1);
                    first = false;
                } else if (n != previous + 1) {
                    inside = false;
                }
                previous = n;
                count++;
            }
        }
        List<Integer> sorted = gaps.stream().sorted().toList();
        int median = sorted.isEmpty() ? -1 : sorted.get(sorted.size() / 2);
        int lost = gaps.stream().mapToInt(Integer::intValue).sum();
        System.out.println("    " + count + " lines kept in " + ((ended - began) / 1_000_000) + " ms, " + lost
                + " lost at " + gaps.size() + " boundaries: least " + (sorted.isEmpty() ? "-" : sorted.get(0)) + ", median "
                + median + ", most " + (sorted.isEmpty() ? "-" : sorted.get(sorted.size() - 1)));
        check("no zero byte in the copies and the log", !zero);
        check("every line whole: a number, none cut in two between a copy and the log", whole);
        check("no line missing inside a copy or the log", inside);
        check("no boundary goes back: the numbers in order, from the copies to the log", gaps.stream().allMatch(g -> g >= 0));
        check("up to the last one: " + previous, previous == last);
        check("the median truncation loses at most 30 lines (" + median + ")", median >= 0 && median <= 30);
    }
}
