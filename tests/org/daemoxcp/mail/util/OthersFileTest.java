package org.daemoxcp.mail.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * A file read by root in a folder of somebody else's ({@link OthersFile}): whatever is put under the name, nobody waits and
 * no link is followed; and nowhere in the panel such a file is opened in another way. The same test in both panels.
 *
 * Run it as root on FreeBSD, from the project's folder: java -cp "tests:target/&lt;the panel's jar&gt;" org.daemoxcp.mail.util.OthersFileTest
 */
public class OthersFileTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** What reading it says, or "it waits" after five seconds. */
    static String read(Path f, int most) throws Exception {
        var t = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
            try {
                return new String(OthersFile.read(f, most), StandardCharsets.UTF_8);
            } catch (IOException e) {
                return e.getClass().getSimpleName();
            }
        }, r -> Thread.ofPlatform().daemon().start(r));
        try {
            return t.get(5, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            return "it waits";
        }
    }

    static void run(String... c) throws Exception {
        Shell.Result r = Shell.run(java.time.Duration.ofSeconds(10), c);
        if (!r.success()) throw new IOException(String.join(" ", c) + ": " + r.output());
    }

    public static void main(String[] args) throws Exception {
        boolean root = "root".equals(System.getProperty("user.name"));
        Path dir = Files.createTempDirectory("others-file").toRealPath();
        String text = "one line\nand another\n";
        Path f = Files.writeString(dir.resolve("file"), text);
        var time = Files.getLastModifiedTime(f);
        System.out.println("== What is read ==");
        check("a file, whole", read(f, 1000).equals(text));
        check("  as much as asked", read(f, 8).equals("one line") && read(f, text.length()).equals(text) && read(f, 1).equals("o"));
        check("  left as it was, its time too", Files.readString(f).equals(text) && Files.getLastModifiedTime(f).equals(time));
        check("an empty one", read(Files.createFile(dir.resolve("empty")), 100).isEmpty());
        check("one that is not there", read(dir.resolve("none"), 100).equals("NoSuchFileException"));
        String big = "0123456789".repeat(30_000);
        check("a large one, in more than one piece", read(Files.writeString(dir.resolve("big"), big), 1 << 20).equals(big) && read(dir.resolve("big"), 100_000).equals(big.substring(0, 100_000)));
        System.out.println("\n== What is not ==");
        check("a link: not followed", read(Files.createSymbolicLink(dir.resolve("link"), f), 100).equals("FileSystemException"));
        check("a folder: refused", read(Files.createDirectory(dir.resolve("folder")), 100).endsWith("Exception"));
        if (root) {
            run("/usr/bin/mkfifo", dir.resolve("fifo").toString());
            check("a FIFO nobody writes to: nobody waits (" + read(dir.resolve("fifo"), 100) + ")", read(dir.resolve("fifo"), 100).equals("IOException"));
            try (var s = Files.newDirectoryStream(dir)) {
                boolean said = false;
                try { OthersFile.read((SecureDirectoryStream<Path>) s, Path.of("fifo"), 100); } catch (IOException e) { said = true; }
                check("  nor by its name in an open folder, where a file is read", said && new String(OthersFile.read((SecureDirectoryStream<Path>) s, Path.of("file"), 100), StandardCharsets.UTF_8).equals(text));
            }
            run("/bin/chflags", "schg", f.toString());
            try {
                check("a file root has locked: read", read(f, 100).equals(text));
            } finally {
                run("/bin/chflags", "noschg", f.toString());
            }
        } else System.out.println("  (not root: the FIFO and the locked file not tried)");

        System.out.println("\n== Nowhere in the panel another way ==");
        // In folders of root's alone, where nobody else can put anything: the class, and what it opens.
        Set<String> rootOnly = Set.of("NginxRepair.java file", "KafkaMigration.java f", "KafkaServices.java log", "InstallSideEffects.java p", "RootOnlyPath.java f");
        List<String> others = new ArrayList<>();
        try (var all = Files.walk(Path.of("src/main/java"))) {
            for (Path p : all.filter(x -> x.toString().endsWith(".java")).toList()) {
                String name = p.getFileName().toString(), s = Files.readString(p).replaceAll("\\s+", " ");
                if (name.equals("OthersFile.java")) continue;
                var m = java.util.regex.Pattern.compile("(?:newInputStream|newByteChannel|FileChannel\\.open)\\((\\w+)[^;]*?NOFOLLOW_LINKS[^;]*?\\)").matcher(s);
                while (m.find()) if (!m.group().contains("WRITE") && !m.group().contains("CREATE") && !rootOnly.contains(name + " " + m.group(1))) others.add(name + ": " + m.group());
            }
        }
        check("a file opened for reading, without following links, by OthersFile alone " + others, others.isEmpty());

        run("/bin/rm", "-rf", dir.toString());
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
