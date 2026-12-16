package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

/**
 * RootOnlyPath.replace writes a new file next to the target (name.panel-HEX) and renames it onto the name. Until
 * 16/12/2026 the new file was removed only after an IOException: a RuntimeException (an owner of another provider,
 * say) left it, and so did a process stopped between the two steps. On the VM a firewall.json.panel-475c... from
 * 15/12 had stayed for a day: a copy of the file as it was meant to be, with its owner and rights, so a secret's old
 * value (the webmail's sign-in secret is written this way) would stay in it after the next change.
 *
 *  1. A write: the content, the rights asked, nothing else in the folder.
 *  2. The leftovers of earlier writes of the same name, older than ten minutes, removed by the next write; a younger
 *     one (a write in progress), another name's, a link, a folder and a name that is not exactly name.panel-HEX stay.
 *  3. A write stopped by an IOException (the target is a folder that is not empty) and by a RuntimeException (an
 *     owner of another provider): the target as it was, and no new file left.
 *
 * As root on the VM (the folders must be root's): a temporary folder under /var/tmp, removed at the end.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.RootOnlyPathLeftoversTest
 */
public class RootOnlyPathLeftoversTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<String> names(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    static Path aged(Path p, Duration age) throws Exception {
        Files.setLastModifiedTime(p, FileTime.from(Instant.now().minus(age)));
        return p;
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name"))) {
            System.out.println("SKIP: run as root (RootOnlyPath writes only in root's folders)");
            System.exit(2);
        }
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "root-only-leftovers.");
        try {
            check("the test folder passes RootOnlyPath's checks (" + RootOnlyPath.problem(dir) + ")", RootOnlyPath.problem(dir) == null);

            System.out.println("== 1. A write ==");
            RootOnlyPath.replace(dir, "state.json", "{\"a\":1}\n".getBytes(StandardCharsets.UTF_8), null, null,
                    PosixFilePermissions.fromString("rw-r-----"));
            check("the content", "{\"a\":1}\n".equals(Files.readString(dir.resolve("state.json"))));
            check("the rights asked", "rw-r-----".equals(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("state.json")))));
            check("nothing else in the folder (" + names(dir) + ")", names(dir).equals(List.of("state.json")));

            System.out.println("== 2. What earlier writes left ==");
            Duration old = RootOnlyPath.LEFTOVER_AGE.plusMinutes(1), young = Duration.ofMinutes(1);
            aged(Files.writeString(dir.resolve("state.json.panel-475c9b71912b756c"), "old secret"), old);
            aged(Files.writeString(dir.resolve("state.json.panel-1f"), "older"), Duration.ofDays(3));
            aged(Files.writeString(dir.resolve("state.json.panel-abc"), "in progress"), young);
            aged(Files.writeString(dir.resolve("other.json.panel-abc"), "another name's"), old);
            aged(Files.writeString(dir.resolve("state.json.panel-ABC"), "not ours: capitals"), old);
            aged(Files.writeString(dir.resolve("state.json.panel-abc.bak"), "not ours: a suffix"), old);
            aged(Files.writeString(dir.resolve("xstate.json.panel-abc"), "not ours: a longer name"), old);
            aged(Files.writeString(dir.resolve("state.json.panel-" + "a".repeat(17)), "not ours: 17 digits"), old);
            Path outside = aged(Files.writeString(dir.resolve("outside"), "the link's target"), old);
            Files.createSymbolicLink(dir.resolve("state.json.panel-def"), outside);
            Files.createDirectory(dir.resolve("state.json.panel-dd"));
            aged(dir.resolve("state.json.panel-dd"), old);
            RootOnlyPath.replace(dir, "state.json", "{\"a\":2}\n".getBytes(StandardCharsets.UTF_8), null, null,
                    PosixFilePermissions.fromString("rw-r-----"));
            List<String> left = names(dir);
            check("the new content", "{\"a\":2}\n".equals(Files.readString(dir.resolve("state.json"))));
            check("the leftovers older than " + RootOnlyPath.LEFTOVER_AGE.toMinutes() + " minutes removed (the day-old one too)",
                    !left.contains("state.json.panel-475c9b71912b756c") && !left.contains("state.json.panel-1f"));
            check("a younger one stays: a write in progress", left.contains("state.json.panel-abc"));
            check("another name's stays", left.contains("other.json.panel-abc"));
            check("names that are not exactly name.panel-HEX stay (capitals, a suffix, a longer name, 17 digits)",
                    left.contains("state.json.panel-ABC") && left.contains("state.json.panel-abc.bak")
                    && left.contains("xstate.json.panel-abc") && left.contains("state.json.panel-" + "a".repeat(17)));
            check("a link with the name stays, and so does its target", Files.isSymbolicLink(dir.resolve("state.json.panel-def"))
                    && "the link's target".equals(Files.readString(outside)));
            check("a folder with the name stays", Files.isDirectory(dir.resolve("state.json.panel-dd")));
            check("exactly those two gone, and no new one (" + left + ")", left.size() == 10);
            int again = RootOnlyPath.removeLeftovers(dir, "state.json", Instant.now());
            check("looked at again: nothing more to remove (" + again + ")", again == 0);
            check("the younger one removed once it is old", RootOnlyPath.removeLeftovers(dir, "state.json",
                    Instant.now().plus(RootOnlyPath.LEFTOVER_AGE).plusSeconds(60)) == 1 && !Files.exists(dir.resolve("state.json.panel-abc")));
            check("a folder that cannot be listed: nothing removed, no exception", RootOnlyPath.removeLeftovers(dir.resolve("missing"), "state.json", Instant.now()) == 0);

            System.out.println("== 3. A write that stops ==");
            Path sub = dir.resolve("stopped");
            Files.createDirectory(sub);
            Files.createDirectory(sub.resolve("target"));
            Files.writeString(sub.resolve("target").resolve("inside"), "x");
            boolean thrown = false;
            try {
                RootOnlyPath.replace(sub, "target", "new".getBytes(StandardCharsets.UTF_8), null, null, null);
            } catch (java.io.IOException e) {
                thrown = true;
            }
            check("the target a folder that is not empty: an IOException", thrown);
            check("the target as it was, and no new file left (" + names(sub) + ")", names(sub).equals(List.of("target"))
                    && Files.isDirectory(sub.resolve("target")));
            Files.writeString(sub.resolve("plain"), "before");
            UserPrincipal foreign = () -> "nobody";
            thrown = false;
            try {
                RootOnlyPath.replace(sub, "plain", "after".getBytes(StandardCharsets.UTF_8), foreign, null, null);
            } catch (RuntimeException e) {
                thrown = true;
                System.out.println("    (" + e.getClass().getSimpleName() + ")");
            }
            check("an owner of another provider: a RuntimeException", thrown);
            check("the target as it was, and no new file left (" + names(sub) + ")", names(sub).equals(List.of("plain", "target"))
                    && "before".equals(Files.readString(sub.resolve("plain"))));
        } finally {
            new ProcessBuilder("rm", "-rf", dir.toString()).inheritIO().start().waitFor();
        }
        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }
}
