package org.daemoxcp.mail.content;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * The classes DaemoxCP Mail and DaemoxCP Web have in common are the same text in both, but for the package's name: one
 * corrected in a panel alone leaves the fault in the other. Each has its fingerprint in tests/shared-classes.txt, which is
 * the same file in the two projects; after a change, made in both: sh tools/shared-classes.sh
 *
 * Run it from the project's folder: java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.SharedClassesTest
 */
public class SharedClassesTest {

    public static void main(String[] args) throws Exception {
        int failed = 0, seen = 0;
        for (String l : Files.readAllLines(Path.of("tests/shared-classes.txt"))) {
            String[] w = l.split(" ");
            Path f = Path.of(w[1].endsWith("Test") ? "tests" : "src/main/java", "org/daemoxcp/mail", w[1] + ".java");
            String text = Files.readString(f).replaceAll("daemoxcp([.-])(mail|web)", "daemoxcp$1PANEL");
            boolean same = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))).equals(w[0]);
            System.out.println((same ? "  OK     " : "  FAILED ") + w[1] + (same ? "" : ": changed. The same change in the other panel, then sh tools/shared-classes.sh in both"));
            if (!same) failed++;
            seen++;
        }
        if (seen < 15) { System.out.println("  FAILED only " + seen + " classes in the list"); failed++; }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
