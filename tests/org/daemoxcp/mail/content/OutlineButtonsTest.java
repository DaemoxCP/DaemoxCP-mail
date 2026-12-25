package org.daemoxcp.mail.content;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Every outlined button the pages use has its colours for the dark theme too (ReadableColors). Bootstrap's own are made
 * for a white page: "btn-outline-dark" on the dark theme was #212529 on #2a3f3c, 1.37:1, on a notice seen only after a
 * power cut (25/12/2026), where the browser's contrast test had never passed. Only reads the sources: pure.
 */
public class OutlineButtonsTest {

    private static final Pattern USED = Pattern.compile("\\bbtn-outline-([a-z]+)\\b");

    public static void main(String[] args) throws IOException {
        int failed = 0;
        String colours = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/content/ReadableColors.java"));
        TreeMap<String, Set<String>> used = new TreeMap<>();
        for (String dir : new String[] {"src/main/resources", "src/main/java"}) {
            try (var files = Files.walk(Path.of(dir))) {
                for (Path f : files.filter(Files::isRegularFile).filter(x -> x.toString().matches(".*\\.(js|html|java)")).toList()) {
                    if (f.toString().contains("vendor") || f.endsWith("ReadableColors.java")) continue;
                    Matcher m = USED.matcher(Files.readString(f));
                    while (m.find()) used.computeIfAbsent(m.group(1), k -> new TreeSet<>()).add(f.getFileName().toString());
                }
            }
        }
        failed += check("the pages use outlined buttons: " + used.keySet(), used.size() >= 5);
        for (var e : used.entrySet()) {
            boolean dark = Pattern.compile("(?m)^ *\\[data-theme=\"dark\"] \\.btn-outline-" + e.getKey() + "\\b[^{]*\\{[^}]*--bs-btn-color:").matcher(colours).find();
            failed += check("btn-outline-" + e.getKey() + " has its colours for the dark theme (" + String.join(", ", e.getValue().stream().limit(3).toList()) + ")", dark);
        }
        System.out.println(failed == 0 ? "ALL OK" : failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static int check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        return ok ? 0 : 1;
    }
}
