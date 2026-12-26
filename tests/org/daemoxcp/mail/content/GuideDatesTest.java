package org.daemoxcp.mail.content;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Every guide says when it was written and when it last changed, so that who reads it knows how old it is.
 *
 *  1. Every README of the project's root and of tools/upgrade has its line in tests/guide-dates.txt, in both languages.
 *  2. The guide's words are the ones its last date was given for: a guide changed without its date fails here.
 *  3. The two dates are written once, near the top, in the guide's own language, and are the kept ones.
 *
 * After changing a guide: sh tools/guide-dates.sh
 * Anywhere (it reads the sources): java -cp "tests:target/classes" org.daemoxcp.mail.content.GuideDatesTest
 */
public class GuideDatesTest {

    static final List<String> ENGLISH = List.of("January", "February", "March", "April", "May", "June", "July", "August",
            "September", "October", "November", "December");
    /** The months as an Italian guide writes them: what the test compares with, not words of its own. */
    static final List<String> OTHER = List.of("gennaio", "febbraio", "marzo", "aprile", "maggio", "giugno", "luglio", "agosto",
            "settembre", "ottobre", "novembre", "dicembre");
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static String inWords(LocalDate day, boolean italian) {
        return day.getDayOfMonth() + (italian && day.getDayOfMonth() == 1 ? "\u00b0" : "") + " "
                + (italian ? OTHER : ENGLISH).get(day.getMonthValue() - 1) + " " + day.getYear();
    }

    public static void main(String[] args) throws Exception {
        Set<String> kept = new TreeSet<>(), guides = new TreeSet<>();
        for (String line : Files.readAllLines(Path.of("tests/guide-dates.txt"))) {
            String[] f = line.split(" ");
            String file = f[3];
            kept.add(file);
            boolean italian = file.endsWith(".it.md");
            Pattern dates = Pattern.compile("(?m)^" + (italian ? "Scritta: (.*) \u00b7 Ultima modifica: (.*)" : "Written: (.*) \u00b7 Last changed: (.*)") + "\n");
            String text = Files.readString(Path.of(file));
            Matcher m = dates.matcher(text);
            boolean found = m.find();
            check(file + ": the two dates, near the top", found && text.substring(0, m.start()).lines().count() < 45);
            if (!found) continue;
            LocalDate written = LocalDate.parse(f[1]), changed = LocalDate.parse(f[2]);
            check(file + ": " + m.group(1) + ", " + m.group(2), m.group(1).equals(inWords(written, italian))
                    && m.group(2).equals(inWords(changed, italian)) && !changed.isBefore(written));
            check(file + ": the dates are there once", !m.find());
            String words = dates.matcher(text).replaceAll("");
            if (!words.endsWith("\n")) words += "\n";     // as the program that keeps the dates reads a last line without its end
            String now = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(words.getBytes(StandardCharsets.UTF_8)));
            check(file + ": its words are those of its last date (if not: sh tools/guide-dates.sh)", now.equals(f[0]));
        }
        for (String folder : List.of(".", "tools/upgrade"))
            try (Stream<Path> all = Files.list(Path.of(folder))) {
                all.map(p -> p.normalize().toString()).filter(p -> p.matches("(.*/)?README(\\.[a-z]{2})?\\.md")).forEach(guides::add);
            }
        check("every guide has its dates: " + guides, guides.size() >= 4 && guides.equals(kept));
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
