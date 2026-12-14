package org.daemoxcp.mail.content;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A Font Awesome icon is a picture drawn by the style sheet: a screen reader that reaches it reads a private character
 * or nothing, and where the icon has a title and a hidden text beside it, both. So every icon is aria-hidden="true",
 * with its meaning written next to it, or it is a picture with its own name (role="img" and aria-label). On 14/12/2026
 * nineteen were neither (the yes and no of autoconfig and MTA-STS, the alerts of the DKIM check, the sections of the
 * compatibility report, the Cloudflare token's eye, the jails' refresh, whose button had no name either).
 *
 * <p>Read here: every {@code <i class="fa...">} written in src/main/resources/pages (every .js and .html, at least 100
 * files, at least 1,000 icons, or the test fails) and in the HTML the Java builds (src/main/java); and every icon a
 * script makes with createElement('i') or a helper like it ({@code xxEl('i', ...)}) gets aria-hidden within the next
 * three lines.
 *
 * <p>Anywhere (it only reads files), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageIconsTest
 */
public class PageIconsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** An icon written as HTML, in a page ({@code "}) or in a Java string ({@code \"}). */
    static final Pattern ICON = Pattern.compile("<i class=\\\\?\"fa[srb]? [^>]*>");
    static final Pattern MADE = Pattern.compile("createElement\\(['\"]i['\"]\\)|\\w+El\\(['\"]i['\"],");

    public static void main(String[] args) throws Exception {
        List<Path> pages = new ArrayList<>();
        try (Stream<Path> s = Files.list(Path.of("src/main/resources/pages"))) {
            s.filter(p -> p.toString().endsWith(".js") || p.toString().endsWith(".html")).sorted().forEach(pages::add);
        }
        List<Path> javas = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            s.filter(p -> p.toString().endsWith(".java")).sorted().forEach(javas::add);
        }
        System.out.println("== The icons written (" + pages.size() + " page files, " + javas.size() + " Java files) ==");
        check("at least 100 page files read", pages.size() >= 100);
        int icons = 0;
        List<String> bare = new ArrayList<>();
        List<Path> all = new ArrayList<>(pages);
        all.addAll(javas);
        for (Path f : all) {
            String text = Files.readString(f);
            Matcher m = ICON.matcher(text);
            while (m.find()) {
                icons++;
                String tag = m.group().replace("\\\"", "\"");
                boolean hidden = tag.contains("aria-hidden=\"true\"");
                boolean named = tag.contains("role=\"img\"") && tag.contains("aria-label=\"");
                if (!hidden && !named) bare.add(f.getFileName() + ":" + line(text, m.start()) + " " + tag);
            }
        }
        check("at least 1,000 icons found (" + icons + ")", icons >= 1000);
        check("each hidden from screen readers or a picture with its name" + (bare.isEmpty() ? "" : ": " + bare),
                bare.isEmpty());

        System.out.println("\n== The icons a script makes ==");
        int made = 0;
        List<String> madeBare = new ArrayList<>();
        for (Path f : pages) {
            String text = Files.readString(f);
            String[] lines = text.split("\n", -1);
            Matcher m = MADE.matcher(text);
            while (m.find()) {
                made++;
                int at = line(text, m.start());
                StringBuilder next = new StringBuilder();
                for (int i = at - 1; i < Math.min(lines.length, at + 3); i++) next.append(lines[i]).append('\n');
                if (!next.toString().contains("aria-hidden")) madeBare.add(f.getFileName() + ":" + at);
            }
        }
        check("at least 5 found (" + made + ")", made >= 5);
        check("each gets aria-hidden" + (madeBare.isEmpty() ? "" : ": " + madeBare), madeBare.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static int line(String text, int index) {
        int n = 1;
        for (int i = 0; i < index; i++) if (text.charAt(i) == '\n') n++;
        return n;
    }
}
