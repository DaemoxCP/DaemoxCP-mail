package org.daemoxcp.mail.content;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The rules for a finger and for less motion are in every page the panel builds, not in a few: the signed-in pages
 * (through common-styles.css), the sign-in and the first-run page each carry touch-and-motion.css whole. No button
 * carries its own size for a finger any more (the class touch-target, given by hand to 50 buttons until 14/12/2026:
 * the others were 31 px high). Every script that scrolls with a behavior asks panelScrollBehavior(), which says 'auto'
 * when the system asks for less motion: six scrolls, in four files, were smooth for everyone. What the browser makes
 * of them is measured by tests/touch-motion-browser-test.js.
 *
 * <p>Anywhere (it only reads), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.TouchAndMotionTest
 */
public class TouchAndMotionTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        Path file = Path.of("src/main/resources/pages/touch-and-motion.css");
        System.out.println("== The rules in every page ==");
        check("the rules are written once, in " + file, Files.exists(file));
        String rules = Files.exists(file) ? Files.readString(file).strip() : "(no rules)";
        check("the rules have the finger's 44 px and the reduced motion", rules.contains("@media (pointer: coarse)")
                && rules.contains("min-height: 44px") && rules.contains("@media (prefers-reduced-motion: reduce)"));
        int pages = 0;
        List<String> without = new ArrayList<>();
        for (Method method : PanelContent.class.getDeclaredMethods()) {
            if (Modifier.isStatic(method.getModifiers()) && Modifier.isPublic(method.getModifiers())
                    && method.getParameterCount() == 0 && method.getName().matches("get\\w+Html")) {
                pages++;
                if (!((String) method.invoke(null)).contains(rules)) without.add(method.getName());
            }
        }
        check("at least 20 pages built (" + pages + ")", pages >= 20);
        check("each carries them" + (without.isEmpty() ? "" : ": " + without), without.isEmpty());

        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main"))) {
            s.filter(p -> p.toString().matches(".*\\.(html|js|css|java)") && !p.toString().contains("/vendor/"))
                    .sorted().forEach(files::add);
        }
        System.out.println("\n== No size for a finger given by hand ==");
        List<String> byHand = new ArrayList<>();
        for (Path f : files) {
            String text = Files.readString(f);
            int at = text.indexOf("touch-target");
            if (at >= 0) byHand.add(f.getFileName() + ":" + PageAccessibilityTest.line(text, at));
        }
        check("no touch-target left" + (byHand.isEmpty() ? "" : ": " + byHand), byHand.isEmpty());

        System.out.println("\n== The scripts' scrolling ==");
        Pattern behavior = Pattern.compile("behavior\\s*:\\s*([^,}\\n]+)");
        int scrolls = 0;
        List<String> fixed = new ArrayList<>();
        for (Path f : files) {
            if (f.toString().endsWith(".css")) continue;
            String text = Files.readString(f);
            Matcher m = behavior.matcher(text);
            while (m.find()) {
                if (f.getFileName().toString().equals("panel-reboot.js")) continue;
                scrolls++;
                if (!m.group(1).trim().equals("panelScrollBehavior()"))
                    fixed.add(f.getFileName() + ":" + PageAccessibilityTest.line(text, m.start()) + " " + m.group(1).trim());
            }
        }
        check("at least 6 found (" + scrolls + ")", scrolls >= 6);
        check("each asks panelScrollBehavior()" + (fixed.isEmpty() ? "" : ": " + fixed), fixed.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
