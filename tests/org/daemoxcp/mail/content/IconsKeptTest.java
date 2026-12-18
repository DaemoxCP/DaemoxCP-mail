package org.daemoxcp.mail.content;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The panel's icons as the sources keep them (18/12/2026, the owner's wish: a free Font Awesome icon on everything that
 * has one, in both panels). tests/icons-browser-test.js measures the pages as they open; this test covers what a page
 * does later, when a script writes a button's or a heading's words, and the rules shared by all pages.
 *
 *  1. No script sets textContent or innerText of a button, a button-looking link or a heading that has an icon in its
 *     page, or is empty there for a script to fill (by its id, written out or kept in a variable): that would take the
 *     icon away, or never give it. It calls panelIconText(element, icon, words) (panel-reboot.js), or writes into a
 *     span of its own beside the icon.
 *  2. panelIconText puts a decorative Font Awesome icon before the words, without markup (the words are text).
 *  3. Every icon written in a page, in the frame or in a script is decorative (aria-hidden="true"): the words beside it
 *     say what it is (r9). Or it stands alone for a state, as an image with a name (role="img" and aria-label: the
 *     tick and the cross of the home page's DNS table).
 *  4. Every notice (.alert) shows an icon for its kind as well as its colour (state-icons.css), with an empty
 *     alternative text, and a notice that has its own icon keeps only that one.
 *  5. The language switch (the IT/EN buttons, or the menu with three languages or more) has the icon that names it.
 *  6. Every badge coloured for good, bad or watch out (green, red, yellow) shows an icon for its colour, unless it has
 *     its own; every role's badge shows the role's icon (state-icons.css).
 *  7. state-icons.css is in every page: the signed-in ones (common-styles.css), the sign-in and the first-run page.
 *
 * Anywhere (it reads the sources), from the project root:
 *   java -cp tests org.daemoxcp.mail.content.IconsKeptTest
 */
public class IconsKeptTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<Path> files(String dir, String suffix) throws Exception {
        try (var s = Files.walk(Path.of(dir))) {
            return s.filter(p -> p.toString().endsWith(suffix)).sorted().toList();
        }
    }

    static final String PAGES = "src/main/resources/pages";
    static final Path LAYOUT = Path.of("src/main/java/org/daemoxcp/mail/content/Layout.java");
    /** A button, a link or a heading with an id, and what it holds up to its end. */
    static final Pattern ELEMENT = Pattern.compile("<(button|a|h[1-6])\\b([^>]*?)\\bid=\\\\?\"([A-Za-z][A-Za-z0-9_-]*)\\\\?\"([^>]*)>(.*?)</\\1>",
            Pattern.DOTALL);
    static final Pattern ICON = Pattern.compile("<i class=\\\\?\"[^\"\\\\]*\\bfa-");
    /** An element looked up by its id: document.getElementById, and the sign-in page's short name for it. */
    static final String LOOKUP = "(?:document\\.getElementById|(?<![A-Za-z0-9_$.])el)\\(\\s*'([A-Za-z][A-Za-z0-9_-]*)'\\s*\\)";
    static final Pattern WORDS_SET = Pattern.compile(LOOKUP + "\\.(?:textContent|innerText)\\s*=(?!=)");
    static final Pattern HELD = Pattern.compile("(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*" + LOOKUP + "\\s*;");

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. No script takes an icon away ==");
        Map<String, String> withIcon = new TreeMap<>();
        List<Path> markup = new ArrayList<>(files(PAGES, ".html"));
        markup.add(LAYOUT);
        for (Path p : markup) {
            Matcher m = ELEMENT.matcher(Files.readString(p));
            while (m.find()) {
                boolean control = !m.group(1).equals("a") || (m.group(2) + m.group(4)).matches("(?s).*class=\\\\?\"[^\"\\\\]*\\bbtn\\b.*");
                // An empty one is filled by a script when it is shown (a shared dialog's title): with its icon too.
                boolean icon = ICON.matcher(m.group(5)).find() || m.group(5).isBlank();
                if (control && icon && !m.group(5).contains("<span id=")) withIcon.put(m.group(3), p.getFileName().toString());
            }
        }
        check("buttons and headings with an icon (or empty) and an id found in the pages and the frame (" + withIcon.size() + ")", withIcon.size() >= 60);
        for (String id : List.of("panelAskTitle", "panelAskGo")) check("among them #" + id, withIcon.containsKey(id));
        // The scripts: the pages' files, the script blocks inside the pages, and the frame's own scripts (Layout).
        List<Path> scripts = new ArrayList<>(files(PAGES, ".js"));
        scripts.addAll(markup);
        List<String> taken = new ArrayList<>();
        for (Path p : scripts) {
            String js = Files.readString(p);
            Matcher m = WORDS_SET.matcher(js);
            while (m.find()) if (withIcon.containsKey(m.group(1))) taken.add(p.getFileName() + ": #" + m.group(1));
            Matcher h = HELD.matcher(js);
            while (h.find()) {
                if (!withIcon.containsKey(h.group(2))) continue;
                Matcher set = Pattern.compile("(?<![A-Za-z0-9_$.])" + Pattern.quote(h.group(1)) + "\\.(?:textContent|innerText)\\s*=(?!=)").matcher(js);
                if (set.find(h.end())) taken.add(p.getFileName() + ": #" + h.group(2) + " (as " + h.group(1) + ")");
            }
        }
        check("no script sets the words of a button or heading that has an icon" + (taken.isEmpty() ? "" : ": not " + taken), taken.isEmpty());
        long calls = 0;
        for (Path p : scripts) calls += Pattern.compile("\\bpanelIconText\\(").matcher(Files.readString(p)).results().count();
        check("the scripts call panelIconText (" + calls + " times)", calls >= 3);

        System.out.println("== 2. panelIconText ==");
        String reboot = Files.readString(Path.of(PAGES, "panel-reboot.js"));
        Matcher f = Pattern.compile("function panelIconText\\(el, icon, text\\) \\{(.*?)\\n\\}", Pattern.DOTALL).matcher(reboot);
        String body = f.find() ? f.group(1) : "";
        check("panel-reboot.js defines panelIconText(el, icon, text)", !body.isEmpty());
        check("it makes an <i> with the Font Awesome class, decorative, then the words as text",
                body.contains("panelRebootEl('i', 'fas ' + icon + ' me-1')") && body.contains("setAttribute('aria-hidden', 'true')")
                        && body.contains("el.replaceChildren(i, document.createTextNode(String(text)))") && !body.contains("innerHTML"));

        System.out.println("== 3. Every icon decorative ==");
        Pattern anyIcon = Pattern.compile("<i class=\\\\?\"[^\"\\\\]*\\bfa-[^>]*>");
        List<String> spoken = new ArrayList<>();
        int icons = 0;
        List<Path> all = new ArrayList<>(scripts);
        all.addAll(files("src/main/java/org/daemoxcp/mail", ".java"));
        for (Path p : all.stream().distinct().toList()) {
            Matcher m = anyIcon.matcher(Files.readString(p));
            while (m.find()) {
                icons++;
                boolean decorative = m.group().matches("(?s).*aria-hidden=\\\\?\"true\\\\?\".*");
                boolean named = m.group().matches("(?s).*role=\\\\?\"img\\\\?\".*") && m.group().matches("(?s).*aria-label=\\\\?\"[^\"\\\\]+.*");
                if (!decorative && !named) spoken.add(p.getFileName() + ": " + m.group());
            }
        }
        check("icons written in the pages, the frame, the scripts and the Java (" + icons + ")", icons >= 500);
        check("every one with aria-hidden=\"true\", or an image with a name" + (spoken.isEmpty() ? "" : ": not " + spoken.subList(0, Math.min(5, spoken.size()))), spoken.isEmpty());

        System.out.println("== 4. Every notice with an icon ==");
        String css = Files.readString(Path.of(PAGES, "state-icons.css"));
        check("state-icons.css draws an icon before every notice, in the solid font",
                css.contains(".alert::before { float: left; margin-right: .5rem; font: var(--fa-font-solid);"));
        for (String[] kind : new String[][] { { "danger", "f06a" }, { "warning", "f071" }, { "success", "f058" }, { "info", "f05a" } }) {
            check("a notice of kind " + kind[0] + " has its icon (\\" + kind[1] + "), with an empty alternative text",
                    Pattern.compile("\\.alert-" + kind[0] + "::before[^{]*\\{ content: \"\\\\" + kind[1] + "\"; content: \"\\\\" + kind[1] + "\" / \"\"; \\}")
                            .matcher(css).find());
        }
        check("the other kinds (primary, secondary, light, dark) have the information icon",
                css.contains(".alert-primary::before, .alert-secondary::before, .alert-light::before, .alert-dark::before { content: \"\\f05a\";"));
        check("a notice with its own icon (not a button's or a link's) keeps only that one",
                css.contains(".alert:has(i[class*=\"fa-\"]:not(button i, a i))::before { content: none; }"));

        System.out.println("== 5. The language switch ==");
        String layout = Files.readString(LAYOUT);
        int switches = layout.split(Pattern.quote("\"<div class=\\\"lang-switch\\\"><i class=\\\"fas fa-language\\\" aria-hidden=\\\"true\\\"></i>\""), -1).length - 1;
        check("the IT/EN buttons and the menu both come after the language icon, decorative (" + switches + " of 2)",
                switches == 2 && css.contains(".lang-switch { display: inline-flex;"));

        System.out.println("== 6. Badges of a state and of a role ==");
        check("state-icons.css draws an icon before every green, red and yellow badge, in the solid font",
                css.contains(".badge:is(.bg-success, .text-bg-success, .bg-danger, .text-bg-danger, .bg-warning, .text-bg-warning)::before"
                        + " { font: var(--fa-font-solid); margin-right: .3em; }"));
        for (String[] kind : new String[][] { { "success", "f058" }, { "danger", "f06a" }, { "warning", "f071" } }) {
            check("a " + kind[0] + " badge has its icon (\\" + kind[1] + "), with an empty alternative text",
                    css.contains(".badge:is(.bg-" + kind[0] + ", .text-bg-" + kind[0] + ")::before { content: \"\\" + kind[1]
                            + "\"; content: \"\\" + kind[1] + "\" / \"\"; }"));
        }
        check("a badge with its own icon keeps only that one", css.contains(".badge:has(i[class*=\"fa-\"])::before { content: none; }"));
        check("every role's badge has its icon",
                css.contains(".role-badge::before { font: var(--fa-font-solid); margin-right: .3em; }")
                        && css.contains(".role-badge.superadmin::before { content: \"\\f521\"; content: \"\\f521\" / \"\"; }")
                        && css.contains(".role-badge.admin::before { content: \"\\f505\"; content: \"\\f505\" / \"\"; }")
                        && css.contains(".role-badge.operator::before { content: \"\\f4fe\"; content: \"\\f4fe\" / \"\"; }")
                        && css.contains(".role-badge.viewer::before { content: \"\\f06e\"; content: \"\\f06e\" / \"\"; }"));

        System.out.println("== 7. In every page ==");
        check("the signed-in pages have it (common-styles.css)",
                Files.readString(Path.of(PAGES, "common-styles.css")).contains("{{part:state-icons-css}}"));
        check("the sign-in page has it", Files.readString(Path.of(PAGES, "index.html")).contains("{{part:state-icons-css}}"));
        check("the first-run page has it", Files.readString(Path.of(PAGES, "setup.html")).contains("{{part:state-icons-css}}"));
        String content = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/content/PanelContent.java"));
        check("PanelContent fills it in all three", content.contains("STATE_ICONS_CSS = resource(\"pages/state-icons.css\")")
                && content.split(Pattern.quote("\"state-icons-css\", STATE_ICONS_CSS"), -1).length - 1 == 3);

        System.out.println(failed == 0 ? "\nALL PASSED" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
