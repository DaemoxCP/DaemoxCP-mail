package org.daemoxcp.mail.content;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The outline of every page, as the panel builds it (each PanelContent.get...Html(), with its parts put in): what a
 * screen reader lists and walks with its heading keys. One h1, the page's title, and it comes first; then no level
 * skipped on the way down (an h2 under the h1, an h3 under an h2, never an h5 under an h2). A dialog is a context of its
 * own: its title is an h2 (class modal-title) and its other headings are h3 or below, without skipping either.
 *
 * <p>Read in the HTML as written, hidden sections included (a collapsed guide, a dialog, a warning shown only when it
 * applies): a screen reader reads them once they are shown. On 14/12/2026 no page had an h1 (the title was an h2), the
 * cards' titles were plain text in bold or an h5 and h6 straight under the h2, and the dialogs' titles were h5. The
 * headings that the scripts write after the page loads are measured in the browser (tests/headings-browser-test.js).
 *
 * <p>Also read, in every page file and in the Java: every modal-title is an h2 (the panel's own dialogs, built by
 * Layout, included).
 *
 * <p>Anywhere (it only reads), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageHeadingsTest
 */
public class PageHeadingsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Set<String> VOID = Set.of("area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
            "source", "track", "wbr");
    static final Pattern TAG = Pattern.compile("<(/?)([a-zA-Z][a-zA-Z0-9]*)\\b([^>]*)>");
    static final Pattern CLASS = Pattern.compile("\\bclass=\"([^\"]*)\"");
    static final Pattern ID = Pattern.compile("\\bid=\"([^\"]*)\"");

    record Heading(int level, String modal, boolean title, String text) {
        String show() { return "h" + level + " '" + text + "'"; }
    }

    /** The headings of a page in the order written, each with the dialog it is in (null outside dialogs). */
    static List<Heading> headings(String html) {
        String text = html.replaceAll("(?s)<!--.*?-->", "").replaceAll("(?s)<script\\b.*?</script>", "")
                .replaceAll("(?s)<style\\b.*?</style>", "");
        List<String[]> stack = new ArrayList<>(); // {tag, classes, id}
        List<Heading> out = new ArrayList<>();
        Matcher m = TAG.matcher(text);
        while (m.find()) {
            String tag = m.group(2).toLowerCase();
            if (m.group(1).isEmpty()) {
                if (VOID.contains(tag) || m.group(3).endsWith("/")) continue;
                Matcher c = CLASS.matcher(m.group(3)), i = ID.matcher(m.group(3));
                String classes = " " + (c.find() ? c.group(1) : "") + " ";
                if (tag.matches("h[1-6]")) {
                    String modal = null;
                    for (int k = stack.size() - 1; k >= 0 && modal == null; k--)
                        if (stack.get(k)[1].contains(" modal ")) modal = stack.get(k)[2];
                    int end = text.indexOf("</" + tag + ">", m.end());
                    String inner = end < 0 ? "" : text.substring(m.end(), end).replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").trim();
                    out.add(new Heading(tag.charAt(1) - '0', modal, classes.contains(" modal-title "),
                            inner.length() > 40 ? inner.substring(0, 40) : inner));
                }
                stack.add(new String[] {tag, classes, i.find() ? i.group(1) : "(no id)"});
            } else {
                for (int k = stack.size() - 1; k >= 0; k--) {
                    if (stack.get(k)[0].equals(tag)) {
                        stack.subList(k, stack.size()).clear();
                        break;
                    }
                }
            }
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> pages = new LinkedHashMap<>();
        for (Method method : PanelContent.class.getDeclaredMethods()) {
            if (Modifier.isStatic(method.getModifiers()) && Modifier.isPublic(method.getModifiers())
                    && method.getParameterCount() == 0 && method.getName().matches("get\\w+Html")) {
                // as the browser gets it: the layout writes the title
                String html = String.valueOf(method.invoke(null));
                pages.put(method.getName(), org.daemoxcp.mail.i18n.I18n.render(Layout.expand(html, "en", PageGenerator.SUPERADMIN), "en"));
            }
        }
        System.out.println("== The outline of every page (" + pages.size() + " pages) ==");
        int total = 0, dialogs = 0;
        List<String> pagesProblems = new ArrayList<>();
        for (Map.Entry<String, String> page : new java.util.TreeMap<>(pages).entrySet()) {
            List<Heading> all = headings(page.getValue());
            total += all.size();
            List<String> problems = new ArrayList<>();
            List<Heading> outside = all.stream().filter(h -> h.modal() == null).toList();
            long h1 = outside.stream().filter(h -> h.level() == 1).count();
            if (h1 != 1) problems.add(h1 + " h1");
            if (!outside.isEmpty() && outside.get(0).level() != 1) problems.add("first " + outside.get(0).show());
            for (int k = 1; k < outside.size(); k++)
                if (outside.get(k).level() > outside.get(k - 1).level() + 1)
                    problems.add("h" + outside.get(k - 1).level() + " then " + outside.get(k).show());
            List<String> modals = all.stream().map(Heading::modal).filter(x -> x != null).distinct().toList();
            dialogs += modals.size();
            for (String modal : modals) {
                List<Heading> in = all.stream().filter(h -> modal.equals(h.modal())).toList();
                if (in.get(0).level() != 2 || !in.get(0).title()) problems.add("dialog " + modal + ": title " + in.get(0).show());
                for (int k = 1; k < in.size(); k++)
                    if (in.get(k).level() < 3 || in.get(k).level() > in.get(k - 1).level() + 1)
                        problems.add("dialog " + modal + ": h" + in.get(k - 1).level() + " then " + in.get(k).show());
            }
            System.out.println(page.getKey() + ": " + outside.size() + " headings, " + modals.size() + " dialogs"
                    + (problems.isEmpty() ? "" : " -- " + problems));
            if (!problems.isEmpty()) pagesProblems.add(page.getKey());
        }
        check("at least 20 pages, 200 headings and 25 dialogs read (" + pages.size() + ", " + total + ", " + dialogs + ")",
                pages.size() >= 20 && total >= 200 && dialogs >= 25);
        check("every page: one h1, first; no level skipped; each dialog's title an h2 and its headings below it"
                + (pagesProblems.isEmpty() ? "" : ": " + pagesProblems), pagesProblems.isEmpty());

        // A dialog's title is an h2 wherever it is written: a page, a script, the Java (Layout's own dialogs).
        System.out.println("\n== The dialogs' titles ==");
        Pattern title = Pattern.compile("<(h[1-6]|div|span|p)\\b[^>]*\\bclass=\\\\?[\"'][^\"']*\\bmodal-title\\b");
        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main"))) {
            s.filter(p -> p.toString().matches(".*\\.(html|js|java)")).sorted().forEach(files::add);
        }
        int titles = 0;
        List<String> notH2 = new ArrayList<>();
        for (Path f : files) {
            String text = Files.readString(f);
            Matcher m = title.matcher(text);
            while (m.find()) {
                titles++;
                if (!m.group(1).equals("h2")) notH2.add(f.getFileName() + ":" + PageAccessibilityTest.line(text, m.start()) + " " + m.group(1));
            }
        }
        check("at least 25 found (" + titles + ")", titles >= 25);
        check("each an h2" + (notH2.isEmpty() ? "" : ": " + notH2), notH2.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
