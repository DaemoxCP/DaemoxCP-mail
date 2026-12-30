package org.daemoxcp.mail.content;

import org.daemoxcp.mail.i18n.I18n;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * One look and one way of speaking for DaemoxCP Web and DaemoxCP Mail (23/12/2026): who knows one finds everything in the
 * same place in the other. The same test is in both repositories, and so are the numbers SHARED below: a change to a
 * shared stylesheet made in one panel only turns this red until it is made in the other too.
 *
 *  1. The stylesheets of SHARED are, byte for byte, the files the two panels share, and every page, the ones without
 *     the menu too, has them in that order: one look, and the same rule wins in both.
 *  2. Every page of the menu: its title is the menu's own name and icon, once, at the top (Layout.titles), and one
 *     sentence under it says what the page is for.
 *  3. One colour, one meaning, in every page and script: no card header, card edge or button of a colour of its own;
 *     what restarts is yellow, what reads again is grey; every table's head has one look.
 *  4. The rules themselves are tried on lines that break them (a test that cannot fail says nothing).
 *
 * Usage (on the VM, from the project root): java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageShapeTest
 */
public class PageShapeTest {

    /**
     * The stylesheets the two panels share, in the order every page has them, each with its SHA-256: the same list in both
     * panels' tests. After the second come the page's own styles; what only this panel has is in mail.css, after the first.
     */
    static final List<Map.Entry<String, String>> SHARED = List.of(
            Map.entry("panel.css", "e656f9e3846015b6d9f39450f58f4d2a09322ea1f488bbdd7616350f89b66b0c"),
            Map.entry("page-shape.css", "e71ab3ebdd72b53ba68faaa86828f05d4458382306739e3085dd372970ee8bc1"),
            Map.entry("readable.css", "cd3f3fde4bb153e486fda197c9022d2f671fb6335820bbe300d4421e90068d75"),
            Map.entry("frame.css", "132bec7c209ec4586b2d2578b7f59457e7c75cad12268d0ddfff9447cff4115e"),
            Map.entry("look.css", "fdbfe1046ff53913b9eed3dbec26477f83883271c2523cf8a4097e1c75e91954"),
            Map.entry("touch-and-motion.css", "51272a9011d3d9f901409baa5485337177cb591c394c3fd2df659a0d85108f57"));

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** What a rule forbids, and why; found in the markup of pages and scripts. */
    record Rule(String name, Pattern forbidden) {}

    static final List<Rule> RULES = List.of(
            new Rule("a card's header has a colour of its own", Pattern.compile("class=\\\\?[\"'][^\"']*\\bcard-header\\b[^\"']*\\bbg-(?:primary|secondary|dark|light|info|warning)\\b")),
            new Rule("a window's header has a colour of its own", Pattern.compile("class=\\\\?[\"'][^\"']*\\bmodal-header\\b[^\"']*\\bbg-\\w+")),
            new Rule("a card with a decorative edge", Pattern.compile("class=\\\\?[\"'][^\"']*\\bcard\\b[^\"']*\\bborder-(?:info|success|secondary|start)\\b|data-style=\"[^\"]*border-left:")),
            new Rule("a light blue button", Pattern.compile("\\bbtn-(?:outline-)?info\\b")),
            new Rule("a black table head", Pattern.compile("\\btable-dark\\b")),
            new Rule("a table head without its look", Pattern.compile("<thead>")),
            // One with an id is written by the page's script, one with data-icon-above has it over it.
            new Rule("a title without an icon", Pattern.compile("<h([2-6])\\b(?![^>]*(?:\\bdata-icon-above|\\bid=))[^>]*>(?:(?!<i |</h\\1>)[\\s\\S])*</h\\1>")),
            new Rule("a restart that is not yellow", Pattern.compile("<button\\b(?![^>]*\\bbtn-(?:warning|outline-warning)\\b)[^>]*>(?:(?!</button>)[\\s\\S])*?\\bfa-redo\\b")),
            new Rule("a \"Refresh\" that is not grey", Pattern.compile("<button\\b(?![^>]*\\bbtn-outline-secondary\\b)[^>]*>(?:(?!</button>)[\\s\\S])*?\\{\\{t:common\\.refresh\\}\\}(?:(?!<button)[\\s\\S])*?</button>")),
            // A hidden one too: the tests in the browser see it only on the server where it shows (29/12/2026).
            new Rule("a button without an icon", Pattern.compile("<button\\b[^>]*>\\s*\\{\\{t:[^}]*\\}\\}\\s*</button>")));

    static List<String> broken(String file, String text) {
        List<String> out = new ArrayList<>();
        for (Rule r : RULES) {
            Matcher m = r.forbidden().matcher(text);
            while (m.find()) out.add(file + ":" + text.substring(0, m.start()).chars().filter(c -> c == '\n').count() + " " + r.name());
        }
        return out;
    }

    /** The first shared stylesheet a page lacks, has twice or has before an earlier one; empty when all is well. */
    static String order(String html) throws Exception {
        boolean menu = html.contains("{{TITLE");
        int before = -1;
        for (Map.Entry<String, String> shared : SHARED) {
            String name = shared.getKey();
            // The sign-in and the first-run page have no menu and no tables: not panel.css, nor a page's shape.
            if (!menu && (name.equals("panel.css") || name.equals("page-shape.css"))) continue;
            String css = Files.readString(Path.of("src/main/resources/pages/" + name));
            int at = html.indexOf(css);
            if (at <= before || html.indexOf(css, at + 1) >= 0) return name;
            before = at;
        }
        return "";
    }

    static final Pattern TITLE = Pattern.compile("<h1 class=\"h2 page-title\"><i class=\"([^\"]*) me-2\" aria-hidden=\"true\"></i>([^<]*)</h1>");

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The stylesheets the two panels share ==");
        for (Map.Entry<String, String> shared : SHARED) {
            byte[] css = Files.readAllBytes(Path.of("src/main/resources/pages/" + shared.getKey()));
            String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(css));
            check(shared.getKey() + " is the shared one (" + sha.substring(0, 12) + ")", sha.equals(shared.getValue()));
        }

        List<String> disordered = new ArrayList<>();
        int read = 0;
        for (Method method : PanelContent.class.getDeclaredMethods())
            if (Modifier.isStatic(method.getModifiers()) && Modifier.isPublic(method.getModifiers())
                    && method.getParameterCount() == 0 && method.getName().matches("get\\w+Html")) {
                read++;
                String wrong = order(String.valueOf(method.invoke(null)));
                if (!wrong.isEmpty()) disordered.add(method.getName() + " " + wrong);
            }
        check("each page has them, once, in this order (" + read + " pages)" + (disordered.isEmpty() ? "" : ": " + disordered),
                read >= 20 && disordered.isEmpty());

        System.out.println("\n== 2. Every page: the menu's name and icon as its title, and what it is for ==");
        Map<String, String> pages = new TreeMap<>();
        for (Method method : PanelContent.class.getDeclaredMethods())
            if (Modifier.isStatic(method.getModifiers()) && Modifier.isPublic(method.getModifiers())
                    && method.getParameterCount() == 0 && method.getName().matches("get\\w+Html")) {
                String html = String.valueOf(method.invoke(null));
                if (html.contains("{{TITLE")) pages.put(method.getName(), html);
            }
        Map<String, String> menu = new TreeMap<>(); // the name on the page, the icon in the menu
        for (Layout.Section s : Layout.MENU) for (Layout.Item i : s.items()) menu.put(I18n.t("en", i.key()), i.icon());
        int own = 0;
        List<String> noTitle = new ArrayList<>(), noLead = new ArrayList<>(), otherIcon = new ArrayList<>();
        List<String> drawn = new ArrayList<>(); // what the pages as served break: Java writes a part of them
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Map.Entry<String, String> page : pages.entrySet()) {
            String html = I18n.render(Layout.expand(page.getValue(), "en", PageGenerator.SUPERADMIN), "en");
            // Without its style sheets: they name the class to give it a readable colour, wherever Bootstrap uses it.
            for (String b : broken(page.getKey(), html.replaceAll("(?s)<style\\b.*?</style>", ""))) if (!b.endsWith(RULES.get(RULES.size() - 1).name())) drawn.add(b);
            Matcher m = TITLE.matcher(html);
            if (!m.find() || html.indexOf("page-title", m.end()) >= 0) {
                noTitle.add(page.getKey());
                continue;
            }
            seen.add(m.group(2));
            if (menu.containsKey(m.group(2))) {
                own++;
                if (!menu.get(m.group(2)).equals(m.group(1))) otherIcon.add(page.getKey() + " " + m.group(1));
            }
            if (!html.contains("class=\"page-lead\"") && !html.contains("class=\"server-line\"")) noLead.add(page.getKey());
        }
        List<String> without = menu.keySet().stream().filter(n -> !seen.contains(n) && !n.equals(I18n.t("en", "nav.home"))).toList();
        check("at least 18 pages read (" + pages.size() + "), " + own + " of them in the menu", pages.size() >= 18 && own >= 18 - 4);
        check("each with one title, written by the layout" + (noTitle.isEmpty() ? "" : ": " + noTitle), noTitle.isEmpty());
        check("every item of the menu opens a page with its own name" + (without.isEmpty() ? "" : ": " + without), without.isEmpty());
        check("and with its own icon" + (otherIcon.isEmpty() ? "" : ": " + otherIcon), otherIcon.isEmpty());
        check("a sentence under each title" + (noLead.isEmpty() ? "" : ": " + noLead), noLead.isEmpty());

        System.out.println("\n== 3. One colour, one meaning ==");
        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/resources"))) {
            s.filter(p -> p.toString().matches(".*\\.(html|js)") && !p.toString().matches(".*/(vendor|cm|fa|fontawesome)/.*")
                    && !p.toString().endsWith(".min.js")).sorted().forEach(files::add);
        }
        List<String> all = new ArrayList<>();
        for (Path f : files) all.addAll(broken(f.getFileName().toString(), Files.readString(f)));
        check(files.size() + " files, none breaks a rule" + (all.isEmpty() ? "" : ": " + all), files.size() >= 40 && all.isEmpty());

        check("nor does a page as the browser gets it" + (drawn.isEmpty() ? "" : ": " + drawn), drawn.isEmpty());

        System.out.println("\n== 4. The rules see what breaks them ==");
        List<String> bad = List.of("<div class=\"card-header bg-primary text-white\">", "<div class=\"modal-header bg-info text-white\">", "<div class=\"card mb-4 border-info\">",
                "<button class=\"btn btn-info\">x</button>", "<thead class=\"table-dark\">", "<table><thead><tr>", "<h3 class=\"h6\">Why</h3>",
                "<button class=\"btn btn-primary\"><i class=\"fas fa-redo\"></i>x</button>",
                "<button class=\"btn btn-outline-primary\"><i class=\"fas fa-sync\"></i>{{t:common.refresh}}</button>",
                "<button class=\"btn btn-outline-primary\" hidden>{{t:x.y}}</button>");
        for (int k = 0; k < bad.size(); k++) {
            List<String> found = broken("x", bad.get(k));
            check(RULES.get(k).name(), found.size() == 1 && found.get(0).endsWith(RULES.get(k).name()));
        }
        check("and leave alone what is in order", broken("x", "<div class=\"card-header text-danger\"><button class=\"btn btn-warning\">"
                + "<i class=\"fas fa-redo\"></i>Restart</button><button class=\"btn btn-sm btn-outline-secondary\"><i class=\"fas fa-sync\"></i>{{t:common.refresh}}</button>"
                + "<thead class=\"table-light\">").isEmpty());

        System.out.println(failed == 0 ? "\nALL GREEN" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
