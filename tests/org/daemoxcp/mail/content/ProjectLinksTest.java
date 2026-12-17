package org.daemoxcp.mail.content;

import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The project's and its author's links at the foot of the panel's pages (16/12/2026): the panel's repository, the
 * DaemoxCP organisation, the author's website and "Buy me a coffee".
 *
 *  1. The shared footer has exactly those four links, https, each in a new tab without a Referer (rel="noopener
 *     noreferrer": the panel's address stays private), the new tab said to a screen reader, the icon decorative,
 *     inside a navigation landmark with its name.
 *  2. Their texts are in every language file, and English and Italian say them.
 *  3. Every page of the panel after the sign-in has the shared footer; the sign-in and set-up pages, public, have
 *     none of the links.
 *
 * Anywhere (it reads the sources):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.ProjectLinksTest
 */
public class ProjectLinksTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final List<String> URLS = List.of("https://github.com/DaemoxCP/DaemoxCP-mail", "https://github.com/DaemoxCP",
            "https://www.pietrogdamico.com", "https://buymeacoffee.com/pietrogdamico");
    static final List<String> KEYS = List.of("footer.links", "footer.repo", "footer.org", "footer.author", "footer.coffee", "footer.newTab");

    public static void main(String[] args) throws Exception {
        Path pages = Path.of("src/main/resources/pages");
        String footer = Files.readString(pages.resolve("footer-section.html"));

        System.out.println("== 1. The shared footer ==");
        Matcher a = Pattern.compile("<a [^>]*>").matcher(footer);
        List<String> found = new ArrayList<>();
        boolean allSafe = true;
        while (a.find()) {
            String tag = a.group();
            Matcher href = Pattern.compile("href=\"([^\"]*)\"").matcher(tag);
            found.add(href.find() ? href.group(1) : "?");
            allSafe &= tag.contains("target=\"_blank\"") && tag.contains("rel=\"noopener noreferrer\"");
        }
        check("the four links, in this order: " + found, found.equals(URLS));
        check("each in a new tab, without telling where the click came from (noopener noreferrer)", allSafe);
        Matcher item = Pattern.compile("<a [^>]*>(.*?)</a>").matcher(footer);
        boolean told = true, iconsQuiet = true;
        int items = 0;
        while (item.find()) {
            items++;
            told &= item.group(1).contains("<span class=\"visually-hidden\"> {{t:footer.newTab}}</span>");
            Matcher icon = Pattern.compile("<i [^>]*>").matcher(item.group(1));
            while (icon.find()) iconsQuiet &= icon.group().contains("aria-hidden=\"true\"");
        }
        check("a screen reader hears that each opens a new tab (" + items + " links)", items == 4 && told);
        check("the icons are decorative (aria-hidden)", iconsQuiet);
        check("inside a navigation landmark with its name", footer.contains("<nav class=\"footer-links\" aria-label=\"{{t:footer.links}}\">"));

        System.out.println("== 2. The texts ==");
        for (String lang : List.of("en", "it")) {
            JSONObject t = new JSONObject(Files.readString(Path.of("src/main/resources/lang/" + lang + ".json")));
            boolean all = true;
            for (String k : KEYS) all &= t.optString(k).length() > 2;
            check(lang + ".json: every text of the links", all);
        }
        JSONObject en = new JSONObject(Files.readString(Path.of("src/main/resources/lang/en.json")));
        JSONObject it = new JSONObject(Files.readString(Path.of("src/main/resources/lang/it.json")));
        boolean differ = true;
        for (String k : KEYS) differ &= !en.optString(k).equals(it.optString(k));
        check("English and Italian each say them in their own words", differ);

        System.out.println("== 3. The pages ==");
        List<String> without = new ArrayList<>();
        int full = 0;
        try (var list = Files.list(pages)) {
            for (Path p : list.sorted().toList()) {
                String name = p.getFileName().toString();
                if (!name.endsWith(".html")) continue;
                String html = Files.readString(p);
                // A page has its <main>; a part (card, dialog) has none. The two public pages are checked below.
                if (!html.contains("<main") || name.equals("index.html") || name.equals("setup.html")) continue;
                full++;
                if (!html.contains("{{part:footer-section}}")) without.add(name);
            }
        }
        check("every page after the sign-in has the shared footer (" + full + " pages)" + (without.isEmpty() ? "" : ", not: " + without),
                full >= 15 && without.isEmpty());
        for (String open : List.of("index.html", "setup.html")) {
            String html = Files.readString(pages.resolve(open));
            boolean none = true;
            for (String u : URLS) none &= !html.contains("href=\"" + u + "\"");
            check(open + " (public) has none of the links", none && !html.contains("{{part:footer-section}}"));
        }

        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }
}
