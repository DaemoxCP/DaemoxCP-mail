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
 * DaemoxCP organisation, the author's website and "Buy me a coffee". Since 18/12/2026 on the sign-in page too, as the
 * owner asked: the same links as the pages after the sign-in. Since 28/12/2026 the project's website first,
 * and PayPal and Patreon beside the coffee: the same three ways to donate as the READMEs'.
 *
 *  1. The shared links (footer-links.html) are exactly those of URLS, https, each in a new tab without a Referer
 *     (rel="noopener noreferrer": the panel's address stays private), the new tab said to a screen reader, the icon
 *     decorative, inside a navigation landmark with its name.
 *  2. Their texts are in every language file, and English and Italian say them; the line after the copyright sign
 *     starts with its holder.
 *  3. Every page of the panel after the sign-in has the shared footer, and the shared footer has the shared links; the
 *     sign-in page has them in its own footer, the same part, with their style; no page writes a link of its own.
 *  4. No text the project ships (the READMEs, TRADEMARKS.md, the panel's resources) claims a permission or a licence
 *     from a trademark owner: DaemoxCP has none (20/12/2026: the FreeBSD notice claimed one, and was wrong).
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

    static final List<String> URLS = List.of("https://daemoxcp.github.io", "https://github.com/DaemoxCP/DaemoxCP-mail", "https://github.com/DaemoxCP",
            "https://t.me/DaemoxCP", "https://t.me/DaemoxCPchat", "https://www.pietrogdamico.com", "https://buymeacoffee.com/pietrogdamico", "https://www.paypal.com/paypalme/pietrogdamico28",
            "https://www.patreon.com/cw/pietrogdamico", "https://www.freebsd.org",
            "https://github.com/DaemoxCP/DaemoxCP-mail/blob/main/TRADEMARKS.md");
    static final List<String> KEYS = List.of("footer.links", "footer.site", "footer.repo", "footer.org", "footer.news", "footer.chat", "footer.author", "footer.coffee", "footer.paypal", "footer.patreon", "footer.newTab",
            "footer.freebsd", "footer.trademarks");
    /**
     * The sentences the owners ask for on the pages that name them (TRADEMARKS.md, read on their own pages 18/12/2026):
     * the FreeBSD Foundation's mark notice with the first use of its mark (never the sentence its trademark page gives to
     * those it has given permission: DaemoxCP has none, from any owner, section 4), Cloudflare's at the bottom of the first page that names
     * it, Redis's on each page that names it. Word for word, in English in every language.
     */
    static final List<String> NOTICES = List.of(
            "FreeBSD is a registered trademark of The FreeBSD Foundation.",
            "Cloudflare, the Cloudflare logo, and Cloudflare Workers are trademarks and/or registered trademarks of Cloudflare, Inc. in the United States and other jurisdictions.",
            "Redis is a registered trademark of Redis Ltd. Any rights therein are reserved to Redis Ltd.",
            "DaemoxCP is not affiliated with, sponsored or endorsed by any of them.");

    public static void main(String[] args) throws Exception {
        Path pages = Path.of("src/main/resources/pages");
        String footer = Files.readString(pages.resolve("footer-links.html"));

        System.out.println("== 1. The shared links ==");
        Matcher a = Pattern.compile("<a [^>]*>").matcher(footer);
        List<String> found = new ArrayList<>();
        boolean allSafe = true;
        while (a.find()) {
            String tag = a.group();
            Matcher href = Pattern.compile("href=\"([^\"]*)\"").matcher(tag);
            found.add(href.find() ? href.group(1) : "?");
            allSafe &= tag.contains("target=\"_blank\"") && tag.contains("rel=\"noopener noreferrer\"");
        }
        check("the eleven links, in this order: " + found, found.equals(URLS));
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
        check("a screen reader hears that each opens a new tab (" + items + " links)", items == URLS.size() && told);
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
        for (String readme : List.of("README.md", "README.it.md")) {
            String text = Files.readString(Path.of(readme));
            check(readme + ": the same three ways to donate as the footer",
                    text.contains("](" + URLS.get(6) + ")") && text.contains("](" + URLS.get(7) + ")") && text.contains("](" + URLS.get(8) + ")"));
            check(readme + ": the Telegram channel and group, as in the footer", text.contains("](" + URLS.get(3) + ")") && text.contains("](" + URLS.get(4) + ")"));
        }
        // The line after the copyright sign names its holder first: until 18/12/2026 it read "(c) 2026 FreeBSD 15 ...", as
        // if the copyright were FreeBSD's (a trademark of The FreeBSD Foundation, which has nothing to do with the panel).
        boolean holder = true;
        for (JSONObject t : List.of(en, it)) holder &= t.optString("footer.text").startsWith("Pietro Giuseppe D'Amico");
        check("after the copyright sign, its holder first, in both languages", holder);
        boolean same = true;
        for (JSONObject t : List.of(en, it)) same &= t.optString("footer.textVersion").replace(" {version}", "").equals(t.optString("footer.text"));
        check("  the same words with the version", same);
        // The FreeBSD Foundation: its mark as an adjective before the generic noun, with the ® at its first use.
        // Italian puts the generic noun first, so there the mark ends the text; only the English words are written here
        // (no Italian in the tests: it.json is read by key).
        check("the copyright line names \"the FreeBSD® 15 operating system\" in English, and ends with the mark in Italian",
                en.optString("footer.text").endsWith(", for the FreeBSD® 15 operating system")
                        && it.optString("footer.text").endsWith(" FreeBSD® 15")
                        && !it.optString("footer.text").equals(en.optString("footer.text")));
        check("the link to the FreeBSD site says the FreeBSD® operating system, the mark last in Italian",
                en.optString("footer.freebsd").equals("The FreeBSD® operating system")
                        && it.optString("footer.freebsd").endsWith(" FreeBSD®")
                        && !it.optString("footer.freebsd").equals(en.optString("footer.freebsd")));
        boolean notices = true;
        for (JSONObject t : List.of(en, it)) for (String n : NOTICES) notices &= t.optString("footer.notice").contains(n);
        check("the owners' notices word for word, in English, in both languages", notices);
        check("GitHub's icon in white only, as GitHub's logo terms ask", Files.readString(pages.resolve("frame.css"))
                .contains(".footer-links .fa-github { color: #fff; }"));
        check("  right after the links, on every page that has them, marked as English", footer.contains(
                "</nav>\n            <p class=\"footer-notice mb-2\" lang=\"en\">{{t:footer.notice}}</p>"));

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
        String section = Files.readString(pages.resolve("footer-section.html"));
        check("the shared footer has the shared links", section.contains("{{part:footer-links}}"));
        check("  and the line with the version's place", section.contains("{{FOOTER_TEXT}}") && !section.contains("{{t:footer.text}}"));
        // 30/12/2026: the version that runs, said at the bottom of every page after the sign-in; on the sign-in page, which
        // anybody can open, never.
        String version = org.daemoxcp.mail.system.PanelInfo.build().version();
        Layout.Viewer someone = new Layout.Viewer("owner", "superadmin", java.util.Set.of());
        boolean said = !version.isEmpty(), kept = true;
        for (String lang : List.of("en", "it")) {
            String signedIn = Layout.expand("{{FOOTER_TEXT}}", lang, someone), before = Layout.expand("{{FOOTER_TEXT}}", lang, Layout.Viewer.NOBODY);
            said &= signedIn.contains("DaemoxCP Mail " + version + ",");
            kept &= !before.contains(version) && before.contains("DaemoxCP Mail,") && !before.contains("{{");
        }
        check("after the sign-in the footer says the version that runs (" + version + ")", said);
        check("  before it, no version", kept);
        String index = Files.readString(pages.resolve("index.html"));
        int foot = index.indexOf("<footer"), end = index.indexOf("</footer>");
        check("the sign-in page has them in its footer, the same part (until 18/12/2026 its footer was the copyright only)",
                foot > 0 && end > foot && index.substring(foot, end).contains("{{part:footer-links}}")
                        && index.substring(foot, end).contains("{{t:footer.text}}"));
        check("  with their style (frame.css, among the styles of every page)",
                index.contains("{{part:last-css}}")
                        && Files.readString(pages.resolve("head.html")).contains("{{part:last-css}}")
                        && Files.readString(pages.resolve("frame.css")).contains(".footer-links a {"));
        List<String> ownLinks = new ArrayList<>();
        try (var list = Files.list(pages)) {
            for (Path p : list.sorted().toList()) {
                String name = p.getFileName().toString();
                if (name.equals("footer-links.html")) continue;
                String text = Files.readString(p);
                for (String u : URLS) if (text.contains("href=\"" + u + "\"")) ownLinks.add(name);
            }
        }
        check("no other file writes one of the links (one part, never a copy)" + (ownLinks.isEmpty() ? "" : ": " + ownLinks), ownLinks.isEmpty());

        System.out.println("\n== 4. No permission claimed ==");
        // 20/12/2026: the README, TRADEMARKS.md and the panel's footer said that The FreeBSD Foundation had given its
        // permission for the mark, the sentence the Foundation gives only to those it has given permission. DaemoxCP has
        // no permission, licence or endorsement from any owner: it only installs and configures their software. No text
        // the project ships may say otherwise.
        Pattern claim = Pattern.compile("(?i)with (the )?permission of|used with (the )?permission|is used by [^.]{0,80}"
                + " with|under (a )?licen[cs]e from|licensed by (the )?(FreeBSD|Cloudflare|Apache|Redis|Oracle|F5)");
        List<Path> shipped = new ArrayList<>();
        for (String f : List.of("README.md", "README.it.md", "TRADEMARKS.md", "THIRD-PARTY-NOTICES.md"))
            if (Files.isRegularFile(Path.of(f))) shipped.add(Path.of(f));
        try (java.util.stream.Stream<Path> w = Files.walk(Path.of("src/main/resources"))) {
            w.filter(Files::isRegularFile).filter(f -> f.toString().matches(".*\\.(json|html|js|css|txt|md|properties)"))
                    .forEach(shipped::add);
        }
        List<String> claims = new ArrayList<>();
        for (Path f : shipped) {
            String text = String.join(" ", Files.readString(f).split("\\s+"));
            Matcher c = claim.matcher(text);
            while (c.find()) claims.add(f + ": ..." + text.substring(Math.max(0, c.start() - 40), Math.min(text.length(), c.end() + 40)));
        }
        check("no shipped text claims a permission or a licence from a trademark owner (" + shipped.size() + " files): "
                + claims, claims.isEmpty() && shipped.size() > 10);
        String readme = Files.readString(Path.of("README.md")), marks = Files.readString(Path.of("TRADEMARKS.md"));
        check("the README says under its title that DaemoxCP is not affiliated with The FreeBSD Foundation", readme.contains(
                "FreeBSD is a registered trademark of The FreeBSD Foundation. DaemoxCP is not affiliated with, sponsored or"
                + " endorsed by The FreeBSD Foundation."));
        check("TRADEMARKS.md says it holds no permission, licence or endorsement from any owner",
                String.join(" ", marks.split("\\s+")).contains("It holds no permission, licence or endorsement from any of these owners"));

        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }
}
