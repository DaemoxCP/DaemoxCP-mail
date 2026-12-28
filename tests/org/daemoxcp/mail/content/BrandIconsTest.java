package org.daemoxcp.mail.content;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

/**
 * DaemoxCP Mail's logo in the panel (16/12/2026): the browser tab's icon, the home screen icon of an iPhone or iPad,
 * the mark in the menu and on the sign-in page, and the README's title.
 *
 *  1. The jar carries vendor/favicon.svg, vendor/mark.svg and vendor/apple-touch-icon.png (a PNG of 180 x 180).
 *  2. The SVGs are drawings only: no script, no event handler, no link or image from elsewhere, no style sheet
 *     (they are public and served from the panel's own origin, under its CSP).
 *  3. Every page's head (head.html, the sign-in and set-up pages) links both icons; the menu (Layout, both places)
 *     and the sign-in page show the mark as a decorative image (alt="", the name follows it); the envelope icon of
 *     before is gone from those places.
 *  4. The README's title is the logo, light and dark, from files in the repository, with the product's name as alt.
 *
 * Anywhere (it reads the jar and the sources):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.BrandIconsTest
 */
public class BrandIconsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static byte[] resource(String name) throws Exception {
        try (InputStream in = BrandIconsTest.class.getResourceAsStream(name)) {
            return in == null ? null : in.readAllBytes();
        }
    }

    /**
     * The horns stop where the card begins: their mask hides the whole card, not its outline alone. Until 28/12/2026 it
     * hid the outline only, and the horns' feet, inside the card, showed through the lines cut in it (a bit of them showed at the corners).
     */
    static final Pattern HORNS_BEHIND = Pattern.compile("<mask id=\"hmail\"[^>]*><rect width=\"64\" height=\"64\" fill=\"#fff\"/>"
            + "<rect x=\"10\" y=\"22\" width=\"44\" height=\"31\" rx=\"4.5\" fill=\"#000\" stroke=\"#000\" stroke-width=\"2.6\"/></mask>");

    static final Pattern NOT_A_DRAWING = Pattern.compile("(?i)<script|\\son[a-z]+\\s*=|href\\s*=|<image|<foreignObject|<style|@import|url\\((?!#)|javascript:");

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The files in the jar ==");
        byte[] favicon = resource("/vendor/favicon.svg"), mark = resource("/vendor/mark.svg"), touch = resource("/vendor/apple-touch-icon.png");
        check("vendor/favicon.svg, vendor/mark.svg, vendor/apple-touch-icon.png", favicon != null && mark != null && touch != null);
        if (touch != null) {
            boolean png = touch.length > 24 && (touch[0] & 0xff) == 0x89 && touch[1] == 'P' && touch[2] == 'N' && touch[3] == 'G';
            int w = png ? ((touch[16] & 0xff) << 24) | ((touch[17] & 0xff) << 16) | ((touch[18] & 0xff) << 8) | (touch[19] & 0xff) : -1;
            int h = png ? ((touch[20] & 0xff) << 24) | ((touch[21] & 0xff) << 16) | ((touch[22] & 0xff) << 8) | (touch[23] & 0xff) : -1;
            check("the home screen icon is a PNG of 180 x 180 (" + w + " x " + h + ")", png && w == 180 && h == 180);
        }

        System.out.println("== 2. Drawings only ==");
        for (String name : List.of("favicon.svg", "mark.svg")) {
            String svg = new String(resource("/vendor/" + name), StandardCharsets.UTF_8);
            check(name + ": an SVG, nothing but shapes (no script, handler, link, image or style)",
                    svg.startsWith("<svg xmlns=\"http://www.w3.org/2000/svg\"") && !NOT_A_DRAWING.matcher(svg).find());
            check(name + ": the horns wholly behind the card", HORNS_BEHIND.matcher(svg).find());
        }

        System.out.println("== 3. The pages ==");
        Path pages = Path.of("src/main/resources/pages");
        for (String page : List.of("head.html", "index.html", "setup.html")) {
            String html = Files.readString(pages.resolve(page));
            check(page + ": the tab's icon and the home screen icon", html.contains("<link rel=\"icon\" type=\"image/svg+xml\" href=\"/vendor/favicon.svg\">")
                    && html.contains("<link rel=\"apple-touch-icon\" href=\"/vendor/apple-touch-icon.png\">"));
        }
        String layout = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/content/Layout.java"));
        String markInMenu = "<img src=\"/vendor/mark.svg\" alt=\"\" class=\"sidebar-mark\" width=\"28\" height=\"28\">{{t:brand.name}}";
        check("the menu, in both places (the narrow screen's and the wide one's), the mark before the name, decorative",
                layout.split(Pattern.quote(markInMenu), -1).length == 3);
        check("the envelope icon of before is gone from the menu", !layout.contains("<i class=\"fas fa-envelope\" aria-hidden=\"true\"></i>{{t:brand.name}}"));
        String login = Files.readString(pages.resolve("index.html"));
        check("the sign-in page: the mark above the name, decorative", login.contains("<div class=\"login-logo\"><img src=\"/vendor/mark.svg\" alt=\"\" class=\"brand-mark\""));
        check("the sign-in page: no envelope icon left", !login.contains("login-logo\"><i "));

        System.out.println("== 4. The README ==");
        for (String readme : List.of("README.md", "README.it.md")) {
            String text = Files.readString(Path.of(readme));
            check(readme + ": the title is the logo, light and dark, with the name as alt",
                    text.contains("srcset=\"docs/images/daemoxcp-mail-logo-dark.svg\"") && text.contains("src=\"docs/images/daemoxcp-mail-logo-light.svg\" alt=\"DaemoxCP Mail\""));
        }
        for (String logo : List.of("docs/images/daemoxcp-mail-logo-light.svg", "docs/images/daemoxcp-mail-logo-dark.svg")) {
            String svg = Files.readString(Path.of(logo));
            check(logo + ": there, a drawing and its name only", !NOT_A_DRAWING.matcher(svg).find() && svg.contains(">Daemox<"));
            check(logo + ": the horns wholly behind the card", HORNS_BEHIND.matcher(svg).find());
        }

        System.out.println(failed == 0 ? "\nALL PASSED" : "\nFAILED: " + failed);
        System.exit(failed == 0 ? 0 : 1);
    }
}
