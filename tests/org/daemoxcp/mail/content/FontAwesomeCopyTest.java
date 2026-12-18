package org.daemoxcp.mail.content;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The panel's copy of Font Awesome Free 7.3.1 (src/main/resources/fa), the same as the web panel's (18/12/2026).
 *
 * The stock package carries the brand icon of an AI product (U+E861). The panel never shows it: its rule is out of
 * all.min.css, so no class draws it, and nothing in the panel asks for it by its code. The four fonts are the stock ones,
 * byte for byte (18/12/2026): the fonts are under the SIL Open Font License 1.1 with the Reserved Font Name "Font
 * Awesome", and a font with a drawing taken out would be a Modified Version, which may not carry that name (from
 * 21/11/2026 to 18/12/2026 the brands font had the drawing removed and kept the name; the stock one is back). The CSS is
 * code under the MIT licence: changed, its header with the attribution stays. Font Awesome's LICENSE.txt is shipped next
 * to css/ and webfonts/, as the OFL asks (the copyright notice and the licence with each copy).
 *
 *  1. all.min.css keeps Font Awesome's own header (the attribution its licence asks for) and has no rule for U+E861.
 *  2. Each file is the one checked (SHA-256): the fonts and LICENSE.txt as in fontawesome-free-7.3.1-web, the CSS
 *     without that one rule. A new copy of Font Awesome must be checked the same way, and its hashes written here.
 *  3. Every Font Awesome class the panel names has its rule in the copy: an icon misspelled is found here.
 *  4. The only brand icon is GitHub's, on the link to our repository: GitHub's brand rules allow its mark "as a social
 *     button to link to your GitHub profile or project", in white, black or grey. The logos of Apple, Microsoft,
 *     Google (Android), Oracle (Java), Cloudflare, the PHP Group and the FreeBSD Foundation are not used: their owners
 *     ask for a written licence or set conditions; generic icons say the same thing.
 * tests/font-awesome-copy-browser-test.js checks in Chromium that no class of the style sheet gives U+E861.
 *
 * Anywhere (it reads the sources): java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.FontAwesomeCopyTest
 */
public class FontAwesomeCopyTest {

    static final Path FA = Path.of("src/main/resources/fa");
    static final String HEADER = "/*!\n * Font Awesome Free 7.3.1 by @fontawesome - https://fontawesome.com\n"
            + " * License - https://fontawesome.com/license/free (Icons: CC BY 4.0, Fonts: SIL OFL 1.1, Code: MIT License)\n"
            + " * Copyright 2026 Fonticons, Inc.\n */";
    /** The files of the copy and their SHA-256: the CSS without the rule for U+E861, the rest stock. */
    static final Map<String, String> HASHES = new TreeMap<>(Map.of(
            "css/all.min.css", "c1e15861941ab9feb60a12348aeaa73618e52ddeca5f1c605d33dc507d1ee61b",
            "LICENSE.txt", "20c6f40715a567c97b80f6944beb8bb325835cab47ea7dcab89ee3b8e077eced",
            "webfonts/fa-brands-400.woff2", "ff66d1cfb67dbe3da432bbe36572cabfa4eef0e591303c2cba111474ba1d15bc",
            "webfonts/fa-regular-400.woff2", "f4722d10b9e1b41eefe3b51a026312ee1970edb7782f94b0080d3d475945734c",
            "webfonts/fa-solid-900.woff2", "24e5fae26b41c08b2df81c91669f5aaae71d81a84a4713fc56b5c621b78dd456",
            "webfonts/fa-v4compatibility.woff2", "c776ee1f1fe21cd72195e91de7afd5c9dbd007e9d06016254d65fbcc091398ca"));
    /** The one link a brand icon may stand next to: our repository on GitHub. */
    static final String REPO = "https://github.com/DaemoxCP/DaemoxCP-mail";
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The style sheet ==");
        String css = Files.readString(FA.resolve("css/all.min.css"));
        check("Font Awesome's own header first, the attribution its licence asks for", css.startsWith(HEADER));
        String lower = css.toLowerCase();
        check("no rule for U+E861", !lower.contains("e861"));
        check("the icons the panel uses still there (GitHub, the mug, the cubes, the user)", css.contains(".fa-github{--fa:\"\\f09b\"}")
                && css.contains(".fa-mug-hot{--fa:\"\\f7b6\"}") && css.contains(".fa-cubes{--fa:\"\\f1b3\"}")
                && css.contains(".fa-user,.fa-user-alt,.fa-user-large{--fa:\"\\f007\"}"));

        System.out.println("\n== 2. The files ==");
        List<String> files = new ArrayList<>();
        try (Stream<Path> s = Files.walk(FA)) {
            s.filter(Files::isRegularFile).forEach(p -> files.add(FA.relativize(p).toString().replace('\\', '/')));
        }
        files.sort(null);
        check("exactly the six files checked: " + files, files.equals(new ArrayList<>(HASHES.keySet())));
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (Map.Entry<String, String> e : HASHES.entrySet()) {
            Path p = FA.resolve(e.getKey());
            String got = Files.exists(p) ? HexFormat.of().formatHex(sha.digest(Files.readAllBytes(p))) : "missing";
            check(e.getKey() + " is the copy checked (" + got.substring(0, Math.min(16, got.length())) + ")", got.equals(e.getValue()));
        }

        System.out.println("\n== 3. Every icon the panel names is in the copy ==");
        TreeSet<String> rules = new TreeSet<>();
        Matcher r = Pattern.compile("\\.(fa-[a-z0-9-]+)(?=[,{:.\\[ >)])").matcher(css);
        while (r.find()) rules.add(r.group(1));
        TreeSet<String> named = new TreeSet<>();
        List<String> without = new ArrayList<>();
        Pattern cls = Pattern.compile("(?<![a-z0-9-])(fa-[a-z0-9]+(?:-[a-z0-9]+)*)(?![a-z0-9-])");
        List<String> asks = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main"))) {
            for (Path p : s.filter(Files::isRegularFile).sorted().toList()) {
                String n = p.toString();
                if (n.startsWith(FA.toString()) || !(n.endsWith(".java") || n.endsWith(".html") || n.endsWith(".js")
                        || n.endsWith(".css") || n.endsWith(".json"))) continue;
                String t = Files.readString(p);
                Matcher m = cls.matcher(t);
                while (m.find()) if (named.add(m.group(1)) && !rules.contains(m.group(1))) without.add(m.group(1) + " (" + p.getFileName() + ")");
                String low = t.toLowerCase();
                if (low.contains("\\e861") || low.contains("&#xe861;")) asks.add(p.toString());
            }
        }
        check(named.size() + " Font Awesome classes named by the panel, each with its rule in the copy"
                + (without.isEmpty() ? "" : ": not " + without), named.size() > 100 && without.isEmpty());
        check("nothing asks for U+E861 by its code" + (asks.isEmpty() ? "" : ": " + asks), asks.isEmpty());

        System.out.println("\n== 4. Brand icons: only GitHub's, on the link to our repository ==");
        Pattern brand = Pattern.compile("\\bfa(?:b|-brands)\\b[^\"'<>]*?\\b(fa-[a-z0-9-]+)|\\b(fa-[a-z0-9-]+)\\b[^\"'<>]*?\\bfa(?:b|-brands)\\b");
        TreeSet<String> brands = new TreeSet<>();
        List<String> githubElsewhere = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main"))) {
            for (Path p : s.filter(Files::isRegularFile).sorted().toList()) {
                String n = p.toString();
                if (n.startsWith(FA.toString()) || !(n.endsWith(".java") || n.endsWith(".html") || n.endsWith(".js")
                        || n.endsWith(".css") || n.endsWith(".json"))) continue;
                for (String line : Files.readString(p).split("\n")) {
                    Matcher m = brand.matcher(line);
                    while (m.find()) {
                        String icon = m.group(1) != null ? m.group(1) : m.group(2);
                        brands.add(icon + " (" + p.getFileName() + ")");
                        if (icon.equals("fa-github") && !line.contains(REPO)) githubElsewhere.add(p.getFileName().toString());
                    }
                }
            }
        }
        check("the brand icons used: " + brands, !brands.isEmpty() && brands.stream().allMatch(b -> b.startsWith("fa-github ")));
        check("  GitHub's only next to the link to our repository (" + REPO + ")"
                + (githubElsewhere.isEmpty() ? "" : ": not in " + githubElsewhere), githubElsewhere.isEmpty());

        System.out.println("\n" + (failed == 0 ? "ALL PASSED" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
