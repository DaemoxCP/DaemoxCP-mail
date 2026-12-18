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
 * The stock package carries the brand icon of an AI product (U+E861). The panel never used it, and a product's logo
 * has no place in the panel (only the logos of what the panel links to: GitHub). So, since
 * 21/11/2026, its rule is out of all.min.css and its drawing out of fa-brands-400.woff2 (removed with fontTools: the
 * other 582 icons of the font keep their code, drawing and width, compared one by one, and the names table is the
 * same). The other three fonts are the stock ones.
 *
 *  1. all.min.css keeps Font Awesome's own header (the attribution its licence asks for) and has no rule for U+E861.
 *  2. Each file is the one checked (SHA-256): a new copy of Font Awesome must go through the same removal, and this
 *     test is where its new hashes are written.
 *  3. Every Font Awesome class the panel names has its rule in the copy: a page asking for the removed icon (or for
 *     an icon misspelled) is found here.
 * tests/font-awesome-copy-browser-test.js shows in Chromium that the font no longer draws it.
 *
 * Anywhere (it reads the sources): java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.FontAwesomeCopyTest
 */
public class FontAwesomeCopyTest {

    static final Path FA = Path.of("src/main/resources/fa");
    static final String HEADER = "/*!\n * Font Awesome Free 7.3.1 by @fontawesome - https://fontawesome.com\n"
            + " * License - https://fontawesome.com/license/free (Icons: CC BY 4.0, Fonts: SIL OFL 1.1, Code: MIT License)\n"
            + " * Copyright 2026 Fonticons, Inc.\n */";
    /** The files of the copy and their SHA-256: the CSS and the brands font without U+E861, the others stock. */
    static final Map<String, String> HASHES = new TreeMap<>(Map.of(
            "css/all.min.css", "c1e15861941ab9feb60a12348aeaa73618e52ddeca5f1c605d33dc507d1ee61b",
            "webfonts/fa-brands-400.woff2", "65c2fb42ced75973a3a31bbf84423ed091af54b2737243d218ba493087248be0",
            "webfonts/fa-regular-400.woff2", "f4722d10b9e1b41eefe3b51a026312ee1970edb7782f94b0080d3d475945734c",
            "webfonts/fa-solid-900.woff2", "24e5fae26b41c08b2df81c91669f5aaae71d81a84a4713fc56b5c621b78dd456",
            "webfonts/fa-v4compatibility.woff2", "c776ee1f1fe21cd72195e91de7afd5c9dbd007e9d06016254d65fbcc091398ca"));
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
        check("exactly the five files checked: " + files, files.equals(new ArrayList<>(HASHES.keySet())));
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

        System.out.println("\n" + (failed == 0 ? "ALL PASSED" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
