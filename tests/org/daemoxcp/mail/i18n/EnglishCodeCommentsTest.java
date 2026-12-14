package org.daemoxcp.mail.i18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Every comment in the code is English: the Java of src/main/java, tests and tools, the pages' scripts, styles and
 * templates, the tests' and tools' shell and Python scripts. Four comments in Italian were put into English by hand on
 * 13/12/2026, and four more were still there the next day (a section heading of PackagePlan, two of its descriptions
 * naming parameters renamed long before, a list of CountryCatalog): nothing looked for them.
 *
 * <p>An Italian word is one of a short list that English does not have, or an accented vowel, or the apostrophe written
 * for an accent ({@code piu'}). A quotation of an Italian text, on purpose (the old texts a migration rewrites, the
 * damage a test looks for), goes between backticks, in {@code {@code ...}} or between double quotes, and is not read.
 * The rename tables of tools/renames are data, old Italian names beside the new ones, and are not read. Strings in the
 * code are not comments: the texts a person reads are FixedTextsTest's, the logs EnglishLogsTest's.
 *
 * <p>Anywhere (it only reads files):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.EnglishCodeCommentsTest
 */
public class EnglishCodeCommentsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Pattern ITALIAN = Pattern.compile("(?iu)\\b(della|delle|degli|dello|nella|nelle|negli|sono|questo|questa"
            + "|questi|quando|senza|ogni|anche|niente|pannello|casella|caselle|che|gli|dal|dalla|dai|sul|sulla|nel|alla|alle"
            + "|perche|cioe|utilita|viene|essere|deve|quello|quella|tutti|tutte|ancora|oppure|invece|allora|pacchetti|pacchetto"
            + "|errore|riga|righe|nuovo|nuova|vecchio|vecchia|solo|sempre|tutto|qui|dove|fatto|cosa|poi|bisogna|funziona"
            + "|utente|utenti|chiave)\\b|\\b(perche|piu|gia|cosi|puo|cioe|utilita|e)' |[àèéìòùÀÈÉÌÒÙ]");
    /** A quotation inside a comment: `...`, {@code ...}, "...". */
    static final Pattern QUOTED = Pattern.compile("`[^`]*`|\\{@code [^}]*\\}|\"[^\"]*\"");

    record Comment(int line, String text) {}

    static final Pattern TRAILING_HASH = Pattern.compile("\\s#\\s");

    /** The comments of Java, JavaScript, CSS and HTML: // and slash-star blocks outside strings, and HTML's. */
    static List<Comment> slashComments(String s, boolean html) {
        List<Comment> out = new ArrayList<>();
        int i = 0, n = s.length();
        int[] lineAt = new int[n + 1];
        for (int k = 0, l = 1; k <= n; k++) { lineAt[k] = l; if (k < n && s.charAt(k) == '\n') l++; }
        while (i < n) {
            if (s.startsWith("\"\"\"", i)) { int j = s.indexOf("\"\"\"", i + 3); i = j < 0 ? n : j + 3; continue; }
            char c = s.charAt(i);
            if (c == '"' || c == '\'' || c == '`') {
                int j = i + 1;
                while (j < n && s.charAt(j) != c && s.charAt(j) != '\n') { if (s.charAt(j) == '\\') j++; j++; }
                i = j + 1;
                continue;
            }
            if (s.startsWith("//", i) && (i == 0 || s.charAt(i - 1) != ':')) {
                int j = s.indexOf('\n', i);
                if (j < 0) j = n;
                out.add(new Comment(lineAt[i], s.substring(i, j)));
                i = j;
                continue;
            }
            String open = s.startsWith("/*", i) ? "/*" : html && s.startsWith("<!--", i) ? "<!--" : null;
            if (open != null) {
                String close = open.equals("/*") ? "*/" : "-->";
                int j = s.indexOf(close, i + open.length());
                j = j < 0 ? n : j + close.length();
                int first = lineAt[i];
                String[] lines = s.substring(i, j).split("\n", -1);
                for (int k = 0; k < lines.length; k++) out.add(new Comment(first + k, lines[k]));
                i = j;
                continue;
            }
            i++;
        }
        return out;
    }

    /** The comments of shell and Python: a line that starts with #, or " # " after code with its quotes closed. */
    static List<Comment> hashComments(String s) {
        List<Comment> out = new ArrayList<>();
        String[] lines = s.split("\n", -1);
        for (int k = 0; k < lines.length; k++) {
            String l = lines[k], t = l.stripLeading();
            if (t.startsWith("#!")) continue;
            if (t.startsWith("#")) { out.add(new Comment(k + 1, t)); continue; }
            // the first " # " with every quote before it closed: one inside quotes is text
            Matcher m = TRAILING_HASH.matcher(l);
            while (m.find()) {
                String before = l.substring(0, m.start());
                if (count(before, '"') % 2 == 0 && count(before, '\'') % 2 == 0) { out.add(new Comment(k + 1, l.substring(m.start()))); break; }
            }
        }
        return out;
    }

    static int count(String s, char c) { int n = 0; for (char x : s.toCharArray()) if (x == c) n++; return n; }

    /** The comment lines of a file with an Italian word outside quotations, as "file:line [word] text". */
    static List<String> italian(String name, String text) {
        boolean hash = name.endsWith(".sh") || name.endsWith(".py");
        List<String> out = new ArrayList<>();
        for (Comment c : hash ? hashComments(text) : slashComments(text, name.endsWith(".html"))) {
            Matcher m = ITALIAN.matcher(QUOTED.matcher(c.text()).replaceAll(" "));
            if (m.find()) out.add(name + ":" + c.line() + " [" + m.group() + "] " + c.text().strip());
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The checks can fail");
        check("an Italian comment is found, the same words in a string are not",
                italian("x.java", "int a = 1; // Solo Italia\nString s = \"// della pagina\";\nchar q = '\"';\n").size() == 1);
        check("a heading with the apostrophe for an accent is found", italian("x.java", "// ===== utilita' =====\n").size() == 1);
        check("an Italian word in a block comment is found, on its own line",
                italian("x.java", "/**\n * The plan\n * on 'pacchetti'.\n */\nclass X {}\n").equals(List.of("x.java:3 [pacchetti] * on 'pacchetti'.")));
        check("a quotation between backticks, {@code} or double quotes is not",
                italian("x.java", "// the old prefix `Creato dal pannello` and {@code gia'} and \"della mail\" became English\n").isEmpty());
        check("an English comment with an accented name is found (accents are not English): write it without",
                italian("x.js", "// café\n").size() == 1);
        check("a shell comment is found, the same words in quotes are not",
                italian("x.sh", "echo 'x # della'  # questo commento\n# nuovo file\n").size() == 2);
        check("an HTML comment is found", italian("x.html", "<p>x</p>\n<!-- della pagina -->\n").size() == 1);
        check("a URL is not a comment", italian("x.js", "const u = 'x'; fetch(\"https://example.test/della\");\nlet v = a//b\n").isEmpty());

        System.out.println("\n== 2. The code's comments");
        List<String> found = new ArrayList<>();
        int files = 0;
        String[][] where = { { "src/main/java", ".java" }, { "src/main/resources/pages", ".js .css .html" },
                { "tests", ".java .js .sh .py" }, { "tools", ".java .sh .py" } };
        for (String[] w : where) {
            List<Path> paths;
            try (Stream<Path> s = Files.walk(Path.of(w[0]))) {
                paths = s.filter(Files::isRegularFile).filter(p -> !p.toString().contains("/renames/"))
                        .filter(p -> { String f = p.getFileName().toString(); int dot = f.lastIndexOf('.');
                            return dot > 0 && (" " + w[1] + " ").contains(" " + f.substring(dot) + " "); })
                        .sorted().toList();
            }
            for (Path p : paths) { files++; found.addAll(italian(p.toString(), Files.readString(p))); }
        }
        check("files read: " + files + " (fewer than 600 means a folder was not found)", files >= 600);
        found.forEach(f -> System.out.println("        " + f));
        check("no comment in Italian (" + found.size() + ")", found.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
