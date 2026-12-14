package org.daemoxcp.mail.i18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The pages escape text for HTML with one function, escHtml, the one I18n gives every page with t(). On 14/12/2026 the
 * pages had 27 helpers of their own under 24 names (escapeHtml, escapeHtmlBl, escMbx, updEsc...), most of them without
 * the quotes, so a value in an attribute could close it; and Home and the Settings card called escapeHtml, which their
 * pages do not define: Home's line for the webmail's name never came, the card's save ended with an error.
 *
 * <p>Read here, in src/main/resources/pages (every .js and .html, at least 100 files, or the test fails): no function
 * that escapes HTML by itself (a text node read back as innerHTML, or "&amp;" put by hand), and none of the 24 old
 * names. And escHtml itself, in I18n's T_FUNCTIONS, by its text: the five characters, the ampersand first, null and
 * undefined as no text.
 *
 * <p>Anywhere (it only reads files), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.OneHtmlEscaperTest
 */
public class OneHtmlEscaperTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** A helper of a page's own: a text node read back as HTML, or the ampersand replaced by hand. */
    static final Pattern OWN_ESCAPER = Pattern.compile("\\.textContent\\s*=[^;]*;\\s*return\\s+[\\w$]+\\.innerHTML"
            + "|replace\\(/&/g,\\s*['\"]&amp;['\"]\\)");
    static final Pattern OLD_NAMES = Pattern.compile("(?<![\\w$.])(escapeHtml|escapeHtmlBl|escapeHtmlCf|escapeHtmlUb"
            + "|escapeHtmlCav|escapeHtmlPermaban|paliasEscape|escCf|escSslCf|escapePathHtml|updEsc|homeEsc|adEsc|escDom"
            + "|escMbx|escSieve|paEsc|acEsc|stsEsc|repEsc|escAl|escLog|escSearch)\\s*\\(");

    public static void main(String[] args) throws Exception {
        Path pages = Path.of("src/main/resources/pages");
        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.list(pages)) {
            s.filter(p -> p.toString().endsWith(".js") || p.toString().endsWith(".html")).sorted().forEach(files::add);
        }
        System.out.println("== The pages' scripts (" + files.size() + " files) ==");
        check("at least 100 files read (a page folder moved would leave nothing to read)", files.size() >= 100);
        List<String> own = new ArrayList<>(), old = new ArrayList<>();
        for (Path f : files) {
            String text = Files.readString(f);
            Matcher m = OWN_ESCAPER.matcher(text);
            while (m.find()) own.add(f.getFileName() + ":" + line(text, m.start()));
            m = OLD_NAMES.matcher(text);
            while (m.find()) old.add(f.getFileName() + ":" + line(text, m.start()) + " " + m.group(1));
        }
        check("no page escapes HTML with a function of its own" + (own.isEmpty() ? "" : ": " + own), own.isEmpty());
        check("no page calls an escaper that is gone" + (old.isEmpty() ? "" : ": " + old), old.isEmpty());

        System.out.println("\n== escHtml, the one every page has ==");
        String i18n = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/i18n/I18n.java"));
        int at = i18n.indexOf("function escHtml(text)");
        String body = at < 0 ? "" : i18n.substring(at, i18n.indexOf("}", at));
        check("I18n's T_FUNCTIONS has it", at >= 0);
        check("null and undefined are no text", body.contains("text == null ? '' : text"));
        for (String[] c : new String[][] {{"&", "&amp;"}, {"<", "&lt;"}, {">", "&gt;"}, {"\"", "&quot;"}, {"'", "&#39;"}})
            check(c[0] + " becomes " + c[1], body.contains(c[1]));
        check("the ampersand first (or the others would be escaped twice)",
                body.indexOf("&amp;") >= 0 && body.indexOf("&amp;") < body.indexOf("&lt;"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static int line(String text, int index) {
        int n = 1;
        for (int i = 0; i < index; i++) if (text.charAt(i) == '\n') n++;
        return n;
    }
}
