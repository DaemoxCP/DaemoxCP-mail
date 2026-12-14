package org.daemoxcp.mail.content;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * What a screen reader needs from the pages' HTML, read in their sources: icons out of its way, a name for every button
 * that is only an icon, a label for every field, a scope for every table header and a caption for every table.
 *
 * <p>A Font Awesome icon is a picture drawn by the style sheet: a screen reader that reaches it reads a private character
 * or nothing, and where the icon has a title and a hidden text beside it, both. So every icon is aria-hidden="true",
 * with its meaning written next to it, or it is a picture with its own name (role="img" and aria-label). On 14/12/2026
 * nineteen were neither (the yes and no of autoconfig and MTA-STS, the alerts of the DKIM check, the sections of the
 * compatibility report, the Cloudflare token's eye, the jails' refresh, whose button had no name either).
 *
 * <p>Read here: every {@code <i class="fa...">} written in src/main/resources/pages (every .js and .html, at least 100
 * files, at least 1,000 icons, or the test fails) and in the HTML the Java builds (src/main/java); and every icon a
 * script makes with createElement('i') or a helper like it ({@code xxEl('i', ...)}) gets aria-hidden within the next
 * three lines.
 *
 * <p>A button with nothing inside but icons is read as "button" and nothing else: it has an aria-label (twenty-one had
 * none on 14/12/2026, fifteen of them not even a title: the copy buttons of the mail settings dialog, the password
 * generator's minus and plus). A field (input, select, textarea) has a label tied to it (label for, or inside a label)
 * or an aria-label or aria-labelledby: eight had none (the Sieve filters' selects, the generator's slider, the revealed
 * passwords). Every table header says what it heads (th scope="col", or "row" for the first cell of a body row): 44
 * did not. Every table has a name, its caption (visually hidden where a heading already shows it), right after the
 * tag: 83 had none; a table a script makes gets its aria-label within three lines. In a table of names and values the
 * name that opens a row is its header (th scope="row"): 97 were plain cells in bold. The shared password field (password-field.html, its id given by PanelContent.passwordField) is labelled
 * by the page that puts it: each id given there needs a label for. A field's help text (form-text) has an id that the
 * field names in aria-describedby: five did not.
 *
 * <p>Anywhere (it only reads files), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageAccessibilityTest
 */
public class PageAccessibilityTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** An icon written as HTML, in a page ({@code "}) or in a Java string ({@code \"}). */
    static final Pattern ICON = Pattern.compile("<i class=\\\\?\"fa[srb]? [^>]*>");
    static final Pattern MADE = Pattern.compile("createElement\\(['\"]i['\"]\\)|\\w+El\\(['\"]i['\"],");

    public static void main(String[] args) throws Exception {
        List<Path> pages = new ArrayList<>();
        try (Stream<Path> s = Files.list(Path.of("src/main/resources/pages"))) {
            s.filter(p -> p.toString().endsWith(".js") || p.toString().endsWith(".html")).sorted().forEach(pages::add);
        }
        List<Path> javas = new ArrayList<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            s.filter(p -> p.toString().endsWith(".java")).sorted().forEach(javas::add);
        }
        System.out.println("== The icons written (" + pages.size() + " page files, " + javas.size() + " Java files) ==");
        check("at least 100 page files read", pages.size() >= 100);
        int icons = 0;
        List<String> bare = new ArrayList<>();
        List<Path> all = new ArrayList<>(pages);
        all.addAll(javas);
        for (Path f : all) {
            String text = Files.readString(f);
            Matcher m = ICON.matcher(text);
            while (m.find()) {
                icons++;
                String tag = m.group().replace("\\\"", "\"");
                boolean hidden = tag.contains("aria-hidden=\"true\"");
                boolean named = tag.contains("role=\"img\"") && tag.contains("aria-label=\"");
                if (!hidden && !named) bare.add(f.getFileName() + ":" + line(text, m.start()) + " " + tag);
            }
        }
        check("at least 1,000 icons found (" + icons + ")", icons >= 1000);
        check("each hidden from screen readers or a picture with its name" + (bare.isEmpty() ? "" : ": " + bare),
                bare.isEmpty());

        System.out.println("\n== The icons a script makes ==");
        int made = 0;
        List<String> madeBare = new ArrayList<>();
        for (Path f : pages) {
            String text = Files.readString(f);
            String[] lines = text.split("\n", -1);
            Matcher m = MADE.matcher(text);
            while (m.find()) {
                made++;
                int at = line(text, m.start());
                StringBuilder next = new StringBuilder();
                for (int i = at - 1; i < Math.min(lines.length, at + 3); i++) next.append(lines[i]).append('\n');
                if (!next.toString().contains("aria-hidden")) madeBare.add(f.getFileName() + ":" + at);
            }
        }
        check("at least 5 found (" + made + ")", made >= 5);
        check("each gets aria-hidden" + (madeBare.isEmpty() ? "" : ": " + madeBare), madeBare.isEmpty());

        System.out.println("\n== Buttons that are only an icon ==");
        int iconButtons = 0;
        List<String> unnamed = new ArrayList<>();
        Pattern button = Pattern.compile("<button\\b([^>]*)>(.*?)</button>", Pattern.DOTALL);
        for (Path f : pages) {
            String text = Files.readString(f);
            Matcher m = button.matcher(text);
            while (m.find()) {
                String rest = m.group(2).replaceAll("<i [^>]*></i>", "").replaceAll("'\\s*\\+\\s*'|\\\\n|\\s+", "");
                if (!rest.isEmpty() && !rest.equals("''")) continue;
                iconButtons++;
                if (!m.group(1).contains("aria-label")) unnamed.add(f.getFileName() + ":" + line(text, m.start()));
            }
        }
        check("at least 80 found (" + iconButtons + ")", iconButtons >= 80);
        check("each has an aria-label" + (unnamed.isEmpty() ? "" : ": " + unnamed), unnamed.isEmpty());

        System.out.println("\n== Fields ==");
        java.util.Set<String> labelled = new java.util.HashSet<>();
        Pattern labelFor = Pattern.compile("<label[^>]*\\bfor=\"([^\"]+)\"|htmlFor\\s*=\\s*'([^']+)'");
        for (Path f : pages) {
            Matcher m = labelFor.matcher(Files.readString(f));
            while (m.find()) labelled.add(m.group(1) != null ? m.group(1) : m.group(2));
        }
        Pattern field = Pattern.compile("<(input|select|textarea)\\b([^>]*)>");
        Pattern type = Pattern.compile("type=\"([^\"]+)\"");
        Pattern id = Pattern.compile("\\bid=\"([^\"]+)\"");
        int fields = 0;
        List<String> bareFields = new ArrayList<>();
        for (Path f : pages) {
            String text = Files.readString(f);
            Matcher m = field.matcher(text);
            while (m.find()) {
                String attrs = m.group(2);
                Matcher t = type.matcher(attrs);
                if (t.find() && List.of("hidden", "submit", "button", "reset").contains(t.group(1))) continue;
                fields++;
                if (attrs.contains("aria-label") || attrs.contains("aria-labelledby")) continue;
                Matcher i = id.matcher(attrs);
                if (i.find() && (labelled.contains(i.group(1)) || i.group(1).contains("%"))) continue;
                String back = text.substring(Math.max(0, m.start() - 400), m.start());
                if (back.lastIndexOf("<label") > back.lastIndexOf("</label>")) continue;
                bareFields.add(f.getFileName() + ":" + line(text, m.start()));
            }
        }
        check("at least 150 fields found (" + fields + ")", fields >= 150);
        check("each has a label" + (bareFields.isEmpty() ? "" : ": " + bareFields), bareFields.isEmpty());
        String content = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/content/PanelContent.java"));
        Matcher shared = Pattern.compile("passwordField\\(\"([A-Za-z0-9_]+)\"").matcher(content);
        List<String> sharedIds = new ArrayList<>(), sharedBare = new ArrayList<>();
        while (shared.find()) {
            sharedIds.add(shared.group(1));
            if (!labelled.contains(shared.group(1))) sharedBare.add(shared.group(1));
        }
        check("the shared password field: each id PanelContent gives it has a label for " + sharedIds
                + (sharedBare.isEmpty() ? "" : ", not " + sharedBare), !sharedIds.isEmpty() && sharedBare.isEmpty());

        System.out.println("\n== Table headers ==");
        int headers = 0;
        List<String> noScope = new ArrayList<>();
        Matcher th;
        for (Path f : all) {
            String text = Files.readString(f);
            th = Pattern.compile("<th\\b([^>]*)>").matcher(text);
            while (th.find()) {
                headers++;
                if (!th.group(1).contains("scope=")) noScope.add(f.getFileName() + ":" + line(text, th.start()));
            }
        }
        check("at least 100 found (" + headers + ")", headers >= 100);
        check("each says what it heads (scope: col or row)" + (noScope.isEmpty() ? "" : ": " + noScope), noScope.isEmpty());

        // A table's name: a caption as its first child (right after the tag, maybe across a string's ' + ' or " + "),
        // or an aria-label or aria-labelledby on the tag. Layout tables (role="presentation") have none. The emails
        // (PanelMail) are not pages: each of their tables sits under its section's heading.
        System.out.println("\n== Tables ==");
        int tables = 0;
        List<String> noCaption = new ArrayList<>();
        Pattern table = Pattern.compile("<table\\b([^>]*)>");
        for (Path f : all) {
            if (f.getFileName().toString().equals("PanelMail.java")) continue;
            String text = Files.readString(f);
            Matcher m = table.matcher(text);
            while (m.find()) {
                String tag = m.group(1).replace("\\\"", "\"");
                if (tag.contains("role=\"presentation\"")) continue;
                // "<table>" in a comment (pf's syntax, in Fail2banPfCheck and WebProtection) is not a table
                String lineText = text.substring(text.lastIndexOf('\n', m.start()) + 1, m.start()).trim();
                if (lineText.startsWith("//") || lineText.startsWith("*") || lineText.startsWith("#")) continue;
                tables++;
                String after = text.substring(m.end(), Math.min(text.length(), m.end() + 120));
                boolean named = after.replaceFirst("^(\\\\n|[\"']\\s*\\+\\s*[\"']|\\s)*", "").startsWith("<caption")
                        || tag.contains("aria-label=") || tag.contains("aria-labelledby=");
                if (!named) noCaption.add(f.getFileName() + ":" + line(text, m.start()));
            }
        }
        check("at least 80 found (" + tables + ")", tables >= 80);
        check("each named by its caption (or aria-label)" + (noCaption.isEmpty() ? "" : ": " + noCaption), noCaption.isEmpty());
        // A table a script makes (createElement('table'), xxEl('table', ...)) is named within the next three lines
        List<String> madeUnnamed = new ArrayList<>();
        int madeTables = 0;
        Pattern madeTable = Pattern.compile("createElement\\(['\"]table['\"]\\)|\\w+El\\(['\"]table['\"],");
        for (Path f : pages) {
            List<String> lines = Files.readAllLines(f);
            for (int i = 0; i < lines.size(); i++) {
                if (!madeTable.matcher(lines.get(i)).find()) continue;
                madeTables++;
                String next = String.join("\n", lines.subList(i, Math.min(lines.size(), i + 4)));
                if (!next.contains("'aria-label'") && !next.contains("createCaption(") && !next.contains("'aria-labelledby'"))
                    madeUnnamed.add(f.getFileName() + ":" + (i + 1));
            }
        }
        check("each table a script makes is named (" + madeTables + ")" + (madeUnnamed.isEmpty() ? "" : ": " + madeUnnamed),
                madeTables >= 1 && madeUnnamed.isEmpty());

        // In a table of names and values the name opens the row in bold: that cell is the row's header, so a screen
        // reader says it with the value (th scope="row"), not a cell like the others. 97 were <td><strong> or
        // <td class="fw-bold"> on 14/12/2026.
        System.out.println("\n== Row headers ==");
        String label = "(?:[^<'`]|' \\+ escHtml\\(t\\('[\\w.]+'(?:, \\{[^}]*\\})?\\)\\) \\+ '|\\$\\{escHtml\\(t\\('[\\w.]+'\\)\\)\\}"
                + "|\\{\\{t:[\\w.]+\\}\\}|<i [^>]*></i>)*?";
        Pattern boldFirst = Pattern.compile("<tr[^>]*>(?:\\s|'\\s*\\+\\s*'|\\\\n)*(?:<td[^>]*><strong>" + label
                + "</strong></td>|<td class=\"fw-bold\"[^>]*>" + label + "</td>)");
        List<String> boldCells = new ArrayList<>();
        int rowHeaders = 0;
        for (Path f : all) {
            String text = Files.readString(f);
            Matcher m = boldFirst.matcher(text);
            while (m.find()) boldCells.add(f.getFileName() + ":" + line(text, m.start()));
            rowHeaders += text.split("<th scope=\\\\?\"row\\\\?\"", -1).length - 1;
        }
        check("at least 100 row headers (" + rowHeaders + ")", rowHeaders >= 100);
        check("no row opens with a bold label in a plain cell" + (boldCells.isEmpty() ? "" : ": " + boldCells), boldCells.isEmpty());

        // An action is a button, a link goes somewhere (r9): a link to "#" that runs a script is read as a link, is
        // not pressed by the space bar and, without its preventDefault, takes the page to its top. Ten were, on
        // 14/12/2026: the sign-in's steps, the logout, the mailboxes' menu.
        System.out.println("\n== Actions that are links ==");
        Pattern hashLink = Pattern.compile("href=\\\\?\"#\\\\?\"|<a\\b[^>]*\\bdata-on-click");
        List<String> hashLinks = new ArrayList<>();
        for (Path f : all) {
            String text = Files.readString(f);
            Matcher m = hashLink.matcher(text);
            while (m.find()) hashLinks.add(f.getFileName() + ":" + line(text, m.start()));
        }
        check("no link to \"#\" and no link with an action: a button" + (hashLinks.isEmpty() ? "" : ": " + hashLinks), hashLinks.isEmpty());

        // A field's help text (class form-text) is read with the field only if the field names it in aria-describedby:
        // without, a screen reader that reaches the field never hears it. Five were not tied on 14/12/2026 (the jail's
        // three times and its filter's name, the certificate to paste).
        System.out.println("\n== Help texts ==");
        Pattern help = Pattern.compile("<(?:div|small|p|span)\\b[^>]*\\bclass=\\\\?\"[^\"\\\\]*\\bform-text\\b[^>]*>");
        Pattern idOf = Pattern.compile("\\bid=\\\\?\"([\\w-]+)");
        StringBuilder described = new StringBuilder();
        for (Path f : all) {
            Matcher d = Pattern.compile("aria-describedby=\\\\?\"([^\"\\\\]+)").matcher(Files.readString(f));
            while (d.find()) described.append(' ').append(d.group(1)).append(' ');
        }
        int helps = 0;
        List<String> untied = new ArrayList<>();
        for (Path f : all) {
            String text = Files.readString(f);
            Matcher m = help.matcher(text);
            while (m.find()) {
                helps++;
                Matcher helpId = idOf.matcher(m.group());
                if (!helpId.find() || !described.toString().contains(" " + helpId.group(1) + " "))
                    untied.add(f.getFileName() + ":" + line(text, m.start()));
            }
        }
        check("at least 9 found (" + helps + ")", helps >= 9);
        check("each tied to its field by aria-describedby" + (untied.isEmpty() ? "" : ": " + untied), untied.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static int line(String text, int index) {
        int n = 1;
        for (int i = 0; i < index; i++) if (text.charAt(i) == '\n') n++;
        return n;
    }
}
