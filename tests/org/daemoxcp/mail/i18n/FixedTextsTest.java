package org.daemoxcp.mail.i18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Every text a person reads in the web panel comes from the language files: no fixed text left in the pages.
 *
 *  1. The page templates (content/*.java): every text between two tags is a {{t:key}}, or a technical name that is
 *     the same in every language (DNS, TTL, MySQL, a command), listed below one by one.
 *  2. The page scripts (pages/*.js and the scripts inside the templates): a sentence a person reads (two words or
 *     more, once tags and attributes are taken away) goes through t(); the technical ones are listed.
 *  3. The attributes a person reads or hears (title, aria-label, placeholder, alt): a {{t:key}}, or an example
 *     value (a domain, a PEM header), listed.
 *  4. The server's answers (src/main/java): a "message", "error" or "warning" written as a fixed sentence, and an
 *     error page with a fixed text (sendJsonError), are not allowed; short codes (too_large) that the page translates
 *     are. The same for a sentence given to a result's message, error or warning field (action.message = "IP " + ip
 *     + " banned"), which the handler puts in the answer as it is (14/12/2026: Fail2ban's bans, starts and reloads
 *     answered in English on an Italian panel). And a sentence in the texts of the report's warnings and of a check
 *     (title, what, where, note, problem, outcome), which reach the page and the email as they are; a name of two
 *     words there is listed.
 *  5. The checks can fail: each one finds the fixed text in a small sample made wrong on purpose.
 *  6. The console (Main and gui/*: the on-screen menu, its windows, and the commands' answers): a window, a label, a
 *     button, a title, a menu item or a dialog never has a fixed text; the console speaks the panel's language.
 *  7. An error written for the page is a ShownException (translated, ErrorText lets it through), never an
 *     IllegalArgumentException or IllegalStateException with I18n.tr inside (ErrorText now keeps those from the page).
 *  8. The raw text of an exception (e.getMessage(): MySQL's, a file's, in English) never goes into a translated text
 *     or a field of an answer: ErrorText.detail(caller, e) instead. Journals, log lines and the console keep it.
 *
 * Logs, operation journals and the output of other programs are not checked: they stay in English, the same for
 * everyone (decided on 19/11/2026). A text that is really technical goes in the lists below, with nothing else.
 *
 * Usage (from the project root):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.FixedTextsTest
 */
public class FixedTextsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    // ---------- 1. text between two tags ----------

    static final Pattern TEXT_NODE = Pattern.compile(">([^<>{}\\n]*\\p{L}{3,}[^<>{}\\n]*)<");
    static final Pattern CODE_LIKE = Pattern.compile("[;=(){}\"]|\\+ |\\.append|return ");

    /** The same in every language: technical names, products, commands, values. */
    static final Set<String> TECHNICAL_TEXT = Set.of(
            "java -jar daemoxcp-mail.jar --create-admin", "Auto", "Record", "Software", "DNS", "PTR", "IPv4", "Proxy",
            "Server", "TTL", "DKIM", "Password", "Email", "Outlook", "iPhone/Mac", "Android", "Microsoft Outlook",
            "993 / SSL-TLS", "587 / STARTTLS", "iPhone / iPad / Mac", "993 / SSL", "Quota", "TXT", "Blacklist",
            "Cloudflare", "date", "MySQL", "session:", "global:", "system:", "daemoxcp-mail-auth", "5 min", "20 min",
            "30 min", "10 min", "HTTP-01 vs DNS-01", "cert.pem", "ca-bundle.crt", "intermediate.crt", "chain.pem", "privkey.pem", "fullchain.pem",
            "openssl rsa -in privkey-encrypted.key -out privkey.pem", "openssl pkcs12 -in cert.pfx -nocerts -nodes -out privkey.pem",
            "openssl pkcs12 -in cert.pfx -nokeys -clcerts -out cert.crt", "openssl pkcs12 -in cert.pfx -nokeys -cacerts -out ca-bundle.crt",
            "Let\\'s Encrypt", "Java:", "SQLite", "root →", "Jail", "ISP", "ASN", "Token", "Dovecot", "Postfix",
            "postfix check:", "Rspamd", "rspamadm configtest:", "Java", "Jar", "daemoxcp_mail_enable", "Userland", "PID",
            "task_timeout", "compatibility_level:", "mail", "TTL:", "Hetzner:", "OVH:", "DigitalOcean:", "Vultr:", "Contabo:",
            // seen since the pages' files are read whole (CLASS-SPLIT.md stage 3): names, and code that looks like text
            "FreeBSD", "Kernel", "freebsd-update", "Fail2ban", "smtpd_delay_reject", "Log:", "OpenSSL", "LTS",
            "0 && deltaMs", "limit ? '",
            // the bans from the terminal (28/12/2026)
            "fail2ban-client get postfix-auth banip --with-time", "fail2ban-client unban 198.51.100.7");

    static List<String> textNodes(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = TEXT_NODE.matcher(src);
        while (m.find()) {
            String text = m.group(1).trim();
            if (text.isEmpty() || text.startsWith("{{") || CODE_LIKE.matcher(text).find()) continue;
            out.add(text + "\t" + file + ":" + line(src, m.start()));
        }
        return out;
    }

    // ---------- 2. sentences in the scripts ----------

    static final Pattern JS_LITERAL = Pattern.compile("(['\"`])((?:\\\\.|(?!\\1).)*?)\\1");
    static final Pattern JS_LITERAL_NO_DOUBLE = Pattern.compile("(['`])((?:\\\\.|(?!\\1).)*?)\\1");
    static final Pattern TRANSLATED_BEFORE = Pattern.compile("\\b(t|tn|tNodes|ipfName)\\(\\s*$");
    static final Pattern NOT_TEXT_BEFORE = Pattern.compile(
            "(querySelector(All)?|getElementById|closest|setAttribute|getAttribute|removeAttribute|classList\\.\\w+|className\\s*=|"
            + "addEventListener|fetch|panelSay|createElement|addrEl|dataset|console\\.(log|warn|error))\\s*\\(?\\s*$");
    static final Pattern WORD = Pattern.compile("\\p{L}{3,}");
    static final Pattern CSS_START = Pattern.compile("^(btn|text|bg|col|row|d|form|badge|small|mb|mt|me|ms|fw|gap|align|flex|card|table|"
            + "alert|spinner|visually|fa|fas|far|fab|list|input|nav|modal|py|px|p|m|w|h|border|rounded|position|lead|font|link|dropdown|touch|upd|"
            + "cert|proc|path|limit|minus|check|times|exclamation|ban|unlock)-?\\b");
    static final Pattern COMMON_WORD = Pattern.compile("\\b(the|and|is|of|to|di|il|la|che|per|non)\\b");

    /** The same in every language: commands, technical names, protocol values. */
    static final Set<String> TECHNICAL_SCRIPT_TEXT = Set.of(
            "OVH:  Manager   Server   IP", "use_secure_urls in Roundcube:", "service daemoxcp_mail rcvar:\\n",
            "fail2ban-client status", "$ fail2ban-client get", "freebsd-update -r", "-RELEASE upgrade",
            "Cloudflare IPv4", "Cloudflare IPv6", "(prefers-color-scheme: dark)", "(prefers-reduced-motion: reduce)", "(min-width: 992px)",
            "SASL.*authentication failed", "dovecot.*auth failed", "\\\\[daemoxcp-mail-auth\\\\] (Found|Ban)",
            "fail2ban.*(Ban |Found )",
            "SSL_accept error|TLS library problem|lost connection after (CONNECT|STARTTLS|EHLO)|http request|non-SMTP command|improper command pipelining",
            "postfix/anvil|max connection", ": (dis)?connect from", "noopener noreferrer",
            "ip.geoip.country ne \"", "ip.geoip.country eq \"", "https://www.openstreetmap.org/?mlat= &mlon= #map=8/ /",
            // the Cloudflare rule "Who can open this panel" makes, its look from outside, and classes
            "not ip.src in {", "(http.host in {\"", "curl -sk -m 8 -o /dev/null https://", "install-check-body flex-grow-1 text-break",
            "4px solid var(--kind-success)", "4px solid var(--kind-warning)", "java -jar daemoxcp-mail.jar --access-code",
            // the update program's commands, shown by the Updates page under how an update ended
            "daemoxcp-mail-update rollback", "daemoxcp-mail-update rollback --full", "daemoxcp-mail-update status");

    /** The comments taken away (CSS and JS blocks, HTML), with their line breaks kept: an Italian «e'» in a comment
     *  is not the end of a script's text. */
    static String withoutComments(String src) {
        StringBuilder b = new StringBuilder(src);
        for (Pattern c : List.of(Pattern.compile("/\\*.*?\\*/", Pattern.DOTALL), Pattern.compile("<!--.*?-->", Pattern.DOTALL))) {
            Matcher m = c.matcher(b.toString());
            while (m.find()) for (int i = m.start(); i < m.end(); i++) if (b.charAt(i) != '\n') b.setCharAt(i, ' ');
        }
        return b.toString();
    }

    /** A piece of code, not a text: a concatenation, a call, a style. */
    static final Pattern CODE_PIECE = Pattern.compile("\\|\\||&&|=>|\\.replace\\(|\\besc\\w*\\(|\" \\+|\\+ \"|=\\s*\"|^\\s*[+)]|[+(]\\s*$|[a-z-]+:\\s*[^;]*;");

    static List<String> scriptTexts(String file, String src, boolean insideJava) {
        List<String> out = new ArrayList<>();
        String[] lines = withoutComments(src).split("\n", -1);
        Pattern literal = insideJava ? JS_LITERAL_NO_DOUBLE : JS_LITERAL;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i], s = line.strip();
            if (s.startsWith("//") || s.startsWith("*") || s.startsWith("/*")) continue;
            if (line.contains("console.")) continue;                              // the browser's console, for developers
            Matcher m = literal.matcher(line);
            while (m.find()) {
                String before = line.substring(0, m.start());
                if (TRANSLATED_BEFORE.matcher(before).find() || NOT_TEXT_BEFORE.matcher(before).find()) continue;
                if (CODE_PIECE.matcher(m.group(2)).find()) continue;
                String text = visible(m.group(2)).strip();
                if (!text.matches("(?s).*\\s.*")) continue;                      // one token: a name, a key, a code
                if (WORD.matcher(text).results().count() < 2) continue;
                if (text.matches("[A-Z0-9_ .]+")) continue;                      // CONFIRMATION WORDS, CODES
                if (text.matches("[A-Za-z_$][\\w$]*\\(.*\\)")) continue;          // an action: addrMail('both', false)
                if (CSS_START.matcher(text).find() && !COMMON_WORD.matcher(text).find()) continue;
                if (text.contains("application/json") || text.contains("use strict") || text.contains("aria-label=")
                        || text.contains("data-on-") || text.contains("data-style=")) continue;
                out.add(text + "\t" + file + ":" + (i + 1));
            }
        }
        return out;
    }

    static String visible(String v) {
        return v.replaceAll("\\$\\{[^}]*\\}", " ").replaceAll("<[^>]*>", " ").replaceAll("^[^<]*>", " ")
                .replaceAll("<[^>]*$", " ").replaceAll("&[a-z]+;|&#\\d+;", " ");
    }

    // ---------- 3. attributes a person reads or hears ----------

    static final Pattern ATTRIBUTE = Pattern.compile("\\b(title|aria-label|placeholder|alt)=\\\\?\"([^\"{\\\\+]*\\p{L}{3,}[^\"{\\\\+]*)\\\\?\"");
    static final Set<String> EXAMPLE_VALUES = Set.of("Proxy/CDN", "example.com", "info", "Jail", "mail.example.com", "webmail.example.com",
            "-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----", "-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----");

    static List<String> attributes(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = ATTRIBUTE.matcher(src);
        while (m.find()) {
            String text = m.group(2).strip();
            if (text.startsWith("-----BEGIN") && text.contains("\n")) continue;   // a PEM over several lines: a value
            out.add(text + "\t" + file + ":" + line(src, m.start()));
        }
        return out;
    }

    // ---------- 4. the server's answers ----------

    static final Pattern FIXED_ANSWER = Pattern.compile("\\.put\\(\"(message|error|warning)\",\\s*\"([^\"]*)\"");
    static final Pattern FIXED_ERROR_PAGE = Pattern.compile("sendJsonError\\([^,]+,\\s*\\d+,\\s*\"");
    /** The texts of the report's warnings and of the checks a page shows: a fixed sentence there reached the page and
     *  the email in English whatever the language. Until 14/12/2026 only message, error and warning were read, and a
     *  sentence planted in a report's warning (CLASS-SPLIT.md stage 4c) passed. A name or a value is fine. */
    static final Pattern FIXED_TEXT_FIELD = Pattern.compile("\\.put\\(\"(title|what|where|note|problem|outcome)\",\\s*\"([^\"]*)\"");
    /** Two words there that are a name, the same in every language. */
    static final Set<String> TECHNICAL_FIELD_TEXT = Set.of("CNAME mta-sts");

    static List<String> answers(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = FIXED_ANSWER.matcher(src);
        while (m.find()) {
            String v = m.group(2);   // a code (too_large) or a sign before a translated text («✅ » + tr(...)) is fine
            if (v.matches(".*\\p{L}.*") && !v.matches("[a-z0-9_]+")) out.add(v + "\t" + file + ":" + line(src, m.start()));
        }
        m = FIXED_ERROR_PAGE.matcher(src);
        while (m.find()) out.add("sendJsonError with a fixed text\t" + file + ":" + line(src, m.start()));
        m = FIXED_TEXT_FIELD.matcher(src);
        while (m.find()) {
            String v = m.group(2);   // a sentence, not a name ("OpenSSL " + version) nor a value ("enforce")
            if (SENTENCE.matcher(v).find() && !TECHNICAL_FIELD_TEXT.contains(v)) out.add(v + "\t" + file + ":" + line(src, m.start()));
        }
        return out;
    }

    /** A result's message, error or warning given a value: "action.message = ...", up to the statement's end. */
    static final Pattern FIXED_FIELD = Pattern.compile("\\b[a-z][A-Za-z0-9_]*\\.(message|error|warning)\\s*=(?!=)\\s*");
    static final Pattern LITERAL = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");
    /** Strings that are not a text: a key, a caller's name for ErrorText, what a comparison looks for. */
    static final Pattern NOT_A_TEXT = Pattern.compile("(I18n\\.tr|ErrorText\\.detail|\\.(contains|equals|equalsIgnoreCase|startsWith|"
            + "endsWith|indexOf|matches|replace|replaceAll|split))\\(\\s*\"(?:[^\"\\\\]|\\\\.)*\"");
    static final Pattern SENTENCE = Pattern.compile("\\p{L}{2,}\\W+\\p{L}{2,}");

    static List<String> fixedFields(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = FIXED_FIELD.matcher(src);
        while (m.find()) {
            String before = src.substring(src.lastIndexOf('\n', m.start()) + 1, m.start()).strip();
            if (before.startsWith("//") || before.startsWith("*")) continue;
            int end = m.end();
            boolean quoted = false;
            for (; end < src.length(); end++) {
                char c = src.charAt(end);
                if (quoted) {
                    if (c == '\\') end++;
                    else if (c == '"') quoted = false;
                } else if (c == '"') quoted = true;
                else if (c == ';') break;
            }
            Matcher l = LITERAL.matcher(NOT_A_TEXT.matcher(src.substring(m.end(), end)).replaceAll("x("));
            while (l.find()) {
                String v = l.group(1);
                // "OK: name → address": a sign before technical values, the same in every language
                if (SENTENCE.matcher(v).find() && !v.startsWith("OK: ")) out.add(v.strip() + "\t" + file + ":" + line(src, m.start()));
            }
        }
        return out;
    }

    // ---------- 6. the console ----------

    /** A text given to the on-screen menu (Lanterna) or as a command's answer, written as a fixed string. */
    static final Pattern CONSOLE_TEXT = Pattern.compile("(new (Label|Button|BasicWindow|Welcome)\\(|Borders\\.(singleLine|doubleLine)\\(|"
            + "\\.set(Title|Text|Description)\\(|showTextInputDialog(WithDefault)?\\(gui,\\s*|addItem\\(|new ConsoleResult\\((true|false),\\s*|"
            + "message\\(gui,\\s*(title,\\s*)?)\"([^\"]*)\"");
    static final Set<String> CONSOLE_EXAMPLES = Set.of("webmail.example.com, roundcube.example.com");
    /** Main and what came out of it (CLASS-SPLIT.md stage 4a), besides gui/: the console and what it starts. */
    static final Set<String> CONSOLE_CLASSES = Set.of("Main.java", "ServerInstallation.java", "RootPartStart.java",
            "WebPartMain.java", "ConsoleCommands.java");

    static List<String> consoleTexts(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = CONSOLE_TEXT.matcher(src);
        while (m.find()) {
            String text = m.group(m.groupCount());
            if (WORD.matcher(text).find() && !CONSOLE_EXAMPLES.contains(text)) out.add(text + "\t" + file + ":" + line(src, m.start()));
        }
        return out;
    }

    // ---------- 7-8. errors ----------

    static final Pattern TRANSLATED_PLAIN_EXCEPTION = Pattern.compile("new (IllegalArgumentException|IllegalStateException)\\(\\s*(org\\.daemoxcp\\.mail\\.i18n\\.)?I18n\\.");
    static final Pattern CATCH_VAR = Pattern.compile("catch\\s*\\(\\s*(?:final\\s+)?[\\w.]+(?:\\s*\\|\\s*[\\w.]+)*\\s+(\\w+)\\s*\\)");
    static final Pattern TO_PAGE = Pattern.compile("I18n\\.tr\\(|errorMessage\\s*=|\\.put\\(\"(error|message|warning|detail|reason|messageText)\"|\\.error\\s*=|\\.message\\s*=");
    static final Pattern NOT_TO_PAGE = Pattern.compile("\\.write\\(|\\.line\\(|journal|log\\.append|out\\.println|err\\.println|LOGGER|\\.log\\(|System\\.(out|err)|logAudit|\\.warning\\(|\\.info\\(|\\.severe\\(|\\.fine\\(");

    static List<String> translatedPlainExceptions(String file, String src) {
        List<String> out = new ArrayList<>();
        Matcher m = TRANSLATED_PLAIN_EXCEPTION.matcher(src);
        while (m.find()) out.add("new " + m.group(1) + "(I18n...)\t" + file + ":" + line(src, m.start()));
        return out;
    }

    /** The statements (split at ; { }) that put a caught exception's raw message towards a page. */
    static List<String> rawDetails(String file, String src) {
        List<String> out = new ArrayList<>();
        Set<String> caught = new TreeSet<>();
        Matcher c = CATCH_VAR.matcher(src);
        while (c.find()) caught.add(c.group(1));
        if (caught.isEmpty()) return out;
        String code = withoutComments(src).replaceAll("(?m)//[^\\n\"]*$", "");
        int start = 0;
        for (int i = 0; i <= code.length(); i++) {
            if (i < code.length() && ";{}".indexOf(code.charAt(i)) < 0) continue;
            String stmt = code.substring(start, Math.min(i + 1, code.length()));
            start = i + 1;
            if (!stmt.contains("getMessage()") || !TO_PAGE.matcher(stmt).find() || NOT_TO_PAGE.matcher(stmt).find()) continue;
            for (String v : caught) {
                if (Pattern.compile("(?<![\\w.])" + v + "\\.getMessage\\(\\)").matcher(stmt).find()) {
                    out.add(v + ".getMessage() towards a page\t" + file + ":" + line(code, i));
                    break;
                }
            }
        }
        return out;
    }

    static int line(String src, int at) {
        int n = 1;
        for (int i = 0; i < at; i++) if (src.charAt(i) == '\n') n++;
        return n;
    }

    static List<Path> files(String dir, String suffix) throws Exception {
        try (Stream<Path> s = Files.walk(Path.of(dir))) {
            return s.filter(p -> p.toString().endsWith(suffix)).sorted().toList();
        }
    }

    /** The findings whose text is not in the allowed set. */
    static List<String> unknown(List<String> findings, Set<String> allowed) {
        List<String> out = new ArrayList<>();
        for (String f : findings) if (!allowed.contains(f.substring(0, f.indexOf('\t')))) out.add(f.replace('\t', ' '));
        return out;
    }

    static List<String> stale(Set<String> allowed, List<String> findings) {
        Set<String> found = new TreeSet<>();
        for (String f : findings) found.add(f.substring(0, f.indexOf('\t')));
        List<String> out = new ArrayList<>();
        for (String a : new TreeSet<>(allowed)) if (!found.contains(a)) out.add(a);
        return out;
    }

    static String show(List<String> list) {
        int max = System.getenv("FIXED_TEXTS_ALL") != null ? Integer.MAX_VALUE : 12;
        return list.isEmpty() ? "" : ": " + String.join(" | ", list.subList(0, Math.min(list.size(), max)))
                + (list.size() > max ? " | … " + (list.size() - max) + " more (FIXED_TEXTS_ALL=1 shows them all)" : "");
    }

    public static void main(String[] a) throws Exception {
        System.out.println("\n== 5. The checks can fail ==");
        check("a fixed text between two tags is found",
                unknown(textNodes("x", "<h2><i class=\"fa\"></i>Mail Server Dashboard</h2><td>DNS</td>"), TECHNICAL_TEXT).size() == 1);
        check("a fixed sentence in a script is found, a translated one and a selector are not",
                unknown(scriptTexts("x", "el.textContent = 'Entropy: none yet';\nel.textContent = t('pw.entropyNone');\n"
                        + "document.querySelector('#a .b c');\n", false), TECHNICAL_SCRIPT_TEXT).size() == 1);
        check("a fixed attribute is found", unknown(attributes("x", "<input placeholder=\"mario rossi\">"), EXAMPLE_VALUES).size() == 1);
        check("a fixed text in a console window, label or menu item is found, a translated one is not",
                consoleTexts("x", "new Label(\"Panel Settings\"); new Button(I18n.tr(\"console.save\"), x); actionListBox.addItem(\"1) \" + a, b);"
                        + " new Welcome(\"Information\", text);").size() == 2);
        check("a translated error thrown as a plain IllegalStateException is found, a ShownException is not",
                translatedPlainExceptions("x", "throw new IllegalStateException(I18n.tr(\"server.a\")); throw ShownException.of(\"server.a\");").size() == 1);
        check("a raw exception text towards a page is found; in a journal it is not",
                rawDetails("x", "try { a(); } catch (Exception e) { r.put(\"error\", e.getMessage()); }\n"
                        + "try { b(); } catch (IOException ex) { job.write(\"failed: \" + ex.getMessage()); }").size() == 1);
        check("a fixed answer of the server is found, a code is not",
                answers("x", "r.put(\"error\", \"Unknown action\"); r.put(\"error\", \"too_large\");"
                        + " sendJsonError(exchange, 400, \"Bad request\");").size() == 2);
        check("a fixed sentence in a report's warning is found; a translated one, a name and a value are not",
                answers("x", "w.put(\"where\", \"Open the Updates page\"); w.put(\"where\", I18n.tr(\"server.rp.a\"));"
                        + " w.put(\"title\", \"CNAME mta-sts\"); w.put(\"what\", \"OpenSSL \" + v); w.put(\"note\", \"enforce\");").size() == 1);
        check("a fixed sentence given to a result's message is found; a translated one, a caller's name, a comparison and"
                + " \"OK: \" are not",
                fixedFields("x", "action.message = \"IP \" + ip + \" banned in jail \" + jail;\n"
                        + "action.message = I18n.tr(\"server.f2bm.reloaded\", Map.of(\"ip\", ip));\n"
                        + "r.error = ErrorText.detail(\"Fail2banManager\", e);\n"
                        + "check.message = m.contains(\"Cannot run program\") ? a : b;\n"
                        + "c.message = \"OK: \" + h + \" → \" + ip;\n").size() == 1);

        System.out.println("\n== 1-3. The pages ==");
        List<String> nodes = new ArrayList<>(), scripts = new ArrayList<>(), attrs = new ArrayList<>();
        for (Path p : files("src/main/java/org/daemoxcp/mail/content", ".java")) {
            String src = Files.readString(p), name = p.getFileName().toString();
            nodes.addAll(textNodes(name, src));
            scripts.addAll(scriptTexts(name, src, true));
            attrs.addAll(attributes(name, src));
        }
        // Every file of pages/: since CLASS-SPLIT.md stage 3 the pages' HTML, styles and scripts are there, no longer in
        // PanelContent's text blocks, and are read the same way (a page's HTML with its inline script as in Java before,
        // where a double quote was Java's).
        int pageFiles = 0;
        for (Path p : files("src/main/resources/pages", "")) {
            String name = p.getFileName().toString();
            // The interpreter of data-on-* (CSP without inline code): its errors go to the browser's console, for
            // whoever writes a page, never to the person using it.
            if (name.equals("panel-actions.js") || !Files.isRegularFile(p)) continue;
            String src = Files.readString(p);
            pageFiles++;
            nodes.addAll(textNodes(name, src));
            scripts.addAll(scriptTexts(name, src, !name.endsWith(".js")));
            attrs.addAll(attributes(name, src));
        }
        check("the pages read: the classes of content/ and " + pageFiles + " files of pages/", pageFiles > 100);
        List<String> n = unknown(nodes, TECHNICAL_TEXT), s = unknown(scripts, TECHNICAL_SCRIPT_TEXT), at = unknown(attrs, EXAMPLE_VALUES);
        check("every text between two tags comes from the language files (" + nodes.size() + " technical ones listed)" + show(n), n.isEmpty());
        check("every sentence in the scripts goes through t() (" + scripts.size() + " technical ones listed)" + show(s), s.isEmpty());
        check("every attribute a person reads or hears comes from the language files (" + attrs.size() + " examples listed)" + show(at), at.isEmpty());
        // The lists hold only what is still in the pages: a text that went away (translated, removed) leaves the list too.
        List<String> stale = new ArrayList<>();
        stale.addAll(stale(TECHNICAL_TEXT, nodes));
        stale.addAll(stale(TECHNICAL_SCRIPT_TEXT, scripts));
        stale.addAll(stale(EXAMPLE_VALUES, attrs));
        check("the lists of technical texts hold only texts still in the pages" + show(stale), stale.isEmpty());

        System.out.println("\n== 4. The server's answers ==");
        List<String> ans = new ArrayList<>();
        for (Path p : files("src/main/java", ".java")) {
            String name = p.toString().replaceFirst("^src/main/java/org/daemoxcp/mail/", ""), src = Files.readString(p);
            ans.addAll(answers(name, src));
            ans.addAll(fixedFields(name, src));
        }
        List<String> shown = new ArrayList<>();
        for (String f : ans) shown.add(f.replace('\t', ' '));
        check("no answer of the server is a fixed sentence" + show(shown), ans.isEmpty());
        // The list of names holds only names still written there.
        List<String> staleNames = new ArrayList<>();
        for (String t : new TreeSet<>(TECHNICAL_FIELD_TEXT)) {
            boolean there = false;
            for (Path p : files("src/main/java", ".java")) {
                Matcher f = FIXED_TEXT_FIELD.matcher(Files.readString(p));
                while (f.find() && !there) there = f.group(2).equals(t);
                if (there) break;
            }
            if (!there) staleNames.add(t);
        }
        check("the list of names in a report's or a check's texts holds only names still there" + show(staleNames), staleNames.isEmpty());

        System.out.println("\n== 6. The console ==");
        List<String> console = new ArrayList<>();
        // Main and the classes that came out of it (CLASS-SPLIT.md stage 4a): the menu, the installation, the start, the
        // console's commands
        int consoleClasses = 0;
        for (String name : CONSOLE_CLASSES) {
            Path p = Path.of("src/main/java/org/daemoxcp/mail/" + name);
            if (!Files.isRegularFile(p)) continue;
            console.addAll(consoleTexts(name, Files.readString(p)));
            consoleClasses++;
        }
        check("the console's classes read: " + consoleClasses + " of " + CONSOLE_CLASSES.size(), consoleClasses == CONSOLE_CLASSES.size());
        for (Path p : files("src/main/java/org/daemoxcp/mail/gui", ".java")) console.addAll(consoleTexts(p.getFileName().toString(), Files.readString(p)));
        List<String> c = new ArrayList<>();
        for (String f : console) c.add(f.replace('\t', ' '));
        check("every window, label, button, title and menu item of the console comes from the language files" + show(c), console.isEmpty());

        System.out.println("\n== 7-8. Errors ==");
        List<String> plain = new ArrayList<>(), raw = new ArrayList<>();
        for (Path p : files("src/main/java", ".java")) {
            String name = p.toString().replaceFirst("^src/main/java/org/daemoxcp/mail/", ""), src = Files.readString(p);
            plain.addAll(translatedPlainExceptions(name, src));
            // the console shows its administrator the raw detail; ErrorText is where the detail is turned into text
            if (CONSOLE_CLASSES.contains(name) || name.startsWith("gui/") || name.equals("util/ErrorText.java")) continue;
            raw.addAll(rawDetails(name, src));
        }
        List<String> pl = new ArrayList<>(), rw = new ArrayList<>();
        for (String f : plain) pl.add(f.replace('\t', ' '));
        for (String f : raw) rw.add(f.replace('\t', ' '));
        check("every translated error for the page is a ShownException" + show(pl), plain.isEmpty());
        check("no raw exception text goes towards a page (ErrorText.detail instead)" + show(rw), raw.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
