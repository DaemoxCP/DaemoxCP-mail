package org.daemoxcp.mail.util;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.PasskeyService;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * The text of an exception that reaches a page (finding 231): only the panel's own messages pass; for any other
 * exception the page reads a generic text and the panel log gets the exception.
 *
 * <p>Before, the routes put {@code e.getMessage()} of any exception in the answer: a duplicate in MySQL showed the
 * page the table and key, a missing file its path, a broken JSON the name of the key.
 * <ul>
 *   <li>ShownException (an error written for the page, already translated): its text, nothing in the log;</li>
 *   <li>PasskeyException: the text of the key it carries;</li>
 *   <li>IllegalArgumentException and IllegalStateException with a message written by hand, or wrapping another
 *       exception: the generic text, and the log (until 19/11/2026 their message passed, often an English text
 *       written in the code, or a wrapped exception's class and path, in the Italian pages too);</li>
 *   <li>InvalidPathException, NumberFormatException, an IOException with a path, an SQLException naming a table, a
 *       NullPointerException, no message at all: the generic text, and one WARNING line in the log with the route's
 *       method and the whole exception;</li>
 *   <li>a MySQL duplicate (1062), also wrapped in another exception: "it already exists", without the key;</li>
 *   <li>detail(): the same choice, for a text that frames the error ({error}).</li>
 * </ul>
 * And in the sources: no route answer of SSLMailServer and no "success" answer of UpdateManager puts
 * {@code getMessage()} by itself any more.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ErrorTextTest
 */
public class ErrorTextTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final List<LogRecord> LOGGED = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        Logger logger = Logger.getLogger(ErrorText.class.getName());
        logger.addHandler(new Handler() {
            @Override public void publish(LogRecord r) { LOGGED.add(r); }
            @Override public void flush() {}
            @Override public void close() {}
        });
        String generic = I18n.tr("server.requestFailed");
        String inLog = I18n.tr("server.detailsInLog");
        String exists = I18n.tr("server.alreadyExists");
        check("the three texts exist in English (" + generic + " | " + inLog + " | " + exists + ")",
                !generic.equals("server.requestFailed") && !inLog.equals("server.detailsInLog") && !exists.equals("server.alreadyExists"));

        System.out.println("\n== The panel's own messages pass, translated");
        LOGGED.clear();
        String shown = I18n.tr("server.badIp");
        check("ShownException: its translated text (" + shown + ")", !shown.equals("server.badIp")
                && ErrorText.forPage("handleX", ShownException.of("server.badIp")).equals(shown));
        check("ShownException.Argument (an IllegalArgumentException, as the callers catch it): its translated text",
                ErrorText.forPage("handleX", ShownException.Argument.of("server.badIp")).equals(shown)
                && ShownException.Argument.of("server.badIp") instanceof IllegalArgumentException);
        String withValue = I18n.tr("server.convert.maxDest", java.util.Map.of("n", "10"));
        check("ShownException with a {value}: the text with the value", ErrorText.forPage("handleX",
                ShownException.of("server.convert.maxDest", java.util.Map.of("n", "10"))).equals(withValue) && withValue.contains("10"));
        String passkey = I18n.tr("server.passkey.expired");
        check("PasskeyException: the text of its key (" + passkey + ")", !passkey.equals("server.passkey.expired")
                && ErrorText.forPage("handleX", new PasskeyService.PasskeyException("server.passkey.expired")).equals(passkey));
        check("detail() of the same: the text", ErrorText.detail("handleX", ShownException.of("server.badIp")).equals(shown));
        check("  nothing in the log", LOGGED.isEmpty());

        System.out.println("\n== A text written by hand in the code does not reach the page");
        LOGGED.clear();
        check("IllegalArgumentException with an English text: the generic text",
                ErrorText.forPage("handleX", new IllegalArgumentException("The address is not valid")).equals(generic));
        check("IllegalStateException with an English text: the generic text",
                ErrorText.forPage("handleX", new IllegalStateException("Another update is running")).equals(generic));
        check("IllegalStateException wrapping an IOException with a path: in detail(), «" + inLog + "»",
                ErrorText.detail("handleX", new IllegalStateException(new java.io.IOException("/root/secret: denied"))).equals(inLog));
        check("  each one in the log", LOGGED.size() == 3);

        System.out.println("\n== Anything else: the generic text, and the log");
        Object[][] hidden = {
                {"an IOException with a path", new IOException("/usr/local/etc/daemoxcp-mail/secrets.json: Permission denied"), "/usr/local/etc"},
                {"an SQLException naming a table", new SQLException("Table 'daemoxcp_mail.virtual_users' doesn't exist", "42S02", 1146), "virtual_users"},
                {"an InvalidPathException (a subtype of IllegalArgumentException)", new InvalidPathException("/var/mail/\0x", "Nul character not allowed"), "/var/mail"},
                {"a NumberFormatException (a subtype of IllegalArgumentException)", new NumberFormatException("For input string: \"12a\""), "12a"},
                {"a NullPointerException", new NullPointerException("Cannot invoke \"org.json.JSONObject.optString(String)\""), "org.json"},
                {"an IllegalArgumentException without a message", new IllegalArgumentException(), "IllegalArgumentException"},
        };
        for (Object[] h : hidden) {
            LOGGED.clear();
            Exception e = (Exception) h[1];
            String text = ErrorText.forPage("handleApiMailboxes", e);
            check(h[0] + ": the generic text", text.equals(generic) && !text.contains((String) h[2]));
            check("  one WARNING line with the method and the exception", LOGGED.size() == 1
                    && LOGGED.get(0).getLevel().getName().equals("WARNING")
                    && LOGGED.get(0).getMessage().contains("[handleApiMailboxes]") && LOGGED.get(0).getThrown() == e);
        }
        LOGGED.clear();
        String framed = I18n.tr("server.errorWith", java.util.Map.of("error", ErrorText.detail("handleApiSsl", new IOException("/root/.acme.sh: not found"))));
        check("detail() inside a framing text: the frame and \"" + inLog + "\" (" + framed + ")",
                framed.contains(inLog) && !framed.contains("/root") && LOGGED.size() == 1);

        System.out.println("\n== A MySQL duplicate: it already exists");
        LOGGED.clear();
        SQLException dup = new SQLIntegrityConstraintViolationException("Duplicate entry 'a@example.test' for key 'mailboxes.email'", "23000", 1062);
        check("the duplicate itself", ErrorText.forPage("handleApiMailboxes", dup).equals(exists));
        check("wrapped in a RuntimeException", ErrorText.forPage("handleApiMailboxes", new RuntimeException("insert failed", dup)).equals(exists));
        check("in detail()", ErrorText.detail("handleApiMailboxes", dup).equals(exists));
        check("  never the key nor the address, nothing in the log", LOGGED.isEmpty() && !exists.contains("mailboxes.email"));
        check("another integrity error (a foreign key, 1452): the generic text",
                ErrorText.forPage("handleApiAliases", new SQLIntegrityConstraintViolationException("Cannot add or update a child row", "23000", 1452)).equals(generic));

        System.out.println("\n== In the sources");
        List<String> bare = new ArrayList<>();
        // The routes' answers: SSLMailServer and, since its split (CLASS-SPLIT.md stage 2), the classes of its handlers
        List<Path> webserver;
        try (var files = Files.list(Path.of("src/main/java/org/daemoxcp/mail/webserver"))) {
            webserver = files.filter(f -> f.getFileName().toString().equals("SSLMailServer.java") || f.toString().endsWith(".java")
                    && read(f).contains("Split out of {@link SSLMailServer}")).sorted().toList();
        }
        check("the server and the classes of its handlers read (" + webserver.size() + ")", webserver.size() >= 15);
        for (Path f : webserver) {
            String[] server = read(f).split("\n");
            String name = f.getFileName().toString().replace(".java", "");
            for (int i = 0; i < server.length; i++) {
                String l = server[i];
                if (!l.contains("getMessage()") || l.contains("LOGGER") || l.contains("System.") || l.contains(".append(")) continue;
                if (l.contains(".put(") || l.contains("sendJsonError(")) bare.add(name + ":" + (i + 1));
            }
        }
        // The jobs' answers: UpdateManager and, since its split (CLASS-SPLIT.md stage 1), the classes that came out of it,
        // so every class of system wherever the code goes
        List<Path> system;
        try (var files = Files.list(Path.of("src/main/java/org/daemoxcp/mail/system"))) {
            system = files.filter(f -> f.toString().endsWith(".java")).sorted().toList();
        }
        check("the system classes read (" + system.size() + ")", system.size() > 33);
        for (Path f : system) {
            String[] lines = Files.readString(f).split("\n");
            String name = f.getFileName().toString().replace(".java", "");
            for (int i = 0; i < lines.length; i++) {
                String l = lines[i];
                if (l.contains("getMessage()") && l.contains("\"success\"")) bare.add(name + ":" + (i + 1));
                if (l.contains("getMessage()") && i > 0 && lines[i - 1].contains("\"success\", false") && l.contains(".put(\""))
                    bare.add(name + ":" + (i + 1));
            }
        }
        check("no route answer puts getMessage() by itself " + bare, bare.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static String read(Path f) {
        try {
            return Files.readString(f);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
