package org.daemoxcp.mail.content;

import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * Texts that said something not true (20/12/2026, seen on the README's screenshots of 1.0.4):
 *
 *  1. The Fail2ban page said "py311-fail2ban package present" beside "Package: py312-fail2ban-1.1.1_1": the panel
 *     installs Fail2ban by its origin (security/py-fail2ban), and the name's Python prefix changes by itself. No text of
 *     the Fail2ban checks and repairs names a package with a Python prefix, in any language.
 *  2. The client configuration said "Not available (empty vault for this mailbox)" in the empty password field of every
 *     mailbox, its password in the vault or not: the field is empty until "Reveal" reads the vault, and that answer says
 *     when there is no copy. The field says it is hidden, and names the button as the button is labelled.
 *
 * Anywhere (it reads the sources):
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.TrueTextsTest
 */
public class TrueTextsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        Path resources = Path.of("src/main/resources");
        Pattern pythonPrefix = Pattern.compile("\\bpy3\\d+-");
        String modal = Files.readString(resources.resolve("pages/mail-config-modal.html"));
        int languages = 0;
        try (var files = Files.list(resources.resolve("lang"))) {
            for (Path file : (Iterable<Path>) files.sorted()::iterator) {
                if (!file.toString().endsWith(".json")) continue;
                languages++;
                String lang = file.getFileName().toString().replace(".json", "");
                JSONObject texts = new JSONObject(Files.readString(file));
                System.out.println("== " + lang + " ==");
                int fail2banTexts = 0;
                StringBuilder named = new StringBuilder();
                for (String key : texts.keySet()) {
                    if (!key.startsWith("server.f2b.") && !key.startsWith("server.f2bfix.")) continue;
                    fail2banTexts++;
                    if (pythonPrefix.matcher(texts.getString(key)).find()) named.append(' ').append(key);
                }
                check("the Fail2ban checks and repairs (" + fail2banTexts + " texts) name no package with a Python prefix"
                        + (named.length() > 0 ? ":" + named : ""), fail2banTexts > 10 && named.length() == 0);
                check("the installation step names the origin the panel installs",
                        texts.optString("server.f2bfix.installPkg").contains("security/py-fail2ban"));
                String reveal = texts.optString("mbx.reveal"), hidden = texts.optString("cfg.passHidden");
                check("the empty password field names the button by its label (" + hidden + ")",
                        !reveal.isEmpty() && hidden.contains("\u00ab" + reveal + "\u00bb"));
                check("the old text that called every vault empty is gone", !texts.has("cfg.passNone"));
            }
        }
        check("the language files read (" + languages + ")", languages >= 2);
        check("the password field's placeholder is the hidden one",
                modal.contains("id=\"cfgPasswordField\"") && modal.contains("placeholder=\"{{t:cfg.passHidden}}\""));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
