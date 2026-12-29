package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.logging.Logger;

/**
 * The webmail's name and its first language. Until 28/12/2026 the installation called it "FreeBSD Webmail", a name with
 * a trademark of the FreeBSD Foundation in it, and had it speak Italian to whoever signed in for the first time. Now it
 * is "Webmail", in the language of each person's browser (Roundcube's own default); a language chosen in the webmail's
 * settings stays, because Roundcube keeps it with the person's preferences.
 *
 * <p>On a server installed before, only the two lines exactly as the installation wrote them are changed: a name or a
 * language chosen by the administrator stays. If the webmail does not answer afterwards the file goes back as it was.
 */
public final class RoundcubeWelcome {

    private static final Logger LOGGER = Logger.getLogger(RoundcubeWelcome.class.getName());

    private RoundcubeWelcome() {}

    /** The line of before, and the one of now, as they are in config.inc.php. */
    static final Map<String, String> LINES = Map.of(
            "$config['product_name'] = 'FreeBSD Webmail';\n", "$config['product_name'] = 'Webmail';\n",
            "$config['language'] = 'it_IT';\n", "$config['language'] = null;   // the browser's\n");

    /** The configuration with the lines of now; the same text when there is none of before. */
    static String renewed(String config) {
        String next = config;
        for (Map.Entry<String, String> l : LINES.entrySet())
            if (next.startsWith(l.getKey()) || next.contains("\n" + l.getKey())) next = next.replace(l.getKey(), l.getValue());
        return next;
    }

    /** The configuration with the panel's name and language, in place of others somebody chose too. */
    static String panels(String config) {
        String next = renewed(config);
        for (String l : LINES.values()) {
            String line = l.strip(), sets = java.util.regex.Pattern.quote(line.substring(0, line.indexOf(" = "))), value = line.replaceFirst("\\s*//.*", "");
            next = HandEdits.replaced(next, null, sets + "\\s*=.*", java.util.regex.Pattern.quote(value) + ".*", line);
        }
        return next;
    }

    /** The administrator asked for the panel's lines in place of those written by hand. */
    static void takeOver() throws IOException {
        String said = run(RoundcubeCipher.real(null), RoundcubeCipher.CONFIG, RoundcubeWelcome::panels);
        if (said.startsWith("ROLLED_BACK")) throw new IOException(said);
    }

    static String run(RoundcubeCipher.Services sv, Path config) throws IOException { return run(sv, config, RoundcubeWelcome::renewed); }

    /** What was done, for the log; "" for nothing to do. */
    private static String run(RoundcubeCipher.Services sv, Path config, java.util.function.UnaryOperator<String> with) throws IOException {
        String was = sv.read(config);
        if (was == null || with.apply(was).equals(was) || !sv.webmailAnswers()) return "";
        sv.write(config, with.apply(was));
        if (sv.webmailAnswers()) return "the webmail is called Webmail and speaks each browser's language";
        sv.write(config, was);
        return "ROLLED_BACK: the webmail did not answer with its new name";
    }

    /** At the start of the root part, after RoundcubeCipher. */
    public static void ensureAtBoot() {
        try {
            if (!Files.isDirectory(Path.of(RoundcubeUser.ROUNDCUBE_DIR))) return;
            String done = run(RoundcubeCipher.real(null), RoundcubeCipher.CONFIG);
            if (!done.isEmpty()) LOGGER.info("[RoundcubeWelcome] " + done);
        } catch (Throwable t) {
            LOGGER.warning("[RoundcubeWelcome] failed: " + t.getClass().getName());
        }
    }
}
