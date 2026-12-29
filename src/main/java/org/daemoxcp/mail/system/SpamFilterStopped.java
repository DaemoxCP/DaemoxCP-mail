package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What Postfix does with the mail while Rspamd does not answer: it waits, or it passes unchecked. The administrator
 * chooses, in the Settings.
 *
 * <p>There is one truth, Postfix's configuration: the page shows what {@code postconf} answers at that moment, whoever
 * wrote it, and the panel keeps no memory of the choice. Nothing here runs at a start: a value written by hand stays until
 * somebody presses the button.
 *
 * <p>Measured with Postfix 3.11 on 2026-12-29, Rspamd stopped:
 * <ul>
 *   <li>{@code milter_default_action = accept}: the mail comes in, unchecked and unsigned;</li>
 *   <li>{@code tempfail}: whoever sends gets "4.7.1 Service unavailable - try again later". A mail server keeps the
 *       message and tries again; a mail program says at once that it was not sent;</li>
 *   <li>with {@code tempfail} also for {@code non_smtpd_milters}, what the server itself writes stops too: the panel's
 *       sign-in codes among it, just when somebody has to sign in and start Rspamd again. So those milters carry an
 *       {@code accept} of their own (Postfix 3.0 and later).</li>
 * </ul>
 */
public final class SpamFilterStopped {

    private static final Logger LOGGER = Logger.getLogger(SpamFilterStopped.class.getName());
    private static final Duration ASK = Duration.ofSeconds(15), DO = Duration.ofSeconds(60);
    private static final String POSTCONF = PostfixVrfy.POSTCONF;

    public static final String ACTION = "milter_default_action", ARRIVING = "smtpd_milters", OWN = "non_smtpd_milters";
    /** Rspamd's milter, as the panel's main.cf names it. */
    public static final String MILTER = "inet:127.0.0.1:11332";
    /** The server's own mail: it leaves also while Rspamd is stopped. */
    public static final String OWN_LEAVES = "{ " + MILTER + ", default_action=accept }";
    public static final String WAITS = "tempfail", PASSES = "accept";

    /** An action of its own in the milter's braces: it wins over milter_default_action. */
    private static final Pattern ITS_OWN = Pattern.compile("(\\{[^{}]*" + Pattern.quote(MILTER) + "[^{}]*\\bdefault_action\\s*=\\s*)([a-z]+)");

    private SpamFilterStopped() {}

    /** What applies to the milters of a list: the action in Rspamd's own braces, or Postfix's general one. Pure. */
    static String inForce(String milters, String general) {
        Matcher m = ITS_OWN.matcher(milters == null ? "" : milters);
        return m.find() ? m.group(2) : general == null ? "" : general.trim();
    }

    /** Postfix asks Rspamd about the mail of this list. Pure. */
    static boolean asked(String milters) {
        return milters != null && Pattern.compile("(^|[\\s,{])" + Pattern.quote(MILTER) + "($|[\\s,}])").matcher(milters).find();
    }

    /**
     * What to write for a choice, only the values that change: the general action; Rspamd's own one, where somebody gave it
     * one; and for the server's own mail the action that lets it leave, only if the value is still the one the panel or the
     * installation wrote. Pure.
     */
    static List<String> toWrite(String wanted, String general, String arriving, String own) {
        List<String> out = new ArrayList<>();
        Matcher m = ITS_OWN.matcher(arriving == null ? "" : arriving);
        if (m.find()) {
            if (!m.group(2).equals(wanted)) out.add(ARRIVING + "=" + arriving.substring(0, m.start(2)) + wanted + arriving.substring(m.end(2)));
        } else if (!wanted.equals(general == null ? "" : general.trim())) {
            out.add(ACTION + "=" + wanted);
        }
        if (MILTER.equals(own == null ? "" : own.trim())) out.add(OWN + "=" + OWN_LEAVES);
        return out;
    }

    private static String value(String setting) {
        Shell.Result r = Shell.run(ASK, POSTCONF, "-h", setting);
        if (!r.success()) throw new IllegalStateException("postconf -h " + setting + ": " + r.outputTrim());
        return r.outputTrim();
    }

    /** Postfix's services that have a value of their own in master.cf: there the page's choice does not count. */
    static List<String> inMaster() {
        List<String> out = new ArrayList<>();
        for (String setting : new String[]{ACTION, ARRIVING}) {
            Shell.Result r = Shell.run(ASK, POSTCONF, "-P", "*/*/" + setting);
            if (r.success()) out.addAll(own(r.outputTrim(), setting));
        }
        return out;
    }

    /** The lines "smtp/inet/setting = value" of postconf -P, without its warnings ("unmatched request": nobody has one). Pure. */
    static List<String> own(String said, String setting) {
        return said.lines().map(String::strip).filter(l -> l.matches("\\S+/[a-z]+/" + setting + "\\s*=.*")).toList();
    }

    /** For the page: Postfix's values as they are now, and whether Rspamd answers. */
    public static JSONObject status(boolean running) {
        if (!Files.isExecutable(Path.of(POSTCONF))) return new JSONObject().put("installed", false);
        String general = value(ACTION), arriving = value(ARRIVING), own = value(OWN);
        return new JSONObject().put("installed", true).put("running", running).put("asked", asked(arriving))
                .put("action", inForce(arriving, general)).put("own", asked(own) ? inForce(own, general) : PASSES)
                .put("master", new JSONArray(inMaster()));
    }

    /**
     * Writes the choice in main.cf, checks Postfix's configuration, reloads it and looks that port 25 still answers; if
     * something does not add up, main.cf goes back as it was, byte for byte. Returns null, or why not, for the log.
     */
    public static synchronized String choose(boolean waits) {
        Path file = Path.of(value("config_directory"), "main.cf");
        String before;
        List<String> changes;
        try {
            before = FileText.read(file);
            changes = toWrite(waits ? WAITS : PASSES, value(ACTION), value(ARRIVING), value(OWN));
        } catch (Exception e) {
            return "main.cf was not read: " + e.getMessage();
        }
        if (changes.isEmpty()) return null;
        List<String> command = new ArrayList<>(List.of(POSTCONF, "-e"));
        command.addAll(changes);
        Shell.Result set = Shell.run(DO, command.toArray(String[]::new));
        String wrong = set.success() ? null : "postconf -e: " + set.outputTrim();
        if (wrong == null) {
            Shell.Result check = Shell.run(DO, "postfix", "check");
            if (!check.success()) wrong = "postfix check: " + check.outputTrim();
        }
        boolean on = Shell.run(ASK, "service", "postfix", "status").success();
        if (wrong == null && on) {
            Shell.Result reload = Shell.run(DO, "postfix", "reload");
            if (!reload.success()) wrong = "postfix reload: " + reload.outputTrim();
            else if (PostfixVrfy.probe() == null) wrong = "after the reload port 25 does not answer";
        }
        if (wrong == null) {
            LOGGER.info("[SpamFilterStopped] the administrator chose what the mail does while Rspamd is stopped: " + String.join(", ", changes));
            return null;
        }
        try {
            org.daemoxcp.mail.util.WholeFile.write(file, before);
            if (on) Shell.run(DO, "postfix", "reload");
            return wrong + " (main.cf is as it was)";
        } catch (Exception e) {
            return wrong + "; and main.cf was not put back: " + e.getMessage();
        }
    }

    /** A sentence for the page when the choice was not applied. */
    public static String notApplied() {
        return I18n.tr("server.filterStopped.notApplied");
    }
}
