package org.daemoxcp.mail.security;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.system.CodeMail;
import org.daemoxcp.mail.system.PanelMail;

import java.time.ZonedDateTime;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The access code made on the server itself, from the terminal menu or with --access-code, for an administrator who has
 * neither passkey nor email at hand. Whoever is root on the server can make one, and no program can stop that: from
 * 28/12/2026 it cannot be done in silence any more. It is written in the panel's activity log, and that administrator
 * gets an email that says so (without the code), sent by this server's own Postfix.
 */
public final class EmergencyCode {

    private static final Logger LOGGER = Logger.getLogger(EmergencyCode.class.getName());

    /** The line's action in the activity log. */
    public static final String ACTION = "CONSOLE_CODE_MADE";

    /** Who the log says it was: not a name an administrator can have. */
    static final String ACTOR = "root@server";

    /** What became of the email. FIRST: none, while nobody has ever signed in to this panel. */
    public enum Notice { SENT, NOT_SENT, NO_EMAIL, FIRST }

    /** The code as people read it, and the notice. */
    public record Given(String username, String code, Notice notice) {}

    private EmergencyCode() {}

    /** A code for this administrator: valid 15 minutes, once. The email is sent before it returns, a few seconds at most. */
    public static Given make(AuthStore.Admin admin) {
        String code = LoginCodes.issueConsoleCode(admin);
        Notice notice = tell(admin);
        Main.mailDatabase.logAuditEvent(ACTION, "127.0.0.1", "admin=" + admin.username() + " email=" + notice.name().toLowerCase(java.util.Locale.ROOT), ACTOR);
        return new Given(admin.username(), LoginCodes.grouped(code), notice);
    }

    private static Notice tell(AuthStore.Admin admin) {
        // The first sign-in of a new panel: who asks for the code is who has just installed it.
        if (AuthStore.admins().stream().allMatch(a -> a.lastLogin() == null)) return Notice.FIRST;
        if (!admin.hasEmail()) return Notice.NO_EMAIL;
        String own = Main.mailDatabase.getAdminLanguage(admin.username());
        try {
            LoginCodes.mailer.send(admin.email(), CodeMail.madeOnTheServer(own == null ? I18n.current() : own, PanelMail.serverName(),
                    admin.username(), LoginCodes.CONSOLE_TTL_S / 60, ZonedDateTime.now()));
            return Notice.SENT;
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "The email about a console code was not sent: " + e.getMessage());
            return Notice.NOT_SENT;
        }
    }
}
