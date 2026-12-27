package org.daemoxcp.mail.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.logging.Logger;

/**
 * The filters of the two jails that watch a web page: the webmail's sign-in and Rspamd's own page (27/12/2026).
 *
 * <p>Neither counted anything. The webmail's asked for something between the brackets the date is in, and fail2ban takes
 * the date out before it looks: {@code []: <5c5573fb> Failed login ...}. Rspamd's looked for words Rspamd does not
 * write. The jails loaded, every page showed them at work, and a password tried on the webmail again and again never
 * led to a ban. Both measured with fail2ban-regex on the lines the two programs write.
 *
 * <p>The webmail's is written beside fail2ban's own, roundcube-auth.conf, as roundcube-auth.local, which fail2ban
 * reads over it: that file is of fail2ban's package, which puts its own back at every update, and the panel wrote
 * over it until now. The address is the one right before "in session", at the end of the line: the user name comes
 * earlier, as it was typed, and could hold one of anybody's. Typed with a new line in it, it makes a line of its own in
 * Roundcube's log, a whole false one, to get somebody else banned: only a line with the session between angle brackets
 * counts ({@code <5c5573fb>}, log_session_id, on by itself), because Roundcube takes every tag out of a user name.
 * Roundcube adds what X-Forwarded-For and X-Real-IP say after the address: nginx does not pass them on (NginxMain), the
 * client writes them as it likes.
 */
public final class Fail2banWebFilters {

    private static final Logger LOGGER = Logger.getLogger(Fail2banWebFilters.class.getName());

    static final String WEBMAIL_NAME = "roundcube-auth.local", RSPAMD_NAME = "rspamd.conf";

    private Fail2banWebFilters() { }

    /** The first line of the webmail's filter, up to the colon: while it is there the file is the panel's. */
    static String marker() {
        return "# " + org.daemoxcp.mail.system.PanelMarker.WRITTEN + ": the webmail's failed sign-ins";
    }

    static String webmailFilter() {
        return marker() + ", as Roundcube writes them in logs/userlogins.log.\n"
            + """
            # Rewritten at every start while this line is the first: to keep a filter of your own, remove it.
            # Read over fail2ban's own roundcube-auth.conf. fail2ban takes the date out of a line before it looks: the brackets
            # stay, empty. The address is the one at the end of the line: the user name comes earlier, as it was typed. A user
            # name with a new line in it can make a whole false line, but never the session between angle brackets: Roundcube
            # takes the tags out of a name. A line without it does not count.
            [Definition]
            prefregex =
            failregex = ^\\[[^\\]]*\\]: <[A-Za-z0-9,-]+> Failed login for .* from <ADDR> in session \\S+ \\(error: -?\\d+\\)\\s*$
            ignoreregex =
            """;
    }

    static final String RSPAMD_FILTER = """
            # DaemoxCP Mail - Rspamd web UI filter
            # A wrong password on Rspamd's own page. Rspamd listens on this server only (127.0.0.1 and ::1): the jail is
            # for who opens that page to others. Read from the line's beginning: what a message says comes later in a line.
            [Definition]
            failregex = ^\\s*(?:\\S+ \\S+ )?#\\d+\\(controller\\) (?:<[^>]*>; )?(?:\\w+; )?rspamd_controller_check_password: absent or incorrect password has been specified; source ip: \\[?<ADDR>\\]?:\\d+\\s*$

            ignoreregex =
            """;

    /** What every earlier version wrote after the first line, which changed with the name. */
    static final String RSPAMD_FILTER_BEFORE = """
            [Definition]
            failregex = ^.*\\[controller\\].*: <HOST> auth failed.*$
                        ^.*controller:.*password_check.*<HOST>.*auth failure.*$

            ignoreregex =
            """;

    /**
     * Both filters as they should be, at the start and when the jails are installed: the webmail's written while it is
     * missing or the panel's; Rspamd's only where the panel's jails are installed, over the panel's earlier one. One an
     * administrator changed is left. True when something was written: fail2ban must reload.
     */
    static boolean refresh(Path filterFolder) {
        boolean changed = false;
        try {
            if (!Files.isDirectory(filterFolder)) return false;
            Path webmail = filterFolder.resolve(WEBMAIL_NAME);
            String now = text(webmail);
            if (now == null || now.startsWith(marker())) changed = write(webmail, now, webmailFilter());
            else LOGGER.info("[Fail2banWebFilters] " + webmail + " is not the panel's: left as it is");
            Path rspamd = filterFolder.resolve(RSPAMD_NAME);
            now = text(rspamd);
            if (now != null && now.startsWith("#") && now.substring(now.indexOf('\n') + 1).equals(RSPAMD_FILTER_BEFORE))
                changed |= write(rspamd, now, RSPAMD_FILTER);
        } catch (IOException e) {
            LOGGER.warning("[Fail2banWebFilters] The filters of the webmail and of Rspamd could not be brought up to date: " + e.getMessage());
        }
        return changed;
    }

    /** Rspamd's filter where there is none yet: the jails' installation. */
    static void rspamdIfMissing(Path filterFolder) throws IOException {
        Path rspamd = filterFolder.resolve(RSPAMD_NAME);
        if (!Files.exists(rspamd, LinkOption.NOFOLLOW_LINKS)) write(rspamd, null, RSPAMD_FILTER);
    }

    private static String text(Path file) throws IOException {
        return Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) ? Files.readString(file, StandardCharsets.UTF_8)
                : Files.exists(file, LinkOption.NOFOLLOW_LINKS) ? "" : null;
    }

    private static boolean write(Path file, String now, String wanted) throws IOException {
        if (wanted.equals(now)) return false;
        if (now == null) {
            org.daemoxcp.mail.util.WholeFile.write(file, wanted);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        } else org.daemoxcp.mail.system.PanelMarker.replaceKeeping(file, wanted);
        LOGGER.info("[Fail2banWebFilters] DONE: " + file + " counts the failed sign-ins as they are written");
        return true;
    }
}
