package org.daemoxcp.mail.security;

import org.daemoxcp.mail.Main;

/**
 * What is changed on the server itself, from the terminal menu: written in the panel's activity log as when it is changed
 * from the browser, with the same names. Until 31/12/2026 a new name or port of the panel, other DNS servers or another time
 * zone set there left no line. No address and no secret goes in a line: only that they changed.
 */
public final class ServerActions {

    /** Who the log says it was: not a name an administrator can have. */
    public static final String ACTOR = "root@server";

    private ServerActions() {}

    /** One line; none when nothing changed ({@link #changes} is empty). */
    public static void wrote(String action, String detail) {
        if (detail == null || detail.isEmpty()) return;
        // The log is in the mail server's database: before the installation there is none, and in the menu nobody may have reached it yet
        if (Main.dbManager == null) return;
        Main.connectIfInstalled();
        if (Main.mailDatabase != null && Main.mailDatabase.isConnected()) Main.mailDatabase.logAuditEvent(action, "127.0.0.1", detail, ACTOR);
        // And in the file, as what is done from the browser: it is there with MySQL stopped too
        org.daemoxcp.mail.webserver.AuditFile.fromTheServer(ACTOR, action, "127.0.0.1", detail);
    }

    /**
     * What is different, in English: "port 2096 -&gt; 2087, certificate changed". Each group is the thing's name, its value
     * before and after; a name that ends with "!" keeps its values out of the line.
     */
    public static String changes(String... groups) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i + 2 < groups.length; i += 3) {
            String what = groups[i], before = text(groups[i + 1]), after = text(groups[i + 2]);
            if (before.equals(after)) continue;
            if (out.length() > 0) out.append(", ");
            if (what.endsWith("!")) out.append(what, 0, what.length() - 1).append(" changed");
            else out.append(what).append(' ').append(before.isEmpty() ? "none" : before).append(" -> ").append(after.isEmpty() ? "none" : after);
        }
        return out.toString();
    }

    private static String text(String s) { return s == null ? "" : s.strip(); }
}
