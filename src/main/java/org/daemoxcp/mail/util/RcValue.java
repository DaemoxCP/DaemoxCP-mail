package org.daemoxcp.mail.util;

/** A switch of rc.conf as FreeBSD reads it (checkyesno in /etc/rc.subr): "yes", "true", "on" or "1", in any letters. */
public final class RcValue {

    private RcValue() { }

    public static boolean on(String value) {
        return value != null && value.trim().matches("(?i)yes|true|on|1");
    }
}
