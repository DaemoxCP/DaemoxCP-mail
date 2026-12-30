package org.daemoxcp.mail.system;

/** When the line rspamd_user of rc.conf is the panel's matter. The changes themselves are tried on a real mail server. */
public class RspamdUserTest {

    static int failed;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) {
        check("no line, the main process root's: the panel writes it", RspamdUser.looksAfter("", "root"));
        check("the line taken away while Rspamd still runs with it: shown, or the next restart is root's", RspamdUser.looksAfter("", "rspamd"));
        check("another user in the line: shown", RspamdUser.looksAfter("nobody", "rspamd") && RspamdUser.looksAfter("root", "root") && RspamdUser.looksAfter("nobody", null));
        check("no line, and a user given another way: somebody's own", !RspamdUser.looksAfter("", "nobody"));
        check("no line, Rspamd off: nothing to say", !RspamdUser.looksAfter("", null));
        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
