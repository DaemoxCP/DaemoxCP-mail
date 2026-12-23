package org.daemoxcp.mail.gui;

import com.googlecode.lanterna.gui2.MultiWindowTextGUI;
import org.daemoxcp.mail.system.InstallCheck;

import java.util.Map;

/**
 * The mail server's name, asked before its installation with the windows of the other questions ({@link GuidedSetup}):
 * what it is for, and what the DNS says about it. It is the one name that must not go through Cloudflare's proxy, which
 * does not carry the mail, and it must lead to this server.
 */
public final class MailName implements GuidedSetup.Named {

    private final String now;
    private final Map<String, String> others;

    /** What the DNS says about the name; the tests put their own. */
    static volatile java.util.function.UnaryOperator<String> lookUp = InstallCheck::mailNameProblem;

    private MailName(String now, String panel, String webmail) {
        this.now = now == null ? "" : now;
        this.others = Map.of("panel", panel == null ? "" : panel, "webmail", webmail == null ? "" : webmail);
    }

    /** The name, or null when given up. now: the one of the last installation; panel, webmail: the names it must not be. */
    public static String ask(MultiWindowTextGUI gui, String now, String panel, String webmail) {
        return GuidedSetup.onlyName(gui, new MailName(now, panel, webmail));
    }

    @Override public String whose() { return "mail"; }
    @Override public String name() { return now; }
    @Override public String nameProblem(String name) { return GuidedSetup.nameProblem(whose(), name, others); }
    @Override public String inTheDns(String name) { return lookUp.apply(name); }
}
