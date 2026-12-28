package org.daemoxcp.mail.gui;

import java.util.function.UnaryOperator;

/** What the menu's questions are told by the test instead of by the network. */
public final class MenuAnswers {

    private MenuAnswers() {}

    /** What the DNS says of the mail server's name: null when it is right. */
    public static void mailName(UnaryOperator<String> dns) { MailName.lookUp = dns; }
}
