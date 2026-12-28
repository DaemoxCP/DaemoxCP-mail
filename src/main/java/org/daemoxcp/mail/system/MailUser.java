package org.daemoxcp.mail.system;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.daemoxcp.mail.util.Shell;

/**
 * The user every mailbox belongs to: vmail, with the numbers Dovecot's configuration has (first_valid_uid = 5000). On a
 * server where somebody else has those numbers, or vmail has others, the installation went on without a word and no mail
 * could be delivered: it is said before anything is touched, and the installation's script stops (28/12/2026).
 */
public final class MailUser {

    static final String NAME = "vmail", ID = "5000";

    private MailUser() {}

    /** Who is in the way: "user postgres (5000)", "vmail (1005:5000)"; empty when vmail is as it must be, or can be made. */
    public static List<String> inTheWay() {
        return inTheWay(Shell.run(Duration.ofSeconds(10), "/usr/bin/getent", "passwd").output(),
                Shell.run(Duration.ofSeconds(10), "/usr/bin/getent", "group").output());
    }

    static List<String> inTheWay(String users, String groups) {
        List<String> out = new ArrayList<>();
        for (String l : users.split("\n")) {
            String[] f = l.split(":", -1);
            if (f.length < 4) continue;
            boolean itself = f[0].equals(NAME);
            if (itself && !(f[2].equals(ID) && f[3].equals(ID))) out.add(NAME + " (" + f[2] + ":" + f[3] + ")");
            else if (!itself && f[2].equals(ID)) out.add("user " + f[0] + " (" + ID + ")");
        }
        for (String l : groups.split("\n")) {
            String[] f = l.split(":", -1);
            if (f.length < 3) continue;
            boolean itself = f[0].equals(NAME);
            if (itself && !f[2].equals(ID)) out.add("group " + NAME + " (" + f[2] + ")");
            else if (!itself && f[2].equals(ID)) out.add("group " + f[0] + " (" + ID + ")");
        }
        return List.copyOf(out);
    }
}
