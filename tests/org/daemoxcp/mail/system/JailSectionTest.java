package org.daemoxcp.mail.system;

import java.io.PrintStream;
import java.util.List;

/**
 * One value of fail2ban's jail.local changed without touching the rest (JailSection, 28/12/2026).
 *
 * The file is the administrator's too: whatever they wrote, in the panel's section or in others, must come out of a
 * change byte for byte as it was, except the value asked for.
 *
 * java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.JailSectionTest
 */
public class JailSectionTest {

    static int failed = 0, done = 0;
    static final PrintStream OUT = System.out;

    static void check(String what, boolean ok) {
        done++;
        OUT.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String FILE = """
            # mine, do not touch
            [DEFAULT]
            bantime = 10m
            maxretry = 3

            [sshd]
            enabled = true
            maxretry = 7
            ignoreip = 192.0.2.1

            # The panel's
            [guard]
            enabled  = true
            maxretry = 5
            findtime:600
            bantime=3600
            # above the list
            ignoreip = 127.0.0.1/8 ::1
                       # a comment in the middle
                       198.51.100.7
            # above the action
            action   = pf[name=guard, actiontype=<allports>]
                       second-action
                       # a comment at the end

            # after a blank line
            [last]
            enabled = false
            maxretry = 9
            """;

    static String without(String text, String... changed) {
        for (String c : changed) text = text.replace(c, "");
        return text;
    }

    public static void main(String[] args) {
        OUT.println("\n== Read ==");
        check("the section is there, another is not", JailSection.has(FILE, "guard") && !JailSection.has(FILE, "guar") && !JailSection.has(FILE, "nobody"));
        check("no text, no section", !JailSection.has(null, "guard") && !JailSection.has("", "guard"));
        check("a value of this section, not of the ones around", "5".equals(JailSection.value(FILE, "guard", "maxretry").getFirst()));
        check("the same key in the others", "7".equals(JailSection.value(FILE, "sshd", "maxretry").getFirst()) && "9".equals(JailSection.value(FILE, "last", "maxretry").getFirst()));
        check("with a colon", "600".equals(JailSection.value(FILE, "guard", "findtime").getFirst()));
        check("without spaces", "3600".equals(JailSection.value(FILE, "guard", "bantime").getFirst()));
        check("over more lines, the comments among them left out", JailSection.value(FILE, "guard", "ignoreip").equals(List.of("127.0.0.1/8 ::1", "198.51.100.7")));
        check("the lines of the action", JailSection.value(FILE, "guard", "action").equals(List.of("pf[name=guard, actiontype=<allports>]", "second-action")));
        check("what the section does not set", JailSection.value(FILE, "guard", "logpath") == null && JailSection.value(FILE, "nobody", "maxretry") == null);
        check("a value from the defaults is not the section's", JailSection.value(FILE, "last", "bantime") == null);

        OUT.println("\n== One value changed ==");
        String after = JailSection.with(FILE, "guard", "maxretry", List.of("8"));
        check("that line, with its own spaces, and nothing else", after.equals(FILE.replace("maxretry = 5", "maxretry = 8")));
        check("written with a colon, it keeps it", JailSection.with(FILE, "guard", "findtime", List.of("900")).equals(FILE.replace("findtime:600", "findtime: 900")));
        check("written without spaces", JailSection.with(FILE, "guard", "bantime", List.of("60")).equals(FILE.replace("bantime=3600", "bantime= 60")));
        after = JailSection.with(FILE, "guard", "ignoreip", List.of("127.0.0.1/8 ::1"));
        check("a value over more lines becomes the new one, whole", JailSection.value(after, "guard", "ignoreip").equals(List.of("127.0.0.1/8 ::1"))
                && after.contains("# above the action\naction   = pf["));
        after = JailSection.with(FILE, "guard", "action", List.of("pf[name=guard, port=\"1:21\"]", "second-action"));
        check("more lines, lined up under the first", after.contains("action   = pf[name=guard, port=\"1:21\"]\n           second-action\n"));
        check("a comment after the value stays", after.contains("# a comment at the end") && after.contains("# after a blank line\n[last]"));
        after = JailSection.with(FILE, "guard", "logpath", List.of("/var/log/x"));
        check("a key the section did not have goes right under its name", after.equals(FILE.replace("[guard]\n", "[guard]\nlogpath = /var/log/x\n")));
        check("without the section the text stays as it is", JailSection.with(FILE, "nobody", "maxretry", List.of("1")).equals(FILE));
        check("the last section too", JailSection.with(FILE, "last", "maxretry", List.of("1")).equals(FILE.replace("maxretry = 9", "maxretry = 1")));
        check("a file without a newline at its end", JailSection.with("[a]\nx = 1", "a", "x", List.of("2")).equals("[a]\nx = 2"));
        check("the same value twice changes nothing", JailSection.with(FILE, "guard", "maxretry", List.of("5")).equals(FILE));

        OUT.println("\n== The comment above it ==");
        String commented = JailSection.withComment(FILE, "guard", "action", l -> l.equals("# above the action"), List.of("# one", "# two"));
        check("the panel's own line replaced", commented.equals(FILE.replace("# above the action\n", "# one\n# two\n")));
        commented = JailSection.withComment(FILE, "guard", "action", l -> l.equals("# somebody else's"), List.of("# one"));
        check("a line written by hand stays, before the panel's", commented.equals(FILE.replace("# above the action\n", "# above the action\n# one\n")));
        check("twice is as once", JailSection.withComment(commented, "guard", "action", l -> l.equals("# one"), List.of("# one")).equals(commented));

        OUT.println(failed == 0 ? "\nALL OK (" + done + " checks)" : "\n" + failed + " FAILED of " + done);
        System.exit(failed == 0 ? 0 : 1);
    }
}
