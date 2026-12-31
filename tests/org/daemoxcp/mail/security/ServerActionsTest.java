package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * What is changed from the terminal menu is in the activity log (security.ServerActions, 31/12/2026): the line says what
 * changed, before and after, and no address or secret; and every form that saves writes one, looked for in the sources, so
 * that a new one is not left out.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.ServerActionsTest      (in the sources' folder)
 */
public class ServerActionsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** What saves a setting of the server or of the panel, and the action its line has. */
    private static final Map<String, List<String>> SAVES = Map.of(
            "TimeSetup.setZone(", List.of("SERVER_TIME_ZONE"),
            "TimeSetup.keepClock(", List.of("SERVER_CLOCK"),
            "DnsSetup.change(", List.of("SERVER_DNS", "SERVER_DNS_NOT_CHANGED"),
            "database_manager.update_panel_config(", List.of("PANEL_SETTINGS"));

    /** The windows of the menu that save one of them and write no line of its action. */
    static String silent(String name, String source) {
        for (var e : SAVES.entrySet()) {
            if (!source.contains(e.getKey())) continue;
            for (String action : e.getValue()) if (!source.contains("\"" + action + "\"")) return name + ": " + e.getKey() + ") without " + action;
        }
        return "";
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== The line ==");
        String all = ServerActions.changes("name", "127.0.0.1", "panel.example.net", "port", "2096", "2087", "certificate!", "OLD PEM", "NEW PEM",
                "sign-in email!", "", "me@example.net", "administrator", null, "owner", "session prefix!", "a", "a");
        check("what changed, before and after (" + all + ")",
                all.equals("name 127.0.0.1 -> panel.example.net, port 2096 -> 2087, certificate changed, sign-in email changed, administrator none -> owner"));
        check("  no address and no certificate in it", !all.contains("me@") && !all.contains("PEM"));
        check("  the same, or a space around it: nothing changed", ServerActions.changes("name", "a", "a", "port", null, "", "certificate!", "PEM\n", "PEM").isEmpty());
        check("who it was is not a name an administrator can have", !ServerActions.ACTOR.matches("[A-Za-z][A-Za-z0-9_-]*"));

        System.out.println("== Every window of the menu that saves ==");
        List<Path> files;
        try (var walk = Files.walk(Path.of("src/main/java/org/daemoxcp/mail/gui"))) { files = walk.filter(f -> f.toString().endsWith(".java")).sorted().toList(); }
        StringBuilder silent = new StringBuilder();
        int saving = 0;
        for (Path f : files) {
            String s = Files.readString(f);
            if (SAVES.keySet().stream().anyMatch(s::contains)) saving++;
            silent.append(silent(f.getFileName().toString(), s));
        }
        check("they are found (" + saving + ")", saving == 2);
        check("each writes its line " + silent, silent.isEmpty());
        check("  one that does not is seen", !silent("X.java", "c = TimeSetup.setZone(zone); ServerActions.wrote(\"SERVER_CLOCK\", \"\");").isEmpty());
        System.out.println(failed == 0 ? "ALL GOOD" : failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
