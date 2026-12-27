package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.json.JSONObject;

/**
 * What the panel says about going back to a boot environment, in every language it has: what goes back with it is said
 * where the command is given. Until 27/12/2026 the Updates page said that a boot environment does not contain
 * mail or databases, and several texts gave {@code bectl activate} "at any time" with nothing about them. On a standard
 * FreeBSD installation /var/vmail and /var/db/mysql are inside it: whoever followed those texts lost what had been written since.
 *
 * <ol>
 *   <li>The page's description names every folder of PackageWayBack.DATA that a standard installation has inside.</li>
 *   <li>Every text with {@code bectl activate}, and the ones shown next to that command, carries the warning, the same
 *       words in the whole language (read from the page's own "how to go back"); the few that do not are listed here
 *       with the reason, and the reason is checked in the source.</li>
 *   <li>The check itself fails on the texts of before.</li>
 * </ol>
 *
 * Runs anywhere, from a folder with the project's src/. Created by Pietro Giuseppe D'Amico.
 */
public class WayBackTextsTest {

    private static final String WHAT = "server.um.bootEnvironments.16", HOW = "server.um.bootEnvironments.17";
    /** Shown next to the command, or giving it as a value: the text itself has no "bectl activate". */
    private static final List<String> BESIDE = List.of("osu.wayBackNote");
    /** Without the warning, and why. */
    private static final Map<String, String> WITHOUT = Map.of(
            "server.um.x.wbHowBack", "the next line of the same log names the folders inside",
            "server.wayBack.cannotActivate", "it says that the command failed",
            "server.recovery.reinstallHint", "it offers option 6 of the menu, which keeps the mail, before the command",
            "server.reinstall.wayBackKept", "it offers option 6 of the menu, which keeps the mail, before the command");
    /** Inside the boot environment on a standard installation. */
    private static final List<String> INSIDE = List.of("/var/vmail", "/var/db/mysql");

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The warning's words in this language: the last sentence of the page's "how to go back", after its first colon. */
    static String warning(JSONObject texts) {
        String how = texts.optString(HOW);
        String last = how.substring(how.lastIndexOf(". ") + 1).trim();
        int colon = last.indexOf(": ");
        return colon < 0 || !last.endsWith(".") || last.contains("bectl") ? "" : last.substring(colon + 2, last.length() - 1);
    }

    /** The keys that give the command and do not say what goes back with it. */
    static List<String> silent(JSONObject texts) {
        List<String> r = new ArrayList<>();
        String warning = warning(texts);
        for (String key : texts.keySet().stream().sorted().toList()) {
            String text = texts.optString(key);
            if (!text.contains("bectl activate") && !BESIDE.contains(key) || WITHOUT.containsKey(key)) continue;
            if (warning.isEmpty() || !text.contains(warning)) r.add(key);
        }
        return r;
    }

    public static void main(String[] args) throws Exception {
        List<Path> files;
        try (Stream<Path> s = Files.list(Path.of("src/main/resources/lang"))) {
            files = s.filter(f -> f.toString().endsWith(".json")).sorted().toList();
        }
        check("the languages are there: " + files.size(), files.size() >= 2);
        for (Path f : files) {
            JSONObject texts = new JSONObject(Files.readString(f));
            System.out.println("\n== " + f.getFileName() + " ==");
            check("the page names what is inside: " + INSIDE, INSIDE.stream().allMatch(p -> texts.optString(WHAT).contains(p)));
            check("the warning is on the page: " + warning(texts), !warning(texts).isEmpty());
            List<String> silent = silent(texts);
            check("every text that gives the command says it" + (silent.isEmpty() ? "" : ": not " + silent), silent.isEmpty());
            check("  the texts named here exist", Stream.concat(BESIDE.stream(), WITHOUT.keySet().stream()).allMatch(texts::has));
        }

        System.out.println("\n== The ones without it ==");
        String back = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/system/PackageWayBack.java"));
        int how = back.indexOf("\"server.um.x.wbHowBack\""), inside = back.indexOf("\"server.um.x.wbDataInside\"");
        check("a package job's log says it right after, naming the folders found inside", how > 0 && inside > how && inside - how < 600);
        check("  every folder checked here is one of PackageWayBack.DATA", PackageWayBack.DATA.containsAll(INSIDE));
        String menu = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/gui/Chooser.java"));
        check("option 6 of the menu is the way back of a reinstallation", menu.contains("addItem(\"6) \" + I18n.tr(\"console.menu.back\")"));
        for (Path f : files) {
            JSONObject texts = new JSONObject(Files.readString(f));
            for (String key : List.of("server.recovery.reinstallHint", "server.reinstall.wayBackKept")) {
                String text = texts.optString(key);
                check("  " + f.getFileName() + " " + key + ": option 6 first, then the command",
                        text.contains(" 6 ") && text.indexOf(" 6 ") < text.indexOf("bectl activate"));
            }
        }

        System.out.println("\n== The check fails on the texts of before ==");
        JSONObject before = new JSONObject(Files.readString(Path.of("src/main/resources/lang/en.json")));
        String said = warning(before);
        before.put("server.osPatch.wayBack", before.optString("server.osPatch.wayBack").replace(said, ""));
        check("one text without the warning: found", silent(before).equals(List.of("server.osPatch.wayBack")));
        before.put(HOW, "To go back to one of these: bectl activate <name> and then restart.");
        long giving = before.keySet().stream().filter(k -> !WITHOUT.containsKey(k)
                && (BESIDE.contains(k) || before.optString(k).contains("bectl activate"))).count();
        check("the page without it: every one is found (" + giving + ")", warning(before).isEmpty() && giving > 1 && silent(before).size() == giving);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
