package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * The program opened from a folder that is not the panel's, or the terminal menu by a user other than root (PanelFolder,
 * 23/12/2026): refused before a file is written, with the line to write. In a folder of its own, no system file touched.
 */
public class PanelFolderTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK       " : "  FAILED   ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        Path top = Files.createTempDirectory("panel-folder");
        Path panel = Files.createDirectory(top.resolve("panel")), other = Files.createDirectory(top.resolve("other"));
        Path jar = Files.writeString(panel.resolve("daemoxcp-mail.jar"), "jar");
        List<String> none = List.of(), checkIt = List.of("--check");

        System.out.println("== The folder ==");
        check("from the jar's folder: it starts", PanelFolder.refusal(none, panel, jar, true) == null && PanelFolder.refusal(checkIt, panel, jar, true) == null);
        PanelFolder.Refusal r = PanelFolder.refusal(none, other, jar, true);
        check("from another one: refused, with the line to write (" + r + ")", r != null && r.exit() == 78 && r.key().equals("console.opened.folder")
                && r.values().get("command").equals("cd " + panel + " && java -jar daemoxcp-mail.jar"));
        r = PanelFolder.refusal(List.of("--access-code", "anna"), other, jar, true);
        check("a command keeps its words (" + (r == null ? null : r.values().get("command")) + ")", r != null && r.values().get("command").endsWith(".jar --access-code anna"));
        check("nothing was written in it", Files.list(other).findAny().isEmpty());
        Path link = Files.createSymbolicLink(top.resolve("link"), panel);
        check("the panel's folder by another name (a link): it starts", PanelFolder.refusal(none, link, jar, true) == null);
        Files.createDirectory(other.resolve("database"));
        check("a panel always opened from another folder has its database there: it starts, as before", PanelFolder.refusal(none, other, jar, true) == null);
        check("the jar not known (the tests' classes): it starts", PanelFolder.refusal(none, top, null, true) == null);

        System.out.println("\n== The user ==");
        r = PanelFolder.refusal(none, panel, jar, false);
        check("the menu without being root: refused (" + r + ")", r != null && r.exit() == 77 && r.key().equals("console.opened.root"));
        check("a command and the service answer for themselves", PanelFolder.refusal(checkIt, panel, jar, false) == null && PanelFolder.refusal(List.of("--web"), panel, jar, false) == null);
        r = PanelFolder.refusal(none, top, jar, false);
        check("both wrong: the folder first", r != null && r.exit() == 78);

        System.out.println("\n== The words ==");
        for (String lang : List.of("en", "it")) {
            I18n.setCurrent(lang);
            r = PanelFolder.refusal(none, top, jar, true);
            String said = I18n.tr(r.key(), r.values());
            check(lang + ": the folder and the line are in it", said.contains(panel.toString()) && said.contains("java -jar daemoxcp-mail.jar") && !said.contains("{"));
            check(lang + ": root", !I18n.tr("console.opened.root").contains("console."));
        }

        System.out.println(failed == 0 ? "\n  ALL OK" : "\n  " + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
