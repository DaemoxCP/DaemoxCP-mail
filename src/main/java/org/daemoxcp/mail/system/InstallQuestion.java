package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

import org.daemoxcp.mail.i18n.I18n;

/**
 * What the terminal menu asks before it installs the mail server (option 4). On a server just made: what it installs.
 * On one that has a mail server already, first what would be deleted, by name, and whether it can be had back: the same
 * long warning for everybody ("if it is already installed...") was read by nobody, and did not say that the way back
 * makes itself (DaemoxCP Web's option 4 asks in the same way, 23/12/2026).
 */
public final class InstallQuestion {

    /** The domains named in the question; the others are counted. */
    static final int NAMES = 4;

    static Path vmail = Path.of("/var/vmail");
    /** Written by the installation: there is a mail server of the panel here, whole or stopped halfway. */
    static Path installed = Path.of("/usr/local/etc/postfix/mysql-virtual-domains.cf");
    static BooleanSupplier wayBack = InstallQuestion::wholeWayBack;
    static BooleanSupplier halfway = ReinstallJob::serverHalfway;
    /** The copy of the server as it was before the installation that stopped, null if there is none. */
    static java.util.function.Supplier<PackageWayBack.Copy> kept = PackageWayBack::bestCopy;

    private InstallQuestion() {}

    public static String text() {
        // Stopped halfway: the server is empty now whatever it had, and "no mail is here" would hide that a copy has it.
        PackageWayBack.Copy copy = halfway.getAsBoolean() ? kept.get() : null;
        if (copy != null && copy.noMailServer()) return I18n.tr("console.menu.installHalfway");
        if (copy != null && !copy.halfway()) return I18n.tr("console.menu.installHalfway.kept");
        List<String> domains = domains();
        if (domains.isEmpty() && !Files.exists(installed)) return I18n.tr("console.menu.installAsk");
        String way = I18n.tr(wayBack.getAsBoolean() ? "console.menu.installAgain.way" : "console.menu.installAgain.noWay");
        if (domains.isEmpty()) return I18n.tr("console.menu.installAgain.empty", Map.of("way", way));
        StringBuilder names = new StringBuilder();
        for (String d : domains.subList(0, Math.min(NAMES, domains.size()))) names.append("  ").append(d).append('\n');
        if (domains.size() > NAMES)
            names.append("  ").append(I18n.tr("console.menu.installAgain.more", Map.of("n", String.valueOf(domains.size() - NAMES)))).append('\n');
        return I18n.trn("console.menu.installAgain", domains.size(), Map.of("names", names.toString(), "way", way));
    }

    /**
     * What the menu says as soon as it opens after an installation that stopped halfway: which options put it right, and
     * what each does. "" if there is nothing to say.
     */
    public static String attention() {
        if (!halfway.getAsBoolean() || ReinstallJob.isRunning()) return "";
        PackageWayBack.Copy copy = kept.get();
        Map<String, String> with = Map.of("log", ReinstallJob.lastFailed(), "wayBack", copy == null ? "" : copy.name());
        if (copy != null && copy.noMailServer()) return I18n.tr("server.wayBack.menuFirst", with);
        return I18n.tr(copy == null || copy.halfway() ? "server.wayBack.menuNoCopy" : "server.wayBack.menuAttention", with);
    }

    /** The domains whose mail is here: the folders with at least one mailbox's folder in them. Links are never followed. */
    static List<String> domains() {
        List<String> r = new ArrayList<>();
        try (DirectoryStream<Path> all = Files.newDirectoryStream(vmail)) {
            for (Path d : all) {
                String name = d.getFileName().toString();
                if (!name.matches("[a-z0-9][a-z0-9.-]*\\.[a-z0-9-]+") || !folder(d)) continue;
                try (DirectoryStream<Path> boxes = Files.newDirectoryStream(d, InstallQuestion::folder)) {
                    if (boxes.iterator().hasNext()) r.add(name);
                }
            }
        } catch (IOException | java.nio.file.DirectoryIteratorException e) {
            // no mail folder: nothing was ever installed here (as root it cannot be unreadable)
        }
        Collections.sort(r);
        return r;
    }

    private static boolean folder(Path p) {
        return Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * True if the copy made before the installation (a boot environment) holds the mail and the database too: not on a
     * system without boot environments, nor where one of the two is on a file system of its own.
     */
    static boolean wholeWayBack() {
        if (!org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "bectl", "check").success()) return false;
        List<String> inside = PackageWayBack.dataInside();
        for (String path : PackageWayBack.DATA)
            if (Files.isDirectory(Path.of(path)) && !inside.contains(path)) return false;
        return true;
    }
}
