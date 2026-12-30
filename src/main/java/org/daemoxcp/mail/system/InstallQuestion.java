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
 * What the terminal menu asks before it installs the mail server where there is one already: first what would be deleted,
 * by name, and whether it can be had back. The same long warning for everybody ("if it is already installed...") was read
 * by nobody, and did not say that the way back makes itself (23/12/2026).
 */
public final class InstallQuestion {

    /** The domains named in the question; the others are counted. */
    static final int NAMES = 4;

    static Path vmail = Path.of("/var/vmail");
    /** Written by the installation: there is a mail server of the panel here, whole or stopped halfway. */
    static Path installed = Path.of("/usr/local/etc/postfix/mysql-virtual-domains.cf");
    /** Where the installation deletes or writes again configurations somebody may have made by hand. */
    static Path etc = Path.of("/usr/local/etc");
    static BooleanSupplier wayBack = InstallQuestion::wholeWayBack;
    static BooleanSupplier halfway = ReinstallJob::serverHalfway;
    /** The copy of the server as it was before the installation that stopped, null if there is none. */
    static java.util.function.Supplier<PackageWayBack.Copy> kept = PackageWayBack::bestCopy;

    private InstallQuestion() {}

    /** "" on a server just made: there is nothing to lose. */
    public static String text() {
        // Stopped halfway: the server is empty now whatever it had, and "no mail is here" would hide that a copy has it.
        PackageWayBack.Copy copy = halfway.getAsBoolean() ? kept.get() : null;
        if (copy != null && copy.noMailServer()) return I18n.tr("console.menu.installHalfway");
        if (copy != null && !copy.halfway()) return I18n.tr("console.menu.installHalfway.kept");
        List<String> domains = domains();
        List<String> others = ours() ? List.of() : others();
        if (others.isEmpty() && domains.isEmpty() && !Files.exists(installed)) return "";
        String way = I18n.tr(wayBack.getAsBoolean() ? "console.menu.installAgain.way" : "console.menu.installAgain.noWay");
        if (!others.isEmpty()) return I18n.tr("console.menu.installOthers", Map.of("names", "  " + String.join("\n  ", others) + "\n", "way", way));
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

    /** Is the mail server that is here somebody else's, not one the panel made? */
    public static boolean othersHere() {
        return !ours() && !others().isEmpty();
    }

    /** Written by the panel's installation, whole or not. Mail kept in the same folders is not enough: somebody else's may be. */
    static boolean ours() {
        return Files.exists(installed) || halfway.getAsBoolean();
    }

    /** The files the installation writes or deletes in their place: its own list, and Postfix's, every one of which it deletes. */
    static List<Path> files() {
        List<Path> r = new ArrayList<>();
        try (DirectoryStream<Path> postfix = Files.newDirectoryStream(etc.resolve("postfix"), "*.cf")) {
            for (Path f : postfix) r.add(f);
        } catch (IOException | java.nio.file.DirectoryIteratorException e) {
            // no Postfix here
        }
        Collections.sort(r);
        for (String f : org.daemoxcp.mail.scripts.FullMailServerScript.written()) r.add(etc.getParent().resolve(Path.of("/usr/local").relativize(Path.of(f))));
        return r;
    }

    /**
     * What the installation deletes or writes again on a server whose mail server the panel did not make: the files and
     * folders that hold more than the packages put there. Empty on a clean server. Until 28/12/2026 only the README said
     * that they are deleted; until the day after MySQL's, Redis', the antivirus' and PHP's were not named, and until 30/12/2026 the
     * webmail's and the other files of Postfix's.
     */
    static List<String> others() {
        List<String> r = new ArrayList<>();
        for (Path file : files()) if (byHand(file)) r.add(file.toString());
        for (String folder : List.of("dovecot", "rspamd/local.d", "ssl/mail")) if (holdsMore(etc.resolve(folder))) r.add(etc.resolve(folder) + "/");
        List<String> domains = domains();
        String whose = domains.isEmpty() ? "" : " (" + String.join(", ", domains.subList(0, Math.min(NAMES, domains.size()))) + (domains.size() > NAMES ? ", \u2026" : "") + ")";
        if (holdsMore(vmail)) r.add(vmail + "/" + whose);
        return r;
    }

    /** A file that is there, and is not the package's own, whose copy is beside it or in Postfix's folder of defaults. */
    private static boolean byHand(Path file) {
        if (!Files.isRegularFile(file)) return false;
        for (Path packages : List.of(file.resolveSibling(file.getFileName() + "-dist"), file.resolveSibling(file.getFileName() + ".sample"), file.resolveSibling(file.getFileName() + ".default"))) {
            try {
                if (Files.isRegularFile(packages) && Files.mismatch(file, packages) < 0) return false;
            } catch (IOException e) {
                // not readable: somebody's, then
            }
        }
        return true;
    }

    /** Any file in it but the packages' samples, or a link. */
    private static boolean holdsMore(Path folder) {
        try (java.util.stream.Stream<Path> all = Files.walk(folder)) {
            return all.anyMatch(p -> !p.equals(folder) && !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS) && !p.toString().endsWith(".sample") && !p.toString().endsWith(".example"));
        } catch (IOException | java.io.UncheckedIOException e) {
            return Files.isDirectory(folder);
        }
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
