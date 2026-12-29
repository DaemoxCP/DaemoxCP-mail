package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.LastLine;
import org.daemoxcp.mail.util.Shell;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The packages pkg downloaded and nobody needs any more: pkg keeps every one for good, in the server and in each PHP jail.
 * A web server a year old had 7.4 GB of them on a disk of 33 (29/12/2026). Once a day pkg's own cleaning takes away the
 * versions another one has replaced; those of the installed packages stay. The same in both panels.
 */
public final class PackageDownloads {

    private static final Logger LOGGER = Logger.getLogger(PackageDownloads.class.getName());

    private PackageDownloads() {}

    /** Runs pkg with these words; tests put another here. */
    interface Pkg { Shell.Result run(List<String> words); }
    static Pkg pkg = words -> Shell.run(Duration.ofMinutes(10), words.toArray(String[]::new));

    /** Half an hour after the panel's start, then every day. */
    public static void start() {
        var s = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "package-downloads");
            t.setDaemon(true);
            return t;
        });
        s.scheduleWithFixedDelay(() -> {
            try {
                tidy(Followers.packageJails());
            } catch (Throwable t) {
                LOGGER.warning("[Downloads] the packages' old downloads were not looked at: " + t);
            }
        }, 30, 24 * 60, TimeUnit.MINUTES);
    }

    /** In the packages' turn, so that no job is between its download and its installation. False when the turn was another's. */
    static boolean tidy(List<String> jails) {
        String id = "downloads-" + System.currentTimeMillis();
        if (PackageQueue.take(id, I18n.tr("server.downloads.turn")) != null) return false;
        try {
            clean(null);
            for (String j : jails) clean(j);
        } finally {
            PackageQueue.release(id);
        }
        return true;
    }

    private static void clean(String jail) {
        List<String> words = new ArrayList<>(List.of("/usr/local/sbin/pkg"));
        if (jail != null) words.addAll(List.of("-j", jail));
        words.addAll(List.of("clean", "-y"));
        Shell.Result r = pkg.run(words);
        String where = jail == null ? "" : " in the jail " + jail, freed = freed(r.output());
        if (!r.success()) LOGGER.warning("[Downloads] pkg clean" + where + " failed: " + LastLine.in(r.output(), 200));
        else if (freed != null) LOGGER.info("[Downloads] old downloads of packages removed" + where + ": " + freed);
    }

    private static final Pattern FREES = Pattern.compile("will free ([0-9.]+ ?[KMGT]?i?B)");

    /** "248 MiB" from pkg's own words, or null when there was nothing to remove. Pure. */
    static String freed(String output) {
        Matcher m = FREES.matcher(output == null ? "" : output);
        return m.find() ? m.group(1) : null;
    }
}
