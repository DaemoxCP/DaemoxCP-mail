package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.logging.Logger;

import org.daemoxcp.mail.security.CloudflareRanges;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;

/**
 * The visitor's own address behind Cloudflare's proxy, for the webmail (27/12/2026), as the web panel does for its sites.
 *
 * <p>Until then nginx saw only Cloudflare's addresses for a webmail behind its proxy, and so did Roundcube, which wrote
 * them in the log of the sign-ins: fail2ban's jail either counted nothing or would have banned Cloudflare. r18 asks for
 * {@code CF-Connecting-IP}, believed only when the connection comes from one of Cloudflare's ranges: nginx's realip
 * module does exactly that. From any other address the header is ignored and the connection's own address stays.
 *
 * <p>One file, which nginx.conf includes (NginxMain) with a star, so that nginx starts without it too. Written at every
 * start and whenever Cloudflare's list changes (CloudflareRanges), checked with nginx -t, put back if refused, then
 * nginx reloaded.
 */
public final class NginxRealIp {

    private static final Logger LOGGER = Logger.getLogger(NginxRealIp.class.getName());

    static Path file = Path.of("/usr/local/etc/nginx/" + Product.SLUG + "-realip.conf");
    /** What nginx.conf includes. */
    static final String INCLUDE = "/usr/local/etc/nginx/" + Product.SLUG + "-realip*.conf";

    private NginxRealIp() {}

    /** The file's text for these ranges. Pure. */
    static String text(List<String> v4, List<String> v6) {
        StringBuilder b = new StringBuilder()
                .append("# ").append(PanelMarker.WRITTEN).append(" (NginxRealIp): the visitor's own address behind Cloudflare's proxy.\n")
                .append("# CF-Connecting-IP is believed only from Cloudflare's ranges, kept up to date by the panel (CloudflareRanges);\n")
                .append("# from any other address the connection's own stays.\n")
                .append("real_ip_header CF-Connecting-IP;\n");
        for (String c : v4) if (CloudflareRanges.validCidr(c, false)) b.append("set_real_ip_from ").append(c).append(";\n");
        for (String c : v6) if (CloudflareRanges.validCidr(c, true)) b.append("set_real_ip_from ").append(c).append(";\n");
        return b.toString();
    }

    /** What changed, or null when nothing did, or when nginx.conf does not include the file. */
    static synchronized String apply() throws IOException {
        String wanted = wanted();
        if (wanted == null) return null;
        if (Files.isSymbolicLink(file)) return "LEFT: " + file + " is a link, not the panel's file";
        String before = Files.isRegularFile(file) ? Files.readString(file, StandardCharsets.UTF_8) : null;
        if (wanted.equals(before)) return null;
        put(wanted);
        Shell.Result test = Shell.run(Duration.ofSeconds(30), "nginx", "-t");
        if (!test.success()) {
            if (before == null) Files.deleteIfExists(file);
            else put(before);
            return "LEFT: nginx -t did not pass, put back as it was: " + test.outputTrim().lines().reduce((a, b) -> b).orElse("");
        }
        boolean running = Shell.run(Duration.ofSeconds(15), "service", "nginx", "status").success();
        return "DONE: the visitors' address behind Cloudflare from its " + (CloudflareRanges.v4().size() + CloudflareRanges.v6().size())
                + " ranges" + (running && NginxReload.run(Duration.ofSeconds(30), "reload").success() ? ", nginx reloaded"
                        : "; nginx reads it at its next start");
    }

    private static void put(String text) throws IOException {
        WholeFile.write(file, text);
        Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
    }

    /** The file as it should be on this server; null when nginx.conf does not read it. */
    static String wanted() throws IOException {
        return Files.isRegularFile(NginxMain.conf, LinkOption.NOFOLLOW_LINKS)
                && Files.readString(NginxMain.conf, StandardCharsets.UTF_8).contains(NginxMain.REAL_IP) ? text(CloudflareRanges.v4(), CloudflareRanges.v6()) : null;
    }

    /** At every start, after NginxMain has put its lines in nginx.conf. */
    public static void ensureAtBoot() {
        try {
            String r = apply();
            if (r == null) return;
            if (r.startsWith("DONE")) LOGGER.info("[NginxRealIp] " + r);
            else LOGGER.warning("[NginxRealIp] " + r);
        } catch (Throwable t) {
            LOGGER.warning("[NginxRealIp] not checked at this start: " + t.getMessage());
        }
    }

    /** After Cloudflare's list changed: what happened to nginx, for CloudflareRanges's log line ("" when nothing). */
    public static String afterRangesChanged() {
        try {
            HandEdits.Place place = HandPlaces.realIp();
            if (HandEdits.theirs(place)) return "; nginx: " + file + " was changed by hand, and is left as it is";
            String r = apply();
            HandEdits.settle(List.of(place));
            return r == null ? "" : "; nginx: " + r;
        } catch (Exception e) {
            return "; nginx's list NOT written (" + e.getMessage() + ")";
        }
    }
}
