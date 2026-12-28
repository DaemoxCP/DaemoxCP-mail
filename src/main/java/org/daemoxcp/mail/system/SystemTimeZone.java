package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.ZoneId;
import java.util.regex.Pattern;

/**
 * The system time zone, chosen by whoever installs (finding 242).
 *
 * <p>Menu option 1 always copied Europe/Rome into /etc/localtime: that was fine for the server of the person who
 * wrote the panel, not for anyone else. Now the menu asks for the time zone, proposing the one the system already
 * has (/var/db/zoneinfo, written by tzsetup), and the script receives it as an argument. The name is checked twice,
 * here and in the script: an IANA identifier (letters, digits, _ + -, segments separated by /, hence no ".."),
 * known to Java and present in /usr/share/zoneinfo as a regular file.
 *
 * <p>For the dates in the data the panel uses UTC anyway (r13): the system time zone is the one you read in the
 * logs and in the server's clock.
 */
public final class SystemTimeZone {

    private SystemTimeZone() {}

    static final Path ZONEINFO = Path.of("/usr/share/zoneinfo");
    static final Path CURRENT = Path.of("/var/db/zoneinfo");
    static final Path LOCALTIME = Path.of("/etc/localtime");
    static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,3}$");

    /**
     * The time zone the system has now: the one /etc/localtime leads to, which is what every program reads. A copy in its
     * place says no name: then the name FreeBSD's tzsetup wrote down, if its zone is that very file, or the first zone that is.
     * Without the file the time is UTC's. Until 29/12/2026 only the name written down was read, and it may be an old one.
     */
    public static String current() {
        return current(LOCALTIME, CURRENT, ZONEINFO);
    }

    static String current(Path localtime, Path written, Path zoneinfo) {
        try {
            if (!Files.exists(localtime)) return "UTC";
            Path real = localtime.toRealPath(), all = zoneinfo.toRealPath();
            if (real.startsWith(all)) {
                String name = all.relativize(real).toString();
                if (NAME.matcher(name).matches()) return name;
            }
            String was = current(written);
            if (same(localtime, zoneinfo.resolve(was))) return was;
            for (String z : all(zoneinfo)) if (same(localtime, zoneinfo.resolve(z))) return z;
            return was;
        } catch (IOException e) {
            return current(written);
        }
    }

    private static boolean same(Path a, Path b) throws IOException { return Files.isRegularFile(b) && Files.mismatch(a, b) < 0; }

    static String current(Path file) {
        try {
            if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && Files.size(file) < 256) {
                String s = Files.readString(file, StandardCharsets.US_ASCII).trim();
                if (NAME.matcher(s).matches()) return s;
            }
        } catch (IOException ignored) {
            // UTC is proposed
        }
        return "UTC";
    }

    /** Null if the time zone can be used; otherwise why not, to be shown to whoever entered it. */
    public static String problem(String name) {
        return problem(name, ZONEINFO);
    }

    static String problem(String name, Path zoneinfo) {
        if (name == null || name.isBlank()) return org.daemoxcp.mail.i18n.I18n.tr("console.tz.empty");
        if (!NAME.matcher(name).matches())
            return org.daemoxcp.mail.i18n.I18n.tr("console.tz.badName", java.util.Map.of("name", printable(name)));
        if (!ZoneId.getAvailableZoneIds().contains(name))
            return org.daemoxcp.mail.i18n.I18n.tr("console.tz.unknown", java.util.Map.of("name", name));
        if (!Files.isRegularFile(zoneinfo.resolve(name), LinkOption.NOFOLLOW_LINKS))
            return org.daemoxcp.mail.i18n.I18n.tr("console.tz.notHere", java.util.Map.of("name", name, "dir", String.valueOf(zoneinfo)));
        return null;
    }

    /** Every time zone that can be chosen: known to Java, and here as a regular file. In alphabetical order. */
    public static java.util.List<String> all() {
        return all(ZONEINFO);
    }

    static java.util.List<String> all(Path zoneinfo) {
        return ZoneId.getAvailableZoneIds().stream().filter(z -> NAME.matcher(z).matches()
                && Files.isRegularFile(zoneinfo.resolve(z), LinkOption.NOFOLLOW_LINKS)).sorted().toList();
    }

    private static String printable(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (b.length() >= 40) { b.append('…'); break; }
            b.append(c >= 0x20 && c <= 0x7e ? c : '?');
        }
        return b.toString();
    }
}
