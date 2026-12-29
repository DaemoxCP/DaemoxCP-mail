package org.daemoxcp.mail.security;

import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * The firewall's state file (PfFirewallManager, firewall.json): written whole or not at all, never through a link, and
 * a file that cannot be read put aside instead of written over. Until 15/12/2026 it was written in place: a stop half
 * way left a file the next start could not read; the panel started with the firewall off and empty lists, and its first
 * save (the hourly check, at the latest) wrote them over the file: the addresses and countries gone for good.
 *
 * <p>In a folder of its own (daemoxcp.mail.firewall.dir), as root on the test machine, with managers that only read the
 * saved state (no background jobs, nothing applied to pf):
 * <ol>
 *   <li>a change saved: the file there, 0600 root:wheel (in a folder of another group too), with the change;
 *       nothing else left in the folder;</li>
 *   <li>saved again: a new file put in its place (another inode), the old one never rewritten;</li>
 *   <li>read back by a new manager;</li>
 *   <li>firewall.json a link to another file: the save puts a file in its place, and the other file is the same;</li>
 *   <li>a file cut half way: a new manager starts with the defaults (the firewall off, empty lists), the file is kept
 *       as firewall.json.unreadable-* with the same bytes, and a save after that leaves it there;</li>
 *   <li>a file whose last value is wrong: the defaults, not the half read before it (an enabled geo whitelist with no
 *       countries could shut everyone out), and the file kept aside too.</li>
 * </ol>
 */
public class PfFirewallStateTest {

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static PfFirewallManager manager() throws Exception {
        Constructor<PfFirewallManager> c = PfFirewallManager.class.getDeclaredConstructor(boolean.class);
        c.setAccessible(true);
        return c.newInstance(false);
    }

    private static List<String> names(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    private static Path aside(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(p -> p.getFileName().toString().startsWith("firewall.json.unreadable-")).findFirst()
                    .orElse(null);
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("firewall-state");
        // Another group on the folder, as the panel's (root:daemoxcp_mail): a new file in it takes that group on BSD
        Files.setAttribute(dir, "posix:group", dir.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByGroupName("nobody"));
        System.setProperty("daemoxcp.mail.firewall.dir", dir.toString());
        Path file = dir.resolve("firewall.json");
        try {
            // First that the manager reads this folder: a jar that does not take daemoxcp.mail.firewall.dir (before
            // 15/12/2026) would write the test machine's real firewall state. Then nothing is written: stopped here.
            Files.writeString(file, "{\"mode\": \"CIDR_ONLY\", \"auto_sync_interval_days\": 123}");
            boolean ours = manager().getState().autoSyncIntervalDays == 123;
            check("the manager reads the test's own folder", ours);
            if (!ours) {
                System.out.println("\nSTOPPED: this jar reads the real state; nothing written\n1 CHECKS FAILED");
                System.exit(1);
            }
            Files.delete(file);

            System.out.println("\n== 1. A change saved ==");
            PfFirewallManager m = manager();
            m.setAutoSync(true, 9);
            m.addCidrWhitelist("192.0.2.10/32");
            String owner = Files.getOwner(file, LinkOption.NOFOLLOW_LINKS).getName() + ":"
                    + ((java.nio.file.attribute.GroupPrincipal) Files.getAttribute(file, "posix:group",
                    LinkOption.NOFOLLOW_LINKS)).getName();
            check("the file is there, root's only (0600 " + owner + ")",
                    Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    && PosixFilePermissions.toString(Files.getPosixFilePermissions(file)).equals("rw-------")
                    && owner.equals("root:wheel"));
            String text = Files.readString(file);
            check("with the change", text.contains("\"auto_sync_interval_days\": 9") && text.contains("192.0.2.10/32"));
            check("nothing else left in the folder: " + names(dir), names(dir).equals(List.of("firewall.json")));

            System.out.println("\n== 2. Saved again ==");
            Object before = Files.getAttribute(file, "unix:ino");
            m.setAutoSync(true, 10);
            Object after = Files.getAttribute(file, "unix:ino");
            check("a new file put in its place (inode " + before + " -> " + after + "), the old one never rewritten",
                    !before.equals(after) && Files.readString(file).contains("\"auto_sync_interval_days\": 10"));

            System.out.println("\n== 3. Read back ==");
            PfFirewallManager.FirewallState s = manager().getState();
            check("a new manager reads the saved state", s.autoSyncEnabled && s.autoSyncIntervalDays == 10
                    && s.whitelistCidrs.contains("192.0.2.10/32"));

            System.out.println("\n== 4. A link in its place ==");
            Path other = dir.resolve("other-file");
            Files.writeString(other, "not the firewall's\n");
            Files.delete(file);
            Files.createSymbolicLink(file, other);
            m.setAutoSync(true, 11);
            check("the save put a file in the link's place", Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                    && Files.readString(file).contains("\"auto_sync_interval_days\": 11"));
            check("the file it pointed to is the same", Files.readString(other).equals("not the firewall's\n"));
            Files.delete(other);

            System.out.println("\n== 5. A file cut half way ==");
            byte[] cut = "{\n  \"mode\": \"CIDR_ONLY\",\n  \"enabled\": true,\n  \"whitelist_cidrs\": [\"192.0.2."
                    .getBytes(StandardCharsets.UTF_8);
            Files.write(file, cut);
            s = manager().getState();
            check("a new manager starts with the defaults: the firewall off, empty lists",
                    !s.enabled && s.whitelistCidrs.isEmpty() && s.geoCountries.isEmpty());
            Path kept = aside(dir);
            check("the file is kept aside (" + (kept == null ? "none" : kept.getFileName()) + "), with the same bytes",
                    kept != null && java.util.Arrays.equals(Files.readAllBytes(kept), cut));
            check("and firewall.json is not there until a save", !Files.exists(file, LinkOption.NOFOLLOW_LINKS));
            PfFirewallManager fresh = manager();
            fresh.setAutoSync(false, 7);
            check("a save after that writes firewall.json and leaves the kept file as it was",
                    Files.isRegularFile(file) && kept != null
                            && java.util.Arrays.equals(Files.readAllBytes(kept), cut));
            if (kept != null) Files.delete(kept);

            System.out.println("\n== 5b. Its file, and who changed it ==");
            java.nio.file.Path rules = dir.resolve("panel-fw.conf");
            Files.writeString(file, "{\"mode\": \"DISABLED\", \"enabled\": false}");
            Files.writeString(rules, manager().generateAnchorContent());
            var place = List.of(PfFirewallManager.place(rules));
            org.daemoxcp.mail.system.HandEdits.installed(place);
            check("off, as the panel wrote it: nobody's hand", org.daemoxcp.mail.system.HandEdits.list(place).isEmpty());
            Files.writeString(file, "{\"mode\": \"CIDR_ONLY\", \"enabled\": false, \"whitelist_cidrs\": [\"192.0.2.0/24\"]}");
            check("  a choice made on the page and not applied yet is not one either", org.daemoxcp.mail.system.HandEdits.list(place).isEmpty());
            Files.writeString(rules, Files.readString(rules) + "block in quick from 198.51.100.7\n");
            check("  a rule written by hand is shown", org.daemoxcp.mail.system.HandEdits.list(place).size() == 1);
            Files.delete(rules);
            check("  off, and no file: nothing to say", org.daemoxcp.mail.system.HandEdits.list(place).isEmpty());

            System.out.println("\n== 6. A wrong value at the end ==");
            Files.writeString(file, "{\"mode\": \"GEO_WHITELIST\", \"enabled\": true,"
                    + " \"whitelist_cidrs\": [\"192.0.2.20/32\"], \"geo_countries\": [],"
                    + " \"geo_last_sync\": {\"it\": \"not a number\"}}");
            s = manager().getState();
            check("the defaults, not the half read before it (mode " + s.mode + ", enabled " + s.enabled + ")",
                    !s.enabled && s.mode == PfFirewallManager.Mode.CIDR_ONLY && s.whitelistCidrs.isEmpty());
            check("the file kept aside too", aside(dir) != null);
        } finally {
            try (Stream<Path> s = Files.walk(dir)) {
                for (Path p : s.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        System.out.println("\n" + (failed == 0 ? "ALL GREEN" : failed + " CHECKS FAILED"));
        if (failed > 0) System.exit(1);
    }
}
