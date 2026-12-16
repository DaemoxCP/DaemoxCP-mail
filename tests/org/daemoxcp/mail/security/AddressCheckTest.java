package org.daemoxcp.mail.security;

import java.net.InetAddress;

/**
 * The panel's one check of an address written as numbers (InputValidator.isValidIp, isIpv4, isIpv6), and the places
 * that used checks of their own.
 *
 * <p>Until 16/12/2026 an IPv6 was any string of hex digits and colons: ":::::", "abc:def", and words like "cafe" or
 * "deadbeef" passed, and a word without a colon, turned into an address with InetAddress.getByName, became a DNS
 * query (the root part does it with the client address the web part sends). Fail2banManager had a check looser
 * still (999.999.999.999), whose addresses reached the permanent ban's file. Now:
 * <ul>
 * <li>IPv4: four numbers 0-255 without leading zeros; IPv6: the text forms of RFC 4291 2.2, "::" once, the last 32
 *     bits as IPv4; nothing else (no name, zone, brackets, prefix);</li>
 * <li>every address it accepts is one for the JDK too (InetAddress.ofLiteral, which never queries DNS), with the
 *     family it says (an IPv4-mapped IPv6 the JDK makes IPv4);</li>
 * <li>Fail2banManager, the public IPv6 test of the DNS records and the subnet of the sign-in codes' limits answer the
 *     same;</li>
 * <li>the permanent ban's file, which pf.conf loads itself: its lines that are not addresses become comments with
 *     their text kept, the rest and the permissions as they were, and once only; and pf takes the file and a
 *     ruleset that loads it, which it refused before (pfctl -n, which loads nothing: root on FreeBSD); the page's
 *     reload does the same, and loads the addresses into a table (one of its own, removed after);</li>
 * <li>the FreeBSD patches' CIDRs (a list downloaded): a literal address of the family asked only, never a name
 *     looked up (before: "deadbeef/24" was looked up in DNS, "10/8" and "1.2.3/24" taken as BSD shorthand);</li>
 * <li>after the panel's start, the server's own list: every line an address or a comment, and pf takes the
 *     server's pf.conf (pfctl -n). Its start makes a bad line a comment before it loads the rules.</li>
 * </ul>
 * Anywhere but the last check (nothing is resolved; files only in a folder of its own); on the VM with the others:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AddressCheckTest
 */
public class AddressCheckTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String[] V4 = {"0.0.0.0", "192.0.2.1", "203.0.113.255", "255.255.255.255", "10.0.0.10", "1.2.3.4"};
    static final String[] V6 = {"::", "::1", "1::", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "fe80::0001", "::ffff:192.0.2.1", "64:ff9b::203.0.113.5",
            "1:2:3:4:5:6:192.0.2.1", "2a06:98c0:3600::103"};
    static final String[] NOT = {null, "", " ", "1", "1.2.3", "1.2.3.4.5", "256.1.1.1", "999.999.999.999", "01.2.3.4",
            "1.2.3.04", "1.2.3.4 ", " 1.2.3.4", "1.2.3.4/32", "1.2.3.-1", "+1.2.3.4", "a.b.c.d", "0x1.2.3.4",
            ":", ":::", ":::::", "1:", ":1", "1::2::3", "abc:def", "cafe", "deadbeef", "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7:8::", "12345::1", "g::1", "fe80::1%em0", "[::1]", "::1/128", "::ffff:01.2.3.4",
            "1.2.3.4::", "::1.2.3.4:5", "1:2:3:4:5:6:7:192.0.2.1", "localhost", "example.org", "1.2.3.4;id"};

    public static void main(String[] args) throws Exception {
        System.out.println("\n== 1. Addresses");
        for (String a : V4) {
            check("IPv4 " + a, InputValidator.isValidIp(a) && InputValidator.isIpv4(a) && !InputValidator.isIpv6(a)
                    && jdk(a) == 4);
        }
        for (String a : V6) {
            // The JDK makes an IPv4-mapped address (::ffff:a.b.c.d) an Inet4Address: 4 bytes there, 16 for the others
            check("IPv6 " + a, InputValidator.isValidIp(a) && InputValidator.isIpv6(a) && !InputValidator.isIpv4(a)
                    && jdk(a) == (a.startsWith("::ffff:") ? 4 : 16));
        }
        System.out.println("\n== 2. Not addresses");
        for (String a : NOT) {
            check("not one: " + (a == null ? "null" : "\"" + a + "\""), !InputValidator.isValidIp(a)
                    && !InputValidator.isIpv4(a) && !InputValidator.isIpv6(a));
        }

        System.out.println("\n== 3. The places with a check of their own until now");
        Fail2banManager f2b = new Fail2banManager();
        boolean same = true;
        for (String[] list : new String[][]{V4, V6, NOT})
            for (String a : list) same &= f2b.isValidIp(a) == InputValidator.isValidIp(a);
        check("Fail2banManager (bans, unbans, the permanent ban's file): the same answers", same);
        check("the DNS records' public IPv6: a global address yes, documentation and words no",
                DnsRecordsGenerator.isPublicIpv6("2a06:98c0:3600::103") && !DnsRecordsGenerator.isPublicIpv6("2001:db8::1")
                        && !DnsRecordsGenerator.isPublicIpv6("deadbeef") && !DnsRecordsGenerator.isPublicIpv6("2a06::98c0::1"));
        check("the sign-in codes' subnet: /24 of an IPv4, /64 of an IPv6",
                LoginCodes.subnet("203.0.113.77").equals("v4:203.0.113.")
                        && LoginCodes.subnet("2001:db8:1:2:3:4:5:6").equals("v6:32.1.13.184.0.1.0.2."));
        check("  a word is not an address, and is never looked up: \"?:deadbeef\"", LoginCodes.subnet("deadbeef").equals("?:deadbeef"));
        java.lang.reflect.Method cidr = org.daemoxcp.mail.system.FreebsdPatches.class.getDeclaredMethod("validCidr", String.class, boolean.class);
        cidr.setAccessible(true);
        check("the FreeBSD patches' CIDRs: 192.0.2.0/24 and 2001:db8::/32 yes", (boolean) cidr.invoke(null, "192.0.2.0/24", true)
                && (boolean) cidr.invoke(null, "2001:db8::/32", false));
        check("  a name, BSD shorthand, the wrong family, a long prefix no", !(boolean) cidr.invoke(null, "deadbeef/24", true)
                && !(boolean) cidr.invoke(null, "10/8", true) && !(boolean) cidr.invoke(null, "1.2.3/24", true)
                && !(boolean) cidr.invoke(null, "2001:db8::/32", true) && !(boolean) cidr.invoke(null, "192.0.2.0/33", true));

        permanentBanFile();
        serversList();
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void permanentBanFile() throws Exception {
        System.out.println("\n== 4. The permanent ban's file");
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("permaban-");
        try {
            java.nio.file.Path list = dir.resolve("permaban.list");
            String head = Fail2banManager.PERMABAN_HEADER + "# a note\n\n";
            String before = head + "192.0.2.1\nabc:def\n2001:db8::5\n999.999.999.999\n  cafe  \nbad\tline\u00e9\n203.0.113.9\n";
            // UTF-8, as the panel writes it (its header has a dash outside ASCII): the change keeps every byte it does
            // not touch, and a byte outside ASCII in a changed line becomes "?" (the two of an "e" with an accent too)
            java.nio.file.Files.writeString(list, before, java.nio.charset.StandardCharsets.UTF_8);
            java.nio.file.Files.setPosixFilePermissions(list, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r-----"));
            boolean pfBefore = pfLoads(dir, list);
            int changed = Fail2banPermanentBans.permanentBanFileRepair(list);
            String after = java.nio.file.Files.readString(list, java.nio.charset.StandardCharsets.UTF_8);
            String n = Fail2banPermanentBans.NOT_AN_ADDRESS;
            check("the four lines that are not addresses made comments (" + changed + ")", changed == 4 && after.equals(head
                    + "192.0.2.1\n" + n + "abc:def\n2001:db8::5\n" + n + "999.999.999.999\n" + n + "cafe\n" + n + "bad?line??\n203.0.113.9\n"));
            check("  its permissions kept, no file left beside", java.nio.file.attribute.PosixFilePermissions.toString(
                    java.nio.file.Files.getPosixFilePermissions(list)).equals("rw-r-----") && dir.toFile().list().length == 1);
            check("  once: nothing more to change the second time",
                    Fail2banPermanentBans.permanentBanFileRepair(list) == 0
                    && java.nio.file.Files.readString(list, java.nio.charset.StandardCharsets.UTF_8).equals(after));
            check("  no file: nothing", Fail2banPermanentBans.permanentBanFileRepair(dir.resolve("none")) == 0);
            if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) {
                System.out.println("  (pfctl -n: as root on FreeBSD)");
                return;
            }
            check("pf refused the file before, and a ruleset that loads it", !pfBefore);
            check("  and takes both now", pfLoads(dir, list));
            // The page's reload: the same change, then the list into a table (one of its own, removed after)
            java.nio.file.Files.writeString(list, before, java.nio.charset.StandardCharsets.UTF_8);
            String table = "probe_permaban_" + ProcessHandle.current().pid();
            try {
                boolean loaded = new Fail2banManager().permanent.permanentBanReload(list, table);
                String shown = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30),
                        "/sbin/pfctl", "-t", table, "-T", "show").output().replaceAll("\\s+", " ").trim();
                check("the page's reload: the list's addresses in pf (" + shown + ")", loaded
                        && shown.equals("192.0.2.1 203.0.113.9 2001:db8::5"));
            } finally {
                org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "/sbin/pfctl", "-t", table, "-T", "kill");
            }
        } finally {
            org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
    }

    static void serversList() throws Exception {
        if (!"root".equals(System.getProperty("user.name")) || !System.getProperty("os.name").contains("FreeBSD")) return;
        System.out.println("\n== 5. After the panel's start: the server's list and pf.conf");
        java.nio.file.Path list = java.nio.file.Path.of(Fail2banManager.PERMABAN_FILE);
        if (!java.nio.file.Files.exists(list)) {
            check("the server's permanent ban list exists", false);
            return;
        }
        int bad = 0;
        for (String l : java.nio.file.Files.readAllLines(list, java.nio.charset.StandardCharsets.ISO_8859_1)) {
            String t = l.trim();
            if (!t.isEmpty() && !t.startsWith("#") && !InputValidator.isValidIp(t)) bad++;
        }
        check("every line of " + list + " an address or a comment (" + bad + " not)", bad == 0);
        check("  pf takes the server's pf.conf (pfctl -n)", org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30),
                "/sbin/pfctl", "-nf", "/etc/pf.conf").success());
    }

    /** pf takes the file as a table, and a ruleset that loads it (pfctl -n: parsed, nothing loaded). */
    static boolean pfLoads(java.nio.file.Path dir, java.nio.file.Path list) throws Exception {
        if (!"root".equals(System.getProperty("user.name"))) return false;
        java.nio.file.Path conf = dir.resolve("pf-probe.conf");
        java.nio.file.Files.writeString(conf, "table <probe_permaban> persist file \"" + list + "\"\n"
                + "block in quick from <probe_permaban>\npass all\n");
        try {
            return org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "/sbin/pfctl", "-nf", conf.toString()).success();
        } finally {
            java.nio.file.Files.deleteIfExists(conf);
        }
    }

    /** The address's length in bytes for the JDK (ofLiteral never queries DNS), or 0 if it is none. */
    static int jdk(String a) {
        try {
            return InetAddress.ofLiteral(a).getAddress().length;
        } catch (RuntimeException e) {
            return 0;
        }
    }
}
