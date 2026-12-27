package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The visitor's own address behind Cloudflare's proxy, for the webmail (NginxRealIp, 27/12/2026).
 *  1. the file: CF-Connecting-IP, believed only from the ranges it is given, IPv4 and IPv6; what is not a range left out;
 *  2. the name nginx gives to an address, as it writes it (short, RFC 5952), is the name of the file a ban on it has:
 *     IPv4 itself, IPv6 its /64, in every place the zeros can be;
 *  3. this server, with the panel started with this jar: the file is there, with the ranges in use, and nginx takes it.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NginxRealIpTest
 */
public class NginxRealIpTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** The map's lines, read from the configuration itself: {pattern, value}. */
    static List<String[]> map() {
        List<String[]> out = new ArrayList<>();
        Matcher m = Pattern.compile("(?m)^\\s*\"~(.+?)\"\\s+\"?([^\";]+)\"?;$").matcher(NginxMain.VISITORS);
        while (m.find()) out.add(new String[] {m.group(1), m.group(2)});
        return out;
    }

    /** What nginx's map gives: the first pattern that matches, its named groups in the value; the address otherwise. */
    static String named(String address) {
        for (String[] line : map()) {
            Matcher m = Pattern.compile(line[0]).matcher(address);
            if (!m.find()) continue;
            Matcher v = Pattern.compile("\\$([a-z0-9]+)").matcher(line[1]);
            StringBuilder out = new StringBuilder();
            while (v.find()) v.appendReplacement(out, m.group(v.group(1)));
            return v.appendTail(out).toString();
        }
        return address;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("== 1. The file");
        String text = NginxRealIp.text(List.of("173.245.48.0/20", "x; return 200", "198.51.100.0/99"), List.of("2606:4700::/32", "::/0;"));
        List<String> said = text.lines().filter(l -> !l.startsWith("#")).toList();
        check("the header and the two ranges, nothing else " + said, said.equals(List.of("real_ip_header CF-Connecting-IP;",
                "set_real_ip_from 173.245.48.0/20;", "set_real_ip_from 2606:4700::/32;")));
        check("its first line says whose it is", text.startsWith("# " + PanelMarker.WRITTEN));

        System.out.println("\n== 2. The name nginx gives to an address");
        check("the map has its five forms", map().size() == 5);
        for (String[] n : new String[][] {{"192.0.2.7", "192.0.2.7"}, {"2001:db8:1:2:3:4:5:6", "2001:db8:1:2"}, {"2001:db8:1:2::7", "2001:db8:1:2"},
                {"2001:db8:1:2:3::7", "2001:db8:1:2"}, {"2001:db8:1::7", "2001:db8:1:0"}, {"2001:db8:1::5:6:7", "2001:db8:1:0"}, {"2001:db8::7", "2001:db8:0:0"},
                {"2001:db8::3:4:5:6", "2001:db8:0:0"}, {"2001::7", "2001:0:0:0"}, {"2001::5:1:2:3:4", "2001:0:0:5"}, {"2001::1:2:3:4", "2001:0:0:0"},
                {"2001:db8:0:9::1", "2001:db8:0:9"}, {"fe80::", "fe80:0:0:0"}, {"2001:0:0:5::1", "2001:0:0:5"}})
            check(n[0] + " -> " + named(n[0]), named(n[0]).equals(n[1]));

        System.out.println("\n== 3. This server, with the panel started with this jar");
        if (!Files.isRegularFile(NginxMain.conf) || !Files.readString(NginxMain.conf).contains(NginxMain.REAL_IP)) {
            System.out.println("  (nginx.conf does not include it here: nothing to check)");
        } else {
            String now = Files.isRegularFile(NginxRealIp.file) ? Files.readString(NginxRealIp.file) : "";
            check("the file has the ranges in use (" + now.lines().filter(l -> l.startsWith("set_real_ip_from")).count() + ")",
                    now.equals(NginxRealIp.text(org.daemoxcp.mail.security.CloudflareRanges.v4(), org.daemoxcp.mail.security.CloudflareRanges.v6())));
            check("  readable by all, written by root", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(NginxRealIp.file)).equals("rw-r--r--"));
            check("nginx takes it", org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(30), "nginx", "-t").success());
            check("a second time nothing to do", NginxRealIp.apply() == null);
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
