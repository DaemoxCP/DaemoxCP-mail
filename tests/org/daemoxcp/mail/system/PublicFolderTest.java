package org.daemoxcp.mail.system;

import java.util.List;

/**
 * Where the block for port 443 is written: a folder nginx reads the panel's file from (WebProtection.includedFolders). On
 * 27/12/2026 the panel's own nginx.conf got a line that includes one name only, daemoxcp-mail-realip*.conf, above the
 * others: its folder was taken for the one of the blocks, the file went where nginx reads nothing, and a server that
 * had the block already was told it had not (found by the installation with the other choices, on the server).
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PublicFolderTest
 */
public class PublicFolderTest {

    private static int failed = 0;

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) {
        System.out.println("== the panel's own nginx.conf, whole ==");
        String conf = NginxMain.content("webmail.example.test", "443", "/c.pem", "/k.pem", "/usr/local/www/roundcube/public_html", "unix:/x.sock");
        check("it has the line for the visitor's address behind Cloudflare", conf.contains(NginxMain.REAL_IP));
        check("no folder of blocks in it: the panel adds its own (" + WebProtection.includedFolders(conf) + ")", WebProtection.includedFolders(conf).isEmpty());
        String with = WebProtection.withInclude(conf, WebProtection.PROPOSED_FOLDER);
        check("with the folder added, that one and no other (" + WebProtection.includedFolders(with) + ")",
                WebProtection.includedFolders(with).equals(List.of(WebProtection.PROPOSED_FOLDER)));

        System.out.println("\n== the other ways an include can be written ==");
        for (String line : new String[] {"include /usr/local/etc/nginx/conf.d/*.conf;", "include conf.d/*.conf;", "include conf.d/*;", "include conf.d/daemoxcp-*.conf;"})
            check(line, WebProtection.includedFolders("http {\n    " + line + "\n}\n").equals(List.of("/usr/local/etc/nginx/conf.d")));
        for (String line : new String[] {"include mime.types;", "include conf.d/daemoxcp-mail-realip*.conf;", "include conf.d/*.inc;", "include sites/*/site.conf;", "# include conf.d/*.conf;"})
            check("not a folder for the panel's file: " + line, WebProtection.includedFolders("http {\n    " + line + "\n}\n").isEmpty());
        check("two folders: in nginx's order", WebProtection.includedFolders("include /a/*.conf;\ninclude /b/*.conf;\n").equals(List.of("/a", "/b")));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
