package org.daemoxcp.mail.integration;

import org.daemoxcp.mail.util.Shell;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

/**
 * The webmail's sign-in plugin written by RoundcubeSsoManager.writePluginFiles, as root on the VM (elsewhere it says
 * so and exits with 2), in a plugins folder of the test's own:
 *  1. the plugin's folder root's, 0755; its code root's and wheel's, 0644; its configuration (the tokens' key and the
 *     vault's) root's and of the webmail's group, 0640; each with the text given;
 *  2. written again with a link at the configuration's name: the link is replaced, the file it pointed to stays as
 *     it was; no file is left with the writer's temporary name;
 *  3. refused, with nothing written: the plugin's name a link to another folder, a plugins folder that others can
 *     write, a plugin's folder of another user.
 * Until 14/12/2026 the files were written with the process's umask and then closed by a shell (chown, chmod): for
 * that moment the configuration could be read by everyone, and chmod and chown followed a link at its name.
 */
public class SsoPluginFilesTest {

    private static int failures = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failures++;
    }

    static String rights(Path p) throws IOException {
        PosixFileAttributes a = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return (a.isSymbolicLink() ? "link " : a.isDirectory() ? "folder " : a.isRegularFile() ? "file " : "other ")
                + a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    static boolean refused(Path plugins, String why) {
        try {
            RoundcubeSsoManager.writePluginFiles(plugins, "<?php // code\n", "<?php // config\n", "www");
            System.out.println("    written, not refused (" + why + ")");
            return false;
        } catch (IOException e) {
            System.out.println("    refused: " + e.getMessage());
            return true;
        }
    }

    public static void main(String[] args) throws Exception {
        if (!"0".equals(Shell.run("id", "-u").outputTrim()) || !"FreeBSD".equals(Shell.run("uname", "-s").outputTrim())) {
            System.out.println("NOT TRIED: it needs root on FreeBSD (it sets owners and groups)");
            System.exit(2);
        }
        Path base = Files.createTempDirectory("sso-plugin-files.");
        try {
            String name = RoundcubeSsoManager.PLUGIN;
            Path plugins = Files.createDirectory(base.resolve("plugins"));
            Files.setPosixFilePermissions(plugins, PosixFilePermissions.fromString("rwxr-xr-x"));
            Path dir = plugins.resolve(name), code = dir.resolve(name + ".php"), config = dir.resolve("config.inc.php");

            System.out.println("== 1. Written new ==");
            RoundcubeSsoManager.writePluginFiles(plugins, "<?php // code 1\n", "<?php // config 1\n", "www");
            check("the folder: root's, 0755 (" + rights(dir) + ")", rights(dir).equals("folder root:wheel rwxr-xr-x"));
            check("the code: root's and wheel's, 0644 (" + rights(code) + ")", rights(code).equals("file root:wheel rw-r--r--"));
            check("the configuration: root's and the webmail's group, 0640 (" + rights(config) + ")",
                    rights(config).equals("file root:www rw-r-----"));
            check("each with its text", Files.readString(code).equals("<?php // code 1\n")
                    && Files.readString(config).equals("<?php // config 1\n"));

            System.out.println("== 2. A link at the configuration's name ==");
            Path outside = base.resolve("outside");
            Files.writeString(outside, "untouched\n");
            Files.setPosixFilePermissions(outside, PosixFilePermissions.fromString("rw-r--r--"));
            String outsideBefore = rights(outside);
            Files.delete(config);
            Files.createSymbolicLink(config, outside);
            RoundcubeSsoManager.writePluginFiles(plugins, "<?php // code 2\n", "<?php // config 2\n", "www");
            check("the file the link pointed to: the same text and rights (" + rights(outside) + ")",
                    Files.readString(outside).equals("untouched\n") && rights(outside).equals(outsideBefore));
            check("the configuration: a file again, with the new text, 0640 (" + rights(config) + ")",
                    rights(config).equals("file root:www rw-r-----") && Files.readString(config).equals("<?php // config 2\n"));
            try (var left = Files.list(dir)) {
                List<String> names = left.map(p -> p.getFileName().toString()).sorted().toList();
                check("in the folder only the two files " + names, names.equals(List.of("config.inc.php", name + ".php")));
            }

            System.out.println("== 3. Refused ==");
            Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
            Shell.run("rm", "-rf", "--", dir.toString());
            Files.createSymbolicLink(dir, elsewhere);
            check("the plugin's name a link to another folder: refused, and nothing written there",
                    refused(plugins, "link") && Files.list(elsewhere).findAny().isEmpty());
            Files.delete(dir);

            Files.setPosixFilePermissions(plugins, PosixFilePermissions.fromString("rwxrwxrwx"));
            check("a plugins folder that others can write: refused, and no plugin folder made",
                    refused(plugins, "0777") && !Files.exists(dir, LinkOption.NOFOLLOW_LINKS));
            Files.setPosixFilePermissions(plugins, PosixFilePermissions.fromString("rwxr-xr-x"));

            Files.createDirectory(dir);
            Shell.run("chown", "nobody", dir.toString());
            check("a plugin's folder of another user: refused, and nothing written in it",
                    refused(plugins, "nobody") && Files.list(dir).findAny().isEmpty());
        } finally {
            Shell.run("rm", "-rf", "--", base.toString());
        }
        System.out.println();
        System.out.println(failures == 0 ? "ALL OK" : failures + " CHECKS FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
