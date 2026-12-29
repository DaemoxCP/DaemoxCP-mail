package org.daemoxcp.mail.security;

import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * A banned address refused by the panel and the webmail themselves (BannedVisitors, 27/12/2026): behind Cloudflare's
 * proxy pf sees Cloudflare's addresses, and the visitor a ban named went on getting the pages.
 *  1. the program, with a folder of the test's own: a ban, a second one on the same address, the unban of each, two
 *     addresses of one /64, a flush, a list set whole; which ban counts where; texts that are not addresses; many at once;
 *     who may read what;
 *  2. the name of an address's file: the program and the panel say the same;
 *  3. the panel's question: refused only while a ban is there;
 *  4. the program's file: written once, a changed one written again, one of someone else's left;
 *  5. this server, with the panel started with this jar: a ban of fail2ban's own, asked of the server, is in the folder at
 *     once and gone with the unban, for each jail that counts; a ban by hand of the server's list too, of an address and of a network.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BannedVisitorsTest     (root, on the VM)
 */
public class BannedVisitorsTest {

    static int failed = 0;
    static final Duration LIMIT = Duration.ofSeconds(60);

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path program, base;

    static Shell.Result run(String input, String... args) {
        List<String> argv = new ArrayList<>(List.of("env", "DAEMOXCP_BANNED=" + base, program.toString()));
        argv.addAll(List.of(args));
        return Shell.runWithInput(LIMIT, input, argv.toArray(new String[0]));
    }

    /** "place/name" of every file, sorted. */
    static List<String> files() throws Exception {
        List<String> out = new ArrayList<>();
        for (String place : List.of("panel", "webmail")) try (var s = Files.list(base.resolve(place))) {
            s.forEach(p -> out.add(place + "/" + p.getFileName()));
        }
        java.util.Collections.sort(out);
        return out;
    }

    static List<String> both(String... names) {
        List<String> out = new ArrayList<>();
        for (String n : names) { out.add("panel/" + n); out.add("webmail/" + n); }
        java.util.Collections.sort(out);
        return out;
    }

    static String attrs(Path p) throws Exception {
        var a = Files.readAttributes(p, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return a.owner().getName() + ":" + a.group().getName() + " " + PosixFilePermissions.toString(a.permissions());
    }

    public static void main(String[] a) throws Exception {
        if (!System.getProperty("os.name").contains("FreeBSD") || !"root".equals(System.getProperty("user.name"))) {
            System.out.println("Only on FreeBSD, as root");
            System.exit(2);
        }
        Path realScript = BannedVisitors.script, realFolder = BannedVisitors.folder;
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "banned-");
        try {
            program = dir.resolve("libexec/banned-visitors");
            base = dir.resolve("banned");
            BannedVisitors.script = program;
            BannedVisitors.folder = base;
            BannedVisitors.ensure();
            theProgram();
            names();
            thePanel();
            theFile();
            theReload();
        } finally {
            BannedVisitors.script = realScript;
            BannedVisitors.folder = realFolder;
            Shell.run(LIMIT, "rm", "-r", dir.toString());
        }
        thisServer();
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void theProgram() throws Exception {
        System.out.println("== 1. The program");
        check("a ban for the panel's sign-in: in both places", run("", "ban", "daemoxcp-mail-auth", "192.0.2.7").success()
                && files().equals(both("192.0.2.7")));
        check("  the folders are crossed, not listed, by others (" + attrs(base.resolve("panel")) + ")",
                attrs(base).endsWith(" rwx--x--x") && attrs(base.resolve("panel")).endsWith(" rwx--x--x") && attrs(base.resolve("webmail")).endsWith(" rwx--x--x"));
        check("  the file is root's alone (" + attrs(base.resolve("panel/192.0.2.7")) + ")", attrs(base.resolve("panel/192.0.2.7")).equals("root:wheel rw-------"));
        run("", "ban", "daemoxcp-mail-auth", "192.0.2.7");
        check("  asked twice: one line", Files.readString(base.resolve("panel/192.0.2.7")).equals("daemoxcp-mail-auth 192.0.2.7\n"));
        run("", "ban", "recidive", "192.0.2.7");
        run("", "unban", "daemoxcp-mail-auth", "192.0.2.7");
        check("two bans, one lifted: still out", files().equals(both("192.0.2.7")));
        run("", "unban", "recidive", "192.0.2.7");
        check("  the other lifted too: in again", files().isEmpty());
        run("", "ban", "roundcube", "192.0.2.8");
        check("the webmail's own ban: out of the webmail only", files().equals(List.of("webmail/192.0.2.8")));
        for (String other : List.of("postfix", "dovecot", "rspamd", "", "../x"))
            check("a ban of [" + other + "]: nothing, and no error", run("", "ban", other, "192.0.2.9").success()
                    && files().equals(List.of("webmail/192.0.2.8")));
        run("", "flush", "roundcube");
        check("flushed", files().isEmpty());

        run("", "ban", "recidive", "2001:db8:1:2::7");
        run("", "ban", "recidive", "2001:db8:1:2:a::8");
        check("two addresses of one /64: theirs and the /64's", files().equals(both("2001:db8:1:2", "2001:db8:1:2::7", "2001:db8:1:2:a::8")));
        run("", "unban", "recidive", "2001:db8:1:2::7");
        check("  one lifted: the /64 still out for the other", files().equals(both("2001:db8:1:2", "2001:db8:1:2:a::8")));
        run("", "unban", "recidive", "2001:DB8:1:2:A::8");
        check("  both lifted, in capitals too: in again", files().isEmpty());

        for (String bad : List.of("", "x", "../../etc/passwd", "192.0.2.7/24", "a:b/c", "192.0.2", "$(id)", "192.0.2.7 192.0.2.8", "*"))
            check("[" + bad + "]: no file, no error", run("", "ban", "permanent", bad).success() && files().isEmpty());

        run("", "ban", "recidive", "192.0.2.20");
        run("192.0.2.21\n\n192.0.2.22\nnot an address\n2001:DB8:0:9::1\n", "set", "permanent");
        check("a list set whole", files().equals(both("192.0.2.20", "192.0.2.21", "192.0.2.22", "2001:db8:0:9", "2001:db8:0:9::1")));
        run("192.0.2.22\n192.0.2.20\n", "set", "permanent");
        check("  another: what is no longer in it goes, the other bans stay", files().equals(both("192.0.2.20", "192.0.2.22"))
                && Files.readString(base.resolve("panel/192.0.2.20")).equals("recidive 192.0.2.20\npermanent 192.0.2.20\n"));
        run("\n", "set", "permanent");
        check("  an empty one: only the other ban left", files().equals(both("192.0.2.20")));
        run("", "flush", "recidive");
        check("  and flushed", files().isEmpty());

        // fail2ban runs the jails' actions side by side
        List<Thread> together = new ArrayList<>();
        for (int i = 0; i < 24; i++) {
            String ip = "198.51.100." + i, ban = i % 2 == 0 ? "recidive" : "daemoxcp-mail-auth";
            together.add(Thread.ofPlatform().start(() -> { run("", "ban", ban, ip); run("", "ban", "permanent", "198.51.100.200"); run("", "unban", "permanent", "198.51.100.200"); }));
        }
        for (Thread t : together) t.join();
        check("24 bans side by side, and one address banned and lifted by all: 24 addresses (" + files().size() / 2 + ")", files().size() == 48);
        run("", "flush", "recidive");
        run("", "flush", "daemoxcp-mail-auth");
        try (var s = Files.list(base)) {
            List<String> left = s.map(p -> p.getFileName().toString()).sorted().toList();
            check("nothing else left in the folder " + left, left.equals(List.of(".lock", "panel", "webmail")));
        }
        check("a word it does not know: said, exit 2", run("", "wrong", "recidive", "192.0.2.7").exitCode() == 2);
    }

    static void names() throws Exception {
        System.out.println("\n== 2. The name of an address's file");
        for (String[] n : new String[][] {{"192.0.2.7", "192.0.2.7"}, {"2001:db8::7", "2001:db8:0:0"}, {"2001:0db8:0001:0000:0:0:0:7", "2001:db8:1:0"},
                {"::1", "0:0:0:0"}, {"2001:db8:1:2:3:4:5:6", "2001:db8:1:2"}, {"fe80::", "fe80:0:0:0"}, {"2001:db8:1::4:5:6:7", "2001:db8:1:0"},
                {"2001:DB8:A:B::1", "2001:db8:a:b"}}) {
            run(n[0] + "\n", "set", "recidive");
            check(n[0] + ": the panel " + BannedVisitors.name(n[0]) + ", the program " + files(),
                    n[1].equals(BannedVisitors.name(n[0])) && files().contains("panel/" + n[1]) && BannedVisitors.refused(n[0]));
        }
        run("", "flush", "recidive");
        for (String bad : new String[] {null, "", "x", "example.net", "../panel", "192.0.2.7/32", "1.2.3"})
            check("[" + bad + "]: no name, never refused", BannedVisitors.name(bad) == null && !BannedVisitors.refused(bad));
    }

    static void thePanel() throws Exception {
        System.out.println("\n== 3. The panel's question");
        check("nobody banned: let in", !BannedVisitors.refused("192.0.2.7"));
        run("", "ban", "recidive", "192.0.2.7");
        run("", "ban", "recidive", "2001:db8:5:6::1");
        run("", "ban", "roundcube", "192.0.2.8");
        check("a banned one: refused", BannedVisitors.refused("192.0.2.7") && !BannedVisitors.refused("192.0.2.70"));
        check("another address of the same /64: refused; of the next: not", BannedVisitors.refused("2001:db8:5:6:ffff::9") && !BannedVisitors.refused("2001:db8:5:7::1"));
        check("one the webmail's jail banned: let in", !BannedVisitors.refused("192.0.2.8"));
        // As the web part, which is not root, asks it
        Shell.Result asNobody = Shell.run(LIMIT, "su", "-m", "nobody", "-c", "test -f " + base + "/panel/192.0.2.7 && ! ls " + base + "/panel && ! cat " + base + "/panel/192.0.2.7");
        System.out.println("         (the test's folder is " + attrs(base.getParent()) + ")");
        Shell.run(LIMIT, "chmod", "711", base.getParent().toString());
        asNobody = Shell.run(LIMIT, "su", "-m", "nobody", "-c", "test -f " + base + "/panel/192.0.2.7 && ! ls " + base + "/panel && ! cat " + base + "/panel/192.0.2.7");
        check("a user that is not root sees whether it is there, not the list nor what is in it", asNobody.success());
        run("", "flush", "recidive");
        run("", "flush", "roundcube");
        check("lifted: let in", !BannedVisitors.refused("192.0.2.7") && !BannedVisitors.refused("2001:db8:5:6::1"));
        check("fail2ban's answer read: the addresses, once", BannedVisitors.addresses("192.0.2.7 2001:db8::7\n192.0.2.7 No\n")
                .equals(List.of("192.0.2.7", "2001:db8::7")));
    }

    static void theFile() throws Exception {
        System.out.println("\n== 4. The program's file");
        check("root's, 755 (" + attrs(program) + ")", attrs(program).equals("root:wheel rwxr-xr-x") && Files.readString(program).equals(BannedVisitors.scriptText()));
        check("the second time nothing", !BannedVisitors.ensure());
        Files.writeString(program, BannedVisitors.scriptText() + "# older\n");
        check("an earlier one of the panel's: written again", BannedVisitors.ensure() && Files.readString(program).equals(BannedVisitors.scriptText()));
        Files.writeString(program, "#!/bin/sh\n# mine\nexit 0\n");
        check("one of someone else's: left", !BannedVisitors.ensure() && Files.readString(program).equals("#!/bin/sh\n# mine\nexit 0\n"));
    }

    static void theReload() throws Exception {
        System.out.println("\n== 4b. nginx has to read the networks: tried again until it did");
        BannedVisitors.ensure();
        var real = BannedVisitors.reload;
        int[] asked = {0};
        boolean[] works = {false};
        BannedVisitors.reload = () -> { asked[0]++; return new Shell.Result(works[0] ? 0 : 1, works[0] ? "" : "nginx: [emerg] no", false, List.of()); };
        try {
            List<String> one = List.of("198.51.0.0/16");
            Files.deleteIfExists(program);
            BannedVisitors.ensure();
            String wrong = BannedVisitors.byHand(one);
            check("a reload that fails is said (" + wrong + ")", wrong != null && wrong.contains("nginx did not take") && asked[0] == 1);
            check("  and asked again at the next look, the file being right already", BannedVisitors.byHand(one) != null && asked[0] == 2);
            works[0] = true;
            check("  until it works", BannedVisitors.byHand(one) == null && asked[0] == 3);
            check("  then no more", BannedVisitors.byHand(one) == null && asked[0] == 3);
            works[0] = false;
            Path ours = base.resolve("ban-program");
            Path real2 = BannedVisitors.script;
            try {
                BannedVisitors.script = Files.writeString(ours, "#!/bin/sh\n/bin/cat >> \"" + base.resolve("given") + "\"\necho \"$@\" >> \"" + base.resolve("given") + "\"\n");
                ours.toFile().setExecutable(true);
                String said = BannedVisitors.byHand(List.of("198.52.0.0/16", "203.0.113.77"));
                String given = Files.exists(base.resolve("given")) ? Files.readString(base.resolve("given")) : "";
                check("the networks not taken by nginx: said (" + said + "), and the single addresses are given to it all the same: " + given.replace("\n", " | "),
                        said != null && said.contains("nginx did not take") && given.contains("203.0.113.77") && given.contains("set " + BannedVisitors.PERMANENT));
            } finally {
                BannedVisitors.script = real2;
            }
            works[0] = true;
            BannedVisitors.byHand(one);
            asked[0] = 3;
            works[0] = false;
            check("the ban ended: the file goes, the reload fails", BannedVisitors.byHand(List.of()) != null && !Files.exists(base.resolve(BannedVisitors.NETWORKS)) && asked[0] == 4);
            works[0] = true;
            check("  asked again, and then no more", BannedVisitors.byHand(List.of()) == null && asked[0] == 5 && BannedVisitors.byHand(List.of()) == null && asked[0] == 5);
        } finally {
            BannedVisitors.reload = real;
        }
    }

    static void thisServer() throws Exception {
        System.out.println("\n== 5. This server, with the panel started with this jar");
        if (!Files.isRegularFile(BannedVisitors.script)) { check("the program is there", false); return; }
        check("the program is this jar's", Files.readString(BannedVisitors.script).equals(BannedVisitors.scriptText()));
        // What each jail bans now must be in the folder: the start wrote it
        for (var jail : BannedVisitors.JAILS.entrySet()) {
            Shell.Result r = Fail2banClient.run(Duration.ofSeconds(30), "get", jail.getKey(), "banip");
            if (!r.success()) { System.out.println("         (no jail " + jail.getKey() + " here)"); continue; }
            String place = jail.getValue().equals("roundcube") ? "webmail" : "panel";
            boolean all = true;
            for (String ip : BannedVisitors.addresses(r.output())) all &= Files.exists(BannedVisitors.folder.resolve(place).resolve(ip.toLowerCase()));
            check(jail.getKey() + ": every address it bans is in the folder (" + BannedVisitors.addresses(r.output()).size() + ")", all);
            String ip = "192.0.2.213";
            Path there = BannedVisitors.folder.resolve(place).resolve(ip);
            Fail2banClient.run(Duration.ofSeconds(30), "set", jail.getKey(), "banip", ip);
            check("  a ban asked of fail2ban: there at once", waited(there, true) && (place.equals("webmail") || BannedVisitors.refused(ip)));
            Shell.Result pf = Shell.run(LIMIT, "/sbin/pfctl", "-a", "f2b/" + jail.getValue(), "-t", "f2b-" + jail.getValue(), "-T", "show");
            check("  and in pf, as before", pf.output().contains(ip));
            Fail2banClient.run(Duration.ofSeconds(30), "set", jail.getKey(), "unbanip", ip);
            // The program first, then pf: a moment between the two
            boolean gone = waited(there, false), inPf = true;
            for (int i = 0; i < 50 && inPf; i++) {
                inPf = Shell.run(LIMIT, "/sbin/pfctl", "-a", "f2b/" + jail.getValue(), "-t", "f2b-" + jail.getValue(), "-T", "show").output().contains(ip);
                if (inPf) Thread.sleep(100);
            }
            check("  the unban: gone at once, from pf too", gone && !inPf);
        }
        // The panel's own process has the list too, and looks at it every 20 seconds: what is written here is the same
        // file, so both agree.
        String ip = "192.0.2.214", network = "192.0.0.0/16";
        AddressBans.refresh(false);
        if (AddressBans.list().stream().anyMatch(b -> BanList.meet(network, b.address()))) { check(network + " is not in the server's list before", false); return; }
        AddressBans.add(ip, 60, "");
        boolean out = BannedVisitors.refused(ip) && Files.exists(BannedVisitors.folder.resolve("webmail").resolve(ip));
        AddressBans.remove(ip);
        check("a ban by hand: refused by the panel and the webmail, and let in when it is ended", out && !BannedVisitors.refused(ip)
                && !Files.exists(BannedVisitors.folder.resolve("webmail").resolve(ip)));
        Path networks = BannedVisitors.folder.resolve(BannedVisitors.NETWORKS);
        AddressBans.add(network, 60, "");
        out = BannedVisitors.refused(ip) && Files.readString(networks).equals(BannedVisitors.networksText(List.of(network)));
        boolean nginx = Shell.run(LIMIT, "nginx", "-t").success();
        AddressBans.remove(network);
        check("a network by hand: an address of it refused, nginx takes the file, and let in when it is ended", out && nginx
                && !BannedVisitors.refused(ip) && !Files.exists(networks));
    }

    /** The action runs in fail2ban's own thread: a moment after its client has the answer. */
    static boolean waited(Path file, boolean there) throws Exception {
        for (int i = 0; i < 50; i++) {
            if (Files.exists(file) == there) return true;
            Thread.sleep(100);
        }
        return false;
    }
}
