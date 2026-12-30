package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * /etc/pf.conf is replaced in one way only (PfConfFile). Until 15/12/2026 the countries' anchor (PfFirewallManager)
 * wrote it in place without asking pfctl and kept it when pf refused to load it, so pf would refuse it again at the
 * next boot and every port would stay open; the Firewall page's fail2ban anchor wrote it before asking pfctl; the
 * boot's permaban anchor moved a file from the temporary folder (a copy across file systems) and left it 0600.
 *  1. replace(): a text pfctl refuses leaves pf.conf as it was (same file, same bytes), with no copy and no temporary
 *     file; an accepted one replaces it in one step (a new file) with the mode it had, after a copy of the one before;
 *     a missing pf.conf is created 0644, with no copy;
 *  2. loadOrPutBack(): loaded once if pf takes it; if pf refuses it, the text of before is back, with its mode, and is
 *     loaded; a disabled pf is not asked to load;
 *  3. the panel's anchor (PfFirewallManager.withAnchor): the table limit before the first rule, the anchor at the end,
 *     "load anchor" commented out, nothing to do when all is there; the real pfctl accepts the result;
 *  4. the sources: nobody else writes pf.conf (PfFirewallManager, PfPolicy, Fail2banAutoSetup, the Firewall page).
 * pfctl is a stand-in in a folder of the test's own, on another file system than the temporary folder: it checks with the real /sbin/pfctl -nf (it only reads, nothing
 * is loaded), records the loads and answers them as the test says. Root on the VM:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PfConfFileTest
 */
public class PfConfFileTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String GOOD = "set skip on lo0\nblock drop in all\npass out all keep state\n";
    static final String GOOD2 = "set skip on lo0\nblock drop in all\npass in proto tcp to port 25\npass out all keep state\n";

    static Path dir;

    static List<String> named(String suffixRegex) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).filter(n -> n.matches(suffixRegex)).sorted().toList();
        }
    }

    static String mode(Path p) throws Exception {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
    }

    static Object inode(Path p) throws Exception {
        return Files.readAttributes(p, java.nio.file.attribute.BasicFileAttributes.class).fileKey();
    }

    static List<String> loads() throws Exception {
        Path calls = dir.resolve("calls");
        if (!Files.exists(calls)) return List.of();
        return Files.readAllLines(calls).stream().filter(l -> l.startsWith("-f ")).toList();
    }

    public static void main(String[] a) throws Exception {
        if (!Files.isExecutable(Path.of("/sbin/pfctl"))) {
            System.out.println("  FAILED this test needs FreeBSD's pfctl: run it on the VM");
            System.exit(1);
        }
        // In the folder the test runs from, not in the temporary one: on the VM they are two file systems, as /etc and
        // /tmp are, so a new pf.conf written in the temporary folder could not be moved into place in one step.
        dir = Files.createTempDirectory(Path.of("").toAbsolutePath(), "pfconf-test");
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        check("the test's folder is on another file system than the temporary folder ("
                + Files.getFileStore(dir).name() + ", " + Files.getFileStore(Path.of(System.getProperty("java.io.tmpdir"))).name() + ")",
                !Files.getFileStore(dir).name().equals(Files.getFileStore(Path.of(System.getProperty("java.io.tmpdir"))).name()));
        Path stand = dir.resolve("pfctl");
        Files.writeString(stand, "#!/bin/sh\n"
                + "echo \"$*\" >> '" + dir + "/calls'\n"
                + "case \"$1\" in\n"
                + "  -nf) exec /sbin/pfctl -nf \"$2\" ;;\n"
                + "  -f) if [ -f '" + dir + "/refuse-load' ]; then echo 'pfctl: DIOCADDRULE: Invalid argument'; exit 1; fi; exit 0 ;;\n"
                + "  -s) if [ -f '" + dir + "/disabled' ]; then echo 'Status: Disabled for 0 days'; else echo 'Status: Enabled for 0 days'; fi; exit 0 ;;\n"
                + "esac\nexit 2\n");
        Files.setPosixFilePermissions(stand, PosixFilePermissions.fromString("rwx------"));
        Path conf = dir.resolve("pf.conf");
        Path realConf = PfConfFile.conf;
        String realPfctl = PfConfFile.pfctl;
        PfConfFile.conf = conf;
        PfConfFile.pfctl = stand.toString();
        PfPolicy.bansLeaveOpen = java.util.TreeSet::new;
        try {
            run(conf);
        } catch (Exception e) {
            check("no exception: " + e, false);
        } finally {
            PfConfFile.conf = realConf;
            PfConfFile.pfctl = realPfctl;
            try (Stream<Path> s = Files.walk(dir)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
        check("the real paths are back: " + PfConfFile.conf + ", " + PfConfFile.pfctl,
                PfConfFile.conf.toString().equals("/etc/pf.conf") && PfConfFile.pfctl.equals("/sbin/pfctl"));
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    static void run(Path conf) throws Exception {
        System.out.println("== 1. replace()");
        PfConfFile.Replaced created = PfConfFile.replace(GOOD);
        check("a missing pf.conf is created", created.done() && Files.readString(conf).equals(GOOD));
        check("  0644, and no copy of a file that was not there (" + mode(conf) + ", " + created.backup() + ")",
                mode(conf).equals("rw-r--r--") && created.backup() == null && named(".*\\.bak\\..*").isEmpty());

        Files.setPosixFilePermissions(conf, PosixFilePermissions.fromString("rw-r-----"));
        Object before = inode(conf);
        PfConfFile.Replaced refused = PfConfFile.replace("this is not pf\n");
        check("a text pfctl refuses is not taken (" + refused.refused() + ")", !refused.done() && refused.refused() != null
                && !refused.refused().isBlank());
        check("  pf.conf is the same file with the same bytes and mode", inode(conf).equals(before)
                && Files.readString(conf).equals(GOOD) && mode(conf).equals("rw-r-----"));
        check("  no copy and no temporary file " + named(".*\\.bak\\..*|.*panel-new.*"),
                named(".*\\.bak\\..*|.*panel-new.*").isEmpty());

        PfConfFile.Replaced replaced = PfConfFile.replace(GOOD2);
        check("an accepted text replaces it", replaced.done() && Files.readString(conf).equals(GOOD2));
        check("  in one step: a new file, with the mode the old one had (" + mode(conf) + ")",
                !inode(conf).equals(before) && mode(conf).equals("rw-r-----"));
        check("  the copy of the one before holds the old text: " + replaced.backup(), replaced.backup() != null
                && Files.readString(replaced.backup()).equals(GOOD) && named(".*\\.bak\\..*").size() == 1);
        check("  no temporary file " + named(".*panel-new.*"), named(".*panel-new.*").isEmpty());
        check("  replace() loads nothing", loads().isEmpty());

        System.out.println("\n== 2. loadOrPutBack()");
        check("pf takes it: loaded once", PfConfFile.loadOrPutBack(GOOD) == null && loads().equals(List.of("-f " + conf))
                && Files.readString(conf).equals(GOOD2));
        Files.writeString(dir.resolve("refuse-load"), "");
        String answer = PfConfFile.loadOrPutBack(GOOD);
        check("pf refuses it: its answer comes back (" + answer + ")", answer != null && answer.contains("DIOCADDRULE"));
        check("  the text of before is back, with the mode", Files.readString(conf).equals(GOOD) && mode(conf).equals("rw-r-----"));
        check("  and is loaded: two more loads " + loads(), loads().size() == 3);
        check("  no temporary file " + named(".*panel-new.*"), named(".*panel-new.*").isEmpty());
        Files.delete(dir.resolve("refuse-load"));
        Files.writeString(dir.resolve("disabled"), "");
        check("a disabled pf is not asked to load", PfConfFile.loadOrPutBack(GOOD2) == null && loads().size() == 3
                && Files.readString(conf).equals(GOOD));
        Files.delete(dir.resolve("disabled"));

        System.out.println("\n== 3. The panel's anchor");
        String plain = "# my pf.conf\next_if = \"vtnet0\"\nset skip on lo0\nblock drop in all\npass out all keep state\n";
        String with = PfFirewallManager.withAnchor(plain, 2_000_000L);
        check("somebody's own file without them: the two lines, said and not written", ("set limit table-entries 2000000  |  anchor \"panel-fw\"")
                .equals(PfFirewallManager.missingLines("set skip on lo\n# anchor \"panel-fw\"\nblock in all\n", 2_000_000L)));
        check("  with the anchor only in theirs, however it is written: the limit alone", "set limit table-entries 2000000".equals(
                PfFirewallManager.missingLines("anchor panel-fw\nanchor \"panel-fw-old\"\n", 2_000_000L)));
        check("  with both: nothing", PfFirewallManager.missingLines(with, 3_000_000L) == null);
        check("the table limit before the first line that is not a comment", with != null
                && with.indexOf("set limit table-entries 2000000") < with.indexOf("ext_if")
                && with.indexOf("set limit table-entries 2000000") > with.indexOf("# my pf.conf"));
        check("the anchor at the end, without load anchor", with.trim().endsWith("anchor \"panel-fw\"") && !with.contains("load anchor"));
        check("all there: nothing to do", PfFirewallManager.withAnchor(with, 3_000_000L) == null);
        String loading = plain + "anchor \"panel-fw\"\nload anchor \"panel-fw\" from \"/etc/pf.anchors/panel-fw.conf\"\n";
        String fixed = PfFirewallManager.withAnchor(loading, 2_000_000L);
        check("a load anchor line is commented out", fixed != null && fixed.contains("# (removed by the panel) load anchor \"panel-fw\"")
                && fixed.lines().noneMatch(l -> l.trim().startsWith("load anchor")));
        PfConfFile.Replaced real = PfConfFile.replace(with);
        check("the real pfctl accepts pf.conf with the anchor (" + real.refused() + ")", real.done());

        System.out.println("\n== 3b. The lines of the bans, at a start");
        Files.writeString(conf, plain);
        Fail2banAutoSetup.banLinesInPfConf();
        check("somebody's own rules: left as they are, and what they lack is known", Files.readString(conf).equals(plain)
                && Fail2banAutoSetup.missingBanLines(plain).size() == 3);
        String panels = PfPolicy.OLD_HEADERS.get(0) + "\nset skip on lo\npass\nanchor \"f2b/*\"\n";
        Files.writeString(conf, panels);
        Fail2banAutoSetup.banLinesInPfConf();
        String got = Files.readString(conf);
        check("the panel's own: the two that are missing, above the first rule", got.startsWith(PfPolicy.OLD_HEADERS.get(0) + "\nset skip on lo\n") && got.endsWith("block in quick from <permaban>\n\npass\nanchor \"f2b/*\"\n")
                && Fail2banAutoSetup.missingBanLines(got).isEmpty() && got.lines().filter(l -> l.startsWith("anchor")).count() == 1);
        Fail2banAutoSetup.banLinesInPfConf();
        check("  a second start: nothing more", Files.readString(conf).equals(got));
        String asked = Fail2banAutoSetup.withBanLines(plain, Fail2banAutoSetup.missingBanLines(plain));
        check("the page's button on somebody's own: the three lines above the first rule, the rest as it was, and pfctl accepts it",
                asked.indexOf("anchor \"f2b/*\"") < asked.indexOf("block drop in all") && asked.indexOf("anchor \"f2b/*\"") > asked.indexOf("set skip on lo0")
                && asked.lines().filter(l -> plain.lines().toList().contains(l)).toList().equals(plain.lines().toList())
                && Fail2banAutoSetup.missingBanLines(asked).isEmpty() && PfConfFile.replace(asked).done());
        PfPolicy.bansLeaveOpen = () -> new java.util.TreeSet<>(List.of(22));
        check("with SSH left out: the anchor, the table and the two rules that spare port 22, which pfctl accepts too", Fail2banAutoSetup.missingBanLines(plain).equals(List.of("table <permaban> persist file \"/var/db/daemoxcp-mail/permaban.list\"",
                "block in quick proto tcp from <permaban> to any port { 1:21, 23:65535 }", "block in quick proto { udp, icmp, icmp6 } from <permaban>", "anchor \"f2b/*\""))
                && PfConfFile.replace(Fail2banAutoSetup.withBanLines(plain, Fail2banAutoSetup.missingBanLines(plain))).done());
        check("  a file with either form lacks nothing, whatever the choice", Fail2banAutoSetup.missingBanLines(Files.readString(conf)).isEmpty() && Fail2banAutoSetup.missingBanLines(asked).isEmpty());
        PfPolicy.bansLeaveOpen = java.util.TreeSet::new;
        check("a line in a comment does not count", Fail2banAutoSetup.missingBanLines("# anchor \"f2b/*\"\n#table <permaban> persist\n").size() == 3);

        System.out.println("\n== 4. The sources: nobody else writes pf.conf");
        sources();
    }

    /** A Files.write/writeString/move/copy statement naming pf.conf, outside PfConfFile. */
    static void sources() throws Exception {
        Pattern call = Pattern.compile("Files\\s*\\.\\s*(write|writeString|move|copy|newBufferedWriter|newOutputStream)\\s*\\([^;]*;");
        Pattern names = Pattern.compile("\\b(pfConf|pfConfPath|PF_CONF)\\b|\"/etc/pf\\.conf\"");
        Pattern policyConf = Pattern.compile("\\bconf\\b");
        List<String> found = new ArrayList<>();
        int read = 0;
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                if (p.getFileName().toString().equals("PfConfFile.java")) continue;
                String src = Files.readString(p, StandardCharsets.UTF_8);
                read++;
                Matcher m = call.matcher(src);
                while (m.find()) {
                    String st = m.group();
                    boolean policy = p.getFileName().toString().equals("PfPolicy.java") && policyConf.matcher(st).find();
                    if (names.matcher(st).find() || policy) found.add(p.getFileName() + ": " + st.replaceAll("\\s+", " "));
                }
            }
        }
        check("the sources read (" + read + " files)", read > 250);
        for (String f : found) System.out.println("    " + f);
        check("no statement writes pf.conf outside PfConfFile", found.isEmpty());
        for (String f : List.of("security/PfFirewallManager.java", "security/PfPolicy.java", "security/Fail2banAutoSetup.java",
                "webserver/Fail2banRepairs.java")) {
            String src = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/" + f));
            check(f + " goes through PfConfFile.replace", src.contains("PfConfFile.replace("));
        }
    }
}
