package org.daemoxcp.mail.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.TreeSet;

/**
 * Whose pf.conf is (PfWritten): a file the panel wrote and somebody then changed is theirs, whatever the change looks like,
 * and their own rules have a file of their own that the panel reads in.
 *
 *  1. a file of a version that kept nothing: the panel's as it was written, in every form it writes; somebody's with one
 *     more list of ports, or with a port the panel does not open in one of its lists;
 *  2. a file whose fingerprint was kept: the panel's while its rules are those; not with one rule more, one less, one port
 *     more, also when the rule is one the panel could have written; again the panel's when the change is undone;
 *  3. only the last few fingerprints are kept, and the newest is always there;
 *  4. the file of the administrator's own rules: read in only when it is root's and nobody else can write it; the file that
 *     reads it in is still the panel's; without it the line goes; with the real pfctl, as root on FreeBSD, the rules are the last.
 *
 * It uses a temporary folder only. Usage: java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PfWrittenTest
 */
public class PfWrittenTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static PfPolicy.Ports ports(List<Integer> ssh, List<Integer> services) {
        return new PfPolicy.Ports(new TreeSet<>(ssh), new TreeSet<>(services));
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("pf-written-");
        Path realConf = PfConfFile.conf, realLocal = PfWritten.local;
        String realOwner = PfWritten.owner;
        PfConfFile.conf = dir.resolve("pf.conf");
        PfWritten.owner = Files.getOwner(dir).getName();
        try {
            check("the test keeps its fingerprints in its own folder", PfWritten.file().equals(dir.resolve("pf.conf.written")));
            String mine = PfPolicy.render(ports(List.of(), List.of()), null);

            System.out.println("1. a file of a version that kept nothing");
            for (String fam : List.of("", "inet ", "inet6 "))
                for (int cloudflare : new int[] { -1, 443 })
                    check("as the panel writes it" + (fam.isEmpty() ? "" : ", " + fam.strip() + " only") + (cloudflare > 0 ? ", a port from Cloudflare only" : ""),
                            PfPolicy.panels(PfPolicy.render(ports(List.of(), List.of(110, 995)), "2000000", fam, true, cloudflare)));
            String list = PfWritten.rules(mine).stream().filter(r -> r.startsWith("pass in proto tcp to port {") && r.contains("443")).findFirst().orElseThrow();
            String extra = "pass in proto tcp to port { 25, 587 } keep state\n";
            check("a list of ports added by hand, shaped as the panel's: it is somebody's", !PfPolicy.panels(mine + extra));
            check("a port the panel does not open, added to its list: it is somebody's", !PfPolicy.panels(mine.replace(list, list.replace("443", "443, 8443"))));
            check("a second port of SSH: still the panel's", PfPolicy.panels(PfPolicy.render(ports(List.of(2222), List.of()), null)));

            System.out.println("2. a file whose fingerprint was kept");
            PfWritten.add(mine);
            check("the panel's", PfPolicy.panels(mine));
            check("  with other comments and spaces too", PfPolicy.panels(mine.replace("# The loopback", "# My note: the loopback").replace("block in all", "block  in   all")));
            check("one rule more: somebody's", !PfPolicy.panels(mine + extra));
            check("one rule less: somebody's", !PfPolicy.panels(mine.replace("\npass in inet6 proto icmp6\n", "\n")));
            check("one port less, which the shape cannot tell: somebody's", !PfPolicy.panels(mine.replace(list, list.replace("443, ", ""))));
            check("the change undone: the panel's again", PfPolicy.panels(mine));
            check("another first line: somebody's, whatever was kept", !PfPolicy.panels("# mine\n" + mine));

            System.out.println("3. the fingerprints kept");
            for (int port = 3001; port <= 3008; port++) PfWritten.add(PfPolicy.render(ports(List.of(), List.of(port)), null));
            check("five", Files.readAllLines(PfWritten.file()).size() == 5);
            check("the oldest went", Boolean.FALSE.equals(PfWritten.is(mine)));
            check("the newest is there", Boolean.TRUE.equals(PfWritten.is(PfPolicy.render(ports(List.of(), List.of(3008)), null))));
            PfWritten.add(mine);
            PfWritten.add(mine);
            check("the same one twice is kept once", Files.readAllLines(PfWritten.file()).stream().filter(PfWritten.print(mine)::equals).count() == 1);

            System.out.println("4. the administrator's own rules");
            PfWritten.local = dir.resolve("pf.conf.local");
            check("no such file: nothing is added", PfWritten.withLocal(mine).equals(mine));
            Files.writeString(PfWritten.local, "pass in proto udp to port 51820 keep state\n");
            Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString("rw-r--r--"));
            String with = PfWritten.withLocal(mine);
            check("there: read in, on the last line", with.startsWith(mine) && with.endsWith("\n" + PfWritten.include() + "\n"));
            for (String mode : List.of("rw-rw-r--", "rw-r--rw-")) {
                Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString(mode));
                check("others can write it (" + mode + "): not read in", PfWritten.withLocal(mine).equals(mine));
            }
            Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString("rw-r--r--"));
            PfWritten.owner = "nobody-" + PfWritten.owner;
            check("somebody else's: not read in", PfWritten.withLocal(mine).equals(mine));
            PfWritten.owner = Files.getOwner(dir).getName();
            Path elsewhere = Files.move(PfWritten.local, dir.resolve("elsewhere"));
            Files.createSymbolicLink(PfWritten.local, elsewhere);
            check("a link: not read in", PfWritten.withLocal(mine).equals(mine));
            Files.delete(PfWritten.local);
            Files.move(elsewhere, PfWritten.local);
            if (Files.isExecutable(Path.of("/sbin/pfctl")) && "root".equals(System.getProperty("user.name"))) {
                Path rules = Files.writeString(dir.resolve("with.conf"), "set skip on lo\nblock in all\npass out all keep state\n" + PfWritten.include() + "\n");
                org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run("/sbin/pfctl", "-nvf", rules.toString());
                check("the real pfctl reads it in, last" + (r.success() ? "" : " (" + r.outputTrim() + ")"), r.success() && r.outputTrim().lines().reduce((a, b) -> b).orElse("").contains("51820"));
                Files.writeString(PfWritten.local, "pass in proto udp to prot 51820\n");
                r = org.daemoxcp.mail.util.Shell.run("/sbin/pfctl", "-nf", rules.toString());
                check("a mistake in it: pfctl refuses the whole, so the pf.conf in force stays", !r.success());
            } else System.out.println("  (the real pfctl: only as root on FreeBSD)");
        } finally {
            PfConfFile.conf = realConf;
            PfWritten.local = realLocal;
            PfWritten.owner = realOwner;
            try (java.util.stream.Stream<Path> w = Files.walk(dir)) {
                w.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete());
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
