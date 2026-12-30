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
 *  4. the file of the administrator's own rules: read in as the last ones, by the real pfctl;
 *  5. with a mistake in it, the last ones pf accepted are read in instead, and where the mistake is is said;
 *  6. only when it is root's and nobody else can write it; without it the line goes.
 *
 * As root on FreeBSD (it asks pfctl, and loads nothing), in a temporary folder only. Usage: java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PfWrittenTest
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

    static void others(String mode, String mine, String right) throws Exception {
        check("others can write it (" + mode + "): not read in, those of before stay", stays(mine, right));
        check("  and it is said, with how to put it right", PfWritten.localRefused(mine).contains(mode) && PfWritten.localRefused(mine).contains("chmod 644 " + PfWritten.local));
    }

    /** What pf accepted before is still what pf.conf reads in. */
    static boolean stays(String mine, String right) throws Exception {
        PfWritten.Whole w = PfWritten.withLocal(mine);
        return w.pfConf().endsWith("\n" + PfWritten.include(PfWritten.accepted()) + "\n") && !w.refused().isEmpty() && Files.readString(PfWritten.accepted()).equals(right);
    }

    static boolean newRules(String text, String mine) throws Exception {
        Files.writeString(PfWritten.local, text);
        PfWritten.Whole w = PfWritten.withLocal(mine);
        return w.news() && w.refused().isEmpty() && w.pfConf().endsWith(PfWritten.include(PfWritten.accepted()) + "\n") && Files.readString(PfWritten.accepted()).equals(text);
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
            check("two: the one before, and the one that takes its place", Files.readAllLines(PfWritten.file()).size() == 2);
            check("the oldest went: put back by somebody, it is theirs", Boolean.FALSE.equals(PfWritten.is(mine)) && !PfPolicy.panels(mine));
            check("the newest is there", Boolean.TRUE.equals(PfWritten.is(PfPolicy.render(ports(List.of(), List.of(3008)), null))));
            String newest = PfPolicy.render(ports(List.of(), List.of(3008)), null);
            PfWritten.settle(mine);
            check("a text that is not among them settles nothing", Files.readAllLines(PfWritten.file()).size() == 2);
            PfWritten.settle(newest);
            check("pf took the newest: it is the only one", Files.readAllLines(PfWritten.file()).equals(List.of(PfWritten.print(newest))));
            PfWritten.add(mine);
            PfWritten.add(mine);
            check("the same one twice is kept once", Files.readAllLines(PfWritten.file()).stream().filter(PfWritten.print(mine)::equals).count() == 1);

            System.out.println("3b. what somebody wrote in its comments");
            String first = "# the panel's\n# one\nblock in all\n\n# two\npass in proto tcp to port { 22 } keep state\npass in proto tcp to port { 80, 443 } keep state\n";
            String theirs = "# the panel's\n# one\nblock in all\n\n# my office\npass in proto tcp to port { 22 } keep state\n# the shop\npass in proto tcp to port { 80, 443 } keep state\n# last\n";
            check("the same text drawn again: theirs, as it was", PfWritten.withComments(first, first, theirs).replace("\n\n", "\n").equals(theirs.replace("\n\n", "\n")));
            String more = PfWritten.withComments(first.replace("80, 443", "443, 2096").replace("# one\n", "# one, today\n"), first, theirs);
            check("another list of ports: each comment above the line it was above, the panel's new one with them",
                    more.contains("# one, today\n") && more.contains("# my office\npass in proto tcp to port { 22 }") && more.contains("# the shop\npass in proto tcp to port { 443, 2096 }") && more.endsWith("# last\n"));
            check("  the panel's comment they took away stays away", !more.contains("# two\n"));
            String without = PfWritten.withComments("# the panel's\n# one\nblock in all\n", first, theirs);
            check("the line it was above is gone: the comment stays, at the end", without.contains("# the shop\n") && without.contains("# my office\n"));
            check("the rules are never touched", PfWritten.rules(more).equals(PfWritten.rules(first.replace("80, 443", "443, 2096"))));
            check("no drawing kept: the panel's text", PfWritten.withComments(first, theirs).equals(first));
            PfWritten.drew(first);
            check("with one", PfWritten.withComments(first, theirs).contains("# my office\n"));
            check("the same but for spaces and empty lines", PfWritten.same(first, first.replace("\n\n", "\n").replace("in all", "in  all")) && !PfWritten.same(first, theirs));
            check("a pf.conf was written here before", PfWritten.wroteOne());
            PfWritten.forget();
            check("  and taken back: as if none had been", !PfWritten.wroteOne() && PfWritten.withComments(first, theirs).equals(first));
            check("a version that kept nothing, and a port the panel opens now taken away: somebody's",
                    PfWritten.plausible(first, java.util.Set.of(80, 443), java.util.Set.of(22, 80, 443)) && !PfWritten.plausible(first.replace("80, 443", "443"), java.util.Set.of(80, 443), java.util.Set.of(22, 80, 443)));
            String limited = "pass in proto tcp to port { 22 } keep state (max-src-conn 5)\n";
            check("  or a rule on SSH's own port added by hand", !PfWritten.plausible(first + limited, java.util.Set.of(80, 443), java.util.Set.of(22, 80, 443)));
            check("  or the panel's line for SSH twice, once with another port", !PfWritten.plausible(first + "pass in proto tcp to port { 22, 8022 }" + PfPolicy.OPEN_BEFORE + "\n",
                    java.util.Set.of(80, 443), java.util.Set.of(22, 80, 443)));
            PfWritten.add(mine);

            System.out.println("4. the administrator's own rules");
            PfWritten.local = dir.resolve("pf.conf.local");
            check("no such file: nothing is added", PfWritten.withLocal(mine).equals(new PfWritten.Whole(mine, false, "")));
            String right = "# m\u00eda\npass in proto udp to port 51820 keep state\n";
            Files.writeString(PfWritten.local, right);
            Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString("rw-r--r--"));
            PfWritten.Whole with = PfWritten.withLocal(mine);
            check("there: read in, on the last line, and new" + with.refused(), with.pfConf().startsWith(mine) && with.pfConf().endsWith("\n" + PfWritten.include(PfWritten.accepted()) + "\n") && with.news() && with.refused().isEmpty());
            check("  kept as pf accepted it, root's alone", Files.readString(PfWritten.accepted()).equals(right) && PosixFilePermissions.toString(Files.getPosixFilePermissions(PfWritten.accepted())).equals("rw-------"));
            check("  the second time it is not new", PfWritten.withLocal(mine).equals(new PfWritten.Whole(with.pfConf(), false, "")));
            check("  the line taken out again: the panel's rules alone", PfWritten.rules(PfWritten.withoutLocal(with.pfConf())).equals(PfWritten.rules(mine)));
            Path conf = Files.writeString(dir.resolve("with.conf"), with.pfConf());
            org.daemoxcp.mail.util.Shell.Result r = org.daemoxcp.mail.util.Shell.run("/sbin/pfctl", "-nvf", conf.toString());
            check("  pf reads it in, last" + (r.success() ? "" : " (" + r.outputTrim() + ")"), r.success() && r.outputTrim().lines().reduce((a, b) -> b).orElse("").contains("51820"));

            System.out.println("5. a mistake in it: pf takes a pf.conf whole or not at all, and at the server's start it would have no rules");
            Files.writeString(PfWritten.local, right + "pass in proto udp to prot 51821\n");
            PfWritten.Whole wrong = PfWritten.withLocal(mine);
            check("the ones pf accepted before are read in instead", wrong.pfConf().startsWith(mine) && wrong.pfConf().endsWith("\n" + PfWritten.include(PfWritten.accepted()) + "\n"));
            check("  where the mistake is, said (" + wrong.refused() + ")", wrong.refused().contains(PfWritten.local + ":3") && !wrong.refused().contains("\n"));
            check("  the same for the installation's check", PfWritten.localRefused(mine).equals(wrong.refused()));
            check("  the last good ones stay as they were", Files.readString(PfWritten.accepted()).equals(right));
            check("  pf accepts the whole", PfConfFile.refused(wrong.pfConf()).isEmpty());
            check("  the file is still the panel's to read", PfWritten.rules(PfWritten.withoutLocal(wrong.pfConf())).equals(PfWritten.rules(mine)));
            check("put right, with one more rule: theirs again, and to be loaded", newRules(right + "pass in proto udp to port 51821\n", mine));
            Files.delete(PfWritten.accepted());
            Files.writeString(PfWritten.local, "pass in proto udp to prot 51820\n");
            check("a mistake from the first day: the panel's rules alone", PfWritten.withLocal(mine).pfConf().equals(mine));

            System.out.println("6. whose it must be");
            Files.writeString(PfWritten.local, right);
            PfWritten.withLocal(mine);
            for (String mode : List.of("rw-rw-r--", "rw-r--rw-")) {
                Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString(mode));
                others(mode, mine, right);
            }
            Files.setPosixFilePermissions(PfWritten.local, PosixFilePermissions.fromString("rw-r--r--"));
            PfWritten.owner = "nobody-" + PfWritten.owner;
            check("somebody else's: not read in, those of before stay", stays(mine, right));
            PfWritten.owner = Files.getOwner(dir).getName();
            Path elsewhere = Files.move(PfWritten.local, dir.resolve("elsewhere"));
            Files.createSymbolicLink(PfWritten.local, elsewhere);
            check("a link: not read in, those of before stay", stays(mine, right));
            Files.delete(PfWritten.local);
            Files.move(elsewhere, PfWritten.local);
            Files.writeString(PfConfFile.path(), PfWritten.withLocal(mine).pfConf());
            Files.delete(PfWritten.local);
            check("taken away: no more in pf.conf", PfWritten.withLocal(mine).equals(new PfWritten.Whole(mine, false, "")));
            check("  the copy stays while the pf.conf on the disk reads it: pf refuses one that reads a file that is not there", Files.exists(PfWritten.accepted())
                    && PfConfFile.refused(Files.readString(PfConfFile.path())).isEmpty());
            Files.writeString(PfConfFile.path(), mine);
            PfWritten.withLocal(mine);
            check("  then it goes", !Files.exists(PfWritten.accepted()));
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
