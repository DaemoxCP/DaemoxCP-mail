package org.daemoxcp.mail.system;

import org.daemoxcp.mail.integration.SieveGenerator;
import org.daemoxcp.mail.integration.SieveGeneratorTest;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The Sieve rules of a mailbox that is no longer there go away with it (SieveRulesLeftBehind, 27/12/2026): before, a
 * mailbox made again with the same address forwarded its mail where the deleted one did.
 *
 * <p>On a folder like /var/mail/sieve, with a made-up list of mailboxes:
 * <ul>
 *   <li>a deleted mailbox: script and compiled form gone, and the folder; a whole deleted domain: every mailbox of it;
 *       one of the mailboxes that are there: untouched, byte for byte;</li>
 *   <li>a script larger than what the generator usually writes: removed too;</li>
 *   <li>something else in the folder: the rules go, the rest stays;</li>
 *   <li>a script written by hand, a link in place of the script, the archive of AddressTransform: untouched;</li>
 *   <li>a folder others can change: untouched, with the reason;</li>
 *   <li>a database that cannot answer: nothing removed; a second run finds nothing to do.</li>
 * </ul>
 * And in the source: the sweep is asked for after each change of domains and mailboxes, and at boot.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveRulesLeftBehindTest
 */
public class SieveRulesLeftBehindTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Path rules(Path root, String address, String script) throws IOException {
        Path folder = root.resolve(address.substring(address.indexOf('@') + 1)).resolve(address.substring(0, address.indexOf('@')));
        Files.createDirectories(folder);
        Files.writeString(folder.resolve(".dovecot.sieve"), script);
        Files.writeString(folder.resolve(".dovecot.svbin"), "compiled");
        return folder;
    }

    static boolean there(Path p) {
        return Files.exists(p, LinkOption.NOFOLLOW_LINKS);
    }

    public static void main(String[] args) throws Exception {
        String forward = new SieveGenerator().generateSieveScript(1, new SieveGeneratorTest.Rules().forward("old@example.test", false));
        check("the generator's script holds the forward", forward.contains("redirect") && forward.startsWith(SieveGenerator.REQUIRE));

        Path root = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "sieve-left-behind");
        try {
            Path sieve = Files.createDirectory(root.resolve("sieve"));
            Path gone = rules(sieve, "gone@example.test", forward);
            Path here = rules(sieve, "here@example.test", forward);
            Path domainA = rules(sieve, "a@deleted.test", forward), domainB = rules(sieve, "b@deleted.test", SieveGenerator.REQUIRE);
            Path large = rules(sieve, "large@example.test", forward + "# x\n".repeat(40_000));
            Path shared = rules(sieve, "shared@example.test", forward);
            Files.writeString(shared.resolve("notes.txt"), "not the panel's");
            Path byHand = rules(sieve, "hand@example.test", "require \"fileinto\";\nfileinto \"X\";\n");
            Path linked = Files.createDirectories(sieve.resolve("example.test/linked"));
            Files.writeString(linked.resolve("mine.sieve"), forward);
            Files.createSymbolicLink(linked.resolve(".dovecot.sieve"), Path.of("mine.sieve"));
            Path archive = rules(sieve, "old-20261201T000000Z-filters@.panel-archive", forward);
            Path deepArchive = Files.createDirectories(sieve.resolve(".panel-archive/example.test/gone-20261201T000000Z-filters"));
            Files.writeString(deepArchive.resolve(".dovecot.sieve"), forward);
            Path open = rules(sieve, "open@example.test", forward);
            Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));

            Set<String> mailboxes = Set.of("here@example.test");

            boolean stopped = false;
            try {
                SieveRulesLeftBehind.sweep(sieve, a -> { throw new java.sql.SQLException("no database"); });
            } catch (java.sql.SQLException e) {
                stopped = true;
            }
            check("the database does not answer: stopped, and every rule is still there",
                    stopped && there(gone.resolve(".dovecot.sieve")) && there(domainA.resolve(".dovecot.sieve")));

            SieveRulesLeftBehind.Outcome o = SieveRulesLeftBehind.sweep(sieve, mailboxes::contains);
            check("removed: " + o.removed() + " (the deleted one, the two of the deleted domain, the large one, the shared folder's)",
                    o.removed() == 5);
            check("a deleted mailbox: no script, no compiled form, no folder", !there(gone));
            check("a mailbox that is there: its rules as they were", Files.readString(here.resolve(".dovecot.sieve")).equals(forward)
                    && there(here.resolve(".dovecot.svbin")));
            check("a deleted domain: the rules of each of its mailboxes gone", !there(domainA) && !there(domainB));
            check("  and its own folder, while the domain with a mailbox left keeps its own", !there(sieve.resolve("deleted.test")) && there(sieve.resolve("example.test")));
            check("a large script: gone too", !there(large));
            check("something else in the folder: the rules gone, the rest there", !there(shared.resolve(".dovecot.sieve"))
                    && !there(shared.resolve(".dovecot.svbin")) && there(shared.resolve("notes.txt")));
            check("a script written by hand: untouched", there(byHand.resolve(".dovecot.sieve")) && there(byHand.resolve(".dovecot.svbin")));
            check("a link in the script's place: untouched", there(linked.resolve(".dovecot.sieve")) && there(linked.resolve("mine.sieve")));
            check("the archive of the rules set aside: untouched", there(archive.resolve(".dovecot.sieve")) && there(deepArchive.resolve(".dovecot.sieve")));
            check("a folder others can change: untouched, and the reason said (" + o.left() + ")",
                    there(open.resolve(".dovecot.sieve")) && o.left().size() == 1 && o.left().get(0).contains("written by others"));

            SieveRulesLeftBehind.Outcome again = SieveRulesLeftBehind.sweep(sieve, mailboxes::contains);
            check("a second run: nothing more to remove", again.removed() == 0);
            check("no folder at all: nothing", SieveRulesLeftBehind.sweep(root.resolve("absent"), mailboxes::contains).removed() == 0);
        } finally {
            try (Stream<Path> s = Files.walk(root)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }

        Path source = Path.of("src/main/java");
        if (Files.isDirectory(source)) {
            String control = Files.readString(source.resolve("org/daemoxcp/mail/webserver/ServiceControl.java"));
            int from = control.indexOf("void regenerateMailConfigs()"), to = control.indexOf("boolean executeServiceCommand");
            check("every change of domains and mailboxes asks for it", from > 0 && to > from
                    && control.substring(from, to).contains("SieveRulesLeftBehind.sweepNow()"));
            check("the start of the root part too", Files.readString(source.resolve("org/daemoxcp/mail/webserver/BootSequence.java"))
                    .contains("SieveRulesLeftBehind.sweepNow()"));
            String boxes = Files.readString(source.resolve("org/daemoxcp/mail/webserver/MailboxHandlers.java"));
            for (String deletion : new String[]{"domainStore.deleteDomain(", "mailboxStore.deleteMailbox(", "transformMailboxToAlias("}) {
                int at = boxes.indexOf(deletion);
                check("after " + deletion + "...) the configuration is made again, and the sweep with it",
                        at > 0 && boxes.indexOf("regenerateMailConfigs()", at) > 0 && boxes.indexOf("regenerateMailConfigs()", at) - at < 1400);
            }
        } else {
            System.out.println("  (source not here: the three checks on it skipped)");
        }

        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
