package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * Whether a readable copy of the mailboxes' passwords is kept (PasswordCopies), in a test folder, as root on the VM:
 *
 *  1. the word in the file: without the file they are kept, as every version before did; off and on, whoever wrote them
 *     and however; a word nobody knows and a file that cannot be read make no copies, and delete none;
 *  2. the keys: none is made with off, all of them go, the previous one and the old master.key too; with on a new pair;
 *  3. a new installation: off, with nothing left of the keys; a choice already made stays;
 *  4. with the test MySQL (-Dmysql.port and its root), in a database of its own: a password set, changed or repaired
 *     leaves only its hash; the choice deletes the copies there are, and what somebody put back goes at the next start;
 *     the hashes never change.
 *
 * Usage (on the VM, as root):
 *   java -Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=... \
 *        -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PasswordCopiesTest
 */
public class PasswordCopiesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static boolean keys() {
        return !(PanelSecrets.reread(PanelSecrets.VAULT_PRIVATE_KEY) + PanelSecrets.reread(PanelSecrets.VAULT_PUBLIC_KEY)
                + PanelSecrets.reread(PanelSecrets.VAULT_PREVIOUS_PRIVATE_KEY)).isEmpty();
    }

    public static void main(String[] args) throws Exception {
        if (!"root".equals(System.getProperty("user.name"))) {
            System.out.println("Run it as root (on the VM): the vault's private key is root's.");
            System.exit(1);
        }
        Path dir = Files.createTempDirectory(Path.of("/var/tmp"), "password-copies");
        System.setProperty("daemoxcp.mail.secrets.dir", dir.toString());
        Path master = dir.resolve("master.key");
        System.setProperty("daemoxcp.mail.vault.key", master.toString());
        Path word = PasswordCopies.file();

        System.out.println("== 1. The word in the file ==");
        check("in the folder of the panel's configuration (" + word.getFileName() + ")", word.equals(dir.resolve("mailbox-password-copies")));
        check("no file: kept, as before", PasswordCopies.kept() && !Files.exists(word));
        for (String no : new String[]{"off\n", "off", " OFF \n\n", "Off\r\n"}) {
            Files.writeString(word, no);
            check("off, written as " + no.replace("\n", "\\n").replace("\r", "\\r") + ": not kept", !PasswordCopies.kept());
        }
        for (String yes : new String[]{"on\n", "ON", "\n"}) {
            Files.writeString(word, yes);
            check("written as " + yes.replace("\n", "\\n") + ": kept", PasswordCopies.kept());
        }
        PasswordVault.ensureKeyPair();
        Files.writeString(word, "maybe\n");
        PasswordCopies.atBoot(null);
        check("a word nobody knows: no copy is made, and nothing is deleted", !PasswordCopies.kept() && keys());
        Files.delete(word);
        Files.createDirectory(word);
        PasswordCopies.atBoot(null);
        check("a file that cannot be read: the same", !PasswordCopies.kept() && keys());
        Files.delete(word);

        System.out.println("\n== 2. The keys ==");
        String before = PanelSecrets.text(PanelSecrets.VAULT_PRIVATE_KEY);
        PanelSecrets.setText(PanelSecrets.VAULT_PREVIOUS_PRIVATE_KEY, before);
        Files.writeString(master, "of before");
        check("all of them go, once", PasswordVault.deleteKeys() && !keys() && !Files.exists(master) && !PasswordVault.deleteKeys());
        Files.writeString(word, "off\n");
        check("with off none is made at start", !PasswordVault.ensureKeyPair() && !keys());
        System.setProperty("user.name", "daemoxcp_mail");
        boolean refused;
        try {
            PasswordVault.deleteKeys();
            refused = false;
        } catch (IllegalStateException e) {
            refused = true;
        } finally {
            System.setProperty("user.name", "root");
        }
        check("the web part deletes nothing", refused);

        System.out.println("\n== 3. A new installation ==");
        Files.delete(word);
        PasswordVault.ensureKeyPair();
        PasswordCopies.newInstallation();
        check("off, and no keys", "off\n".equals(Files.readString(word)) && !PasswordCopies.kept() && !keys());
        check("  for its owner alone, until the panel opens it to its web part", "rw-------".equals(PosixFilePermissions.toString(Files.getPosixFilePermissions(word))));
        PasswordCopies.set(true, null);
        String chosen = PanelSecrets.text(PanelSecrets.VAULT_PRIVATE_KEY);
        check("on: a pair of keys, not the one of before", "on\n".equals(Files.readString(word)) && PasswordCopies.kept() && !chosen.isEmpty() && !chosen.equals(before));
        PasswordCopies.newInstallation();
        check("somebody had chosen: an installation leaves it, keys included", "on\n".equals(Files.readString(word))
                && chosen.equals(PanelSecrets.reread(PanelSecrets.VAULT_PRIVATE_KEY)));

        String port = System.getProperty("mysql.port");
        if (port == null) {
            System.out.println("\n  (part 4 skipped: it needs the test MySQL, -Dmysql.port and its root)");
        } else {
            System.out.println("\n== 4. The copies in the database ==");
            String base = "jdbc:mysql://127.0.0.1:" + port + "/";
            String opts = "?useSSL=true&requireSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
            String user = System.getProperty("mysql.user", "daemoxcp_mail");
            try (Connection r = DriverManager.getConnection(base + opts, "root", System.getProperty("mysql.root.password", ""));
                 Statement s = r.createStatement()) {
                s.execute("DROP DATABASE IF EXISTS password_copies_test");
                s.execute("CREATE DATABASE password_copies_test CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
                s.execute("GRANT ALL ON password_copies_test.* TO '" + user + "'@'127.0.0.1'");
                try {
                    MailDatabase db = new MailDatabase();
                    db.setCredentials(user, System.getProperty("mysql.password", ""));
                    db.setConnection("127.0.0.1", Integer.parseInt(port), "password_copies_test");
                    check("connected", db.connect());
                    org.daemoxcp.mail.Main.mailDatabase = db;
                    db.schema.createSchema();
                    db.schema.ensureColumnUpgrades();
                    s.execute("USE password_copies_test");
                    int domain = db.domainStore.addDomain("password-copies.example", "copies test");
                    int one = db.mailboxStore.addMailbox(domain, "one@password-copies.example", "First-Password-2026", "One", 10);
                    int two = db.mailboxStore.addMailbox(domain, "two@password-copies.example", "Second-Password-2026", "Two", 10);
                    check("kept: both mailboxes have a copy", copies(s) == 2 && db.mailboxStore.vaultCopyCurrent(one));
                    String kept = db.mailboxStore.getMailboxPasswordEncrypted(one);

                    check("off: both deleted, and said", PasswordCopies.set(false, db) == 2 && copies(s) == 0 && !keys() && "off\n".equals(Files.readString(word)));
                    check("  the passwords in use are the same", db.mailboxStore.mailboxPasswordMatches(one, "First-Password-2026")
                            && db.mailboxStore.mailboxPasswordMatches(two, "Second-Password-2026"));
                    boolean opens;
                    try {
                        PasswordVault.getInstance().decrypt(kept);
                        opens = true;
                    } catch (RuntimeException e) {
                        opens = false;
                    }
                    check("  a copy taken before does not open here any more", !opens);
                    int three = db.mailboxStore.addMailbox(domain, "three@password-copies.example", "Third-Password-2026", "Three", 10);
                    check("a new mailbox: the hash alone", three > 0 && copies(s) == 0 && db.mailboxStore.mailboxPasswordMatches(three, "Third-Password-2026"));
                    check("a password changed: the hash alone", db.mailboxStore.updateMailboxPassword(one, "Fourth-Password-2026") && copies(s) == 0
                            && db.mailboxStore.mailboxPasswordMatches(one, "Fourth-Password-2026"));
                    check("a sign-in to the webmail adds nothing", !db.mailboxStore.fillMissingVaultCopy(one, "Fourth-Password-2026") && copies(s) == 0);
                    s.execute("UPDATE mailboxes SET password = 'Fifth-Password-2026' WHERE id = " + two);
                    check("a password left in clear text by somebody else: repaired into its hash alone", db.mailboxStore.repairPlaintextMailboxPasswords() == 1
                            && copies(s) == 0 && db.mailboxStore.mailboxPasswordMatches(two, "Fifth-Password-2026"));

                    s.execute("UPDATE mailboxes SET password_encrypted = 'v2:put back with a backup', password_encrypted_at = '2026-12-01 10:00:00' WHERE id = " + three);
                    Files.writeString(master, "put back with a backup");
                    PasswordCopies.atBoot(db);
                    check("copies and keys put back by hand: gone at the next start", copies(s) == 0 && !Files.exists(master));

                    check("on again: nothing to show yet", PasswordCopies.set(true, db) == 0 && copies(s) == 0 && keys() && !db.mailboxStore.vaultCopyCurrent(one));
                    check("  the next sign-in to the webmail adds the copy", db.mailboxStore.fillMissingVaultCopy(one, "Fourth-Password-2026")
                            && "Fourth-Password-2026".equals(PasswordVault.getInstance().decrypt(db.mailboxStore.getMailboxPasswordEncrypted(one))));
                    PasswordCopies.atBoot(db);
                    check("  and a start leaves it there", copies(s) == 1);
                } finally {
                    s.execute("DROP DATABASE password_copies_test");
                }
            }
        }

        try (java.util.stream.Stream<Path> all = Files.walk(dir)) {
            for (Path p : all.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p);
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** The mailboxes with anything written about a copy. */
    static int copies(Statement s) throws Exception {
        try (ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM mailboxes WHERE password_encrypted IS NOT NULL OR password_encrypted_at IS NOT NULL")) {
            rs.next();
            return rs.getInt(1);
        }
    }
}
