package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.util.WholeFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.SQLException;
import java.util.logging.Logger;

/**
 * Whether the panel keeps, next to the hash of each mailbox's password, a copy it can read again ({@link PasswordVault}):
 * the administrator's choice, made in "Settings" and written as one word, on or off, in {@link #file()}.
 *
 * <p>Off, what a new installation starts with since 29/12/2026: only the hashes are there, and nobody, root included, can
 * read a password back. A lost one is replaced. The copies are deleted, and so are the keys that read them: a copy left in
 * MySQL's binary log or in an older backup of the database does not open any more, unless the keys were saved elsewhere.
 *
 * <p>On, as every version before did: a server without the file keeps them, so an update changes nothing by itself.
 *
 * <p>The word in the file is what counts, also when somebody writes it by hand: with off, whatever copy or key is still
 * there goes away when the panel starts ({@link #atBoot}). That is also how a choice cut halfway by a power cut ends.
 */
public final class PasswordCopies {

    private static final Logger LOGGER = Logger.getLogger(PasswordCopies.class.getName());

    /** The file's name, in the folder of the panel's configuration. */
    public static final String NAME = "mailbox-password-copies";
    static final String ON = "on", OFF = "off";

    private PasswordCopies() {}

    /** Where the choice is written. */
    public static Path file() {
        return PanelSecrets.dir.resolve(NAME);
    }

    /** The word of the file: "" without the file, null if it cannot be read. */
    private static String word() {
        try {
            return Files.readString(file(), StandardCharsets.UTF_8).strip().toLowerCase(java.util.Locale.ROOT);
        } catch (NoSuchFileException e) {
            return "";
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * May a copy be made or shown? Read from the file every time: the web part and root's are two processes. A file that
     * cannot be read, or with another word in it, makes no copies: the doubt goes to the side that reveals nothing.
     */
    public static boolean kept() {
        String word = word();
        return word != null && (word.isEmpty() || word.equals(ON));
    }

    /** Off is written, as such: only then what is there is deleted. */
    private static boolean off() {
        return OFF.equals(word());
    }

    /** The choice, from the page: how many copies were deleted (0 when they are turned on). Root part only. */
    public static synchronized int set(boolean keep, MailDatabase db) throws IOException, SQLException {
        // The keys before the word that turns the copies on: from that word the web part encrypts with them
        if (keep) PasswordVault.keyPair();
        write(keep ? ON : OFF);
        if (keep) {
            LOGGER.info("[PasswordCopies] DONE: a readable copy of the mailboxes' passwords is kept from now on (" + file() + ")");
            return 0;
        }
        return erase(db);
    }

    /** At the root part's start: with off, no copy and no key is there, whoever wrote the word. */
    public static synchronized void atBoot(MailDatabase db) throws SQLException {
        if (off()) erase(db);
    }

    /**
     * A mail server just installed, its tables empty: no copies, unless somebody had already chosen. Never before the
     * installation has gone through: until then a server that was there still has its mailboxes.
     */
    public static synchronized void newInstallation() {
        if (!"".equals(word())) return;
        try {
            write(OFF);
            PasswordVault.deleteKeys();
            LOGGER.info("[PasswordCopies] DONE: a new installation keeps no readable copy of the mailboxes' passwords (" + file() + ")");
        } catch (IOException | RuntimeException e) {
            LOGGER.warning("[PasswordCopies] the choice for a new installation was not written in " + file() + ": " + e.getMessage());
        }
    }

    /**
     * The copies first, then the keys: a copy whose key is gone is of no use, but one that is still in its place would
     * make the page promise a password it cannot show.
     */
    private static int erase(MailDatabase db) throws SQLException {
        int copies = db.mailboxStore.deletePasswordCopies();
        boolean keys = PasswordVault.deleteKeys();
        if (copies > 0 || keys)
            LOGGER.info("[PasswordCopies] DONE: " + copies + " readable copies of the mailboxes' passwords deleted"
                    + (keys ? ", with the keys that read them" : "") + " (" + file() + " says " + OFF + ")");
        return copies;
    }

    /** For both parts of the panel to read, for root's alone to write. */
    private static void write(String word) throws IOException {
        Path f = file();
        Files.createDirectories(f.getParent());
        WholeFile.writePrivate(f, word + "\n");
        if (PanelSecrets.webGroup(f.getParent())) {
            PanelSecrets.setGroup(f, PanelSecrets.WEB_GROUP);
            Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));
        }
    }
}
