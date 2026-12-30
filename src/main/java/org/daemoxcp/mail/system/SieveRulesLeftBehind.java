package org.daemoxcp.mail.system;

import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.security.RootOnlyPath;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The panel's Sieve rules of a mailbox that is no longer there: removed, so that a new mailbox with the same address
 * does not start with them (27/12/2026).
 *
 * <p>Deleting a mailbox, or its domain, took its forwards, automatic reply and filters out of the database and left
 * /var/mail/sieve/domain/name/.dovecot.sieve where it was. Dovecot reads that file, not the database: a mailbox made
 * again with the same address, perhaps for another person, forwarded its mail where the earlier one did, and the
 * panel's page showed no rule at all, until the first rule saved there or a restart of the panel.
 *
 * <p>The database decides: for every rule file of the panel under /var/mail/sieve whose address is not a mailbox, the
 * script and its compiled form go, and the folder with them if nothing else is in it, the domain's too. After each
 * change of domains or mailboxes (ServiceControl.regenerateMailConfigs) and at the start of the root part, which also
 * finds what earlier versions left. A script written by hand, a link and the archive of AddressTransform are not touched; nor is anything
 * in a folder that others can change (RootOnlyPath). If the database cannot say, nothing is removed. In the log how
 * many, never the address.
 */
public final class SieveRulesLeftBehind {

    private static final Logger LOGGER = Logger.getLogger(SieveRulesLeftBehind.class.getName());

    static final Path PANEL_RULES = Path.of("/var/mail/sieve");
    static final String COMPILED = ".dovecot.svbin";

    private SieveRulesLeftBehind() {}

    /** The database's word on an address, to test this without MySQL. */
    interface Mailboxes {
        boolean has(String address) throws Exception;
    }

    /** How many mailboxes' rules removed, and what stayed, with the reason. */
    record Outcome(int removed, List<String> left) {}

    /** Every panel's script under root against the mailboxes. An exception of theirs stops it: nothing more is removed. */
    static Outcome sweep(Path root, Mailboxes mailboxes) throws Exception {
        int removed = 0;
        List<String> left = new ArrayList<>();
        for (Path script : SieveForcedKeep.panelScripts(root)) {
            Path folder = script.getParent();
            String domain = folder.getParent().getFileName().toString();
            // The archive of the rules set aside with their mail (AddressTransform) is not a domain
            if (domain.startsWith(".")) continue;
            if (mailboxes.has(folder.getFileName() + "@" + domain)) continue;
            try {
                String text = new String(RootOnlyPath.read(script, SieveForcedKeep.MAX_SCRIPT), StandardCharsets.UTF_8);
                if (!SieveForcedKeep.panelScript(text)) continue;
                Files.deleteIfExists(folder.resolve(COMPILED));
                Files.delete(script);
                removed++;
                Files.delete(folder);
                Files.delete(folder.getParent());
            } catch (DirectoryNotEmptyException e) {
                // Something else is in it, or another mailbox of the domain has rules: the folder stays
            } catch (IOException e) {
                left.add(String.valueOf(e.getMessage()));
            }
        }
        return new Outcome(removed, left);
    }

    /** The panel's own folder and database. Never an exception: a rule file must not stop what asked for it. */
    public static void sweepNow() {
        try {
            if (Main.mailDatabase == null || !Main.mysqlAvailable) return;
            Outcome o = sweep(PANEL_RULES, address -> Main.mailDatabase.mailboxStore.getMailboxByEmail(address) != null);
            if (o.removed() > 0)
                LOGGER.info("[SieveRulesLeftBehind] DONE: removed the Sieve rules of " + o.removed()
                        + " mailbox(es) that are no longer there");
            for (String why : o.left())
                LOGGER.warning("[SieveRulesLeftBehind] the rules of a mailbox that is no longer there were not removed, a new one"
                        + " with that address would have them: " + why);
        } catch (Throwable t) {
            LOGGER.log(Level.WARNING, "[SieveRulesLeftBehind] failed, nothing more is removed", t);
        }
    }
}
