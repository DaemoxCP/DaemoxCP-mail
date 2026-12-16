package org.daemoxcp.mail.webserver;

import java.util.*;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The rules of an alias that need no database: what is left of an address after its aliases, a catch-all's source,
 * and a catch-all that would send its mail back to itself.
 *
 * <p>Split out of {@link SSLMailServer} (CLASS-SPLIT.md, stage 4r). Static methods only: they use nothing of the
 * server's, so there is no instance.
 */
final class AliasRules {

    private AliasRules() {
    }

    /**
     * The decision of {@link AliasHandlers#afterAliases(String, int)} without a database: exercised by
     * tests/.../AliasMessagesTest.
     */
    static String afterAliases(String address, boolean mailbox, List<MailDatabase.Alias> ofDomain) {
        int at = address.indexOf('@');
        String catchAll = at >= 0 ? address.substring(at) : null;
        List<String> elsewhere = new ArrayList<>();
        boolean copy = false, copyOff = false, collection = false;
        for (MailDatabase.Alias a : ofDomain) {
            if (a.active && a.source.equals(catchAll)) collection = true;
            if (!a.source.equals(address)) continue;
            if (a.destination.equals(address)) {
                if (a.active) copy = true; else copyOff = true;
            } else if (a.active) {
                elsewhere.add(a.destination);
            }
        }
        if (mailbox) {
            if (copy || elsewhere.isEmpty()) return null;
            return I18n.tr(copyOff ? "server.alias.mailboxCopyOff" : "server.alias.mailboxNoCopy",
                    Map.of("address", address, "targets", String.join(", ", elsewhere)));
        }
        if (copy || !elsewhere.isEmpty() || collection) return null;
        return I18n.tr("server.alias.nowRejected", Map.of("address", address));
    }

    /** The source of a catch-all: @ and a valid domain name, 254 characters in total. */
    static boolean validCatchAllSource(String source) {
        return source != null && source.length() <= 254 && source.startsWith("@") && SecurityUtils.isValidDomain(source.substring(1));
    }

    /** The second rule of {@link AliasHandlers#catchAllRefused}, without a database: exercised by CatchAllTest. */
    static String catchAllLoop(String source, String destination, boolean destinationIsMailbox) {
        String domain = source.substring(1);
        int at = destination.lastIndexOf('@');
        if (at >= 0 && destination.substring(at + 1).equals(domain) && !destinationIsMailbox)
            return I18n.tr("server.alias.catchAllLoop", Map.of("domain", domain, "destination", destination));
        return null;
    }
}
