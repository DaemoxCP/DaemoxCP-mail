package org.daemoxcp.mail.database;

import java.util.List;

/**
 * What a mailbox's Sieve script is made from (SieveGenerator): its automatic reply, its forwarding and its filters.
 * {@link MailRuleStore} reads them from the database; the tests give their own, without a database.
 *
 * <p>Since CLASS-SPLIT.md stage 4p (16/12/2026). Before, SieveGenerator was given the whole MailDatabase, and the
 * tests made a MailDatabase of their own that overrode these three reads.
 */
public interface MailRules {

    /** The mailbox's automatic reply, or null when it has none. */
    MailDatabase.AutoResponder getAutoResponder(int mailboxId);

    /** The mailbox's forwarding rules, enabled or not. */
    List<MailDatabase.ForwardingRule> getForwardingRules(int mailboxId);

    /** The mailbox's filters, enabled or not, in their order. */
    List<MailDatabase.SieveFilter> getSieveFilters(int mailboxId);
}
