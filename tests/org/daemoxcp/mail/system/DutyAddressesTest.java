package org.daemoxcp.mail.system;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.security.AutoDns;
import org.json.JSONObject;

import java.util.List;

/** postmaster@ and abuse@: which domains lack them, and where they would go without asking. Pure: no database. */
public class DutyAddressesTest {
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK       " : "  FAILED   ") + what);
        if (!ok) failed++;
    }

    static MailDatabase.Domain domain(String name, boolean active) {
        MailDatabase.Domain d = new MailDatabase.Domain(); d.domain = name; d.active = active; return d;
    }

    static MailDatabase.Mailbox box(String email, boolean active, boolean receives) {
        MailDatabase.Mailbox m = new MailDatabase.Mailbox(); m.email = email; m.active = active; m.receiveEnabled = receives; return m;
    }

    static MailDatabase.Alias alias(String from, String to, boolean active) {
        MailDatabase.Alias a = new MailDatabase.Alias(); a.source = from; a.destination = to; a.active = active; return a;
    }

    /** What the DNS page is told of dmarc@a.example. */
    static JSONObject reports(List<MailDatabase.Mailbox> mailboxes, List<MailDatabase.Alias> aliases) {
        JSONObject o = new JSONObject().put("address", "dmarc@a.example");
        AutoDns.whoReceives(o, mailboxes, aliases);
        return o;
    }

    public static void main(String[] args) {
        System.out.println("== What is missing ==");
        MailDatabase.Domain a = domain("a.example", true), b = domain("B.example", true), off = domain("off.example", false);
        check("both, for a domain with nothing; not for one turned off", DutyAddresses.missing(List.of(a, off), List.of(), List.of())
                .equals(List.of("postmaster@a.example", "abuse@a.example")));
        check("a mailbox answers, capitals or not", DutyAddresses.missing(List.of(b), List.of(box("Postmaster@b.example", true, true)), List.of())
                .equals(List.of("abuse@b.example")));
        check("one that is off, or only sends, does not", DutyAddresses.missing(List.of(a), List.of(box("postmaster@a.example", false, true),
                box("abuse@a.example", true, false)), List.of()).size() == 2);
        check("an alias answers, one turned off does not", DutyAddresses.missing(List.of(a), List.of(),
                List.of(alias("postmaster@a.example", "me@a.example", true), alias("abuse@a.example", "me@a.example", false))).equals(List.of("abuse@a.example")));
        check("a catch-all answers for both, in its domain only", DutyAddresses.missing(List.of(a, b), List.of(), List.of(alias("@a.example", "me@a.example", true)))
                .equals(List.of("postmaster@b.example", "abuse@b.example")));

        System.out.println("\n== Where they would go ==");
        List<MailDatabase.Mailbox> one = List.of(box("me@a.example", true, true), box("off@a.example", false, true), box("no-reply@a.example", true, false));
        List<MailDatabase.Mailbox> two = List.of(box("me@a.example", true, true), box("you@a.example", true, true));
        List<MailDatabase.Alias> known = List.of(alias("dmarc@b.example", "reports@b.example", true), alias("abuse@b.example", "you@a.example", true));
        check("the only mailbox that receives", "me@a.example".equals(DutyAddresses.proposed(one, List.of(), "postmaster", "abuse", "dmarc")));
        check("two of them: a person must say", DutyAddresses.proposed(two, List.of(), "postmaster", "abuse", "dmarc") == null);
        check("none: the same", DutyAddresses.proposed(List.of(), List.of(), "postmaster") == null);
        check("where another domain's go comes first", "you@a.example".equals(DutyAddresses.proposed(two, known, "postmaster", "abuse", "dmarc")));
        check("for the reports, where another domain's reports go", "reports@b.example".equals(DutyAddresses.proposed(two, known, "dmarc", "postmaster", "abuse")));
        check("an alias turned off says nothing", DutyAddresses.proposed(two, List.of(alias("abuse@b.example", "you@a.example", false)), "abuse") == null);

        System.out.println("\n== The reports' address ==");
        check("nobody there", !reports(List.of(), List.of()).has("exists"));
        var r = reports(List.of(box("DMARC@a.example", true, true)), List.of());
        check("a mailbox that receives", r.getBoolean("exists") && !r.has("off") && r.getString("type").equals("mailbox"));
        check("one that is off, or only sends: said", reports(List.of(box("dmarc@a.example", false, true)), List.of()).has("off")
                && reports(List.of(box("dmarc@a.example", true, false)), List.of()).getString("off").contains("dmarc@a.example"));
        r = reports(List.of(), List.of(alias("dmarc@a.example", "old@a.example", false), alias("dmarc@a.example", "me@a.example", true)));
        check("an alias turned off and one on: the one that works", !r.has("off") && r.getString("destination").equals("me@a.example"));
        r = reports(List.of(box("dmarc@a.example", true, true)), List.of(alias("dmarc@a.example", "old@a.example", false)));
        check("an alias turned off and a mailbox: the mailbox", !r.has("off") && r.getString("type").equals("mailbox") && !r.has("destination"));
        check("an alias turned off alone: said, with where it goes", reports(List.of(), List.of(alias("dmarc@a.example", "me@a.example", false))).has("off"));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
