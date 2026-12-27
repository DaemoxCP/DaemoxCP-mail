package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.CloudflareManager;
import org.daemoxcp.mail.security.DnsRules;
import org.daemoxcp.mail.util.Shell;

/**
 * What the public DNS says about a domain's MTA-STS names: the mta-sts CNAME of each domain reviewed (right, to
 * fix, absent, not readable) and the _mta-sts TXT record read and counted.
 *
 * <p>Split out of {@link MtaStsSetup} (CLASS-SPLIT.md, stage 4h).
 */
public final class MtaStsDns {

    private MtaStsDns() {}

    // ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 55131"
    private static final Pattern DIG_STATE = Pattern.compile("->>HEADER<<-.*\\bstatus:\\s*([A-Z]+)");
    // "_mta-sts.domain-d.test.  3600  IN  TXT  "v=STSv1; id=..."": name, TTL and class, then the type
    private static final Pattern LINE_TXT = Pattern.compile("^\\S+\\s+(?:\\d+\\s+)?(?:IN\\s+)?TXT\\s+(.+)$",
            Pattern.CASE_INSENSITIVE);

    /**
     * What the panel REALLY knows about a domain's mta-sts name.
     *
     * Before, there were two separate checks ("does the name resolve?" and "is the record
     * proxied?") and both answered "fine" when they had seen nothing. On domain-d.test this
     * produced the contradiction: the plan said "CNAME present" because the name answered
     * (thanks to a wildcard in the zone), while no record with that name existed in the zone.
     * A single question, a single answer, and a dedicated value for "I don't know".
     */
    public enum NameState { RIGHT, TO_FIX, ABSENT, BLIND }

    public static final class NameReview {
        public final String domain; public final NameState state;
        public final String reason; public final boolean resolves;
        /**
         * The name answers THROUGH Cloudflare: either the explicit record is proxied, or the
         * record is missing and what answers is a proxied wildcard. In both cases the effect is
         * the same (whoever reads the policy never talks to the server) but the remedy is not,
         * and that is why the fact travels as a boolean instead of inside a sentence.
         *
         * Before, the plan derived this information by looking for the word "Cloudflare" in the
         * reason. A record both WRONG and PROXIED thus ended up only in the proxy count, and the
         * CNAME step declared "all present and correct" a record that pointed elsewhere. A
         * classification is computed where the facts are, not by rereading the text written for a
         * human being.
         */
        public final boolean goesThroughProxy;
        /** The record is there but its content is wrong: wrong type or wrong destination. */
        public final boolean wrongContent;
        NameReview(String d, NameState s, String m, boolean r) { this(d, s, m, r, false, false); }
        NameReview(String d, NameState s, String m, boolean r, boolean proxy, boolean crooked) {
            domain = d; state = s; reason = m; resolves = r;
            goesThroughProxy = proxy; wrongContent = crooked;
        }
    }

    public static List<NameReview> reviewCname() {
        CloudflareManager cf;
        List<MailDatabase.Domain> domains;
        try {
            cf = new CloudflareManager(Main.mailDatabase);
            domains = Main.mailDatabase.domainStore.getDomains();
        } catch (Exception e) {
            // No domain examined: the caller sees an empty list, not a false "in place".
            return new ArrayList<>();
        }
        return reviewCname(cf, domains, d -> Main.mailDatabase.getSetting("mail_hostname", "mail." + d),
                MtaStsDns::resolves);
    }

    /**
     * The review of these domains' mta-sts names: the zone read through cf, the name each record must point to from
     * hostname (given the domain), the public DNS asked through answers. It stands alone so that the tests can give
     * a zone in memory and a DNS of their own; until 15/12/2026 no test reached this logic, because it built its own
     * CloudflareManager and read the database.
     */
    static List<NameReview> reviewCname(CloudflareManager cf, List<MailDatabase.Domain> domains,
                                        UnaryOperator<String> hostname, Predicate<String> answers) {
        List<NameReview> out = new ArrayList<>();
        for (MailDatabase.Domain d : domains) {
            String full = "mta-sts." + d.domain;
            boolean resolves = answers.test(full);
            try {
                MailDatabase.CloudflareAccount a = cf.getAccountForDomain(d.id);
                if (a == null) {
                    out.add(new NameReview(d.domain, NameState.BLIND,
                            I18n.tr("server.sts.blindNoAccount"), resolves));
                    continue;
                }
                CloudflareManager.ZoneLookup zl = cf.findZone(a.apiToken, d.domain);
                if (!zl.found) {
                    // "Not visible with this token" only when Cloudflare said so. When it refused or did not answer
                    // (a token it rejects, a network error), the zone may well be there: its error says why.
                    String why = zl.failed
                            ? I18n.tr("server.sts.blindCfError", java.util.Map.of("e", CloudflareManager.shown(zl.error)))
                            : I18n.tr("server.sts.blindZone");
                    out.add(new NameReview(d.domain, NameState.BLIND, why, resolves));
                    continue;
                }
                List<CloudflareManager.DnsRecordInfo> allItems;
                try {
                    allItems = cf.listRecords(a.apiToken, zl.zoneId);
                } catch (CloudflareManager.ZoneReadException e) {
                    out.add(new NameReview(d.domain, NameState.BLIND, e.getMessage(), resolves));
                    continue;
                }
                if (allItems.isEmpty()) {
                    out.add(new NameReview(d.domain, NameState.BLIND,
                            I18n.tr("server.sts.blindEmpty"), resolves));
                    continue;
                }
                CloudflareManager.DnsRecordInfo found = null;
                String searched = full.toLowerCase(Locale.ROOT);
                for (CloudflareManager.DnsRecordInfo t : allItems)
                    if (t.name != null && t.name.toLowerCase(Locale.ROOT).equals(searched)) {
                        found = t; break;
                    }
                if (found == null) {
                    // "Almost certainly there is a wildcard" was a guess, written while the
                    // complete list of the zone's records was already in hand. The wildcard is
                    // checked. And the difference matters: a wildcard BEHIND A PROXY is not
                    // only the reason the name answers, it is the reason it answers 526: a
                    // fact the proxy step must know, and that a guess cannot give it.
                    CloudflareManager.DnsRecordInfo wildcard = null;
                    String wildcardName = ("*." + d.domain).toLowerCase(Locale.ROOT);
                    for (CloudflareManager.DnsRecordInfo t : allItems)
                        if (t.name != null && t.name.toLowerCase(Locale.ROOT).equals(wildcardName)) {
                            wildcard = t; break;
                        }
                    String why;
                    if (wildcard != null)
                        // No parentheses in here: this reason is already shown inside
                        // parentheses, and two nested levels read badly.
                        why = ", " + (wildcard.proxied
                                ? I18n.tr("server.sts.wildcardProxied", java.util.Map.of("d", String.valueOf(d.domain), "kind", String.valueOf(wildcard.type), "v", String.valueOf(wildcard.content)))
                                : I18n.tr("server.sts.wildcardStraight", java.util.Map.of("d", String.valueOf(d.domain), "kind", String.valueOf(wildcard.type), "v", String.valueOf(wildcard.content))));
                    else if (resolves)
                        why = ", " + I18n.tr("server.sts.answersFromOutside", java.util.Map.of("d", String.valueOf(d.domain)));
                    else why = "";
                    out.add(new NameReview(d.domain, NameState.ABSENT,
                            I18n.tr("server.sts.noRecordInZone") + why, resolves,
                            wildcard != null && wildcard.proxied, false));
                    continue;
                }
                String target = hostname.apply(d.domain);
                List<String> badOnes = new ArrayList<>();
                boolean crooked = false;
                if (!"CNAME".equalsIgnoreCase(found.type)) {
                    badOnes.add(I18n.tr("server.sts.notCname", java.util.Map.of("kind", String.valueOf(found.type))));
                    crooked = true;
                } else if (!DnsRules.sameName(found.content, target)) {
                    badOnes.add(I18n.tr("server.sts.pointsElsewhere", java.util.Map.of("v", String.valueOf(found.content), "b", String.valueOf(target))));
                    crooked = true;
                }
                if (found.proxied)
                    badOnes.add(I18n.tr("server.sts.viaCfInstead"));
                out.add(badOnes.isEmpty()
                        ? new NameReview(d.domain, NameState.RIGHT, I18n.tr("server.sts.pointsStraightTo", java.util.Map.of("b", String.valueOf(target))), resolves)
                        : new NameReview(d.domain, NameState.TO_FIX, String.join("; ", badOnes),
                                        resolves, found.proxied, crooked));
            } catch (Exception e) {
                out.add(new NameReview(d.domain, NameState.BLIND,
                        I18n.tr("server.sts.checkError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("MtaStsDns", e))), resolves));
            }
        }
        return out;
    }


    /** The name answers in DNS; false also when the DNS could not be asked (see Shell.digAnswers). */
    static boolean resolves(String name) {
        java.util.List<String> answers = Shell.digAnswers(Shell.digShort(name));
        return answers != null && !answers.isEmpty();
    }

    /**
     * The DNS was asked and has nothing for this name; false when it could not be asked. HttpClient throws a
     * ConnectException for a name that does not exist, so whoever wants to say "that name is not there" asks here: until
     * 1.0.9 two pages waited for an UnknownHostException that never came, and said "not reachable" (found on 27/12/2026).
     */
    static boolean missing(String name) {
        try {
            java.net.InetAddress.getAllByName(name);
            return false;
        } catch (java.net.UnknownHostException e) {
            java.util.List<String> answers = Shell.digAnswers(Shell.digShort(name));
            return answers != null && answers.isEmpty();
        }
    }

    /**
     * What DNS says about the _mta-sts record, with a dedicated value for "I did not ask".
     *
     * Before, this reading was a single boolean ("is the record there and is it the right one?")
     * and it answered NO in three very different cases: record missing, record present with an
     * old id, and DNS query failed. The plan could not tell them apart, and in fact the second
     * case (the only dangerous one, because it is a public declaration already out there)
     * disappeared. Three different answers want three different values.
     *
     * NOT_ASKED means "I don't know": dig that does not start, a DNS that does not answer, or a
     * DNS that answers with an error (SERVFAIL, REFUSED) instead of with the content of the name.
     *
     * TOO_MANY means more than one v=STSv1 record on the same name: for senders it is like having
     * none (RFC 8461 Section 3.1, see DnsRules.onlyMtaSts). Before, the first one was read and the
     * answer was PRESENT, and the step could appear done on an MTA-STS nobody uses.
     *
     * It is public because the DNS page needs the same reading: two readings of the same record
     * are two readings that one day answer differently.
     */
    public enum TxtOutcome { PRESENT, ABSENT, TOO_MANY, NOT_ASKED }

    public static final class TxtReading {
        public final TxtOutcome outcome;
        /**
         * With PRESENT, the record. Otherwise empty, even with TOO_MANY: there, "the" record does not
         * exist.
         */
        public final String content;
        /** All the v=STSv1 records found: one with PRESENT, more than one with TOO_MANY. */
        public final List<String> values;
        /**
         * With NOT_ASKED, the reason: "the DNS answers SERVFAIL" and "no DNS answers"
         * lead to looking for the fault in different places.
         */
        public final String reason;

        private TxtReading(TxtOutcome outcome, List<String> values, String reason) {
            this.outcome = outcome;
            this.values = List.copyOf(values);
            this.content = outcome == TxtOutcome.PRESENT ? values.get(0) : "";
            this.reason = reason;
        }
    }

    /** From the name's v=STSv1 records: none, only one, or too many. */
    private static TxtReading found(List<String> sts) {
        TxtOutcome e = sts.isEmpty() ? TxtOutcome.ABSENT
                   : sts.size() == 1 ? TxtOutcome.PRESENT : TxtOutcome.TOO_MANY;
        return new TxtReading(e, sts, "");
    }

    private static TxtReading unknown(String reason) {
        return new TxtReading(TxtOutcome.NOT_ASKED, List.of(), reason);
    }

    public static TxtReading readTxt(String domain) {
        // Without +short: the status of the answer is needed. With +short a SERVFAIL (a broken
        // zone, a DNSSEC that does not validate) exits with 0 and prints nothing, exactly like a
        // name without records: the plan read "absent" and offered to publish a record that
        // might already be there.
        return fromDig(Shell.run(Shell.DIG_LIMIT, "dig", "+time=5", "+tries=2", "+noall", "+comments", "+answer",
                "TXT", "_mta-sts." + domain));
    }

    /** The reading of a dig run that may not have asked anybody: dig missing, or out of time. */
    static TxtReading fromDig(Shell.Result r) {
        // dig missing or not starting: I asked nobody anything
        if (r.exitCode() == -2) return unknown(I18n.tr("server.sts.digNoStart"));
        // Out of time: no server answered, as dig's own exit 9 says
        return parseTxt(r.timedOut() ? 9 : r.exitCode(), r.output());
    }

    /**
     * What the output of "dig +noall +comments +answer TXT _mta-sts.<domain>" means: the code
     * dig exited with and what it printed. It stands alone so that the tests can verify it with
     * recorded dig outputs, without needing a reachable DNS; it is public because the DNS page
     * tests use it too, and they are in another package.
     *
     * The status of the answer decides before the content:
     *   NOERROR  -> the name exists: its v=STSv1 records are counted. None is ABSENT, one
     *               is PRESENT, more than one is TOO_MANY;
     *   NXDOMAIN -> the name does not exist: ABSENT;
     *   another status (SERVFAIL, REFUSED...) or none -> the DNS did not say what is there:
     *   NOT_ASKED.
     */
    public static TxtReading parseTxt(int digOutput, String printed) {
        // dig returns 0 even when the name does not exist: a non-zero exit means that I
        // did not ASK, not that the answer is "nothing". They are opposite things.
        if (digOutput == 9) return unknown(I18n.tr("server.sts.noDnsAnswers"));
        if (digOutput != 0 || printed == null) return unknown(I18n.tr("server.sts.digExit", java.util.Map.of("c", String.valueOf(digOutput))));
        Matcher state = DIG_STATE.matcher(printed);
        String s = state.find() ? state.group(1) : "";
        if (s.equals("NXDOMAIN")) return found(List.of());
        if (s.isEmpty()) return unknown(I18n.tr("server.sts.digNoStatus"));
        if (!s.equals("NOERROR")) return unknown(I18n.tr("server.sts.dnsAnswers", java.util.Map.of("s", String.valueOf(s))));
        // All the TXT records of the name, not the first one that fits: the count of v=STSv1
        // records is part of the answer.
        List<String> txt = new ArrayList<>();
        for (String line : printed.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith(";")) continue;
            Matcher m = LINE_TXT.matcher(t);          // a CNAME in front of the TXT is skipped
            if (m.matches()) txt.addAll(DnsRules.recordTxt(m.group(1)));
        }
        return found(DnsRules.onlyMtaSts(txt));
    }
}
