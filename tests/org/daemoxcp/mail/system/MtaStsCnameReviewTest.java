package org.daemoxcp.mail.system;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.security.CloudflareManager;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The review of each domain's mta-sts record in its Cloudflare zone (MtaStsDns.reviewCname), the fact the CNAME step
 * of the MTA-STS plan stands on: right, to fix (not a CNAME, pointing elsewhere, behind the proxy), absent (with what
 * answers in its place), or not readable. Until 15/12/2026 no test reached it: it built its own CloudflareManager and
 * read the database. Here the zone is in memory and the DNS is a set of names that answer.
 *
 * <p>It also checks the reason when Cloudflare refuses or does not answer about the zone: before, it said "the zone is
 * not visible with this Cloudflare token", which is not what happened.
 *
 * <p>The panel's texts are read in English (I18n.setCurrent). Anywhere, no network:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MtaStsCnameReviewTest
 */
public class MtaStsCnameReviewTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    /** Cloudflare in memory: an account per domain id, a zone per domain, its records. */
    static final class FakeCloudflare extends CloudflareManager {
        final Map<Integer, String> tokens = new HashMap<>();
        final Map<String, CloudflareManager.ZoneLookup> zones = new HashMap<>();
        final Map<String, List<DnsRecordInfo>> records = new HashMap<>();
        final Set<String> unreadable = new HashSet<>();
        final Set<Integer> brokenAccounts = new HashSet<>();

        FakeCloudflare() { super(null); }

        @Override public MailDatabase.CloudflareAccount getAccountForDomain(int domainId) throws Exception {
            if (brokenAccounts.contains(domainId)) throw new IllegalStateException("database gone");
            String token = tokens.get(domainId);
            if (token == null) return null;
            MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
            a.apiToken = token;
            return a;
        }

        @Override public ZoneLookup findZone(String token, String domain) {
            ZoneLookup z = zones.get(domain);
            return z != null ? z : new ZoneLookup(true, "zone-" + domain, domain, null);
        }

        @Override public List<DnsRecordInfo> listRecords(String token, String zoneId) {
            if (unreadable.contains(zoneId)) throw new ZoneReadException("the zone's records could not be read (fake)");
            return records.getOrDefault(zoneId, List.of());
        }

        FakeCloudflare record(String domain, String type, String name, String content, boolean proxied) {
            DnsRecordInfo r = new DnsRecordInfo();
            r.type = type; r.name = name; r.content = content; r.proxied = proxied;
            records.computeIfAbsent("zone-" + domain, k -> new ArrayList<>()).add(r);
            return this;
        }
    }

    static MailDatabase.Domain domain(int id, String name) {
        MailDatabase.Domain d = new MailDatabase.Domain();
        d.id = id; d.domain = name;
        return d;
    }

    /** The review of one domain, with the server's name mail.server.test and the given names answering. */
    static MtaStsDns.NameReview review(FakeCloudflare cf, int id, String name, String... answering) {
        Set<String> dns = Set.of(answering);
        List<MtaStsDns.NameReview> out = MtaStsDns.reviewCname(cf, List.of(domain(id, name)),
                d -> "mail.server.test", dns::contains);
        if (out.size() != 1) throw new IllegalStateException("one review expected, got " + out.size());
        MtaStsDns.NameReview r = out.get(0);
        System.out.println("    " + name + " -> " + r.state + " proxy=" + r.goesThroughProxy
                + " wrong=" + r.wrongContent + " resolves=" + r.resolves + ": " + r.reason);
        return r;
    }

    static String tr(String key) { return I18n.tr(key); }

    static String tr(String key, Map<String, String> values) { return I18n.tr(key, values); }

    public static void main(String[] args) {
        I18n.setCurrent("en");
        String filler = "a.server.test";

        System.out.println("== 1. What cannot be read is BLIND, with its reason");
        FakeCloudflare cf = new FakeCloudflare();
        MtaStsDns.NameReview r = review(cf, 1, "one.test", "mta-sts.one.test");
        check("no Cloudflare account: blind, said so, and whether the name answers is still told",
                r.state == MtaStsDns.NameState.BLIND && r.reason.equals(tr("server.sts.blindNoAccount"))
                        && r.resolves);
        cf.tokens.put(2, "t2");
        cf.zones.put("two.test", new CloudflareManager.ZoneLookup(false, null, null, "No active zone found (fake)"));
        r = review(cf, 2, "two.test");
        check("a zone Cloudflare says is not there: 'not visible with this token'",
                r.state == MtaStsDns.NameState.BLIND && r.reason.equals(tr("server.sts.blindZone")) && !r.resolves);
        cf.tokens.put(3, "t3");
        cf.zones.put("three.test",
                new CloudflareManager.ZoneLookup(false, null, null, "Invalid API Token\u0007", true));
        r = review(cf, 3, "three.test");
        check("Cloudflare refusing: blind, with Cloudflare's own error, made printable",
                r.state == MtaStsDns.NameState.BLIND
                        && r.reason.equals(tr("server.sts.blindCfError", Map.of("e", "Invalid API Token?"))));
        check("and not the words of a zone that is not there", !r.reason.equals(tr("server.sts.blindZone")));
        cf.tokens.put(4, "t4");
        cf.unreadable.add("zone-four.test");
        r = review(cf, 4, "four.test");
        check("records that cannot be read: blind, with the reading's error",
                r.state == MtaStsDns.NameState.BLIND && r.reason.contains("could not be read (fake)"));
        cf.tokens.put(5, "t5");
        r = review(cf, 5, "five.test");
        check("an empty zone: blind, an empty list is not 'all is fine'",
                r.state == MtaStsDns.NameState.BLIND && r.reason.equals(tr("server.sts.blindEmpty")));
        cf.brokenAccounts.add(6);
        r = review(cf, 6, "six.test");
        check("an error in the check: blind, said as an error",
                r.state == MtaStsDns.NameState.BLIND
                        && r.reason.startsWith(tr("server.sts.checkError", Map.of("m", ""))));

        System.out.println("\n== 2. No record with the name: ABSENT, and what answers in its place");
        cf = new FakeCloudflare();
        cf.tokens.put(1, "t");
        cf.record("one.test", "A", "one.test", "192.0.2.1", false)
          .record("one.test", "CNAME", "*.one.test", filler, true);
        r = review(cf, 1, "one.test", "mta-sts.one.test");
        check("a proxied wildcard answers: absent AND through the proxy (it was the false green)",
                r.state == MtaStsDns.NameState.ABSENT && r.goesThroughProxy && !r.wrongContent
                        && r.reason.startsWith(tr("server.sts.noRecordInZone"))
                        && r.reason.contains(tr("server.sts.wildcardProxied",
                                Map.of("d", "one.test", "kind", "CNAME", "v", filler))));
        cf.tokens.put(2, "t");
        cf.record("two.test", "A", "*.two.test", "192.0.2.25", false);
        r = review(cf, 2, "two.test", "mta-sts.two.test");
        check("a straight wildcard answers: absent, not through the proxy",
                r.state == MtaStsDns.NameState.ABSENT && !r.goesThroughProxy
                        && r.reason.contains(tr("server.sts.wildcardStraight",
                                Map.of("d", "two.test", "kind", "A", "v", "192.0.2.25"))));
        cf.tokens.put(3, "t");
        cf.record("three.test", "MX", "three.test", "mail.server.test", false);
        r = review(cf, 3, "three.test", "mta-sts.three.test");
        check("no wildcard, yet the name answers: the answer comes from outside the zone",
                r.state == MtaStsDns.NameState.ABSENT && !r.goesThroughProxy
                        && r.reason.contains(tr("server.sts.answersFromOutside", Map.of("d", "three.test"))));
        r = review(cf, 3, "three.test");
        check("no wildcard and no answer: only 'no record in the zone'",
                r.state == MtaStsDns.NameState.ABSENT && r.reason.equals(tr("server.sts.noRecordInZone")));

        System.out.println("\n== 3. The record is there: RIGHT or TO_FIX, and why");
        cf = new FakeCloudflare();
        cf.tokens.put(1, "t");
        cf.record("one.test", "CNAME", "mta-sts.one.test", "mail.server.test", false);
        r = review(cf, 1, "one.test", "mta-sts.one.test");
        check("a CNAME straight to the server: right",
                r.state == MtaStsDns.NameState.RIGHT && !r.goesThroughProxy && !r.wrongContent
                        && r.reason.equals(tr("server.sts.pointsStraightTo", Map.of("b", "mail.server.test"))));
        cf.tokens.put(2, "t");
        cf.record("two.test", "CNAME", "MTA-STS.Two.Test", "Mail.Server.Test.", false);
        r = review(cf, 2, "two.test");
        check("the names compared as DNS names (case, the final dot): right", r.state == MtaStsDns.NameState.RIGHT);
        check("and a right record whose name does not answer yet is told so", !r.resolves);
        cf.tokens.put(3, "t");
        cf.record("three.test", "A", "mta-sts.three.test", "192.0.2.25", false);
        r = review(cf, 3, "three.test");
        check("an A record instead of a CNAME: to fix, wrong content",
                r.state == MtaStsDns.NameState.TO_FIX && r.wrongContent && !r.goesThroughProxy
                        && r.reason.equals(tr("server.sts.notCname", Map.of("kind", "A"))));
        cf.tokens.put(4, "t");
        cf.record("four.test", "CNAME", "mta-sts.four.test", "elsewhere.test", false);
        r = review(cf, 4, "four.test");
        check("a CNAME pointing elsewhere: to fix, wrong content",
                r.state == MtaStsDns.NameState.TO_FIX && r.wrongContent
                        && r.reason.equals(tr("server.sts.pointsElsewhere",
                                Map.of("v", "elsewhere.test", "b", "mail.server.test"))));
        cf.tokens.put(5, "t");
        cf.record("five.test", "CNAME", "mta-sts.five.test", "mail.server.test", true);
        r = review(cf, 5, "five.test");
        check("a right CNAME behind the proxy: to fix, through the proxy, content right",
                r.state == MtaStsDns.NameState.TO_FIX && r.goesThroughProxy && !r.wrongContent
                        && r.reason.equals(tr("server.sts.viaCfInstead")));
        cf.tokens.put(6, "t");
        cf.record("six.test", "CNAME", "mta-sts.six.test", "elsewhere.test", true);
        r = review(cf, 6, "six.test");
        check("pointing elsewhere AND behind the proxy: both facts, both reasons",
                r.state == MtaStsDns.NameState.TO_FIX && r.goesThroughProxy && r.wrongContent
                        && r.reason.contains(tr("server.sts.viaCfInstead")) && r.reason.contains("elsewhere.test"));

        System.out.println("\n== 4. Several domains: one review each, in order, each with its own name to point to");
        cf = new FakeCloudflare();
        cf.tokens.put(1, "t");
        cf.tokens.put(2, "t");
        cf.record("one.test", "CNAME", "mta-sts.one.test", "mail.one.test", false)
          .record("two.test", "CNAME", "mta-sts.two.test", "mail.one.test", false);
        List<MtaStsDns.NameReview> all = MtaStsDns.reviewCname(cf, List.of(domain(1, "one.test"), domain(2, "two.test"),
                domain(3, "three.test")), d -> "mail." + d, n -> false);
        check("three domains, three reviews, in order",
                all.size() == 3 && all.get(0).domain.equals("one.test") && all.get(1).domain.equals("two.test")
                        && all.get(2).domain.equals("three.test"));
        check("each against its own server name: right, pointing elsewhere, blind",
                all.get(0).state == MtaStsDns.NameState.RIGHT && all.get(1).state == MtaStsDns.NameState.TO_FIX
                        && all.get(2).state == MtaStsDns.NameState.BLIND);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
