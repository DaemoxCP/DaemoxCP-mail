package org.daemoxcp.mail.system;

import org.daemoxcp.mail.security.Fail2banClient;
import org.json.JSONArray;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.security.AcmeManager;
import org.daemoxcp.mail.security.AcmeInstalled;
import org.daemoxcp.mail.security.AutoDns;
import org.daemoxcp.mail.security.CloudflareManager;
import org.daemoxcp.mail.util.Shell;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * MTA-STS turned on with a single button.
 *
 * Why it exists. Activating MTA-STS requires eight things done IN THE RIGHT ORDER: the
 * include line in nginx, the configuration of 443, the jail, a CNAME per domain, that CNAME
 * pointing STRAIGHT to the server and not going through a proxy, a certificate that covers
 * those names, the check that the policy answers, and only at the end the TXT record. Having
 * them done by hand one by one means getting the order wrong, as happened
 * to me, when I asked to test with curl a name that the next step had yet to create.
 *
 * The order is not a matter of convenience: each step is the precondition of the next. The
 * TXT published before the policy answers is a public declaration that is not kept; the
 * certificate issued before the CNAME cannot validate the name; the configuration written
 * before the include ends up in a file nginx does not read.
 *
 * So the sequence is known by the panel, which also knows where it stands and resumes from
 * there. Each step verifies its own outcome before the next one begins, and at the first
 * one that fails it stops, explaining what is missing: going on after a failure would mean
 * building on nothing.
 *
 * <p>What the page shows before the button is pressed (each step done, to do or uncertain) is
 * {@link MtaStsPlan}; what the public DNS says about the mta-sts CNAME and the _mta-sts TXT
 * record is {@link MtaStsDns} (CLASS-SPLIT.md, stage 4h).
 */
public class MtaStsSetup {

    private MtaStsSetup() {}

    /**
     * How long, at most, the sequence waits for a newly created DNS record to become visible.
     *
     * It is not a number chosen by feel: a resolver that already has the previous answer in its
     * cache keeps it for the TTL of that answer, and on a Cloudflare wildcard that TTL measured
     * 300 seconds. Under five minutes the wait would be useless; six leave the margin for the
     * cache to really expire.
     */
    private static final long MAX_WAIT_MS = 6 * 60 * 1000L;

    /**
     * How often it retries. Thirty seconds, because the JVM caches successful resolutions for
     * thirty seconds: retrying more often would mean rereading its own cache and believing it
     * had queried DNS.
     */
    private static final long WAIT_INTERVAL_MS = 30 * 1000L;

    /**
     * How the examined domains are distributed among the steps of the plan.
     *
     * It is in a method of its own, detached from plan(), for a precise reason: it is HERE that
     * the false greens were born. A domain without a record that answered thanks to a proxied
     * wildcard did not enter the proxy count, and the step said "nobody goes through Cloudflare";
     * a record both WRONG and PROXIED ended up only in the proxy count (because the
     * classification looked for the word "Cloudflare" inside a sentence written for a human
     * being) and the CNAME step declared "all present and correct" a record that pointed
     * elsewhere.
     *
     * Inside plan(), which needs the database and Cloudflare to exist, this logic could not be
     * tested. Logic that no test can reach is logic nobody checks: here, in fact, nobody
     * checked it.
     */
    static final class Breakdown {
        final List<String> absent = new ArrayList<>(), crooked = new ArrayList<>(),
                           proxied = new ArrayList<>(), blind = new ArrayList<>(),
                           propagating = new ArrayList<>();
        boolean proxyFromWildcard;
    }

    static Breakdown split(List<MtaStsDns.NameReview> reviews) {
        Breakdown r = new Breakdown();
        for (MtaStsDns.NameReview e : reviews) {
            // The proxy is counted on its own, from a boolean: a record can be both
            // wrong AND proxied, and both facts must appear, in the two steps they
            // belong to.
            if (e.goesThroughProxy) {
                boolean fromWildcard = e.state == MtaStsDns.NameState.ABSENT;
                if (fromWildcard) r.proxyFromWildcard = true;
                r.proxied.add(e.domain + (fromWildcard
                        ? " " + I18n.tr("server.sts.wildcardAnswers", java.util.Map.of("d", String.valueOf(e.domain))) : ""));
            }
            switch (e.state) {
                case ABSENT -> r.absent.add(e.domain + " (" + e.reason + ")");
                case BLIND -> r.blind.add(e.domain + " (" + e.reason + ")");
                case TO_FIX -> {
                    if (e.wrongContent) r.crooked.add(e.domain + " (" + e.reason + ")");
                }
                case RIGHT -> { if (!e.resolves) r.propagating.add(e.domain); }
            }
        }
        return r;
    }

    /**
     * Time, passed in from outside.
     *
     * It is needed only so that the wait below can be tested: glued to Thread.sleep and
     * System.currentTimeMillis, a test would have had to wait six real minutes to exercise it,
     * that is, it would never have exercised it.
     */
    interface Clock {
        long now();
        void sleep(long ms) throws InterruptedException;
    }

    static final Clock REAL_CLOCK = new Clock() {
        public long now() { return System.currentTimeMillis(); }
        public void sleep(long ms) throws InterruptedException { Thread.sleep(ms); }
    };

    /**
     * Waits for the given domains to answer, and returns those that did not make it.
     *
     * Three properties that must hold, and that the test verifies one by one: it tries
     * IMMEDIATELY before sleeping (if they already answer, it does not wait an instant); it stops
     * as soon as the list is empty; and it stops anyway at the deadline, because a wait loop
     * without a guaranteed exit, inside a production panel, is a hang that never ends.
     */
    static List<String> waitForPropagation(List<String> domains,
                                            java.util.function.Predicate<String> answers,
                                            Clock clock, long maxMs, long intervalMs,
                                            java.util.function.Consumer<String> log) {
        List<String> remain = new ArrayList<>(domains);
        long expiry = clock.now() + maxMs;
        while (true) {
            remain.removeIf(answers);
            if (remain.isEmpty() || clock.now() >= expiry) break;
            log.accept("    " + I18n.tr("server.sts.stillNotAnswering", java.util.Map.of("list", String.valueOf(String.join(", ", remain)), "s", String.valueOf((intervalMs / 1000)))));
            try {
                clock.sleep(intervalMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                log.accept("    " + I18n.tr("server.sts.waitInterrupted"));
                break;
            }
        }
        return remain;
    }

    /*
     * ===================================================================
     * The execution
     * ===================================================================
     */

    public static JSONObject run() { return run(null, null); }

    public static JSONObject run(UpdateManager.Job job) { return run(job, null); }

    /**
     * The domains the sequence must act on.
     *
     * An empty list is NOT "no domain to do": it means the requested name does not exist, and
     * the caller must notice it instead of seeing a sequence that "succeeds" without having
     * touched anything.
     */
    private static List<MailDatabase.Domain> domainsToTouch(String domainOnly) throws Exception {
        return filter(Main.mailDatabase.domainStore.getDomains(), domainOnly);
    }

    /**
     * The actual filter, separate from reading the database so that it can be tested: inside
     * domainsToTouch it would be reachable only with a live database, and a test that does not
     * reach the line it must verify verifies nothing.
     *
     * The comparison is case-insensitive because domain names have no case, and it is EXACT:
     * "in-d.test" must not find "domain-d.test".
     */
    static List<MailDatabase.Domain> filter(List<MailDatabase.Domain> allItems, String domainOnly) {
        List<MailDatabase.Domain> out = new ArrayList<>();
        if (allItems == null) return out;
        for (MailDatabase.Domain d : allItems)
            if (domainOnly == null || (d != null && domainOnly.equalsIgnoreCase(d.domain)))
                out.add(d);
        return out;
    }

    /**
     * @param job if present, the progress is written there as it happens.
     * @param domainOnly if present, the per-domain steps touch only that one. The first three
     *        (nginx include, 443, jail) stay global because that surface is a single one for
     *        all domains, and installing it is idempotent. The certificate stays global for a
     *        more serious reason, explained at its step.
     *
     * Issuing the certificate takes longer than a proxy's time limit: if the HTTP request is
     * kept open, the browser receives an error page while on the server the operation goes on.
     * Whoever is watching no longer knows what happened, and an unknown state on a production
     * certificate is the antechamber of damage.
     */
    public static JSONObject run(UpdateManager.Job job, String domainOnly) {
        JSONObject r = new JSONObject();
        JSONArray doneOnes = new JSONArray();
        if (job != null) job.write("=== " + I18n.tr("server.sts.jobTitle") + " ==="
                + (domainOnly == null ? "" : " " + I18n.tr("server.sts.onlyDomain", java.util.Map.of("d", String.valueOf(domainOnly)))));

        // A name that matches no domain must not produce a sequence that "succeeds":
        // the per-domain loops would run empty, no step would fail, and the outcome
        // would say everything went well without anything having been touched. It is
        // the quietest false success of all, and it must be stopped here.
        if (domainOnly != null) {
            try {
                if (domainsToTouch(domainOnly).isEmpty())
                    return stopped(r, doneOnes, I18n.tr("server.sts.notPanelDomain", java.util.Map.of("d", String.valueOf(domainOnly))));
            } catch (Exception e) {
                return stopped(r, doneOnes, I18n.tr("server.sts.domainsUnreadable", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("MtaStsSetup", e))));
            }
        }

        // 1. include
        JSONObject web = WebProtection.state();
        JSONObject inclusion = web.optJSONObject("include");
        if (inclusion == null || !inclusion.optBoolean("ok", false)) {
            JSONObject e = WebProtection.addInclude();
            doneOnes.put(outcome("include", I18n.tr("server.sts.includeTitle"), e));
            if (job != null) job.write("[1/8] " + (e.optBoolean("success", false) ? I18n.tr("server.sts.includeOk")
                    : I18n.tr("server.sts.includeFail") + " \u2014 " + e.optString("error", "")));
            if (!e.optBoolean("success", false)) return stopped(r, doneOnes,
                    I18n.tr("server.sts.noIncludeStop"));
        } else doneOnes.put(already("include", I18n.tr("server.sts.includeTitle")));

        // 2. port 443
        if (!WebProtection.state().optBoolean("installed", false)) {
            JSONObject e = WebProtection.install("", "");
            doneOnes.put(outcome("config443", I18n.tr("server.sts.config443Title"), e));
            if (job != null) job.write("[2/8] " + (e.optBoolean("success", false) ? I18n.tr("server.sts.c443Ok")
                    : I18n.tr("server.sts.c443Fail") + " \u2014 " + e.optString("error", "")));
            if (!e.optBoolean("success", false)) return stopped(r, doneOnes,
                    I18n.tr("server.sts.no443Stop"));
        } else doneOnes.put(already("config443", I18n.tr("server.sts.config443Title")));

        // 3. the jail
        if (!jailActive()) {
            JSONObject e = WebProtection.installJail();
            doneOnes.put(outcome("jail", "Jail fail2ban", e));
            // A missing jail does not prevent MTA-STS from working: it is noted and we go on.
        } else doneOnes.put(already("jail", "Jail fail2ban"));

        // 4. the CNAMEs
        //
        // The domains in which something really CHANGES are marked: they are the only ones for
        // which, further on, it makes sense to wait for propagation. Where nothing changed there is
        // nothing to propagate, and a wait would only be time taken from whoever is watching.
        LinkedHashSet<String> justChanged = new LinkedHashSet<>();
        JSONArray cname = new JSONArray();
        try {
            AutoDns auto = new AutoDns(Main.mailDatabase, new CloudflareManager(Main.mailDatabase));
            for (MailDatabase.Domain d : domainsToTouch(domainOnly)) {
                // Before, there was a shortcut here: if "mta-sts.<domain>" ANSWERED, the
                // record was taken as done. But answering does not mean existing: a
                // wildcard "*.domain" makes any name answer. On domain-d.test it was
                // exactly so: the name answered thanks to the wildcard, behind
                // Cloudflare, and the policy returned 526. createOptional looks at the
                // record with the EXACT name inside the zone, fixes the wrong or proxied
                // ones and creates the missing ones: it is the one that must decide.
                JSONObject e = auto.createOptional(d.id, "mta_sts");
                if (e.optBoolean("unmanaged", false)) {
                    // Domain not on Cloudflare: it is not an error, but not a confirmation either.
                    boolean answers = MtaStsDns.resolves("mta-sts." + d.domain);
                    cname.put(note(d.domain, answers,
                            answers ? I18n.tr("server.sts.answersNoCf")
                                     : I18n.tr("server.sts.noAnswerNoCf")));
                    continue;
                }
                if (e.optBoolean("success", false) && !e.optBoolean("unchanged", false))
                    justChanged.add(d.domain);
                cname.put(note(d.domain, e.optBoolean("success", false),
                        e.optString("note", e.optString("error", ""))));
            }
        } catch (Exception e) {
            cname.put(note("", false, I18n.tr("server.sts.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("MtaStsSetup", e)))));
        }
        doneOnes.put(new JSONObject().put("key", "cname").put("title", "CNAME mta-sts")
                .put("detail", cname));
        if (job != null) { job.advance(4, 8); job.write("[4/8] " + I18n.tr("server.sts.cnameExamined", java.util.Map.of("n", String.valueOf(cname.length())))); }

        // 4-bis. The mta-sts names must point straight to the server.
        // Each domain reports WHAT I SAW. Before, this step said "it was already in place"
        // every time it had not DONE anything, including when it had not SEEN anything:
        // account missing, zone not found, API silent. "I could not check" disguised as
        // "everything is fine" is the fastest way to make a wrong decision: here,
        // publishing an MTA-STS record on a name that goes through Cloudflare.
        JSONArray proxy = new JSONArray();
        int fixed = 0, straight = 0, blind = 0;
        try {
            CloudflareManager cf = new CloudflareManager(Main.mailDatabase);
            for (MailDatabase.Domain d : domainsToTouch(domainOnly)) {
                MailDatabase.CloudflareAccount a = cf.getAccountForDomain(d.id);
                if (a == null) {
                    blind++;
                    proxy.put(note(d.domain, false, I18n.tr("server.sts.notLinkedCf")));
                    continue;
                }
                CloudflareManager.ZoneLookup zl = cf.findZone(a.apiToken, d.domain);
                if (!zl.found) {
                    blind++;
                    proxy.put(note(d.domain, false, I18n.tr("server.sts.zoneNotFoundCf")));
                    continue;
                }
                String name = ("mta-sts." + d.domain).toLowerCase(Locale.ROOT);
                java.util.List<CloudflareManager.DnsRecordInfo> allItems;
                try {
                    allItems = cf.listRecords(a.apiToken, zl.zoneId);
                } catch (CloudflareManager.ZoneReadException e) {
                    // A zone that cannot be read is not a zone without the name: nothing is touched.
                    blind++;
                    proxy.put(note(d.domain, false, e.getMessage()));
                    continue;
                }
                if (allItems.isEmpty()) {
                    blind++;
                    proxy.put(note(d.domain, false, I18n.tr("server.sts.emptyZone")));
                    continue;
                }
                boolean seen = false;
                for (CloudflareManager.DnsRecordInfo t : allItems) {
                    if (t.name == null || !t.name.toLowerCase(Locale.ROOT).equals(name)) continue;
                    seen = true;
                    if (!t.proxied) {
                        straight++;
                        proxy.put(note(d.domain, true, I18n.tr("server.sts.pointsStraight", java.util.Map.of("kind", String.valueOf(t.type)))));
                        continue;
                    }
                    CloudflareManager.RecordOp op = cf.setProxy(a.apiToken, zl.zoneId, t.id, false);
                    boolean done = op != null && op.success;
                    if (done) { fixed++; justChanged.add(d.domain); }
                    proxy.put(note(d.domain, done,
                            done ? I18n.tr("server.sts.proxyRemoved", java.util.Map.of("kind", String.valueOf(t.type)))
                                  : I18n.tr("server.sts.proxyNotRemoved", java.util.Map.of("kind", String.valueOf(t.type), "e", String.valueOf(op == null ? I18n.tr("server.adns.noAnswer") : op.error)))));
                }
                if (!seen) {
                    blind++;
                    proxy.put(note(d.domain, false, I18n.tr("server.sts.noRecordNamed", java.util.Map.of("name", String.valueOf(name)))));
                }
            }
        } catch (Exception e) {
            blind++;
            proxy.put(note("", false, I18n.tr("server.sts.checkError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("MtaStsSetup", e)))));
        }
        doneOnes.put(new JSONObject().put("key", "proxy")
                .put("title", I18n.tr("server.sts.stepProxy"))
                .put("detail", proxy));
        if (job != null) job.write("[5/8] " + I18n.tr("server.sts.proxySummary", java.util.Map.of("d", String.valueOf(straight), "s", String.valueOf(fixed), "c", String.valueOf(blind))));

        // 5. the certificate
        //
        // This step does NOT respect the per-domain filter, and that is intended: the certificate
        // is a single one and "--issue --force" REDEFINES the set of names. Issuing it with only
        // the names of the current domain would remove from the certificate the mta-sts.* and
        // autoconfig.* of all the others, and with the MTA-STS records already published, that is
        // rejected mail. All the names are always looked at; it is issued only if some are missing.
        List<String> names = namesToCover();
        List<String> uncovered = new ArrayList<>();
        for (String n : names) if (!certificateCovers(n)) uncovered.add(n);
        if (!uncovered.isEmpty()) {
            AcmeManager acme = new AcmeManager(Main.mailDatabase);
            String host = MtaSts.mailHost();

            // The "scoperti.isEmpty()" guard above avoids reissuing when the names are
            // already there: Let's Encrypt allows 5 issuances a week for the same set
            // of names, and a button that reissues at every press uses up that margin,
            // leaving no renewal exactly when it would be needed.
            if (job != null) { job.advance(6, 8); job.write("[6/8] " + I18n.tr("server.sts.issuingCert", java.util.Map.of("n", String.valueOf(names.size()), "m", String.valueOf(uncovered.size())))); }
            AcmeManager.CertificateResult cr = acme.emitWithNames(host, names);
            // "Issuance failed" alone helps nobody: the real reason is in the output of
            // acme.sh (a domain the token does not cover, a Let's Encrypt limit, a zone
            // that is not visible). Without that line nothing can be diagnosed.
            String detail = cr.output == null ? "" : cr.output.trim();
            if (detail.length() > 4000) detail = detail.substring(detail.length() - 4000);
            JSONObject e = new JSONObject().put("success", cr.success)
                    .put("note", cr.message).put("error", cr.message);
            JSONObject line = outcome("certificate", I18n.tr("server.sts.certTitle"), e);
            line.put("names", new JSONArray(names));
            // The output is ALWAYS shown, not only when it fails. Throwing it away when
            // the command "succeeds" removes the evidence exactly in the worst case: the
            // one in which it succeeds but did not do what we believed.
            line.put("output", detail);
            doneOnes.put(line);
            if (job != null) {
                job.write("--- " + I18n.tr("server.sts.acmeOutput") + " ---");
                for (String r2 : detail.split("\n")) job.write("  " + r2);
                job.write("--- " + I18n.tr("server.sts.outputEnd") + " ---");
            }
            if (!cr.success) return stopped(r, doneOnes,
                    I18n.tr("server.sts.noCertStop"));
        } else doneOnes.put(already("certificate", I18n.tr("server.sts.certTitle")));

        // 6-bis. Waiting for propagation, and only where needed.
        //
        // A newly created DNS record is not visible right away: whoever has the previous answer
        // in cache keeps it for its TTL. On a name covered by a Cloudflare wildcard that TTL is
        // 300 seconds, so the policy can stay unreachable for five minutes after the CNAME was
        // created. Testing immediately, the sequence would always stop one step before the end and
        // leave whoever is watching the task of pressing again later: exactly the manual work this
        // button exists to remove, and on top of that without saying how much later.
        //
        // So it waits. But only for the domains in which something changed; it tests immediately
        // before sleeping, and it stops as soon as they answer: a wait that never ends when the
        // outcome is already good is as much a defect as not waiting.
        if (!justChanged.isEmpty()) {
            if (job != null) job.write("[7/8] " + I18n.tr("server.sts.waitingDns", java.util.Map.of("n", String.valueOf(justChanged.size()), "min", String.valueOf((MAX_WAIT_MS / 60000)))));
            List<String> remain = waitForPropagation(
                    new ArrayList<>(justChanged),
                    dom -> MtaSts.publicTest(dom).optBoolean("ok", false),
                    REAL_CLOCK, MAX_WAIT_MS, WAIT_INTERVAL_MS,
                    line -> { if (job != null) job.write(line); });
            if (job != null) job.write(remain.isEmpty()
                    ? "    " + I18n.tr("server.sts.allAnswer")
                    : "    " + I18n.tr("server.sts.stillNot", java.util.Map.of("list", String.valueOf(String.join(", ", remain)))));
        }

        // 6-7. the test and the record, domain by domain
        JSONArray finals = new JSONArray();
        try {
            AutoDns auto = new AutoDns(Main.mailDatabase, new CloudflareManager(Main.mailDatabase));
            for (MailDatabase.Domain d : domainsToTouch(domainOnly)) {
                JSONObject test = MtaSts.publicTest(d.domain);
                if (!test.optBoolean("ok", false)) {
                    finals.put(note(d.domain, false, I18n.tr("server.sts.policyNotYet", java.util.Map.of("e", String.valueOf(test.optString("error", ""))))));
                    continue;
                }
                // It is no longer skipped when the record is there: it must be checked that
                // the id matches the served policy. The records created by the old panel
                // have a fixed id that would never change.
                JSONObject e = auto.createTxtMtaSts(d.id);
                finals.put(note(d.domain, e.optBoolean("success", false),
                        e.optString("note", e.optString("error", ""))));
            }
        } catch (Exception e) {
            finals.put(note("", false, I18n.tr("server.sts.error", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("MtaStsSetup", e)))));
        }
        if (job != null) { job.advance(8, 8); job.write("[7-8/8] " + I18n.tr("server.sts.finalExamined", java.util.Map.of("n", String.valueOf(finals.length())))); }
        doneOnes.put(new JSONObject().put("key", "txt").put("title", I18n.tr("server.sts.finalTitle"))
                .put("detail", finals));

        return r.put("success", true).put("steps", doneOnes)
                .put("note", I18n.tr("server.sts.sequenceDone"));
    }

    /**
     * The outcome of the sequence translated into the rows the DNS page already knows how to
     * draw ({title, ok, message}).
     *
     * The translation is HERE and not in the DNS page because the shapes that come out of run()
     * belong to this class: if the caller knew them too, every change in here would have to be
     * remembered there, and that is how two pieces of code start to diverge.
     *
     * An interrupted step does not disappear: if the sequence stopped, the last row says why.
     * A list of successful steps that breaks off without explanation would be the worst thing
     * to show, because it looks like a success.
     */
    public static JSONArray asEntries(JSONObject outcome) {
        JSONArray entries = new JSONArray();
        JSONArray steps = outcome.optJSONArray("steps");
        for (int i = 0; steps != null && i < steps.length(); i++) {
            JSONObject p = steps.optJSONObject(i);
            if (p == null) continue;
            String title = p.optString("title", p.optString("key", "step"));
            JSONArray detail = p.optJSONArray("detail");
            if (detail == null) {
                entries.put(new JSONObject().put("title", title)
                        .put("ok", p.optBoolean("ok", false))
                        .put("messageText", p.optString("messageText", "")));
                continue;
            }
            // One step per domain: successful only if all its rows are, and the message
            // reports them all. Summarising it as "done" would lose the only row that
            // explains.
            boolean all = detail.length() > 0;
            List<String> lines = new ArrayList<>();
            for (int j = 0; j < detail.length(); j++) {
                JSONObject x = detail.optJSONObject(j);
                if (x == null) continue;
                if (!x.optBoolean("ok", false)) all = false;
                String dom = x.optString("domain", "");
                lines.add((dom.isEmpty() ? "" : dom + ": ") + x.optString("messageText", ""));
            }
            entries.put(new JSONObject().put("title", title).put("ok", all)
                    .put("messageText", String.join(" | ", lines)));
        }
        if (!outcome.optBoolean("success", false) && !outcome.optString("error", "").isEmpty())
            entries.put(new JSONObject().put("title", I18n.tr("server.sts.interrupted")).put("ok", false)
                    .put("messageText", outcome.getString("error")));
        return entries;
    }

    private static JSONObject stopped(JSONObject r, JSONArray done, String why) {
        return r.put("success", false).put("steps", done).put("error", why);
    }

    private static JSONObject outcome(String key, String title, JSONObject e) {
        return new JSONObject().put("key", key).put("title", title)
                .put("ok", e.optBoolean("success", false))
                .put("messageText", e.optString("note", e.optString("error", "")));
    }

    private static JSONObject already(String key, String title) {
        return new JSONObject().put("key", key).put("title", title)
                .put("ok", true).put("messageText", I18n.tr("server.sts.alreadyOk"));
    }

    private static JSONObject note(String domain, boolean ok, String message) {
        return new JSONObject().put("domain", domain).put("ok", ok).put("messageText", message);
    }

    /*
     * ===================================================================
     * Measurements
     * ===================================================================
     */

    static List<String> domains() {
        List<String> l = new ArrayList<>();
        try { for (var d : Main.mailDatabase.domainStore.getDomains()) l.add(d.domain); } catch (Exception ignore) {}
        return l;
    }

    /** The names the certificate must cover: the hostname plus the domains' mta-sts and autoconfig names. */
    public static List<String> namesToCover() {
        LinkedHashSet<String> n = new LinkedHashSet<>();
        List<String> excluded = domainsOnOtherAccount();
        for (String d : domains()) {
            if (excluded.contains(d)) continue;
            n.add("mta-sts." + d);
            n.add("autoconfig." + d);
        }
        return new ArrayList<>(n);
    }

    /**
     * The domains that are on a Cloudflare account different from the certificate's.
     *
     * It is not pedantry: acme.sh validates all the names of a certificate with a single token, and
     * a name that cannot be validated makes the WHOLE issuance fail. Excluding them first means
     * getting a certificate valid for the others, instead of no certificate at all.
     */
    public static List<String> domainsOnOtherAccount() {
        List<String> outside = new ArrayList<>();
        try {
            AcmeManager acme = new AcmeManager(Main.mailDatabase);
            var certAcct = acme.cloudflare.certificateAccount(MtaSts.mailHost());
            if (certAcct == null) return outside;
            for (var d : Main.mailDatabase.domainStore.getDomains()) {
                var a = acme.cloudflare.accountOf(d.id);
                if (a == null || a.id != certAcct.id) outside.add(d.domain);
            }
        } catch (Exception ignore) {}
        return outside;
    }

    static boolean certificateCovers(String name) {
        try {
            Path cert = Path.of("/usr/local/etc/ssl/mail/fullchain.pem");
            if (!Files.isReadable(cert)) return false;
            String out = Shell.run(Shell.SERVICE_LIMIT, "openssl", "x509", "-in", cert.toString(), "-noout", "-text").output();
            // A single implementation of reading the names, shared with AcmeManager:
            // two separate readings end up diverging, and one of the two goes wrong silently.
            for (String n : AcmeInstalled.namesFromSubjectAltName(out))
                if (n.equalsIgnoreCase(name)) return true;
        } catch (Exception ignore) {}
        return false;
    }

    static boolean jailActive() {
        return Fail2banClient.run(Shell.SERVICE_LIMIT, "status", WebProtection.NAME).success();
    }
}
