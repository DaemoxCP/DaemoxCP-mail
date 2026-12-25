package org.daemoxcp.mail.security;

import org.daemoxcp.mail.i18n.I18n;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Checks whether an IP is on a DNS blacklist (DNSBL) and whether a domain is on an
 * RHSBL (Right-Hand-Side blacklist, for domains).
 *
 * <p>Every question is a DNS query, free and without an account. The lists are asked all together; each is asked first
 * for its own test entry, which every list keeps (RFC 5782, section 5: 127.0.0.2 for addresses, "test" for domains).
 * A list that does not answer it is closed, or cannot be reached, or refuses this server: that is what its result says.
 * Until 25/12/2026 such a list counted as "clean", and SORBS, closed on 5 June 2024, always did.
 *
 * <p>When a target is listed, the response code (127.0.0.X) says why; it is documented on the list's own site.
 */
public class BlacklistChecker {

    /** The DNSBLs for addresses: an answer {@code 127.0.0.X} means listed. */
    private static final List<DnsblEntry> IP_BLACKLISTS = List.of(
        new DnsblEntry("zen.spamhaus.org",            "Spamhaus ZEN",      "https://check.spamhaus.org/"),
        new DnsblEntry("bl.spamcop.net",              "SpamCop",           "https://www.spamcop.net/bl.shtml"),
        new DnsblEntry("b.barracudacentral.org",      "Barracuda BRBL",    "https://www.barracudacentral.org/lookups/lookup-reputation"),
        new DnsblEntry("psbl.surriel.com",            "PSBL",              "https://psbl.org/"),
        new DnsblEntry("cbl.abuseat.org",             "CBL (Abuseat)",     "https://www.abuseat.org/lookup.cgi"),
        new DnsblEntry("dnsbl-1.uceprotect.net",      "UCEPROTECT-1",      "https://www.uceprotect.net/en/rblcheck.php"),
        new DnsblEntry("bl.mailspike.net",            "Mailspike",         "https://mailspike.org/"),
        new DnsblEntry("truncate.gbudb.net",          "GBUdb Truncate",    "http://gbudb.com/truncate/"),
        new DnsblEntry("0spam.fusionzero.com",        "0spam",             "https://0spam.fusionzero.com/"),
        new DnsblEntry("backscatter.spameatingmonkey.net", "SEM Backscatter", "https://spameatingmonkey.com/lookup/"),
        new DnsblEntry("bl.blocklist.de",             "blocklist.de",      "https://www.blocklist.de/")
    );

    /** The RHSBLs for domains: an answer {@code 127.0.0.X} means listed. */
    private static final List<DnsblEntry> DOMAIN_BLACKLISTS = List.of(
        new DnsblEntry("dbl.spamhaus.org",   "Spamhaus DBL",    "https://check.spamhaus.org/"),
        new DnsblEntry("multi.surbl.org",    "SURBL Multi",     "https://www.surbl.org/surbl-analysis"),
        new DnsblEntry("dbl.nordspam.com",   "NordSpam DBL",    "https://www.nordspam.com/")
    );

    /** How long the whole check may take: the page's request goes through Cloudflare, which waits 100 seconds. */
    static final Duration LIMIT = Duration.ofSeconds(80);

    private final Duration limit;

    public BlacklistChecker() { this(LIMIT); }

    BlacklistChecker(Duration limit) { this.limit = limit; }

    public static class DnsblEntry {
        public final String zone;
        public final String name;
        public final String lookupUrl;

        public DnsblEntry(String zone, String name, String lookupUrl) {
            this.zone = zone;
            this.name = name;
            this.lookupUrl = lookupUrl;
        }
    }

    public static class CheckResult {
        public String blacklistName;
        public String blacklistZone;
        public String lookupUrl;
        public boolean listed;
        public String responseCode;   // 127.0.0.X if listed
        public String message;
        public boolean error;          // true on timeout or technical error
        public boolean timedOut;       // no answer in time: worth a second try (whatever the message says)

        CheckResult() { }

        CheckResult(DnsblEntry list) {
            blacklistName = list.name;
            blacklistZone = list.zone;
            lookupUrl = list.lookupUrl;
        }

        CheckResult failed(String why) {
            error = true;
            listed = false;
            message = why;
            return this;
        }
    }

    public static class BlacklistReport {
        public String target;          // IP or domain
        public String type;            // "IP" or "DOMAIN"
        public List<CheckResult> results = new ArrayList<>();
        public int listedCount;
        public int cleanCount;
        public int errorCount;
        public long elapsedMs;

        private void add(CheckResult r) {
            results.add(r);
            if (r.error) errorCount++;
            else if (r.listed) listedCount++;
            else cleanCount++;
        }
    }

    /** Checks an IPv4 address against the DNSBLs. Without a valid one, a report without results. */
    public BlacklistReport checkIp(String ip) {
        return check(ip, List.of()).get(0);
    }

    /** Checks a domain against the RHSBLs. Without a valid one, a report without results. */
    public BlacklistReport checkDomain(String domain) {
        return check(null, List.of(domain)).get(0);
    }

    /**
     * Checks an address (unless null) and any number of domains at once: a report each, in this order. Every list is
     * asked by its own thread, the test entry first and then each target, so a list that does not answer costs its wait
     * once and not once a domain. What has not come within the limit is in the report too, as an error with the list's name.
     */
    public List<BlacklistReport> check(String ip, List<String> domains) {
        long start = System.nanoTime();
        List<BlacklistReport> reports = new ArrayList<>();
        Map<String, String> addresses = new LinkedHashMap<>(), names = new LinkedHashMap<>();
        if (ip != null) {
            reports.add(report(ip, "IP"));
            if (isValidIPv4(ip)) addresses.put(ip, reverseIpv4(ip));
        }
        for (String domain : domains) {
            reports.add(report(domain, "DOMAIN"));
            if (InputValidator.isValidDomain(domain)) names.put(domain, domain);
        }
        ExecutorService pool = Executors.newFixedThreadPool(IP_BLACKLISTS.size() + DOMAIN_BLACKLISTS.size());
        Map<DnsblEntry, Map<String, CheckResult>> answers = new LinkedHashMap<>();
        List<Future<?>> asking = new ArrayList<>();
        if (!addresses.isEmpty()) for (DnsblEntry list : IP_BLACKLISTS) asking.add(ask(pool, answers, list, "2.0.0.127", addresses));
        if (!names.isEmpty()) for (DnsblEntry list : DOMAIN_BLACKLISTS) asking.add(ask(pool, answers, list, "test", names));
        for (Future<?> f : asking) {
            try {
                f.get(Math.max(1, limit.toNanos() - (System.nanoTime() - start)), TimeUnit.NANOSECONDS);
            } catch (Exception late) {
                f.cancel(true);   // its targets without an answer are said below
            }
        }
        pool.shutdownNow();
        long elapsed = (System.nanoTime() - start) / 1_000_000;
        for (BlacklistReport report : reports) {
            boolean address = "IP".equals(report.type);
            if (!(address ? addresses : names).containsKey(report.target)) continue;
            for (DnsblEntry list : address ? IP_BLACKLISTS : DOMAIN_BLACKLISTS) {
                CheckResult r;
                synchronized (answers) { r = answers.get(list).get(report.target); }
                if (r == null) {
                    r = new CheckResult(list).failed(I18n.tr("server.bl.noAnswer", Map.of("s", String.valueOf(limit.toSeconds()))));
                    r.timedOut = true;
                }
                report.add(r);
            }
            // The listed first (urgent), then the ones that could not be asked, then the clean
            report.results.sort(java.util.Comparator.comparingInt(r -> r.listed ? 0 : r.error ? 1 : 2));
            report.elapsedMs = elapsed;
        }
        return reports;
    }

    private static BlacklistReport report(String target, String type) {
        BlacklistReport r = new BlacklistReport();
        r.target = target;
        r.type = type;
        return r;
    }

    /** One list, in a thread of its own: its test entry, and only if it is there every target (its name, what to ask for). */
    private Future<?> ask(ExecutorService pool, Map<DnsblEntry, Map<String, CheckResult>> answers, DnsblEntry list, String test,
                          Map<String, String> targets) {
        synchronized (answers) { answers.put(list, new LinkedHashMap<>()); }
        return pool.submit(I18n.withCurrentCallable(() -> {
            CheckResult known = queryDnsbl(test + "." + list.zone, list);
            if (!known.listed && !known.error) known.failed(I18n.tr("server.bl.untested"));
            for (Map.Entry<String, String> target : targets.entrySet()) {
                CheckResult r = known.error ? known : queryDnsbl(target.getValue() + "." + list.zone, list);
                synchronized (answers) { answers.get(list).put(target.getKey(), r); }
                if (Thread.currentThread().isInterrupted()) return null;
            }
            return null;
        }));
    }

    /**
     * Runs a DNS A query against {@code queryHost}. If the answer starts with
     * 127.0.0.X = listed. Empty or NXDOMAIN = clean.
     * With auto-retry: if the first attempt times out, retry with a longer timeout.
     */
    private CheckResult queryDnsbl(String queryHost, DnsblEntry bl) {
        CheckResult r = queryDnsblOnce(queryHost, bl, 5, 2);
        // Auto-retry on timeout: a list's name servers may be slow or come and go
        if (r.error && r.timedOut) {
            CheckResult retry = queryDnsblOnce(queryHost, bl, 8, 3);
            if (!retry.error) return retry;
            // If the second attempt fails too, update the message
            r.message = I18n.tr("server.bl.timeout2");
        }
        return r;
    }

    private CheckResult queryDnsblOnce(String queryHost, DnsblEntry bl, int timeSeconds, int tries) {
        CheckResult r = new CheckResult(bl);
        try {
            int totalTimeout = timeSeconds * tries + 3; // wall clock max
            // Shell.run: stderr in the output too (dig prints network errors there with the ';;' prefix). Until
            // 15/12/2026 the output was read to its end before the timed wait, so the limit never fired
            org.daemoxcp.mail.util.Shell.Result run = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(totalTimeout),
                "dig", "+short", "+time=" + timeSeconds, "+tries=" + tries, "A", queryHost);
            String out = run.output();
            if (run.timedOut()) {
                r.error = true;
                r.timedOut = true;
                r.message = I18n.tr("server.bl.noAnswer", java.util.Map.of("s", String.valueOf(totalTimeout)));
                return r;
            }
            String response = out.trim();

            // Filter out dig error lines (they start with ';;') and empty lines.
            // Keep only the actual answers (IP or nothing).
            StringBuilder filtered = new StringBuilder();
            String digError = null;
            for (String line : response.split("\n")) {
                String t = line.trim();
                if (t.isEmpty()) continue;
                if (t.startsWith(";;")) {
                    // Save the dig error (e.g. "communications error", "connection refused")
                    if (digError == null) {
                        digError = t.replaceFirst(";;\\s*", "");
                        // truncate if too long
                        if (digError.length() > 120) digError = digError.substring(0, 120) + "...";
                    }
                    continue;
                }
                filtered.append(t).append("\n");
            }
            String cleaned = filtered.toString().trim();

            if (cleaned.isEmpty()) {
                if (digError != null) {
                    r.error = true;
                    if (digError.toLowerCase().contains("timed out")) {
                        r.timedOut = true;
                        r.message = I18n.tr("server.bl.timeout");
                    } else if (digError.toLowerCase().contains("connection refused")) {
                        r.message = I18n.tr("server.bl.refused");
                    } else {
                        r.message = I18n.tr("server.bl.dnsError", java.util.Map.of("err", String.valueOf(digError)));
                    }
                } else {
                    r.listed = false;
                    r.message = I18n.tr("server.bl.clean");
                }
                return r;
            }

            // First line = response IP (e.g. 127.0.0.2)
            String firstLine = cleaned.split("\n")[0].trim();

            // Spamhaus ERROR codes (they are not "listed"):
            //   127.255.255.252 = TYPHON (Spamhaus internal)
            //   127.255.255.253 = QUERY type prohibited
            //   127.255.255.254 = Query via OPEN/PUBLIC RESOLVER not allowed
            //   127.255.255.255 = Excessive queries / rate limited
            if (firstLine.startsWith("127.255.255.")) {
                r.error = true;
                r.responseCode = firstLine;
                String specific = switch (firstLine) {
                    case "127.255.255.252" -> I18n.tr("server.bl.shInternal");
                    case "127.255.255.253" -> I18n.tr("server.bl.shType");
                    case "127.255.255.254" -> I18n.tr("server.bl.shPublic");
                    case "127.255.255.255" -> I18n.tr("server.bl.shRate");
                    default -> I18n.tr("server.bl.blError", java.util.Map.of("c", String.valueOf(firstLine)));
                };
                r.message = specific;
            } else if ("127.0.0.1".equals(firstLine)) {
                // Never a listing (RFC 5782, section 2.1): SURBL answers it to who it does not let ask
                r.error = true;
                r.responseCode = firstLine;
                r.message = I18n.tr("server.bl.blocked", java.util.Map.of("c", firstLine));
            } else if (firstLine.startsWith("127.")) {
                r.listed = true;
                r.responseCode = firstLine;
                r.message = I18n.tr("server.bl.listed", java.util.Map.of("c", String.valueOf(firstLine)));
            } else {
                // Unexpected answer
                r.error = true;
                r.message = I18n.tr("server.bl.unexpected", java.util.Map.of("c", String.valueOf(firstLine)));
            }
        } catch (Exception e) {
            r.error = true;
            r.message = I18n.tr("server.bl.error", java.util.Map.of("err", org.daemoxcp.mail.util.ErrorText.detail("BlacklistChecker", e)));
        }
        return r;
    }

    /** Reverses an IPv4 by octets for DNSBL queries. E.g.: 1.2.3.4 -> 4.3.2.1 */
    private static String reverseIpv4(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return ip;
        return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0];
    }

    private static boolean isValidIPv4(String s) {
        if (s == null) return false;
        return s.matches("^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$");
    }
}
