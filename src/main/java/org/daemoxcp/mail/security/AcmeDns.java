package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.logging.Logger;

/**
 * The TXT records of an order, written by the panel at Cloudflare and removed after it, whatever happened. Before,
 * acme.sh got the Cloudflare token (dns_cf) and wrote them itself: a token that edits every zone of the account, given
 * to the one program that reads what an ACME server says, and saved by it in plaintext (AcmeCloudflareCopy).
 *
 * <p>Each record is remembered in the settings before it is written, so a run that ends half-way (a stop, a crash)
 * leaves nothing behind: the next order, and every start, removes what is remembered ({@link #removeLeftovers}). A
 * record is removed only when Cloudflare shows the order's own name and its own random value under it.
 *
 * <p>Before Let's Encrypt is asked to look, each of the zone's name servers is asked directly, in Java (no command), and
 * must answer with the value ({@link #visible}): a record a server does not have yet is a failed validation, and Let's
 * Encrypt allows few of them an hour. The same look checks the records the administrator writes by hand.
 */
public final class AcmeDns {

    private static final Logger LOGGER = Logger.getLogger(AcmeDns.class.getName());

    private AcmeDns() {}

    /** The setting with the records written and not yet removed. */
    static final String PENDING = "acme_txt_pending";
    /** The records' TTL: a minute, the shortest Cloudflare takes besides "automatic". */
    static final int TTL = 60;
    /** The most records remembered: an order has at most a few names. */
    static final int MAX_PENDING = 50;

    /** How long and how often the name servers are asked; the tests shorten them. */
    static Duration waitFor = Duration.ofMinutes(5), every = Duration.ofSeconds(10);
    /** The DNS port the name servers are asked on; the tests give their own server's. */
    static int port = 53;
    /** How a name server is asked for a name's TXT values; the tests put their own. */
    static TxtQuestion txt = AcmeDns::jndiTxt;
    /** How a zone's name servers are found for a record written by hand; the tests put their own. */
    static NsQuestion ns = AcmeDns::jndiNameServers;

    /** A name server asked for a name's TXT values: null when it does not answer. */
    @FunctionalInterface
    public interface TxtQuestion { List<String> ask(String server, int port, String name); }

    /** The name servers of the zone a name is in, as the system's resolver finds them: empty when none is found. */
    @FunctionalInterface
    public interface NsQuestion { List<String> of(String name); }

    /** Where the settings are kept: MySQL on the server, a map in the tests. */
    public interface Settings {
        String get(String key);
        void set(String key, String value);
    }

    public static Settings settings(MailDatabase db) {
        return new Settings() {
            @Override public String get(String key) { return db.getSetting(key, ""); }
            @Override public void set(String key, String value) {
                if (value == null || value.isEmpty()) db.deleteSetting(key); else db.setSetting(key, value);
            }
        };
    }

    /** The zone a name is in, at one of the panel's accounts. */
    public record Zone(int account, String zone, String zoneName) {}

    /** A record written for an order: where, its name and value, and Cloudflare's id ("" until it is known). */
    public record Placed(int account, String zone, String zoneName, String name, String value, String record) {}

    /** What a step did: {@code problem} null when it went well, otherwise why not, in the page's language. */
    public record Step<T>(T value, String problem) {
        static <T> Step<T> ok(T value) { return new Step<>(value, null); }
        static <T> Step<T> refused(String why) { return new Step<>(null, why); }
        public boolean ok() { return problem == null; }
    }

    // ===================== zones =====================

    /**
     * For each name, the zone it is in at one of the accounts, the longest when more than one has it. {@code accounts}
     * in order of preference: an equal zone in two accounts goes to the first.
     */
    public static Step<Map<String, Zone>> zones(CloudflareManager cf, List<MailDatabase.CloudflareAccount> accounts, List<String> names) {
        List<MailDatabase.CloudflareAccount> usable = new ArrayList<>();
        for (MailDatabase.CloudflareAccount a : accounts) if (a != null && a.apiToken != null && !a.apiToken.isBlank()) usable.add(a);
        if (usable.isEmpty()) return Step.refused(I18n.tr("server.acme.dns.noAccount"));
        Map<String, Zone> out = new LinkedHashMap<>();
        for (String name : names) {
            Zone best = null;
            String failed = null;
            for (MailDatabase.CloudflareAccount a : usable) {
                CloudflareManager.ZoneLookup z = cf.findZone(a.apiToken, name);
                if (!z.found) {
                    if (z.failed) failed = shown(z.error);
                    continue;
                }
                if (!CloudflareManager.isCloudflareId(z.zoneId) || z.zoneName == null || !PemTls.dnsName(z.zoneName)) continue;
                String zn = z.zoneName.toLowerCase(Locale.ROOT);
                if (!(name.equals(zn) || name.endsWith("." + zn))) continue;
                if (best == null || zn.length() > best.zoneName().length()) best = new Zone(a.id, z.zoneId, zn);
            }
            if (best == null && failed != null) return Step.refused(I18n.tr("server.acme.dns.cfFailed", Map.of("name", name, "why", failed)));
            if (best == null) return Step.refused(I18n.tr("server.acme.dns.noZone", Map.of("name", name)));
            out.put(name, best);
        }
        return Step.ok(out);
    }

    // ===================== writing and removing =====================

    /**
     * The order's records written, each remembered first. On a refusal the records already written stay remembered and
     * written: the caller removes them ({@link #remove}) in its finally, as for every other outcome.
     */
    public static synchronized Step<List<Placed>> place(CloudflareManager cf, Settings settings, Map<Integer, String> tokens,
                                                        Map<String, Zone> zones, List<AcmeOrder.Txt> records, List<Placed> placed) {
        for (AcmeOrder.Txt t : records) {
            String host = t.name().substring(AcmeOrder.PREFIX.length());
            Zone z = zones.get(host);
            if (z == null) return Step.refused(I18n.tr("server.acme.dns.noZone", Map.of("name", host)));
            String token = tokens.get(z.account());
            if (token == null) return Step.refused(I18n.tr("server.acme.dns.noAccount"));
            Placed p = new Placed(z.account(), z.zone(), z.zoneName(), t.name(), t.value(), "");
            remember(settings, p);
            placed.add(p);
            CloudflareManager.RecordOp op = cf.createTxtRecord(token, z.zone(), t.name(), t.value(), TTL);
            if (!op.success)
                return Step.refused(I18n.tr("server.acme.dns.notWritten", Map.of("name", t.name(), "why", shown(op.error))));
            if (!CloudflareManager.isCloudflareId(op.recordId))
                return Step.refused(I18n.tr("server.acme.dns.notWritten", Map.of("name", t.name(), "why", I18n.tr("server.acme.dns.noRecordId"))));
            Placed withId = new Placed(p.account(), p.zone(), p.zoneName(), p.name(), p.value(), op.recordId);
            replace(settings, p, withId);
            placed.set(placed.size() - 1, withId);
        }
        return Step.ok(placed);
    }

    /**
     * The records removed, each only when Cloudflare shows the order's name and value under its id (or, with no id yet,
     * every TXT record of the name with the order's own random value), and forgotten once gone. True when none is left.
     */
    public static synchronized boolean remove(CloudflareManager cf, Settings settings, Map<Integer, String> tokens, List<Placed> placed) {
        boolean all = true;
        for (Placed p : placed) {
            String token = tokens.get(p.account());
            if (token == null) {
                // The account was removed from the panel: nothing can be asked of Cloudflare any more.
                LOGGER.warning("[AcmeDns] " + p.name() + ": its Cloudflare account is gone, the record is forgotten");
                forget(settings, p);
                continue;
            }
            List<CloudflareManager.TxtRecordInfo> there;
            try {
                there = cf.listTxtNamed(token, p.zone(), p.name());
            } catch (RuntimeException e) {
                LOGGER.warning("[AcmeDns] " + p.name() + ": Cloudflare's records not read, kept for the next try: " + shown(e.getMessage()));
                all = false;
                continue;
            }
            List<String> ours = new ArrayList<>();
            boolean other = false;
            for (CloudflareManager.TxtRecordInfo r : there) {
                boolean order = p.name().equalsIgnoreCase(r.name) && sameValue(r.content, p.value());
                if (p.record().isEmpty()) {
                    if (order && CloudflareManager.isCloudflareId(r.id)) ours.add(r.id);
                } else if (p.record().equals(r.id)) {
                    if (order) ours.add(r.id); else other = true;
                }
            }
            if (other) {
                LOGGER.warning("[AcmeDns] " + p.name() + ": the record " + p.record() + " is no longer the order's: left, and forgotten");
                forget(settings, p);
                continue;
            }
            boolean gone = true;
            for (String id : ours) {
                CloudflareManager.RecordOp op = cf.deleteRecord(token, p.zone(), id);
                if (!op.success) {
                    gone = false;
                    LOGGER.warning("[AcmeDns] " + p.name() + ": not removed, kept for the next try: " + shown(op.error));
                }
            }
            if (gone) forget(settings, p); else all = false;
        }
        return all;
    }

    /** What an earlier run left: removed. At every start and before every order. */
    public static void removeLeftovers(CloudflareManager cf, Settings settings, Map<Integer, String> tokens) {
        List<Placed> left = pending(settings);
        if (left.isEmpty()) return;
        boolean all = remove(cf, settings, tokens, left);
        LOGGER.info("[AcmeDns] " + left.size() + " record(s) left by an earlier order: " + (all ? "removed" : "some kept for the next try"));
    }

    /** A TXT content as Cloudflare gives it, quoted or not. Pure. */
    static boolean sameValue(String content, String value) {
        return value.equals(content) || ("\"" + value + "\"").equals(content);
    }

    // ===================== the name servers =====================

    /**
     * Null when every name server of each record's zone answers with its value, within {@link #waitFor}; otherwise
     * which record which server does not show. {@code servers}: each zone's name servers.
     */
    public static String visible(List<Placed> records, Map<String, List<String>> servers) {
        long end = System.nanoTime() + waitFor.toNanos();
        String missingName, missingServer;
        do {
            missingName = null;
            missingServer = null;
            for (Placed p : records) {
                List<String> list = servers.get(p.zone());
                if (list == null || list.isEmpty()) return I18n.tr("server.acme.dns.nsUnknown", Map.of("zone", p.zoneName()));
                for (String s : list)
                    if (!answers(s, p.name(), p.value())) {
                        missingName = p.name();
                        missingServer = s;
                        break;
                    }
                if (missingName != null) break;
            }
            if (missingName == null) return null;
            try {
                Thread.sleep(every.toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        } while (System.nanoTime() < end);
        return I18n.tr("server.acme.dns.notSeen", Map.of("name", missingName, "server", missingServer,
                "seconds", String.valueOf(waitFor.toSeconds())));
    }

    /** The name servers Cloudflare gives for each zone of the records; a refusal says which zone. */
    public static Step<Map<String, List<String>>> cloudflareServers(CloudflareManager cf, Map<Integer, String> tokens, List<Placed> records) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Placed p : records) {
            if (out.containsKey(p.zone())) continue;
            String token = tokens.get(p.account());
            if (token == null) return Step.refused(I18n.tr("server.acme.dns.noAccount"));
            CloudflareManager.NameServers n = cf.zoneNameServers(token, p.zone());
            if (!n.ok) return Step.refused(I18n.tr("server.acme.dns.nsUnknown", Map.of("zone", p.zoneName())) + " " + shown(n.error));
            out.put(p.zone(), n.names);
        }
        return Step.ok(out);
    }

    /**
     * The name servers of each record written by hand, as the system's resolver finds them (the zone's NS records); a
     * record whose zone has none found is said.
     */
    public static Step<Map<String, List<String>>> resolvedServers(List<Placed> records) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Placed p : records) {
            if (out.containsKey(p.zone())) continue;
            List<String> list = ns.of(p.zone());
            List<String> good = new ArrayList<>();
            if (list != null) for (String s : list) if (PemTls.dnsName(s) && good.size() < 8) good.add(s.toLowerCase(Locale.ROOT));
            if (good.isEmpty()) return Step.refused(I18n.tr("server.acme.dns.nsUnknown", Map.of("zone", p.zone())));
            out.put(p.zone(), good);
        }
        return Step.ok(out);
    }

    /** True when the name server answers the TXT question with this value among its values. */
    static boolean answers(String nameServer, String name, String value) {
        List<String> values = txt.ask(nameServer, port, name);
        return values != null && values.contains(value);
    }

    /**
     * The TXT values a name server gives for the name: each of its addresses (the name resolved by the system) asked
     * until one answers; null when none does.
     */
    static List<String> jndiTxt(String server, int port, String name) {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(server);
        } catch (Exception e) {
            return null;
        }
        for (InetAddress ad : addresses) {
            String host = ad.getHostAddress();
            int pct = host.indexOf('%');
            if (pct >= 0) host = host.substring(0, pct);
            List<String> values = jndi("dns://" + (ad instanceof Inet6Address ? "[" + host + "]" : host) + ":" + port, name, "TXT");
            if (values != null) return values;
        }
        return null;
    }

    /**
     * The name servers of the zone the name is in: the NS records of the name, then of each parent, asked of the
     * system's resolver, the first that has any.
     */
    static List<String> jndiNameServers(String name) {
        String n = name;
        while (n != null && n.indexOf('.') > 0) {
            List<String> values = jndi("dns:", n, "NS");
            if (values != null && !values.isEmpty()) {
                List<String> out = new ArrayList<>();
                for (String v : values) out.add(v.endsWith(".") ? v.substring(0, v.length() - 1) : v);
                return out;
            }
            n = n.substring(n.indexOf('.') + 1);
        }
        return List.of();
    }

    /**
     * The values of one type for the name, through Java's own DNS client (JNDI's DNS provider): an empty list when the
     * name has none (NXDOMAIN too), null when the server does not answer. A challenge's value is one string of 43
     * characters without a space or a quote, and comes as it is.
     */
    static List<String> jndi(String url, String name, String type) {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
        env.put(Context.PROVIDER_URL, url);
        env.put("com.sun.jndi.dns.timeout.initial", "2000");
        env.put("com.sun.jndi.dns.timeout.retries", "2");
        DirContext ctx = null;
        try {
            ctx = new InitialDirContext(env);
            Attributes attributes = ctx.getAttributes(name + ".", new String[]{type});
            Attribute t = attributes.get(type);
            List<String> out = new ArrayList<>();
            if (t != null) for (NamingEnumeration<?> e = t.getAll(); e.hasMore(); ) out.add(unquoted(String.valueOf(e.next())));
            return out;
        } catch (NameNotFoundException e) {
            return List.of();
        } catch (NamingException | RuntimeException e) {
            return null;
        } finally {
            if (ctx != null) try { ctx.close(); } catch (NamingException ignored) { }
        }
    }

    /** A value as JNDI gives it: a string with a space or none at all comes quoted. Pure. */
    static String unquoted(String v) {
        return v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"") ? v.substring(1, v.length() - 1) : v;
    }

    // ===================== the settings =====================

    /**
     * The records remembered, each checked: the settings are written by the web part too, so an entry that is not an
     * order's record (a name without the prefix, a value that is not a challenge's) is dropped, never acted on.
     */
    static List<Placed> pending(Settings settings) {
        List<Placed> out = new ArrayList<>();
        String text = settings.get(PENDING);
        if (text == null || text.isBlank()) return out;
        try {
            JSONArray a = new JSONArray(text);
            for (int i = 0; i < a.length() && out.size() < MAX_PENDING; i++) {
                JSONObject o = a.optJSONObject(i);
                if (o == null) continue;
                Placed p = new Placed(o.optInt("account", 0), o.optString("zone"), o.optString("zoneName"),
                        o.optString("name"), o.optString("value"), o.optString("record"));
                if (valid(p)) out.add(p);
                else LOGGER.warning("[AcmeDns] a remembered record that is not an order's: dropped");
            }
        } catch (RuntimeException e) {
            LOGGER.warning("[AcmeDns] the remembered records do not read: dropped");
        }
        return out;
    }

    /** An order's record: a name with the prefix, a challenge's value, ids of Cloudflare's shape. Pure. */
    static boolean valid(Placed p) {
        return p.account() > 0 && CloudflareManager.isCloudflareId(p.zone()) && PemTls.dnsName(p.zoneName())
                && p.name().startsWith(AcmeOrder.PREFIX) && PemTls.dnsName(p.name().substring(AcmeOrder.PREFIX.length()))
                && p.name().toLowerCase(Locale.ROOT).endsWith("." + p.zoneName().toLowerCase(Locale.ROOT))
                && AcmeOrder.challengeValue(p.value())
                && (p.record().isEmpty() || CloudflareManager.isCloudflareId(p.record()));
    }

    private static void remember(Settings settings, Placed p) {
        List<Placed> all = pending(settings);
        if (!all.contains(p)) all.add(p);
        save(settings, all);
    }

    private static void replace(Settings settings, Placed before, Placed after) {
        List<Placed> all = pending(settings);
        all.remove(before);
        if (!all.contains(after)) all.add(after);
        save(settings, all);
    }

    private static void forget(Settings settings, Placed p) {
        List<Placed> all = pending(settings);
        all.removeIf(x -> x.name().equals(p.name()) && x.value().equals(p.value()) && x.zone().equals(p.zone()));
        save(settings, all);
    }

    private static void save(Settings settings, List<Placed> all) {
        JSONArray a = new JSONArray();
        for (Placed p : all)
            a.put(new JSONObject().put("account", p.account()).put("zone", p.zone()).put("zoneName", p.zoneName())
                    .put("name", p.name()).put("value", p.value()).put("record", p.record()));
        settings.set(PENDING, all.isEmpty() ? "" : a.toString());
    }

    /** Cloudflare's words, for the log and the page: printable characters, at most 200. */
    static String shown(String s) {
        if (s == null) return "?";
        String p = s.replaceAll("[^\\x20-\\x7E\\u00A0-\\u024F]", "?");
        return p.length() > 200 ? p.substring(0, 200) + "..." : p;
    }
}
