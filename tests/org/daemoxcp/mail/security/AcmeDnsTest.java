package org.daemoxcp.mail.security;

import org.daemoxcp.mail.database.MailDatabase;
import org.daemoxcp.mail.i18n.I18n;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The challenge's TXT records written by the panel at Cloudflare (AcmeDns), against a Cloudflare in memory:
 * <ol>
 * <li>each name's zone at whichever account has it, the longest; no account, no zone, Cloudflare failing: said;</li>
 * <li>each record remembered BEFORE it is written, so a run that ends half-way leaves nothing behind: the next start
 *     removes what it finds, even a record whose answer was lost;</li>
 * <li>a record removed only when Cloudflare shows the order's name and value (another record of the name stays; a record
 *     changed under its id is left); a removal that fails is kept for the next try;</li>
 * <li>remembered entries planted in the settings (the web part writes them too) are dropped, never acted on;</li>
 * <li>every name server must answer with the value before Let's Encrypt is asked: polled, and said when one does not.</li>
 * </ol>
 * Pure (no network):
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeDnsTest
 */
public class AcmeDnsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK   " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final String V1 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE", V2 = "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210_-ZyXwV";

    static String hex(String s) {
        try {
            return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("MD5").digest(s.getBytes())).substring(0, 32);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Cloudflare in memory: zones per token, TXT records per zone. */
    static final class FakeCloudflare extends CloudflareManager {
        final Map<String, List<String>> zonesOf = new HashMap<>();
        final List<String[]> records = new ArrayList<>();   // id, zone, name, content
        final List<Integer> ttls = new ArrayList<>();
        boolean findFails, createFails, createLosesAnswer, createNoId, listFails, deleteFails;
        String badZoneId, unrelatedZone;
        int deletes, creates;
        int next = 1;
        FakeCloudflare() { super(null); }
        static String zoneId(String token, String zone) { return hex(token + "/" + zone); }
        @Override public ZoneLookup findZone(String token, String domain) {
            if (findFails) return new ZoneLookup(false, null, null, "Cloudflare is down (code 1)", true);
            if (unrelatedZone != null) return new ZoneLookup(true, zoneId(token, unrelatedZone), unrelatedZone, null);
            String c = domain;
            while (c.contains(".")) {
                if (zonesOf.getOrDefault(token, List.of()).contains(c))
                    return new ZoneLookup(true, badZoneId != null ? badZoneId : zoneId(token, c), c, null);
                c = c.substring(c.indexOf('.') + 1);
            }
            return new ZoneLookup(false, null, null, "no zone");
        }
        @Override public NameServers zoneNameServers(String token, String zoneId) {
            for (Map.Entry<String, List<String>> e : zonesOf.entrySet())
                for (String z : e.getValue()) if (zoneId(e.getKey(), z).equals(zoneId)) return new NameServers(true, List.of("ns1." + z, "ns2." + z), null);
            return new NameServers(false, List.of(), "unknown zone");
        }
        @Override public RecordOp createTxtRecord(String token, String zoneId, String name, String value, int ttl) {
            creates++;
            ttls.add(ttl);
            if (createFails && creates == 2) return new RecordOp(false, null, "quota exceeded (code 81045)");
            String id = hex("record" + next++);
            records.add(new String[]{id, zoneId, name, "\"" + value + "\""});
            if (createLosesAnswer) return new RecordOp(false, null, "timed out");
            return new RecordOp(true, createNoId ? "x" : id, null);
        }
        @Override public List<TxtRecordInfo> listTxtNamed(String token, String zoneId, String name) {
            if (listFails) throw new ZoneReadException("Cloudflare is down");
            List<TxtRecordInfo> out = new ArrayList<>();
            for (String[] r : records) if (r[1].equals(zoneId) && r[2].equalsIgnoreCase(name)) {
                TxtRecordInfo t = new TxtRecordInfo();
                t.id = r[0]; t.name = r[2]; t.content = r[3];
                out.add(t);
            }
            return out;
        }
        @Override public RecordOp deleteRecord(String token, String zoneId, String recordId) {
            deletes++;
            if (deleteFails) return new RecordOp(false, null, "not now");
            records.removeIf(r -> r[0].equals(recordId) && r[1].equals(zoneId));
            return new RecordOp(true, recordId, null);
        }
        long named(String name) { return records.stream().filter(r -> r[2].equals(name)).count(); }
    }

    static final class MapSettings implements AcmeDns.Settings {
        final Map<String, String> m = new HashMap<>();
        @Override public String get(String key) { return m.getOrDefault(key, ""); }
        @Override public void set(String key, String value) { if (value == null || value.isEmpty()) m.remove(key); else m.put(key, value); }
    }

    static MailDatabase.CloudflareAccount account(int id, String token) {
        MailDatabase.CloudflareAccount a = new MailDatabase.CloudflareAccount();
        a.id = id;
        a.apiToken = token;
        return a;
    }

    public static void main(String[] args) throws Exception {
        I18n.setCurrent("en");
        FakeCloudflare cf = new FakeCloudflare();
        cf.zonesOf.put("token-one", List.of("example.test", "both.test"));
        cf.zonesOf.put("token-two", List.of("mail.example.test", "both.test"));
        List<MailDatabase.CloudflareAccount> accounts = List.of(account(1, "token-one"), account(2, "token-two"), account(3, ""));
        Map<Integer, String> tokens = Map.of(1, "token-one", 2, "token-two");

        System.out.println("== 1. The zones");
        AcmeDns.Step<Map<String, AcmeDns.Zone>> z = AcmeDns.zones(cf, accounts, List.of("mail.example.test", "mta-sts.example.test", "a.both.test"));
        check("each name in its zone", z.ok() && z.value().size() == 3);
        check("the longest zone, at the account that has it", z.ok() && z.value().get("mail.example.test").equals(
                new AcmeDns.Zone(2, FakeCloudflare.zoneId("token-two", "mail.example.test"), "mail.example.test")));
        check("the other name at the first account's zone", z.ok() && z.value().get("mta-sts.example.test").account() == 1
                && z.value().get("mta-sts.example.test").zoneName().equals("example.test"));
        check("the same zone at two accounts: the first", z.ok() && z.value().get("a.both.test").account() == 1);
        AcmeDns.Step<Map<String, AcmeDns.Zone>> none = AcmeDns.zones(cf, accounts, List.of("mail.example.test", "mail.other.test"));
        check("a name in no zone: refused, said (" + none.problem() + ")", !none.ok() && none.problem().contains("mail.other.test"));
        check("no account with a token: refused, said", !AcmeDns.zones(cf, List.of(account(3, "")), List.of("mail.example.test")).ok());
        cf.findFails = true;
        AcmeDns.Step<Map<String, AcmeDns.Zone>> down = AcmeDns.zones(cf, accounts, List.of("mail.example.test"));
        cf.findFails = false;
        check("Cloudflare failing: said as Cloudflare's, not as no zone (" + down.problem() + ")", !down.ok() && down.problem().contains("did not answer"));
        cf.badZoneId = "../../zones";
        check("a zone id of another shape: not used", !AcmeDns.zones(cf, accounts, List.of("mail.example.test")).ok());
        cf.badZoneId = null;
        cf.unrelatedZone = "elsewhere.test";
        check("a zone that is not the name's: not used", !AcmeDns.zones(cf, accounts, List.of("mail.example.test")).ok());
        cf.unrelatedZone = null;

        System.out.println("\n== 2. Written, remembered first, removed");
        List<AcmeOrder.Txt> recs = List.of(new AcmeOrder.Txt("_acme-challenge.mail.example.test", V1), new AcmeOrder.Txt("_acme-challenge.mta-sts.example.test", V2));
        MapSettings s = new MapSettings();
        List<AcmeDns.Placed> placed = new ArrayList<>();
        AcmeDns.Step<List<AcmeDns.Placed>> p = AcmeDns.place(cf, s, tokens, z.value(), recs, placed);
        check("both written, TTL 60", p.ok() && cf.records.size() == 2 && cf.ttls.equals(List.of(60, 60)));
        check("both remembered with Cloudflare's ids", AcmeDns.pending(s).size() == 2 && AcmeDns.pending(s).stream().noneMatch(x -> x.record().isEmpty()));
        cf.records.add(new String[]{hex("someone else's"), FakeCloudflare.zoneId("token-two", "mail.example.test"), "_acme-challenge.mail.example.test", "\"" + V2 + "\""});
        check("removed: true", AcmeDns.remove(cf, s, tokens, placed));
        check("the order's records gone, another record of the same name stays", cf.records.size() == 1 && cf.records.get(0)[0].equals(hex("someone else's")));
        check("nothing remembered", AcmeDns.pending(s).isEmpty() && !s.m.containsKey(AcmeDns.PENDING));
        cf.records.clear();

        System.out.println("\n-- the second write refused");
        cf.createFails = true; cf.creates = 0;
        placed.clear();
        p = AcmeDns.place(cf, s, tokens, z.value(), recs, placed);
        cf.createFails = false;
        check("refused, said with Cloudflare's words (" + p.problem() + ")", !p.ok() && p.problem().contains("quota exceeded"));
        check("the first remembered with its id, the second remembered without", AcmeDns.pending(s).size() == 2
                && AcmeDns.pending(s).stream().filter(x -> x.record().isEmpty()).count() == 1);
        check("the caller's removal leaves nothing", AcmeDns.remove(cf, s, tokens, placed) && cf.records.isEmpty() && AcmeDns.pending(s).isEmpty());

        System.out.println("\n-- written, its answer lost, the run stopped: the next start removes it");
        cf.createLosesAnswer = true;
        placed.clear();
        p = AcmeDns.place(cf, s, tokens, z.value(), recs.subList(0, 1), placed);
        cf.createLosesAnswer = false;
        check("refused, the record there at Cloudflare and remembered without an id", !p.ok() && cf.records.size() == 1
                && AcmeDns.pending(s).size() == 1 && AcmeDns.pending(s).get(0).record().isEmpty());
        AcmeDns.removeLeftovers(cf, s, tokens);
        check("removed at the next start by its name and value, forgotten", cf.records.isEmpty() && AcmeDns.pending(s).isEmpty());
        cf.createNoId = true;
        placed.clear();
        p = AcmeDns.place(cf, s, tokens, z.value(), recs.subList(0, 1), placed);
        cf.createNoId = false;
        check("an id of another shape from Cloudflare: refused, and removed after", !p.ok() && AcmeDns.remove(cf, s, tokens, placed) && cf.records.isEmpty());

        System.out.println("\n== 3. What is not removed");
        placed.clear();
        AcmeDns.place(cf, s, tokens, z.value(), recs.subList(0, 1), placed);
        cf.records.get(0)[3] = "\"changed by hand\"";
        check("a record changed under its id: left at Cloudflare, forgotten", AcmeDns.remove(cf, s, tokens, placed) && cf.records.size() == 1
                && AcmeDns.pending(s).isEmpty());
        cf.records.clear();
        placed.clear();
        AcmeDns.place(cf, s, tokens, z.value(), recs.subList(0, 1), placed);
        cf.deleteFails = true;
        check("a removal refused: false, kept for the next try", !AcmeDns.remove(cf, s, tokens, placed) && AcmeDns.pending(s).size() == 1 && cf.records.size() == 1);
        cf.deleteFails = false;
        cf.listFails = true;
        check("Cloudflare's records not readable: false, kept", !AcmeDns.remove(cf, s, tokens, placed) && AcmeDns.pending(s).size() == 1);
        cf.listFails = false;
        AcmeDns.removeLeftovers(cf, s, tokens);
        check("the next start removes it", cf.records.isEmpty() && AcmeDns.pending(s).isEmpty());
        placed.clear();
        AcmeDns.place(cf, s, tokens, z.value(), recs.subList(0, 1), placed);
        check("an account no longer in the panel: forgotten (nothing can be asked)", AcmeDns.remove(cf, s, Map.of(), placed) && AcmeDns.pending(s).isEmpty());
        cf.records.clear();

        System.out.println("\n== 4. Planted entries: dropped, never acted on");
        String zone = FakeCloudflare.zoneId("token-one", "example.test");
        cf.records.add(new String[]{hex("victim"), zone, "example.test", "\"v=spf1 -all\""});
        cf.records.add(new String[]{hex("victim2"), zone, "_acme-challenge.example.test", "\"short\""});
        cf.deletes = 0;
        for (String planted : List.of(
                "[{\"account\":1,\"zone\":\"" + zone + "\",\"zoneName\":\"example.test\",\"name\":\"example.test\",\"value\":\"" + V1 + "\",\"record\":\"" + hex("victim") + "\"}]",
                "[{\"account\":1,\"zone\":\"" + zone + "\",\"zoneName\":\"example.test\",\"name\":\"_acme-challenge.example.test\",\"value\":\"short\",\"record\":\"\"}]",
                "[{\"account\":1,\"zone\":\"../x\",\"zoneName\":\"example.test\",\"name\":\"_acme-challenge.example.test\",\"value\":\"" + V1 + "\",\"record\":\"\"}]",
                "[{\"account\":0,\"zone\":\"" + zone + "\",\"zoneName\":\"example.test\",\"name\":\"_acme-challenge.example.test\",\"value\":\"" + V1 + "\",\"record\":\"\"}]",
                "[{\"account\":1,\"zone\":\"" + zone + "\",\"zoneName\":\"example.test\",\"name\":\"_acme-challenge.other.test\",\"value\":\"" + V1 + "\",\"record\":\"\"}]",
                "[{\"account\":1,\"zone\":\"" + zone + "\",\"zoneName\":\"example.test\",\"name\":\"_acme-challenge.example.test\",\"value\":\"" + V1 + "\",\"record\":\"../../x\"}]",
                "not json", "{\"a\":1}")) {
            s.m.put(AcmeDns.PENDING, planted);
            AcmeDns.removeLeftovers(cf, s, tokens);
        }
        check("every planted entry dropped, nothing deleted at Cloudflare", cf.deletes == 0 && cf.records.size() == 2);
        cf.records.clear();

        System.out.println("\n== 5. Every name server must show the value");
        Duration keepWait = AcmeDns.waitFor, keepEvery = AcmeDns.every;
        AcmeDns.TxtQuestion keepTxt = AcmeDns.txt;
        AcmeDns.NsQuestion keepNs = AcmeDns.ns;
        try {
            AcmeDns.waitFor = Duration.ofSeconds(1);
            AcmeDns.every = Duration.ofMillis(100);
            Map<String, List<String>> answers = new ConcurrentHashMap<>();
            AcmeDns.txt = (server, port, name) -> answers.get(server + "|" + name);
            AcmeDns.Placed one = new AcmeDns.Placed(1, zone, "example.test", "_acme-challenge.mail.example.test", V1, hex("r1"));
            Map<String, List<String>> servers = Map.of(zone, List.of("ns1.example.test", "ns2.example.test"));
            answers.put("ns1.example.test|_acme-challenge.mail.example.test", List.of(V2, V1));
            answers.put("ns2.example.test|_acme-challenge.mail.example.test", List.of(V1));
            check("both servers show it: go on", AcmeDns.visible(List.of(one), servers) == null);
            answers.put("ns2.example.test|_acme-challenge.mail.example.test", List.of(V2));
            String no = AcmeDns.visible(List.of(one), servers);
            check("one server shows another value: said, naming it, after the wait (" + no + ")", no != null && no.contains("ns2.example.test")
                    && no.contains("_acme-challenge.mail.example.test"));
            answers.remove("ns2.example.test|_acme-challenge.mail.example.test");
            check("one server does not answer: said", AcmeDns.visible(List.of(one), servers) != null);
            Thread later = new Thread(() -> {
                try { Thread.sleep(300); } catch (InterruptedException ignored) { }
                answers.put("ns2.example.test|_acme-challenge.mail.example.test", List.of(V1));
            });
            later.start();
            check("a server that shows it a moment later: asked again, go on", AcmeDns.visible(List.of(one), servers) == null);
            later.join();
            check("a zone whose servers are not known: said", AcmeDns.visible(List.of(one), Map.of()) != null);

            AcmeDns.Step<Map<String, List<String>>> cfs = AcmeDns.cloudflareServers(cf, tokens, List.of(
                    new AcmeDns.Placed(1, zone, "example.test", "_acme-challenge.mail.example.test", V1, "")));
            check("Cloudflare's name servers for the zone", cfs.ok() && cfs.value().get(zone).equals(List.of("ns1.example.test", "ns2.example.test")));
            check("a zone Cloudflare does not know: refused", !AcmeDns.cloudflareServers(cf, tokens, List.of(
                    new AcmeDns.Placed(1, hex("nope"), "nope.test", "_acme-challenge.nope.test", V1, ""))).ok());
            AcmeDns.ns = name -> List.of("ns1.example.test", "-bad name", "NS2.example.test");
            AcmeDns.Step<Map<String, List<String>>> res = AcmeDns.resolvedServers(List.of(new AcmeDns.Placed(0, "mail.example.test", "mail.example.test",
                    "_acme-challenge.mail.example.test", V1, "")));
            check("the resolver's name servers, a name of another shape dropped, lowercase", res.ok()
                    && res.value().get("mail.example.test").equals(List.of("ns1.example.test", "ns2.example.test")));
            AcmeDns.ns = name -> List.of();
            check("none found: refused", !AcmeDns.resolvedServers(List.of(new AcmeDns.Placed(0, "mail.example.test", "mail.example.test",
                    "_acme-challenge.mail.example.test", V1, ""))).ok());
        } finally {
            AcmeDns.waitFor = keepWait;
            AcmeDns.every = keepEvery;
            AcmeDns.txt = keepTxt;
            AcmeDns.ns = keepNs;
        }

        System.out.println("\n== The small pieces");
        check("a value quoted or not is the same value", AcmeDns.sameValue(V1, V1) && AcmeDns.sameValue("\"" + V1 + "\"", V1) && !AcmeDns.sameValue("\"" + V1, V1));
        check("JNDI's quotes taken off", AcmeDns.unquoted("\"a b\"").equals("a b") && AcmeDns.unquoted(V1).equals(V1) && AcmeDns.unquoted("\"").equals("\""));

        System.out.println(failed == 0 ? "\nALL OK" : "\nFAILED: " + failed);
        if (failed > 0) System.exit(1);
    }
}
