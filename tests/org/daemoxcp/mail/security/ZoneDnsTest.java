package org.daemoxcp.mail.security;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A name asked of its own zone's name servers (ZoneDns, 23/12/2026), with a DNS made here: whoever adds the record the
 * panel asks for and tries again hears the new answer, not the one the resolver remembers. No network.
 */
public class ZoneDnsTest {

    static int ok = 0, failed = 0;

    static void check(String what, boolean good) {
        System.out.println((good ? "  OK      " : "  FAILED  ") + what);
        if (good) ok++; else failed++;
    }

    /** "url|name|type" to the values; a question not here has no answer. */
    static final Map<String, List<String>> DNS = new HashMap<>();
    static final List<String> ASKED = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        ZoneDns.question = (url, name, type) -> {
            ASKED.add(url + "|" + name + "|" + type);
            return DNS.get(url + "|" + name + "|" + type);
        };
        Map<String, String[]> servers = Map.of("ns1.example.org", new String[]{"2001:db8::53", "192.0.2.53"}, "ns2.example.org", new String[]{"192.0.2.54"});
        ZoneDns.finder = server -> {
            String[] at = servers.get(server);
            if (at == null) throw new java.net.UnknownHostException(server);
            InetAddress[] out = new InetAddress[at.length];
            for (int i = 0; i < at.length; i++) out[i] = InetAddress.ofLiteral(at[i]);
            return out;
        };
        String cloudflare = "104.16.0.1", own = "203.0.113.10";

        System.out.println("== The zone's own answer ==");
        DNS.put("dns:|web1.example.net|NS", List.of());
        DNS.put("dns:|example.net|NS", List.of("ns1.example.org.", "ns2.example.org."));
        DNS.put("dns://192.0.2.53:53|web1.example.net|A", List.of(cloudflare));
        DNS.put("dns://192.0.2.53:53|web1.example.net|AAAA", List.of("2606:4700::1"));
        check("the parent's name servers, without the last dot", ZoneDns.nameServers("web1.example.net").equals(List.of("ns1.example.org", "ns2.example.org")));
        check("both addresses, the IPv4 one first", ZoneDns.addresses("web1.example.net").equals(List.of(InetAddress.ofLiteral(cloudflare), InetAddress.ofLiteral("2606:4700::1"))));
        check("the server asked over IPv4 when it has both", ASKED.contains("dns://192.0.2.53:53|web1.example.net|A") && ASKED.stream().noneMatch(q -> q.contains("[2001:db8")));
        check("through Cloudflare", Boolean.TRUE.equals(ZoneDns.zoneSaysCloudflare("web1.example.net")) && Boolean.TRUE.equals(ZoneDns.throughCloudflare("web1.example.net")));
        DNS.put("dns://192.0.2.53:53|web1.example.net|A", List.of(own));
        DNS.put("dns://192.0.2.53:53|web1.example.net|AAAA", List.of());
        check("straight to the server", Boolean.FALSE.equals(ZoneDns.zoneSaysCloudflare("web1.example.net")));
        DNS.put("dns://192.0.2.53:53|web1.example.net|AAAA", null);
        check("no answer about IPv6: the IPv4 one is enough", ZoneDns.addresses("web1.example.net").equals(List.of(InetAddress.ofLiteral(own))));
        DNS.put("dns://192.0.2.53:53|web1.example.net|A", List.of("not an address"));
        check("a value that is not an address is dropped", ZoneDns.addresses("web1.example.net").isEmpty() && ZoneDns.zoneSaysCloudflare("web1.example.net") == null);

        System.out.println("\n== When it cannot be asked ==");
        DNS.put("dns://192.0.2.53:53|web1.example.net|A", null);
        DNS.put("dns://[2001:db8:0:0:0:0:0:53]:53|web1.example.net|A", List.of(cloudflare));
        DNS.put("dns://[2001:db8:0:0:0:0:0:53]:53|web1.example.net|AAAA", List.of());
        check("the first address does not answer: the next one", ZoneDns.addresses("web1.example.net").equals(List.of(InetAddress.ofLiteral(cloudflare))));
        DNS.remove("dns://[2001:db8:0:0:0:0:0:53]:53|web1.example.net|A");
        DNS.put("dns://192.0.2.54:53|web1.example.net|A", List.of(cloudflare));
        ASKED.clear();
        check("two that do not answer are enough: nobody waits longer", ZoneDns.addresses("web1.example.net").isEmpty()
                && ASKED.stream().filter(q -> q.startsWith("dns://")).count() == ZoneDns.TRIED);
        DNS.put("dns:|example.net|NS", List.of("gone.example.org.", "ns2.example.org."));
        check("a name server that is not there: the next one", ZoneDns.addresses("web1.example.net").equals(List.of(InetAddress.ofLiteral(cloudflare))));
        ASKED.clear();
        DNS.clear();
        check("a resolver that does not answer is asked once", ZoneDns.addresses("a.b.c.example.net").isEmpty() && ASKED.size() == 1);
        for (String n : List.of("a.b.example.net", "b.example.net", "example.net")) DNS.put("dns:|" + n + "|NS", List.of());
        ASKED.clear();
        check("no zone: nothing to say, and the last label is never asked for", ZoneDns.addresses("a.b.example.net").isEmpty() && ASKED.size() == 3);

        System.out.println("\n" + ok + " ok, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
