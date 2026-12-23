package org.daemoxcp.mail.security;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * A name's addresses asked of the name servers of its own zone. The server's resolver remembers what it was told, the
 * "there is no such name" too, for as long as half an hour: whoever adds the record the panel asks for and tries again
 * must not hear the old answer (23/12/2026). What cannot be asked there (no zone, no answer) is the resolver's to say.
 */
public final class ZoneDns {

    /** The values of a type for a name, asked of a server ("dns:" is the resolver): null when it does not answer. */
    interface Question { List<String> ask(String url, String name, String type); }
    static volatile Question question = AcmeDns::jndi;

    /** A name server's addresses. */
    interface Finder { InetAddress[] find(String server) throws java.net.UnknownHostException; }
    static volatile Finder finder = InetAddress::getAllByName;

    /** How many of a zone's servers are tried before giving up: each may take some seconds not to answer. */
    static final int TRIED = 2;

    private ZoneDns() {}

    /** The addresses the zone itself gives for the name; empty when it has none, or cannot be asked. */
    public static List<InetAddress> addresses(String name) {
        int tried = 0;
        for (String server : nameServers(name)) {
            InetAddress[] at;
            try {
                at = finder.find(server);
            } catch (java.net.UnknownHostException e) {
                continue;
            }
            // IPv4 first: a server with no IPv6 of its own would wait for nothing.
            List<InetAddress> ways = new ArrayList<>(List.of(at));
            ways.sort(Comparator.comparing(a -> !(a instanceof Inet4Address)));
            for (InetAddress way : ways) {
                if (tried++ == TRIED) return List.of();
                String url = AcmeDns.url(way, 53);
                List<String> v4 = question.ask(url, name, "A");
                if (v4 == null) continue;
                List<String> v6 = question.ask(url, name, "AAAA");
                List<InetAddress> out = new ArrayList<>();
                for (String v : v4) add(out, v);
                if (v6 != null) for (String v : v6) add(out, v);
                return out;
            }
        }
        return List.of();
    }

    private static void add(List<InetAddress> out, String literal) {
        try {
            out.add(InetAddress.ofLiteral(literal));
        } catch (IllegalArgumentException e) {
            // Not an address: not one of the record's values
        }
    }

    /** The name servers of the zone the name is in: those of the name, or of the first of its parents that has any. */
    static List<String> nameServers(String name) {
        for (String n = name; n.indexOf('.') > 0; n = n.substring(n.indexOf('.') + 1)) {
            List<String> values = question.ask("dns:", n, "NS");
            // The resolver does not answer: no use in asking it again for each parent.
            if (values == null) return List.of();
            if (!values.isEmpty()) return values.stream().map(v -> v.endsWith(".") ? v.substring(0, v.length() - 1) : v).toList();
        }
        return List.of();
    }

    /** Whether the zone sends the name through Cloudflare's proxy; null when the zone does not say. */
    public static Boolean zoneSaysCloudflare(String name) {
        List<InetAddress> found = addresses(name);
        return found.isEmpty() ? null : CloudflareRanges.allCloudflare(found);
    }

    /** The same, from the server's resolver when the zone does not say: null when neither knows the name. */
    public static Boolean throughCloudflare(String name) {
        Boolean zone = zoneSaysCloudflare(name);
        return zone != null ? zone : CloudflareRanges.throughCloudflare(name);
    }
}
