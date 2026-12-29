package org.daemoxcp.mail.security;

import com.sun.net.httpserver.HttpServer;
import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Cloudflare's addresses kept up to date by the panel (CloudflareRanges, 26/11/2026, ported from DaemoxCP Web): which
 * official lists are taken and which are refused, what a check writes (the list in use, its state, pf's table file, the
 * web part's copy), the lists kept aside for a person when more than half of a family would go, the web part reading
 * its copy again when it changes, and the decision that the panel's name goes through Cloudflare. Cloudflare is a local HTTP server here, the files are in a temporary folder,
 * and pf's table in the kernel is never touched: the test never reaches the Internet nor changes the machine.
 *
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.CloudflareRangesTest
 */
public class CloudflareRangesTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static List<String> v4() { return new ArrayList<>(TrustedProxy.cloudflareV4()); }
    static List<String> v6() { return new ArrayList<>(TrustedProxy.cloudflareV6()); }

    static List<String> strings(JSONArray a) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) out.add(a.getString(i));
        return out;
    }

    public static void main(String[] args) throws Exception {
        CloudflareRanges.touchPf = false;
        Path dir = Files.createTempDirectory("cloudflare-ranges-test");
        CloudflareRanges.STATE = dir.resolve("cloudflare-ranges.json");
        CloudflareRanges.TABLE_FILE = dir.resolve("cloudflare.list");
        Files.createDirectories(dir.resolve("run"));
        CloudflareRanges.PUBLISHED = dir.resolve("run").resolve("cloudflare-ranges.list");
        CloudflareRanges.recheckMillis = 0;
        CloudflareRanges.reload();
        try {
            run(dir);
        } finally {
            try (Stream<Path> s = Files.walk(dir)) {
                s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }

    static void run(Path dir) throws Exception {
        CloudflareRanges.Ranges builtIn = new CloudflareRanges.Ranges(v4(), v6());

        System.out.println("== The list a new server starts from ==");
        check("no state: the ranges written in the code (" + CloudflareRanges.v4().size() + " IPv4, " + CloudflareRanges.v6().size() + " IPv6)",
                CloudflareRanges.v4().equals(v4()) && CloudflareRanges.v6().equals(v6()));
        check("a broken state is no state", CloudflareRanges.load(new JSONObject().put("v4", new JSONArray().put("0.0.0.0/0"))
                .put("v6", new JSONArray(v6()))).v4().equals(v4()));
        List<String> saved4 = v4();
        saved4.add("198.51.100.0/24");
        check("a valid saved state is the list in use",
                CloudflareRanges.load(new JSONObject().put("v4", new JSONArray(saved4)).put("v6", new JSONArray(v6()))).v4().equals(saved4));

        System.out.println("\n== Which official lists are taken ==");
        JSONObject d = CloudflareRanges.decide(builtIn, v4(), v6());
        check("the same lists: nothing changes", !d.getBoolean("changed") && !d.has("refused"));
        List<String> new4 = v4();
        new4.add("198.51.100.0/24");
        List<String> new6 = v6();
        String gone6 = new6.remove(new6.size() - 1);
        d = CloudflareRanges.decide(builtIn, new4, new6);
        check("one IPv4 range added and one IPv6 range gone: taken, with both listed",
                d.getBoolean("changed") && strings(d.getJSONObject("v4").getJSONArray("added")).equals(List.of("198.51.100.0/24"))
                        && strings(d.getJSONObject("v6").getJSONArray("removed")).equals(List.of(gone6)));
        List<String> half = new ArrayList<>(v4().subList(0, 7));
        d = CloudflareRanges.decide(builtIn, half, v6());
        check("more than half of the IPv4 ranges gone at once: refused (" + d.optString("refused") + ")",
                !d.getBoolean("changed") && "half_gone_v4".equals(d.optString("refused")));
        List<String> wide = v4();
        wide.add("10.0.0.0/8");
        d = CloudflareRanges.decide(builtIn, wide, v6());
        check("an IPv4 /8, far wider than any of Cloudflare's: refused (" + d.optString("refused") + ")",
                !d.getBoolean("changed") && "too_wide_v4".equals(d.optString("refused")));
        List<String> wide6 = v6();
        wide6.add("2000::/3");
        d = CloudflareRanges.decide(builtIn, v4(), wide6);
        check("an IPv6 /3: refused (" + d.optString("refused") + ")", "too_wide_v6".equals(d.optString("refused")));
        check("Cloudflare's own widest ranges are fine: a /13 and a /29",
                CloudflareRanges.refusal(List.of("104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "104.24.0.0/14", "173.245.48.0/20"),
                        List.of("2a06:98c0::/29", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32"), null) == null);

        System.out.println("\n== When to ask ==");
        Instant now = Instant.parse("2026-11-26T12:00:00Z");
        JSONObject at = new JSONObject().put("lastCheck", new JSONObject().put("checkedAt", "2026-11-26T08:00:00Z"));
        check("never asked: now", CloudflareRanges.due(null, now, CloudflareRanges.EVERY));
        check("four hours ago: not for the daily check", !CloudflareRanges.due(at, now, CloudflareRanges.EVERY));
        check("four hours ago: yes for Check now", CloudflareRanges.due(at, now, CloudflareRanges.MANUAL_GAP));
        check("a date in the future (the clock went back): asks", CloudflareRanges.due(
                new JSONObject().put("lastCheck", new JSONObject().put("checkedAt", "2027-01-01T00:00:00Z")), now, CloudflareRanges.EVERY));

        System.out.println("\n== Checks against a local Cloudflare ==");
        Map<String, String> answers = new ConcurrentHashMap<>();
        HttpServer cloudflare = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        cloudflare.createContext("/", ex -> {
            String body = answers.getOrDefault(ex.getRequestURI().getPath(), null);
            int status = body == null ? 404 : body.startsWith("!") ? Integer.parseInt(body.substring(1)) : 200;
            byte[] b = body == null || body.startsWith("!") ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/plain");
            ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
            if (b.length > 0) ex.getResponseBody().write(b);
            ex.close();
        });
        cloudflare.start();
        String base = "http://127.0.0.1:" + cloudflare.getAddress().getPort();
        try {
            answers.put("/ips-v4", String.join("\n", v4()));
            answers.put("/ips-v6", String.join("\n", v6()));
            JSONObject r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now);
            check("the same lists: unchanged, the check saved", !r.optBoolean("changed") && r.getJSONObject("last").optBoolean("ok")
                    && Files.isRegularFile(CloudflareRanges.STATE));
            check("and the list in use is Cloudflare's from now on, confirmed by this check",
                    "cloudflare.com".equals(r.optString("source")) && now.toString().equals(r.optString("updatedAt")));

            answers.put("/ips-v4", String.join("\n", new4) + "\n");
            answers.put("/ips-v6", String.join("\n", new6));
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(120));
            check("one range more and one less: changed", r.optBoolean("changed"));
            check("the list in use has them, and so does the trust in the forwarded address",
                    CloudflareRanges.v4().contains("198.51.100.0/24") && !CloudflareRanges.v6().contains(gone6)
                            && TrustedProxy.isCloudflare("198.51.100.7"));
            String table = Files.readString(CloudflareRanges.TABLE_FILE);
            check("pf's table file has the new list, one range per line",
                    table.contains("\n198.51.100.0/24\n") && !table.contains(gone6 + "\n") && table.startsWith("# Cloudflare's addresses"));
            check("and the web part's copy is the same file", table.equals(Files.readString(CloudflareRanges.PUBLISHED)));
            check("the source and the time are saved", "cloudflare.com".equals(CloudflareRanges.status().optString("source"))
                    && now.plusSeconds(120).toString().equals(CloudflareRanges.status().optString("updatedAt")));
            CloudflareRanges.reload();
            check("and the list survives a restart (read again from its file)", CloudflareRanges.v4().contains("198.51.100.0/24"));

            answers.put("/ips-v4", "!500");
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(240));
            check("Cloudflare does not answer: the list stays as it is, and the check says why",
                    !r.getJSONObject("last").optBoolean("ok", true) && CloudflareRanges.v4().contains("198.51.100.0/24")
                            && !r.getJSONObject("last").optString("error").isEmpty());

            answers.put("/ips-v4", "<html><body>error page</body></html>");
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(360));
            check("an error page instead of the list: not a list, nothing changes", !r.getJSONObject("last").optBoolean("ok", true)
                    && CloudflareRanges.v4().contains("198.51.100.0/24"));

            answers.put("/ips-v4", String.join("\n", v4().subList(0, 6)));
            answers.put("/ips-v6", String.join("\n", v6()));
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(480));
            check("most of the IPv4 ranges gone: refused, the list stays, the reason is saved",
                    "half_gone_v4".equals(r.getJSONObject("last").optString("refused")) && CloudflareRanges.v4().size() == v4().size() + 1);
            check("and the periodic report has it", CloudflareRanges.problem() != null && CloudflareRanges.problem().has("refused"));

            check("  and only \"half gone\" keeps the lists aside for a person", CloudflareRanges.status().optBoolean("pending"));
            answers.put("/ips-v4", String.join("\n", v4()) + "\n10.0.0.0/8");
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(500));
            check("a range far too wide: refused, and nothing is kept aside (a broken answer can never be taken)",
                    "too_wide_v4".equals(r.getJSONObject("last").optString("refused")) && !CloudflareRanges.status().optBoolean("pending")
                            && !CloudflareRanges.acceptPending().optBoolean("success"));

            answers.put("/ips-v4", String.join("\n", v4().subList(0, 6)));
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(540));
            JSONObject taken = CloudflareRanges.acceptPending();
            check("half gone again, then taken by a person: the list in use is the new one, pf's table file and the copy too",
                    taken.optBoolean("success") && CloudflareRanges.v4().equals(v4().subList(0, 6))
                            && !Files.readString(CloudflareRanges.TABLE_FILE).contains(v4().get(10) + "\n")
                            && Files.readString(CloudflareRanges.TABLE_FILE).equals(Files.readString(CloudflareRanges.PUBLISHED)));
            check("  nothing for the report, nothing kept aside, and a second take finds nothing",
                    CloudflareRanges.problem() == null && !CloudflareRanges.status().optBoolean("pending")
                            && !CloudflareRanges.acceptPending().optBoolean("success"));
            check("  the page shows what the person took", taken.getJSONObject("last").getJSONObject("v4").getJSONArray("removed").length() == v4().size() + 1 - 6);

            answers.put("/ips-v4", String.join("\n", v4()));
            r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(600));
            check("Cloudflare's whole list again: taken (more ranges is never refused), nothing for the report",
                    r.optBoolean("changed") && CloudflareRanges.v4().equals(v4()) && CloudflareRanges.problem() == null);

            // pf or nginx refuses the new list: until 27/12/2026 only the log knew, and the page said it was in force.
            java.util.function.Supplier<String> real = CloudflareRanges.followers;
            int[] asked = {0};
            String[] answer = {"; pf's table NOT replaced (pfctl: Cannot allocate memory.)"};
            CloudflareRanges.followers = () -> { asked[0]++; return answer[0]; };
            try {
                answers.put("/ips-v4", String.join("\n", v4()) + "\n198.51.100.0/24");
                r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(720));
                check("pf refuses the new list: in use for the rest, and the answer says who did not take it", r.optBoolean("changed")
                        && r.optString("behind").equals("pf") && CloudflareRanges.status().has("behind"));
                r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(840));
                check("  the next check, with nothing new, gives it again and still says so", asked[0] == 2 && !r.optBoolean("changed") && r.has("behind"));
                answer[0] = "; pf's table replaced; nginx: LEFT: nginx -t did not pass, put back as it was: unknown directive";
                r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(960));
                check("  pf takes it and nginx does not: said too", asked[0] == 3 && r.optString("behind").equals("nginx")
                        && CloudflareRanges.behind("pf's table NOT replaced (x; nginx); nginx's list NOT written (y)").equals("pf, nginx"));
                answer[0] = "; pf's table replaced; nginx: LEFT: the file is a link, not the panel's";
                r = CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(1080));
                check("  both have it (a file that is the administrator's is their choice): nothing said any more", asked[0] == 4 && !r.has("behind")
                        && !CloudflareRanges.status().has("behind"));
                CloudflareRanges.check(base + "/ips-v4", base + "/ips-v6", now.plusSeconds(1200));
                check("  and nothing asked of them again", asked[0] == 4);
            } finally {
                CloudflareRanges.followers = real;
            }
        } finally {
            cloudflare.stop(0);
        }

        System.out.println("\n== The report: lists that cannot be read, since when ==");
        Instant real = Instant.now();
        JSONObject unread = new JSONObject().put("ok", false).put("error", "network").put("url", "https://www.cloudflare.com/ips-v4")
                .put("detail", "HttpConnectTimeoutException");
        Files.writeString(CloudflareRanges.STATE, new JSONObject().put("v4", new JSONArray(v4())).put("v6", new JSONArray(v6()))
                .put("lastCheck", new JSONObject(unread.toString()).put("checkedAt", real.toString())).put("failingSince", real.toString()).toString());
        check("a new server whose first check failed today: nothing for the report yet (it said \"for three days\" on day one)",
                CloudflareRanges.problem() == null);
        String fourDays = real.minus(Duration.ofDays(4)).toString();
        Files.writeString(CloudflareRanges.STATE, new JSONObject().put("v4", new JSONArray(v4())).put("v6", new JSONArray(v6()))
                .put("lastCheck", new JSONObject(unread.toString()).put("checkedAt", real.toString())).put("failingSince", fourDays).toString());
        JSONObject p = CloudflareRanges.problem();
        check("  failing for four days: a line for the report, with since when", p != null && fourDays.equals(p.optString("failingSince")));
        Files.delete(CloudflareRanges.STATE);
        CloudflareRanges.reload();

        System.out.println("\n== The web part reads its copy, and reads it again when it changes ==");
        Path state = CloudflareRanges.STATE;
        CloudflareRanges.STATE = dir.resolve("not-readable-here.json");
        List<String> copy4 = v4();
        copy4.add("198.51.100.0/24");
        Files.writeString(CloudflareRanges.PUBLISHED, CloudflareRanges.tableText(new CloudflareRanges.Ranges(copy4, v6())));
        CloudflareRanges.reload();
        check("without the state (the web part cannot read it), the list is the root part's copy",
                CloudflareRanges.v4().equals(copy4) && CloudflareRanges.v6().equals(v6()) && TrustedProxy.isCloudflare("198.51.100.7"));
        Files.writeString(CloudflareRanges.PUBLISHED, CloudflareRanges.tableText(new CloudflareRanges.Ranges(v4(), v6())));
        Files.setLastModifiedTime(CloudflareRanges.PUBLISHED, java.nio.file.attribute.FileTime.from(Instant.now().plusSeconds(5)));
        check("the copy changes: the web part follows it without a restart",
                CloudflareRanges.v4().equals(v4()) && !TrustedProxy.isCloudflare("198.51.100.7"));
        Files.delete(CloudflareRanges.PUBLISHED);
        CloudflareRanges.reload();
        check("no copy either: the ranges written in the code", CloudflareRanges.v4().equals(v4()));
        CloudflareRanges.STATE = state;

        System.out.println("\n== The panel's name through Cloudflare ==");
        check("Cloudflare's addresses: yes", CloudflareRanges.allCloudflare(List.of(InetAddress.getByName("104.16.1.1"),
                InetAddress.getByName("2606:4700::6810:101"))));
        check("one address that is not Cloudflare's: no", !CloudflareRanges.allCloudflare(List.of(InetAddress.getByName("104.16.1.1"),
                InetAddress.getByName("203.0.113.10"))));
        check("no address: no", !CloudflareRanges.allCloudflare(List.of()));
        check("an address is not a name: no", !CloudflareRanges.nameGoesThroughCloudflare("104.16.1.1")
                && !CloudflareRanges.nameGoesThroughCloudflare("") && !CloudflareRanges.nameGoesThroughCloudflare(null));
        check("a name that does not resolve: no", !CloudflareRanges.nameGoesThroughCloudflare("nothing.invalid"));
        check("  and \"not known\", so pf keeps what it has (a DNS that does not answer is not a name that changed)",
                CloudflareRanges.throughCloudflare("nothing.invalid") == null && Boolean.FALSE.equals(CloudflareRanges.throughCloudflare("104.16.1.1")));
    }
}
