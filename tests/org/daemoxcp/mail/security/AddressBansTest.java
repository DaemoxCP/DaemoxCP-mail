package org.daemoxcp.mail.security;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.daemoxcp.mail.util.Shell;
import org.json.JSONObject;

/**
 * The bans by hand of the Fail2ban page (AddressBans, Fail2banBans.ban and unban): each for as long as it was asked.
 *
 * <ol>
 * <li>Added, changed, ended by the clock: the file, pf's table, the panel and the webmail together.</li>
 * <li>The file of before 28/12/2026, and one changed by hand: no ban is lost, no line touched that did not change.</li>
 * <li>pf or the web part that does not follow: put back at the next look.</li>
 * <li>Many at once: none is lost.</li>
 * <li>fail2ban's list with its times; what the page is told; who must not be banned.</li>
 * <li>As root on FreeBSD: a real pf table, with its comments, a network and an IPv6 one; pf.conf's way too.</li>
 * </ol>
 * A file, a table and a clock of its own; nothing of the server is changed. On the FreeBSD VM:
 *   java -cp "tests:&lt;dir&gt;/daemoxcp-mail.jar" org.daemoxcp.mail.security.AddressBansTest
 */
public class AddressBansTest {

    static int failed = 0, passed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (ok) passed++; else failed++;
    }

    static Instant now = Instant.parse("2026-12-28T10:00:00Z");
    static List<String> kernel = List.of();
    static String pfSays = null, visitorsSay = null;
    static final List<String> LOADED = new ArrayList<>(), KILLED = new ArrayList<>();
    static final List<List<String>> REFUSED = new ArrayList<>();
    static java.util.TreeSet<Integer> left = new java.util.TreeSet<>();
    static String states = "";

    static String file() throws Exception { return new String(Files.readAllBytes(AddressBans.file), StandardCharsets.ISO_8859_1); }

    static void put(String text) throws Exception { Files.write(AddressBans.file, text.getBytes(StandardCharsets.ISO_8859_1)); }

    static List<String> addresses() { return AddressBans.list().stream().map(BanList.Ban::address).toList(); }

    static String refusal(Fail2banBans bans, String address, long seconds, String note, String you) throws Exception {
        try {
            return "banned " + bans.ban(address, seconds, note, you, Set.of("192.0.2.1", "2001:db8:9:0:0:0:0:1"));
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    static String text(String key, String name, Object value) { return org.daemoxcp.mail.i18n.I18n.tr(key, java.util.Map.of(name, value)); }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("address-bans-");
        try {
            AddressBans.file = dir.resolve("data/permaban.list");
            AddressBans.clock = () -> now;
            AddressBans.visitors = list -> { REFUSED.add(list); return visitorsSay; };
            AddressBans.pf = lines -> {
                LOADED.add(lines);
                if (pfSays == null) kernel = lines.lines().filter(l -> !l.isBlank()).toList();
                return pfSays;
            };
            AddressBans.held = () -> kernel;
            AddressBans.pfctl = arguments -> {
                KILLED.add(String.join(" ", arguments));
                return states;
            };
            PfPolicy.bansLeaveOpen = () -> left;
            byTheClock();
            ofBeforeAndByHand(dir);
            notFollowed();
            together();
            fail2ban();
            if ("root".equals(System.getProperty("user.name")) && System.getProperty("os.name").contains("FreeBSD")) realPf(dir);
        } finally {
            Shell.run(Duration.ofSeconds(30), "rm", "-rf", dir.toString());
        }
        System.out.println("\n" + (failed == 0 ? "ALL OK (" + passed + " checks)" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }

    static void byTheClock() throws Exception {
        System.out.println("== 1. For as long as it was asked");
        AddressBans.refresh(false);
        check("the file made, with its comment, root's and its group's only", file().equals(AddressBans.HEAD)
                && PosixFilePermissions.toString(Files.getPosixFilePermissions(AddressBans.file)).equals("rw-r-----"));
        check("  nobody banned: pf's table emptied once, then not asked again", LOADED.equals(List.of("\n")) && looks() == 1);
        check("banned for an hour", AddressBans.add("203.0.113.5", 3600, "tries every night") == null
                && file().equals(AddressBans.HEAD + "203.0.113.5  # until 2026-12-28T11:00:00Z; since 2026-12-28T10:00:00Z; tries every night\n"));
        check("  pf has it, the panel and the webmail refuse it, its connections end", kernel.equals(List.of("203.0.113.5"))
                && REFUSED.getLast().equals(List.of("203.0.113.5")) && KILLED.equals(List.of("-k 203.0.113.5")));
        KILLED.clear();
        left.add(22);
        states = """
                all tcp 192.0.2.1:993 <- 203.0.113.5:50012       ESTABLISHED:ESTABLISHED
                   id: aa01000000000000 creatorid: 12345678
                all tcp 192.0.2.1:22 <- 203.0.113.5:50013       ESTABLISHED:ESTABLISHED
                   id: aa02000000000000 creatorid: 12345678
                """;
        AddressBans.add("203.0.113.5", 3600, "tries every night");
        check("  with SSH left out: every connection but the ones to sshd", KILLED.equals(List.of("-ss -vv", "-k id -k aa01000000000000")));
        left.clear();
        AddressBans.add("2001:db8:1:2::/64", 60, "");
        AddressBans.add("198.51.100.0/24", 0, "");
        check("a network, an IPv6 one, one for ever", addresses().equals(List.of("203.0.113.5", "2001:db8:1:2::/64", "198.51.100.0/24"))
                && AddressBans.list().getLast().until() == null);
        AddressBans.add("203.0.113.5", 7200, "");
        check("the same address again takes the new time, in its place", file().contains(AddressBans.HEAD.lines().toList().getLast() + "\n203.0.113.5  # until 2026-12-28T12:00:00Z; since 2026-12-28T10:00:00Z\n2001:db8"));
        now = now.plusSeconds(59);
        check("a second before its end, still out", looks() == LOADED.size() && kernel.size() == 3);
        now = now.plusSeconds(1);
        check("at its end the page no longer shows it", addresses().size() == 2);
        AddressBans.refresh(false);
        check("  the look takes it out of the file, of pf and of the web part", !file().contains("2001:db8:1") && kernel.size() == 2 && REFUSED.getLast().size() == 2);
        check("ended by hand", AddressBans.remove("198.51.100.0/24") && kernel.equals(List.of("203.0.113.5")) && !file().contains("198.51.100"));
        check("  one that is not there", !AddressBans.remove("198.51.100.0/24"));
        now = now.plusSeconds(7200);
        AddressBans.refresh(false);
        check("with nobody left only the comment stays", file().equals(AddressBans.HEAD) && kernel.isEmpty() && REFUSED.getLast().isEmpty());
        now = Instant.parse("2026-12-28T10:00:00Z");
    }

    static int looks() throws Exception {
        AddressBans.refresh(false);
        AddressBans.refresh(false);
        return LOADED.size();
    }

    static void ofBeforeAndByHand(Path dir) throws Exception {
        System.out.println("\n== 2. The file of before, and one changed by hand");
        // As the versions until 1.0.9 wrote it, its dash in UTF-8
        String old = new String("# Permaban list \u2014 managed by DaemoxCP Mail\n# The IPs in here are loaded into the pf table <permaban>\n# and blocked with the rule: block in quick from <permaban>\n\n".getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        String gone = "# not an address, left out by the panel: abc:def\n";
        put(old + "203.0.113.7\n" + gone + "2001:db8:5:6::9\n203.0.113.8\n");
        AddressBans.refresh(false);
        check("the permanent bans of before go on, for ever", addresses().equals(List.of("203.0.113.7", "2001:db8:5:6::/64", "203.0.113.8"))
                && AddressBans.list().stream().allMatch(b -> b.until() == null));
        check("  under today's comment, their lines as they were, the IPv6 one as pf is to read it at the machine's start", file().equals(AddressBans.HEAD + "203.0.113.7\n" + gone + "2001:db8:5:6::/64\n203.0.113.8\n"));
        check("  in pf an IPv6 one with its whole /64", kernel.contains("2001:db8:5:6::/64"));
        check("one of them ended from the page", AddressBans.remove("2001:db8:5:6::/64") && file().equals(AddressBans.HEAD + "203.0.113.7\n" + gone + "203.0.113.8\n"));

        String hand = "# mine: perch\u00e9\n203.0.113.9 # a scanner; ticket (12)\n\n10.0.0.0/8\n203.0.113.300\n  198.51.100.0/24   # until 2026-12-28T10:30:00Z\n";
        put(hand);
        AddressBans.refresh(false);
        check("a hand's lines count, a comment is the note", addresses().equals(List.of("203.0.113.9", "198.51.100.0/24")));
        check("  what is no ban becomes a comment, every other byte stays", file().equals(hand.replace("10.0.0.0/8", "# not a ban, left out: 10.0.0.0/8").replace("203.0.113.300", "# not a ban, left out: 203.0.113.300")));
        check("  and is said", AddressBans.strange().equals(List.of("10.0.0.0/8", "203.0.113.300")));
        String before = file();
        AddressBans.add("203.0.113.10", 60, "");
        check("a ban from the page leaves them all as they are", file().startsWith(before) && file().substring(before.length()).startsWith("203.0.113.10  # until "));
        Path elsewhere = dir.resolve("elsewhere.list");
        Files.writeString(elsewhere, "203.0.113.50\n");
        Files.delete(AddressBans.file);
        Files.createSymbolicLink(AddressBans.file, elsewhere);
        AddressBans.add("203.0.113.51", 0, "");
        check("a link is followed, as pf does: nothing of its file is lost", Files.isSymbolicLink(AddressBans.file)
                && Files.readString(elsewhere).startsWith("203.0.113.50\n203.0.113.51  # for ever"));
        Files.delete(AddressBans.file);
        AddressBans.refresh(false);
        check("the file taken away frees everybody, and is made again: pf.conf names it", addresses().isEmpty() && kernel.isEmpty() && file().equals(AddressBans.HEAD));
        AddressBans.add("203.0.113.52", 0, "");
        Files.writeString(AddressBans.file, "");
        AddressBans.refresh(false);
        check("emptied by hand, or made empty by the installation: nobody is banned, and it says what it is for", addresses().isEmpty() && kernel.isEmpty() && file().equals(AddressBans.HEAD));
    }

    static void notFollowed() throws Exception {
        System.out.println("\n== 3. What does not follow is put back");
        AddressBans.add("203.0.113.5", 0, "");
        int before = LOADED.size();
        check("all as it must be: nothing done", looks() == before);
        kernel = List.of();
        AddressBans.refresh(false);
        check("pf's table emptied: filled again", LOADED.size() == before + 1 && kernel.equals(List.of("203.0.113.5")));
        kernel = List.of("203.0.113.5", "203.0.113.6");
        AddressBans.refresh(false);
        check("an address more than the list's: put back too", kernel.equals(List.of("203.0.113.5")));
        kernel = null;
        before = LOADED.size();
        AddressBans.refresh(false);
        check("pf without the rule: nothing to fill, the page says it", LOADED.size() == before);
        kernel = List.of();
        pfSays = "pfctl: /dev/pf: No such file or directory";
        AddressBans.add("203.0.113.6", 0, "");
        check("pf off: the panel and the webmail refuse it all the same", REFUSED.getLast().contains("203.0.113.6"));
        pfSays = null;
        AddressBans.refresh(false);
        check("  on again: filled at the next look", kernel.size() == 2);
        visitorsSay = "no space left on device";
        AddressBans.remove("203.0.113.6");
        before = REFUSED.size();
        visitorsSay = null;
        AddressBans.refresh(false);
        check("the web part that did not get the list gets it at the next look", REFUSED.size() == before + 1 && REFUSED.getLast().equals(List.of("203.0.113.5")));
        AddressBans.refresh(false);
        check("  and once", REFUSED.size() == before + 1);
        AddressBans.remove("203.0.113.5");
    }

    static void together() throws Exception {
        System.out.println("\n== 4. Many at once");
        try (var exec = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 1; i <= 60; i++) {
                String a = "192.0.2." + i;
                exec.submit(() -> AddressBans.add(a, 0, ""));
                exec.submit(() -> { AddressBans.refresh(false); return null; });
            }
        }
        check("sixty bans while the look runs: none is lost", addresses().size() == 60 && kernel.size() == 60);
        put("");
        AddressBans.refresh(false);
    }

    static void fail2ban() throws Exception {
        System.out.println("\n== 5. fail2ban's list, the page, who must not be banned");
        List<Fail2banBans.Banned> list = Fail2banBans.list("postfix-auth", "203.0.113.20 \t2026-12-28 12:00:00 + 3600 = 2026-12-28 13:00:00\n"
                + "2001:db8::20 \t2026-12-28 12:00:00 + -1 = 9999-12-31 23:59:59\n", ZoneId.of("Europe/Rome"));
        check("its times are the server's own", list != null && list.getFirst().equals(new Fail2banBans.Banned("203.0.113.20", "postfix-auth",
                Instant.parse("2026-12-28T11:00:00Z"), Instant.parse("2026-12-28T12:00:00Z"), "")));
        check("  -1 is for ever", list != null && list.getLast().until() == null);
        check("  a line that is not understood: not read, never nobody", Fail2banBans.list("x", "Sorry but the jail 'x' does not exist\n", ZoneId.of("UTC")) == null);
        check("  no line: nobody", Fail2banBans.list("x", "\n", ZoneId.of("UTC")).isEmpty());

        // A manager with no fail2ban at all: the bans by hand work without it
        Fail2banManager alone = new Fail2banManager() {
            @Override public boolean isInstalled() { return false; }
        };
        check("banned without fail2ban, in its one form", refusal(alone.bans, "2001:DB8:7::1", 600, "x", "203.0.113.200").equals("banned 2001:db8:7::/64"));
        JSONObject page = AddressBans.page(alone);
        JSONObject first = page.getJSONArray("bans").getJSONObject(0);
        check("  the page is told who, by whom, since when and until when", first.getString("address").equals("2001:db8:7::/64") && first.getString("jail").isEmpty()
                && first.getString("note").equals("x") && first.getString("since").equals("2026-12-28T10:00:00Z") && first.getString("until").equals("2026-12-28T10:10:00Z")
                && !page.getBoolean("installed") && !page.getBoolean("running") && page.getJSONArray("notRead").isEmpty());
        check("whoever asks is not banned", refusal(alone.bans, "203.0.113.200", 60, "", "203.0.113.200").equals(text("server.guard.not.you", "address", "203.0.113.200")));
        check("  nor the network they are in", refusal(alone.bans, "203.0.113.0/24", 60, "", "203.0.113.200").equals(text("server.guard.not.you", "address", "203.0.113.0/24")));
        check("this server is not", refusal(alone.bans, "192.0.2.1", 60, "", "203.0.113.200").equals(text("server.guard.not.server", "address", "192.0.2.1")));
        check("  nor its IPv6", refusal(alone.bans, "2001:db8:9::1", 60, "", "203.0.113.200").equals(text("server.guard.not.server", "address", "2001:db8:9::/64")));
        check("Cloudflare is not", refusal(alone.bans, "104.16.0.1", 60, "", "203.0.113.200").equals(text("server.guard.not.proxies", "address", "104.16.0.1")));
        check("the machine itself is not", refusal(alone.bans, "127.0.0.1", 60, "", "203.0.113.200").equals(text("server.guard.not.nobodys", "address", "127.0.0.1")));
        for (long seconds : new long[]{-1, 59, 31_536_001})
            check(seconds + " seconds: no", refusal(alone.bans, "203.0.113.5", seconds, "", "").equals(org.daemoxcp.mail.i18n.I18n.tr("server.guard.lasts")));
        check("a note with a line's end: no", refusal(alone.bans, "203.0.113.5", 60, "a\n203.0.113.200", "").equals(org.daemoxcp.mail.i18n.I18n.tr("server.guard.note")));
        for (String bad : new String[]{"", "example.net", "203.0.113.5/24", "10.0.0.0/8", "203.0.113.5 203.0.113.6", "203.0.113.5\n"})
            check("[" + bad.strip() + "]: no", !refusal(alone.bans, bad, 60, "", "").startsWith("banned"));
        check("nothing of these reached the list", addresses().equals(List.of("2001:db8:7::/64")));
        String said = "";
        try { alone.bans.unban("203.0.113.5"); } catch (IllegalArgumentException e) { said = e.getMessage(); }
        check("the end of a ban that is not there: said", said.equals(org.daemoxcp.mail.i18n.I18n.tr("server.guard.notBanned")));
        AddressBans.add("198.51.100.0/24", 0, "");
        AddressBans.add("198.51.100.9", 0, "");
        check("an address let in whose network is still out: the network is said", alone.bans.unban("198.51.100.9").equals(List.of("198.51.100.0/24")));
        check("  the network too, nothing keeps it out", alone.bans.unban("198.51.100.0/24").isEmpty());
        alone.bans.unban("2001:db8:7::/64");
    }

    static void realPf(Path dir) throws Exception {
        System.out.println("\n== 6. A real pf table");
        AddressBans.table = "probe_bans_" + ProcessHandle.current().pid();
        try {
            String text = "203.0.113.5  # until 2026-12-28T11:00:00Z; since 2026-12-28T10:00:00Z; every night\n2001:db8:1:2::/64  # for ever\nexample.net\n198.51.100.0/24 # x\n";
            put(text);
            Path conf = dir.resolve("probe.conf");
            Files.writeString(conf, "table <" + AddressBans.table + "> persist file \"" + AddressBans.file + "\"\nblock in quick from <" + AddressBans.table + ">\npass all\n");
            put("203.0.113.300\n" + text.replace("example.net\n", ""));
            check("pf refuses the whole pf.conf for one wrong line", !Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-nf", conf.toString()).success());
            AddressBans.pf = lines -> {
                Shell.Result r = Shell.runWithInput(Duration.ofSeconds(20), lines, "/sbin/pfctl", "-t", AddressBans.table, "-T", "replace", "-f", "-");
                return r.success() ? null : r.outputTrim();
            };
            AddressBans.prepare();
            check("put in order it takes it, notes and all", Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-nf", conf.toString()).success());
            put(text);
            AddressBans.refresh(true);
            String shown = Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", AddressBans.table, "-T", "show").output().replaceAll("\\s+", " ").strip();
            check("the table: the three, and no name looked up (" + shown + ")", shown.equals("198.51.100.0/24 203.0.113.5 2001:db8:1:2::/64"));
            put("");
            AddressBans.refresh(true);
            check("  emptied with the file", Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", AddressBans.table, "-T", "show").output().isBlank());
        } finally {
            Shell.run(Duration.ofSeconds(30), "/sbin/pfctl", "-t", AddressBans.table, "-T", "kill");
        }
    }
}
