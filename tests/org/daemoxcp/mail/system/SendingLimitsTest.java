package org.daemoxcp.mail.system;

import org.daemoxcp.mail.database.MailDatabase;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The sending limits (SendingLimits): the panel as Postfix's policy service. Without Postfix: the decision and its
 * counting, which limit applies to a mailbox (its own, none at all, the global one), the reading of a request, the counts kept across a restart, the place in
 * smtpd_data_restrictions; and a real Unix socket with several requests on one connection, as Postfix sends them. The
 * real mail is in sending-limits-browser-test.js, on the test machine.
 *
 *   java -cp "tests:daemoxcp-mail.jar" org.daemoxcp.mail.system.SendingLimitsTest
 */
public class SendingLimitsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static Map<String, String> req(String user, int recipients, String state) {
        Map<String, String> a = new HashMap<>();
        a.put("request", "smtpd_access_policy");
        a.put("protocol_state", state);
        if (user != null) a.put("sasl_username", user);
        a.put("recipient_count", String.valueOf(recipients));
        return a;
    }

    static MailDatabase.RateLimit row(String type, String email, int hour, int day, int recipients, boolean enabled) {
        MailDatabase.RateLimit r = new MailDatabase.RateLimit();
        r.targetType = type;
        r.targetName = email;
        r.maxPerHour = hour;
        r.maxPerDay = day;
        r.maxRecipients = recipients;
        r.enabled = enabled;
        return r;
    }

    public static void main(String[] args) throws Exception {
        long t = 1_800_000_000L;

        System.out.println("== Which limit applies ==");
        Function<String, SendingLimits.Limit> lim = SendingLimits.limitsOf(List.of(
                row("global", "Global", 50, 500, 50, true),
                row("mailbox", "Busy@Example.test", 3, 5, 2, true),
                row("mailbox", "off@example.test", 1, 1, 1, false)));
        check("a mailbox with its own active limit: its own (any case)", new SendingLimits.Limit(3, 5, 2).equals(lim.apply("busy@example.test")));
        check("its own limit off: the global one", new SendingLimits.Limit(50, 500, 50).equals(lim.apply("off@example.test")));
        check("no limit of its own: the global one", new SendingLimits.Limit(50, 500, 50).equals(lim.apply("other@example.test")));
        check("no global saved and none of its own: no limit",
                SendingLimits.limitsOf(List.of(row("mailbox", "a@example.test", 1, 1, 1, true))).apply("b@example.test") == null);

        System.out.println("\n== What is not counted ==");
        SendingLimits.Counter c = new SendingLimits.Counter();
        check("not a policy request: DUNNO", "DUNNO".equals(SendingLimits.decide(Map.of("request", "other"), lim, c, t)));
        check("not at DATA (RCPT, END-OF-MESSAGE): DUNNO", "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 1, "RCPT"), lim, c, t))
                && "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 1, "END-OF-MESSAGE"), lim, c, t)));
        check("incoming mail (no sasl_username): DUNNO", "DUNNO".equals(SendingLimits.decide(req(null, 9, "DATA"), lim, c, t))
                && "DUNNO".equals(SendingLimits.decide(req("", 9, "DATA"), lim, c, t)));
        check("none of these counted", c.since("busy@example.test", 0) == 0);

        System.out.println("\n== Per message, per hour, per day ==");
        String tooMany = SendingLimits.decide(req("busy@example.test", 3, "DATA"), lim, c, t);
        check("more recipients than its maximum: 550 5.5.3 (" + tooMany + ")", tooMany.startsWith("550 5.5.3") && tooMany.contains("at most 2"));
        check("and not counted", c.since("busy@example.test", 0) == 0);
        check("2 recipients: DUNNO, 2 counted", "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 2, "DATA"), lim, c, t))
                && c.since("busy@example.test", t - 3_600) == 2);
        String hour = SendingLimits.decide(req("Busy@Example.test", 2, "DATA"), lim, c, t + 10);
        check("2 more in the same hour (4 > 3): 450 4.7.1, per hour (" + hour + ")", hour.startsWith("450 4.7.1") && hour.contains("per hour"));
        check("1 more: DUNNO (3)", "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c, t + 20)));
        check("then 1: refused", SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c, t + 30).startsWith("450"));
        check("an hour later: 2 more go (5 in the day)", "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 2, "DATA"), lim, c, t + 3_601)));
        String day = SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c, t + 3_700);
        check("then the day is full (6 > 5): 450, per day (" + day + ")", day.startsWith("450 4.7.1") && day.contains("per day"));
        check("the next day: it goes again", "DUNNO".equals(SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c, t + 86_401 + 3_601)));
        check("a bad recipient_count counts as 1", "DUNNO".equals(SendingLimits.decide(Map.of("request", "smtpd_access_policy",
                "protocol_state", "DATA", "sasl_username", "x@example.test", "recipient_count", "lots"), lim, c, t)) && c.since("x@example.test", 0) == 1);

        System.out.println("\n== Counted without a limit ==");
        SendingLimits.Counter free = new SendingLimits.Counter();
        Function<String, SendingLimits.Limit> none = u -> null;
        check("no limit at all: DUNNO, and its recipients counted all the same",
                "DUNNO".equals(SendingLimits.decide(req("noreply@site.test", 3, "DATA"), none, free, t)) && free.since("noreply@site.test", 0) == 3);
        check("incoming mail still not counted", "DUNNO".equals(SendingLimits.decide(req(null, 4, "DATA"), none, free, t))
                && free.usage(t).keySet().equals(java.util.Set.of("noreply@site.test")));

        System.out.println("\n== Refusals said ==");
        SendingLimits.Counter c3 = new SendingLimits.Counter();
        List<SendingLimits.Refusal> seen = new java.util.ArrayList<>();
        SendingLimits.decide(req("busy@example.test", 3, "DATA"), lim, c3, seen::add, t);
        check("too many recipients: said, with its limit and the recipients (" + seen + ")",
                seen.equals(List.of(new SendingLimits.Refusal("busy@example.test", "recipients", 2, 3))));
        SendingLimits.decide(req("busy@example.test", 2, "DATA"), lim, c3, seen::add, t);
        check("a message that goes: nothing said", seen.size() == 1);
        SendingLimits.decide(req("busy@example.test", 2, "DATA"), lim, c3, seen::add, t + 10);
        check("over the hour: said, per hour, its limit 3 (" + seen.get(seen.size() - 1) + ")",
                seen.size() == 2 && seen.get(1).equals(new SendingLimits.Refusal("busy@example.test", "hour", 3, 2)));
        SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c3, seen::add, t + 20);
        SendingLimits.decide(req("busy@example.test", 2, "DATA"), lim, c3, seen::add, t + 3_601);
        SendingLimits.decide(req("busy@example.test", 1, "DATA"), lim, c3, seen::add, t + 3_700);
        check("over the day: said, per day, its limit 5 (" + seen.get(seen.size() - 1) + ")",
                seen.size() == 3 && seen.get(2).equals(new SendingLimits.Refusal("busy@example.test", "day", 5, 1)));
        SendingLimits.Counter refusals = new SendingLimits.Counter();
        refusals.add("a@example.test", t - 50, 1);
        refusals.add("a@example.test", t - 5, 2);
        check("the latest refusal of a mailbox, 0 for one never refused", refusals.last("a@example.test") == t - 5 && refusals.last("b@example.test") == 0);

        System.out.println("\n== A mailbox left without any limit (no_limit, 20/12/2026) ==");
        MailDatabase.RateLimit free1 = row("mailbox", "NoReply@Site.test", 100, 0, 0, true);
        free1.noLimit = true;
        MailDatabase.RateLimit freeOff = row("mailbox", "old@site.test", 7, 0, 0, false);
        freeOff.noLimit = true;
        Function<String, SendingLimits.Limit> mixed = SendingLimits.limitsOf(List.of(row("global", "Global", 2, 3, 1, true), free1, freeOff));
        check("its limit is none, told above its count (any case)", SendingLimits.Limit.noLimit(100).equals(mixed.apply("noreply@site.test")));
        check("switched off: the global one, not none", new SendingLimits.Limit(2, 3, 1).equals(mixed.apply("old@site.test")));
        check("the others: the global one", new SendingLimits.Limit(2, 3, 1).equals(mixed.apply("x@site.test")));
        SendingLimits.Counter nl = new SendingLimits.Counter();
        List<SendingLimits.Refusal> refusedNl = new java.util.ArrayList<>(), busyNl = new java.util.ArrayList<>();
        boolean allPass = true;
        // 99 messages of 1 recipient, one of 5: far over the global 2 per hour, 3 per day and 1 recipient per message
        for (int i = 0; i < 99; i++)
            allPass &= "DUNNO".equals(SendingLimits.decide(req("noreply@site.test", 1, "DATA"), mixed, nl, refusedNl::add, busyNl::add, t + i));
        check("99 messages in the hour, the global limit 2: every one passes, none refused, nobody told yet (99 of 100)",
                allPass && refusedNl.isEmpty() && busyNl.isEmpty() && nl.since("noreply@site.test", 0) == 99);
        check("5 recipients in one message (the global maximum 1): passes, counted",
                "DUNNO".equals(SendingLimits.decide(req("noreply@site.test", 5, "DATA"), mixed, nl, refusedNl::add, busyNl::add, t + 100))
                        && nl.since("noreply@site.test", 0) == 104);
        check("over its count: still passes, never a refusal, and the administrator told (" + busyNl + ")",
                refusedNl.isEmpty() && busyNl.equals(List.of(new SendingLimits.Refusal("noreply@site.test", "busy", 100, 104))));
        check("the global limit still stops the others", "DUNNO".equals(SendingLimits.decide(req("x@site.test", 1, "DATA"), mixed, nl, t))
                && "DUNNO".equals(SendingLimits.decide(req("x@site.test", 1, "DATA"), mixed, nl, t + 1))
                && SendingLimits.decide(req("x@site.test", 1, "DATA"), mixed, nl, t + 2).startsWith("450"));
        SendingLimits.Counter noLimitCount = new SendingLimits.Counter();
        List<SendingLimits.Refusal> quietBusy = new java.util.ArrayList<>();
        for (int i = 0; i < 300; i++)
            SendingLimits.decide(req("quiet@site.test", 1, "DATA"), u -> SendingLimits.Limit.noLimit(0), noLimitCount, null, quietBusy::add, t + i);
        check("count 0: never told, 300 messages counted", quietBusy.isEmpty() && noLimitCount.since("quiet@site.test", 0) == 300);
        check("a mailbox without a limit is not among those the global limits would stop",
                SendingLimits.wouldStop(List.of(free1), Map.of("noreply@site.test", new int[]{500, 5000}), 2, 3).isEmpty());

        System.out.println("\n== The administrator told once in a while ==");
        Map<String, Long> alerted = new java.util.HashMap<>();
        check("the first time a mailbox is stopped: told", SendingLimits.alertDue(alerted, "a@example.test", t));
        check("a minute later: not again", !SendingLimits.alertDue(alerted, "a@example.test", t + 60));
        check("another mailbox: told", SendingLimits.alertDue(alerted, "b@example.test", t + 60));
        check("a second before 6 hours: not again", !SendingLimits.alertDue(alerted, "a@example.test", t + 6 * 3_600 - 1));
        check("6 hours after: told again", SendingLimits.alertDue(alerted, "a@example.test", t + 6 * 3_600));

        System.out.println("\n== Who global limits would stop ==");
        Map<String, int[]> usage = new java.util.LinkedHashMap<>();
        usage.put("busy@example.test", new int[]{10, 20});
        usage.put("off@example.test", new int[]{6, 6});
        usage.put("quiet@example.test", new int[]{1, 2});
        usage.put("noreply@site.test", new int[]{3, 40});
        List<SendingLimits.Usage> stop = SendingLimits.wouldStop(List.of(row("mailbox", "Busy@Example.test", 3, 5, 2, true),
                row("mailbox", "off@example.test", 1, 1, 1, false), row("global", "Global", 50, 500, 50, true)), usage, 5, 30);
        check("over the hour or the day, without an active limit of its own, most in the day first (" + stop + ")",
                stop.equals(List.of(new SendingLimits.Usage("noreply@site.test", 3, 40), new SendingLimits.Usage("off@example.test", 6, 6))));
        check("exactly at the limit: not stopped", SendingLimits.wouldStop(List.of(), Map.of("a@example.test", new int[]{5, 30}), 5, 30).isEmpty());
        // Put in the opposite order: a sort by the day alone keeps it (c, a, b), by the day and the hour gives b, c, a
        Map<String, int[]> ties = new java.util.LinkedHashMap<>();
        ties.put("c@example.test", new int[]{6, 9});
        ties.put("a@example.test", new int[]{6, 9});
        ties.put("b@example.test", new int[]{8, 9});
        check("the same in the day: more in the hour first, then by name (" + SendingLimits.wouldStop(List.of(), ties, 5, 30) + ")",
                SendingLimits.wouldStop(List.of(), ties, 5, 30).stream().map(SendingLimits.Usage::mailbox).toList()
                        .equals(List.of("b@example.test", "a@example.test", "c@example.test")));

        System.out.println("\n== The notice ==");
        for (String lang : List.of("en", "it")) {
            Map<String, Object> v = Map.of("server", "mail.example.test", "mailbox", "noreply@site.test", "n", 50);
            org.daemoxcp.mail.system.PanelMail.Message m = SendingLimits.alertMessage(lang, "mail.example.test",
                    new SendingLimits.Refusal("noreply@site.test", "hour", 50, 1));
            check(lang + ": the subject names the server and the mailbox (" + m.subject() + ")",
                    m.subject().equals(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.subject", v))
                    && m.subject().contains("mail.example.test") && m.subject().contains("noreply@site.test"));
            check(lang + ": what happened with the limit, what it means for a site, what to do, why it arrives",
                    m.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.what.hour", v)) && m.text().contains("50")
                    && m.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.sites", v))
                    && m.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.todo", v))
                    && m.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.why", v)) && lang.equals(m.lang()));
        }
        org.daemoxcp.mail.system.PanelMail.Message en = SendingLimits.alertMessage("en", "mail.example.test",
                new SendingLimits.Refusal("noreply@site.test", "day", 400, 1));
        check("in English, in words: the daily limit (" + en.text().lines().findFirst().orElse("") + ")",
                en.text().startsWith("noreply@site.test went over its sending limit, 400 messages per day")
                && en.text().contains("A site usually does not"));
        check("the recipients' limit: said as a refusal of that message",
                SendingLimits.alertMessage("en", "s", new SendingLimits.Refusal("a@b.test", "recipients", 2, 3)).text().contains("2 per message"));
        for (String lang : List.of("en", "it")) {
            Map<String, Object> v = Map.of("server", "mail.example.test", "mailbox", "noreply@site.test", "n", 100, "count", 104);
            org.daemoxcp.mail.system.PanelMail.Message b = SendingLimits.alertMessage(lang, "mail.example.test",
                    new SendingLimits.Refusal("noreply@site.test", "busy", 100, 104));
            check(lang + ": the notice of a busy mailbox without a limit: its own subject and words, the counts in it",
                    b.subject().equals(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitBusy.subject", v)) && b.subject().contains("104")
                    && b.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitBusy.what", v))
                    && b.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitBusy.todo", v))
                    && b.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitBusy.why", v))
                    && !b.text().contains(org.daemoxcp.mail.i18n.I18n.t(lang, "mail.limitStop.sites", v)));
        }
        check("in English: nothing was refused, and what to do if it is not the site",
                SendingLimits.alertMessage("en", "s", new SendingLimits.Refusal("a@b.test", "busy", 100, 104)).text()
                        .contains("Nothing was refused") && SendingLimits.alertMessage("en", "s",
                        new SendingLimits.Refusal("a@b.test", "busy", 100, 104)).text().contains("change the password at once"));
        org.daemoxcp.mail.system.PanelMail.Message odd = SendingLimits.alertMessage("en", "mail.example.test",
                new SendingLimits.Refusal("a<b>@site.test", "hour", 5, 1));
        check("in the HTML a name is text, not markup", odd.html().contains("a&lt;b&gt;@site.test") && !odd.html().contains("<b>"));

        System.out.println("\n== Kept across a restart ==");
        SendingLimits.Counter a = new SendingLimits.Counter();
        a.add("a@example.test", t - 100, 2);
        a.add("a@example.test", t - 90_000, 7);
        a.add("b@example.test", t - 10, 1);
        String dump = a.dump(t);
        SendingLimits.Counter b = new SendingLimits.Counter();
        b.load(dump + "junk line\nx@example.test 12 1\nlong@example.test " + (t + 99_999) + " 3\n", t);
        check("the dump leaves out what is older than 24 hours, even out of order", !dump.contains(String.valueOf(t - 90_000)));
        check("what is younger than 24 hours comes back (" + dump.trim().replace('\n', ',') + ")",
                b.since("a@example.test", 0) == 2 && b.since("b@example.test", 0) == 1);
        check("junk lines, old or future times: skipped", b.since("x@example.test", 0) == 0 && b.since("long@example.test", 0) == 0);
        check("nothing to save after a load", !b.dirty());

        System.out.println("\n== Reading a request ==");
        Map<String, String> r = SendingLimits.read(new BufferedReader(new StringReader("request=smtpd_access_policy\nsasl_username=a@b\n\n")));
        check("name=value lines up to an empty one", r != null && "a@b".equals(r.get("sasl_username")));
        check("a line over " + SendingLimits.MAX_LINE + " characters: the connection ends",
                SendingLimits.read(new BufferedReader(new StringReader("a=" + "x".repeat(SendingLimits.MAX_LINE) + "\n\n"))) == null);
        check("a name that is not lowercase letters and _: refused", SendingLimits.read(new BufferedReader(new StringReader("A-b=1\n\n"))) == null
                && SendingLimits.read(new BufferedReader(new StringReader("=1\n\n"))) == null);
        check("more than " + SendingLimits.MAX_ATTRIBUTES + " attributes: refused",
                SendingLimits.read(new BufferedReader(new StringReader("a=1\n".repeat(1) + attrs(SendingLimits.MAX_ATTRIBUTES + 1) + "\n"))) == null);
        check("the end of the connection: null", SendingLimits.read(new BufferedReader(new StringReader(""))) == null);

        System.out.println("\n== Postfix ==");
        check("empty smtpd_data_restrictions: just the question", SendingLimits.POLICY.equals(SendingLimits.withPolicy("")));
        check("other rules: the question first", (SendingLimits.POLICY + ", reject_unauth_pipelining").equals(SendingLimits.withPolicy("reject_unauth_pipelining")));
        check("already there: the same", SendingLimits.withPolicy(SendingLimits.POLICY).equals(SendingLimits.POLICY));
        check("with the panel stopped the mail passes (default_action=DUNNO)", SendingLimits.POLICY.contains("default_action=DUNNO"));

        System.out.println("\n== A real socket, several requests on one connection ==");
        Path dir = Files.createTempDirectory("sending-limits-test");
        Path sock = dir.resolve("policy");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));
            Thread th = new Thread(() -> { try { SendingLimits.serve(server.accept()); } catch (Exception ignored) { } });
            th.start();
            try (SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                ch.connect(UnixDomainSocketAddress.of(sock));
                BufferedReader in = new BufferedReader(new InputStreamReader(Channels.newInputStream(ch), StandardCharsets.US_ASCII));
                ch.write(ByteBuffer.wrap("request=smtpd_access_policy\nprotocol_state=RCPT\n\n".getBytes(StandardCharsets.US_ASCII)));
                String first = in.readLine(), blank1 = in.readLine();
                ch.write(ByteBuffer.wrap("request=smtpd_access_policy\nprotocol_state=DATA\nrecipient_count=1\n\n".getBytes(StandardCharsets.US_ASCII)));
                String second = in.readLine(), blank2 = in.readLine();
                check("first answer, then an empty line (" + first + ")", "action=DUNNO".equals(first) && "".equals(blank1));
                check("second answer on the same connection (" + second + ")", "action=DUNNO".equals(second) && "".equals(blank2));
            }
            th.join(5000);
        } finally {
            Files.deleteIfExists(sock);
            Files.deleteIfExists(dir);
        }

        System.out.println("\n== The start's test query, with a limit ==");
        Path quietDir = Files.createTempDirectory("sending-limits-quiet");
        Path quiet = quietDir.resolve("policy");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(quiet));
            // Accepts and never answers: before 15/12/2026 the query waited for ever, and with it the root part's start
            Thread th = new Thread(() -> { try (SocketChannel held = server.accept()) { Thread.sleep(10_000); } catch (Exception ignored) { } });
            th.setDaemon(true);
            th.start();
            long t0 = System.nanoTime();
            // Given up by the test itself after 8 s: a query with no limit makes it fail rather than hang
            java.util.concurrent.FutureTask<String> call = new java.util.concurrent.FutureTask<>(
                    () -> SendingLimits.ask(quiet, Map.of("request", "smtpd_access_policy"), java.time.Duration.ofSeconds(1)));
            Thread caller = new Thread(call);
            caller.setDaemon(true);
            caller.start();
            String silent;
            try {
                silent = call.get(8, java.util.concurrent.TimeUnit.SECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                silent = "(still waiting after 8 s)";
            }
            long ms = (System.nanoTime() - t0) / 1_000_000;
            check("a service that does not answer: given up after the limit (" + silent + ", " + ms + " ms)",
                    silent.startsWith("(no answer within") && ms >= 900 && ms < 4000);
            th.interrupt();
        } finally {
            Files.deleteIfExists(quiet);
        }
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(quiet));
            Thread th = new Thread(() -> { try { SendingLimits.serve(server.accept()); } catch (Exception ignored) { } });
            th.start();
            String answered = SendingLimits.ask(quiet, Map.of("request", "smtpd_access_policy", "protocol_state", "DATA", "recipient_count", "1"),
                    java.time.Duration.ofSeconds(5));
            check("the service answering: its answer (" + answered + ")", "action=DUNNO".equals(answered));
            th.join(5000);
        } finally {
            Files.deleteIfExists(quiet);
        }
        String missing = SendingLimits.ask(quiet, Map.of("request", "smtpd_access_policy"), java.time.Duration.ofSeconds(1));
        check("no socket: the error's name, at once (" + missing + ")", missing.startsWith("(") && !missing.startsWith("(no answer"));
        Files.deleteIfExists(quietDir);

        System.out.println("\n== At the panel's start ==");
        String boot = Files.readString(Path.of("src/main/java/org/daemoxcp/mail/webserver/BootSequence.java"));
        int first = boot.indexOf("SendingLimits.start()"), repairs = boot.indexOf("ensureAtBoot("), places = boot.indexOf("HandPlaces.tend(");
        check("the service begins after the database's columns and before any repair", first > boot.indexOf("ensureSchemaUpgrades();") && first < repairs && first < places);

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        if (failed > 0) System.exit(1);
    }

    static String attrs(int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append("a").append((char) ('a' + i % 26)).append("_").append("x".repeat(i / 26)).append("=1\n");
        return sb.toString();
    }
}
