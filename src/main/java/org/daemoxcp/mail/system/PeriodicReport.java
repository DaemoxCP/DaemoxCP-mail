package org.daemoxcp.mail.system;

import org.json.JSONArray;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONObject;
import org.daemoxcp.mail.Main;
import org.daemoxcp.mail.util.Shell;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.TemporalAdjusters;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The periodic report that the panel sends to itself.
 *
 * Why it exists: the panel's tabs say everything, but only to whoever opens them. A server that
 * works is almost never opened, and the things to do - a vulnerability that finally has a
 * fix, a certificate about to expire, a release that goes out of support - arrive without
 * anyone watching.
 *
 * Three principles:
 *
 *  1. WHAT THERE IS TO DO GOES AT THE TOP, not the status. If there is nothing to do, the email
 *     says so in one line: a report that always looks the same stops being read, and the
 *     day it contains something nobody notices.
 *  2. SENDING GOES THROUGH POSTFIX, with ITS sendmail(1): not with the first sendmail in the
 *     PATH, which on FreeBSD is mailwrapper and hands over to dma (see postfixSendmail). The
 *     panel runs ON the mail server: no SMTP credentials to guard, no configuration that
 *     could diverge, and the message goes out DKIM-signed like any other.
 *  3. THE OUTCOME IS VERIFIED. sendmail accepts the message and returns 0 even when the
 *     delivery will fail later, and it also returned 0 when the message did not go through
 *     Postfix at all. So the panel follows the message in the mail log, by its Message-ID,
 *     and records what the recipient's server answered: not "sendmail said 0", which means
 *     nothing.
 */
public final class PeriodicReport {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private final ScheduledExecutorService scheduler;

    public PeriodicReport() {
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "periodic-report");
            t.setDaemon(true);
            return t;
        });
    }

    /** Every quarter of an hour it checks whether it is time. The real work happens rarely. */
    public void start() {
        scheduler.scheduleAtFixedRate(this::tick, 120, 900, TimeUnit.SECONDS);
        System.out.println("[Report] Scheduler started (checks every 15 minutes whether it is time to send)");
    }

    public void stop() {
        scheduler.shutdownNow();
        try { scheduler.awaitTermination(2, TimeUnit.SECONDS); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    // ===================== settings =====================

    /**
     * The saved frequency, with the current names. Until 2026-10-24 it was saved with the previous
     * names (data file, reportFrequencies): a schedule already set up must keep applying.
     */
    static String normalizedFrequency(String f) {
        return LegacyNames.current("reportFrequencies", f);
    }

    /** The outcome of a failed send starts like this, and the scheduler recognizes it by this. */
    static final String FAILED_PREFIX = "failed: ";
    /** A refusal for good (a bounce, a 5xx): the same message would be refused again, so the next period, not 6 h. */
    static final String REFUSED_PREFIX = "refused: ";
    /** Written before the send: still there after a restart, the send was interrupted (counts as a failure). */
    static final String SENDING = "sending";
    /**
     * The outcome with the current prefix. Until 2026-10-24 a different one was written (data file,
     * reportFailedPrefix): an outcome already saved must be recognized.
     */
    static String currentOutcome(String outcome) {
        for (String old : LegacyNames.oldNamesOf("reportFailedPrefix", FAILED_PREFIX))
            if (!old.isEmpty() && outcome.startsWith(old)) return FAILED_PREFIX + outcome.substring(old.length());
        return outcome;
    }

    static boolean isFailedOutcome(String outcome) {
        return currentOutcome(outcome).startsWith(FAILED_PREFIX);
    }

    /** The outcome as whoever opens the page reads it: the prefix is a code, not a text. */
    static String shownOutcome(String outcome) {
        String o = currentOutcome(outcome);
        if (o.startsWith(FAILED_PREFIX))
            return I18n.tr("server.rp.lastFailed", java.util.Map.of("error", o.substring(FAILED_PREFIX.length())));
        if (o.startsWith(REFUSED_PREFIX))
            return I18n.tr("server.rp.lastRefused", java.util.Map.of("error", o.substring(REFUSED_PREFIX.length())));
        if (o.equals(SENDING)) return I18n.tr("server.rp.lastInterrupted");
        return outcome;
    }

    static String setting(String key, String defaultValue) {
        try { return Main.mailDatabase.getSetting(key, defaultValue); }
        catch (Exception e) { return defaultValue; }
    }

    static void storeSetting(String key, String value) {
        try { Main.mailDatabase.setSetting(key, value); } catch (Exception ignored) { }
    }

    /**
     * The domain the panel identifies itself with.
     *
     * It is NOT "the first domain in the list": that is the order of a list, and taking it
     * ends up proposing an identity on the domain of a site that has nothing to do with it - it
     * happened, with domain-a.test. The panel has a hostname of its own, mail.domain-b.test: the
     * domain is what comes after the first dot.
     */
    static String panelDomain() {
        String host = "";
        try { host = Main.mailDatabase.getSetting("mail_hostname", ""); } catch (Exception ignored) { }
        if (host.isEmpty())
            host = Shell.runShell(java.time.Duration.ofSeconds(20),
                    "postconf -h myhostname 2>/dev/null").outputTrim();
        int p = host.indexOf('.');
        if (p > 0 && p + 1 < host.length()) return host.substring(p + 1);
        String d = Shell.runShell(java.time.Duration.ofSeconds(20),
                "postconf -h mydomain 2>/dev/null").outputTrim();
        return d;
    }

    /**
     * Who receives the panel's notices (a mailbox stopped by its sending limit): the report's recipient, while the
     * report is on; "" otherwise.
     */
    public static String alertRecipient() {
        if (!"1".equals(setting("report_enabled", "0"))) return "";
        String to = setting("report_to", "").trim();
        return org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(to) ? to : "";
    }

    /** The language the report is written in, and with it the panel's notices. */
    public static String reportLanguage() {
        return setting("report_lang", "it");
    }

    public static JSONObject state() {
        String domain = panelDomain();
        String last = setting("report_last", "");
        JSONObject r = new JSONObject()
                .put("success", true)
                .put("active", "1".equals(setting("report_enabled", "0")))
                // Empty until one is chosen or created: never a made-up no-reply@ shown as if it were set.
                .put("sender", setting("report_from", ""))
                .put("recipient", setting("report_to", ""))
                .put("frequency", normalizedFrequency(setting("report_freq", "weekly")))
                .put("now", setting("report_hour", "8"))
                .put("domain", domain)
                .put("lastSend", last)
                .put("lastOutcome", shownOutcome(setting("report_last_result", "")));
        r.put("next", describeNext(r));
        return r;
    }

    private static String describeNext(JSONObject s) {
        if (!s.getBoolean("active")) return I18n.tr("server.rp.disabled");
        String freq = s.getString("frequency");
        int hour;
        try { hour = Integer.parseInt(s.getString("now").trim()); } catch (Exception e) { hour = 8; }
        ZoneId zone = ZoneId.systemDefault();
        Instant last = instant(s.getString("lastSend"), zone);
        String every = "daily".equals(freq) ? I18n.tr("server.rp.everyDay")
                    : "monthly".equals(freq) ? I18n.tr("server.rp.everyMonth") : I18n.tr("server.rp.everyWeek");
        String legacy = s.optString("sender").isEmpty() ? ReportSender.legacySender() : "";
        return I18n.tr("server.rp.schedule", java.util.Map.of("every", every, "now", String.format("%02d", hour), "zone", zone.getId()))
                + " " + (last == null ? I18n.tr("server.rp.neverSent")
                               : I18n.tr("server.rp.lastSent", java.util.Map.of("when", PanelMail.longDateTime(I18n.current(), last.atZone(zone)))))
                + (legacy.isEmpty() ? "" : " " + I18n.tr("server.rp.legacySenderNext", java.util.Map.of("sender", legacy)));
    }

    /**
     * Saves the settings, validating EVERY field with a whitelist. The addresses end up
     * in a header of the message: a line break inside an address would allow arbitrary
     * headers to be added, which is the classic way of turning a mail form into a relay
     * for anyone.
     */
    public static JSONObject saveSettings(String recipient, String sender,
                                               String frequency, String now, boolean active) {
        JSONObject r = new JSONObject();
        recipient = recipient == null ? "" : recipient.trim();
        sender = sender == null ? "" : sender.trim();

        if (active && recipient.isEmpty())
            return r.put("success", false).put("error", I18n.tr("server.rp.needRecipient"));
        // The automatic report needs a real sender: a mailbox of the panel's domain, chosen or created above.
        if (active && sender.isEmpty() && setting("report_from", "").isEmpty())
            return r.put("success", false).put("error", I18n.tr("server.rp.noSender"));
        if (!recipient.isEmpty() && !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(recipient))
            return r.put("success", false).put("error", I18n.tr("server.rp.badRecipient"));
        if (!sender.isEmpty()) {
            if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(sender))
                return r.put("success", false).put("error", I18n.tr("server.rp.badSender"));
            // A real whitelist: not "it is a well-formed address", but "it is ONE OF the mailboxes
            // that exist on this panel's domain". The panel knows the list, so the check
            // can be exact instead of approximate.
            JSONObject id = ReportSender.identityState();
            JSONArray choices = id.optJSONArray("availableMailboxes");
            boolean allowed = false;
            if (choices != null)
                for (int i = 0; i < choices.length(); i++)
                    if (choices.getString(i).equalsIgnoreCase(sender)) allowed = true;
            if (!allowed)
                return r.put("success", false).put("availableMailboxes", choices == null ? new JSONArray() : choices)
                        .put("error", I18n.tr("server.rp.senderMustExist", java.util.Map.of("domain", String.valueOf(id.optString("panelDomain", "?")))) + " "
                                + (choices == null || choices.length() == 0
                                   ? I18n.tr("server.rp.noMailboxYet")
                                   : I18n.tr("server.rp.pickOne")));
        }
        // No line break may enter a header, in any form.
        for (String v : new String[]{recipient, sender})
            if (v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0 || v.indexOf('\0') >= 0)
                return r.put("success", false).put("error", I18n.tr("server.rp.badAddress"));
        if (!java.util.List.of("daily", "weekly", "monthly").contains(frequency))
            return r.put("success", false).put("error", I18n.tr("server.rp.badFreq"));
        int h;
        try { h = Integer.parseInt(now.trim()); }
        catch (Exception e) { return r.put("success", false).put("error", I18n.tr("server.rp.badHour")); }
        if (h < 0 || h > 23) return r.put("success", false).put("error", I18n.tr("server.rp.hourRange"));

        storeSetting("report_to", recipient);
        if (!sender.isEmpty()) storeSetting("report_from", sender);
        storeSetting("report_freq", frequency);
        storeSetting("report_hour", String.valueOf(h));
        storeSetting("report_enabled", active ? "1" : "0");
        // The automatic report starts by itself, outside any request: it goes out in the language
        // of whoever saved the settings
        storeSetting("report_lang", I18n.current());
        return state().put("success", true).put("note", active
                ? I18n.tr("server.rp.savedOn", java.util.Map.of("recipient", String.valueOf(recipient)))
                : I18n.tr("server.rp.savedOff"));
    }

    /** The message that would be sent, without sending it: sender, subject and text. */
    public static JSONObject preview() {
        try {
            // The preview does not touch the network: the tab promises a read, and must stay one.
            JSONObject data = UpdatesReport.reportData(false);
            JSONArray toDo = data.optJSONArray("toDo");
            if (toDo == null) toDo = new JSONArray();
            JSONObject cert = ReportWarnings.certificateWarning();
            if (cert != null) toDo.put(cert);
            JSONObject release = ReportWarnings.releaseWarning();
            if (release != null) toDo.put(release);
            JSONObject cloudflare = ReportWarnings.cloudflareWarning();
            if (cloudflare != null) toDo.put(cloudflare);
            // OpenSSL's support is local: the preview has it. The standards are read from the RFC Editor over the network,
            // which a preview does not do: the page says they are added when the email is sent.
            for (JSONObject x : ReportWarnings.opensslWarnings()) toDo.put(x);
            String sender = ReportSender.reportSender();
            if (!sender.isEmpty() && setting("report_from", "").isEmpty()) toDo.put(ReportSender.senderWarning(sender));
            JSONObject unsigned = sender.isEmpty() ? null : ReportSender.dkimWarning(sender);
            if (unsigned != null) toDo.put(unsigned);
            data.put("toDo", ReportWarnings.sortedByUrgency(toDo)).put("certificate", ReportWarnings.certificateState());
            String server = PanelMail.serverName();
            String recipient = setting("report_to", "");
            String lang = I18n.current();
            PanelMail.Message m = ReportMail.message(new ReportMail.Context(lang, server,
                    recipient.isEmpty() ? I18n.tr("server.rp.noRecipient") : recipient, true,
                    normalizedFrequency(setting("report_freq", "weekly")), java.time.ZonedDateTime.now()), data);
            return new JSONObject().put("success", true)
                    .put("from", sender.isEmpty() ? I18n.tr("server.rp.noSenderShort")
                            : PanelMail.senderName(lang, server) + " <" + sender + ">")
                    .put("subject", m.subject())
                    .put("text", m.text())
                    .put("thingsToDo", data.getJSONArray("toDo").length());
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", I18n.tr("server.rp.composeFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("PeriodicReport", e))));
        }
    }

    // ===================== the panel's identity =====================

    /**
     * The panel has no identity until one is created for it.
     *
     * A report can also go out with a sender that does not exist as a mailbox - sendmail
     * accepts it - but it would be a choice paid for later: whoever replies gets a rejection,
     * the recipients' anti-spam checks look at whether the sender exists, and any
     * non-delivery notification would go back nowhere.
     *
     * So the panel creates a real mailbox for itself on the domain it manages. The password is
     * random and of no use to anyone: the report does not log in, it goes out through local
     * sendmail. It stays in the panel's vault like every other mailbox, so it can be recovered
     * if one day those replies really needed to be read.
     */
    /**
     * What already occupies an address: a mailbox, an alias, or nothing.
     *
     * The first version looked ONLY at the mailboxes. On domain-a.test the no-reply address
     * existed as an ALIAS of the site: the panel said "it does not exist", offered to create it,
     * and by creating it put a mailbox in front of a working alias - changing where the mail
     * for that address ends up. A check that looks at half of the things does not say
     * "I don't know": it says "free", and that is much worse.
     */
    /**
     * When a mailbox or alias was made, as the report writes its dates: "12 December 2026 at 19:15 CET", in the server's
     * time zone and the page's language. Before it was the raw Timestamp, "2026-12-12 20:15:43.0", an hour late too
     * until the MySQL sessions were in UTC (UtcSession).
     */
    static String createdText(java.sql.Timestamp created) {
        return created == null ? "" : PanelMail.longDateTime(I18n.current(), created.toInstant().atZone(ZoneId.systemDefault()));
    }

    // ===================== when to send =====================

    private void tick() {
        try {
            if (!"1".equals(setting("report_enabled", "0"))) return;
            String a = setting("report_to", "");
            if (a.isEmpty()) return;
            if (!isTheMoment()) return;
            // Outside any request: the report goes out in the language of whoever configured it (English if that
            // was never recorded)
            String lang = setting("report_lang", "");
            I18n.setCurrent(lang.isEmpty() ? "en" : lang);
            JSONObject outcome;
            try { outcome = sendNow(a, true); }
            finally { I18n.clearCurrent(); }
            // The log in English: the outcome's own words, in the report's language, stay in the page.
            System.out.println("[Report] automatic send: " + (outcome.optBoolean("success") ? "succeeded"
                    : outcome.optBoolean("busy") ? "skipped, another send is running"
                    : "FAILED" + (outcome.optBoolean("permanent") ? " (refused for good, next try at the next scheduled time)" : "")));
        } catch (Throwable e) {
            // Throwable: an Error escaping here would stop the scheduler for good, silently.
            System.out.println("[Report] error in the periodic check: " + e.getClass().getSimpleName());
        }
    }

    /**
     * The start of the period {@code now} is in: today at the hour (daily), Monday at the hour (weekly), the 1st at the
     * hour (monthly), in {@code now}'s time zone; before that moment, the period before. Pure.
     *
     * <p>Until 26/11/2026 the check was "N hours since the last one, and not before the hour": weekly went out every six
     * days (a day earlier each week), monthly every 29, daily every 20 hours with an early hour, and a test sent at 16:30
     * moved every later report to 16:30. Now each period has its moment, and the report goes out once per moment: if the
     * panel was off, as soon as it is back, once.
     */
    static ZonedDateTime slot(String frequency, int hour, ZonedDateTime now) {
        ZonedDateTime at;
        switch (frequency == null ? "" : frequency) {
            case "daily" -> {
                at = now.toLocalDate().atTime(hour, 0).atZone(now.getZone());
                if (now.isBefore(at)) at = now.toLocalDate().minusDays(1).atTime(hour, 0).atZone(now.getZone());
            }
            case "monthly" -> {
                at = now.toLocalDate().withDayOfMonth(1).atTime(hour, 0).atZone(now.getZone());
                if (now.isBefore(at)) at = now.toLocalDate().withDayOfMonth(1).minusMonths(1).atTime(hour, 0).atZone(now.getZone());
            }
            default -> {
                java.time.LocalDate monday = now.toLocalDate().with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY));
                at = monday.atTime(hour, 0).atZone(now.getZone());
                if (now.isBefore(at)) at = monday.minusWeeks(1).atTime(hour, 0).atZone(now.getZone());
            }
        }
        return at;
    }

    /** A saved instant: UTC ("...Z") from 26/11/2026, local time without a zone (the server's) before. */
    static Instant instant(String text, ZoneId zone) {
        if (text == null || text.isBlank()) return null;
        try {
            return Instant.parse(text.trim());
        } catch (Exception notUtc) {
            try {
                return LocalDateTime.parse(text.trim(), ISO).atZone(zone).toInstant();
            } catch (Exception unreadable) {
                return null;
            }
        }
    }

    /**
     * True if the automatic report is due: not sent in the current period, and the last attempt is not waiting. After a
     * failure the next try comes {@link #HOURS_AFTER_FAILURE} hours later (a failure retried every quarter of an hour
     * would be 96 attempts a day against the recipient's server); after a refusal for good, the next period; an attempt
     * that never ended ({@link #SENDING}) counts as a failure. Pure.
     */
    static boolean isTheMoment(String frequency, String nowText, String lastIso,
                              String lastAttemptIso, String lastOutcome, ZonedDateTime now) {
        int hour;
        try { hour = Integer.parseInt(nowText.trim()); } catch (Exception e) { hour = 8; }
        if (hour < 0 || hour > 23) hour = 8;
        Instant start = slot(frequency, hour, now).toInstant();
        Instant last = instant(lastIso, now.getZone());
        if (last != null && !last.isBefore(start)) return false;          // already sent in this period
        Instant tried = instant(lastAttemptIso, now.getZone());
        String outcome = lastOutcome == null ? "" : currentOutcome(lastOutcome);
        if (tried != null && !tried.isAfter(now.toInstant())) {
            if (outcome.startsWith(REFUSED_PREFIX) && !tried.isBefore(start)) return false;
            if ((outcome.startsWith(FAILED_PREFIX) || outcome.startsWith(REFUSED_PREFIX) || outcome.equals(SENDING))
                    && java.time.Duration.between(tried, now.toInstant()).toHours() < HOURS_AFTER_FAILURE) return false;
        }
        return true;
    }

    /** Hours to wait before retrying after a failed send. */
    static final int HOURS_AFTER_FAILURE = 6;

    private boolean isTheMoment() {
        return isTheMoment(normalizedFrequency(setting("report_freq", "weekly")), setting("report_hour", "8"),
                setting("report_last", ""), setting("report_last_try", ""), setting("report_last_result", ""),
                ZonedDateTime.now());
    }

    // ===================== sending =====================

    /** The send requested from the panel ("Send a test now"). */
    public static JSONObject sendNow(String recipient) { return sendNow(recipient, false); }

    /** The send from the page, in the background: its state for the page that follows it. */
    private static volatile JSONObject manual = new JSONObject().put("running", false);

    /**
     * "Send a test now" from the page, in the background. The send runs pkg update, pkg audit -F, the standards check and
     * up to 30 seconds of the mail log: a couple of minutes. Behind Cloudflare a request gives up after 100 seconds with a
     * page of its own, and the page stayed on the spinner although the email went out. Now the page starts it and asks
     * how it is going ({@link #manualState}).
     */
    public static JSONObject startManualSend(String recipient) {
        synchronized (PeriodicReport.class) {
            if (manual.optBoolean("running") || SENDING_NOW.isLocked())
                return new JSONObject().put("success", false).put("busy", true).put("error", I18n.tr("server.rp.busy"));
            String lang = I18n.current();
            manual = new JSONObject().put("running", true).put("recipient", recipient).put("startedAt", Instant.now().toString());
            Thread t = new Thread(() -> {
                I18n.setCurrent(lang);
                JSONObject r;
                try {
                    r = sendNow(recipient, false);
                } catch (Throwable e) {
                    r = new JSONObject().put("success", false).put("error", I18n.tr("server.rp.sendFailed"));
                } finally {
                    I18n.clearCurrent();
                }
                manual = new JSONObject().put("running", false).put("recipient", recipient).put("result", r);
                System.out.println("[Report] send from the page: " + (r.optBoolean("success") ? "succeeded" : "NOT sent"));
            }, "report-manual-send");
            t.setDaemon(true);
            t.start();
            return new JSONObject().put("success", true).put("started", true);
        }
    }

    /** How the send from the page is going: running, or its result. */
    public static JSONObject manualState() {
        return new JSONObject(manual.toString()).put("success", true);
    }

    /**
     * Collects the data, composes the report and delivers it. "automatic" only says how the
     * message presents itself (weekly report or sent on request): the data and the sending
     * are the same.
     */
    public static JSONObject sendNow(String recipient, boolean automatic) {
        JSONObject r = new JSONObject().put("recipient", recipient);
        if (!SENDING_NOW.tryLock()) return r.put("success", false).put("busy", true).put("error", I18n.tr("server.rp.busy"));
        try {
            return send(r, recipient, automatic);
        } finally {
            SENDING_NOW.unlock();
        }
    }

    /** One send at a time: the automatic one and the page's never together (each runs pkg update and pkg audit). */
    private static final java.util.concurrent.locks.ReentrantLock SENDING_NOW = new java.util.concurrent.locks.ReentrantLock();

    /**
     * A failure: in the answer and, for the automatic report only, in its last outcome. A test from the page does not
     * touch the automatic schedule nor what the page shows as its last outcome.
     */
    private static JSONObject failed(JSONObject r, boolean automatic, String error, boolean permanent) {
        if (automatic) storeSetting("report_last_result", (permanent ? REFUSED_PREFIX : FAILED_PREFIX) + error);
        return r.put("success", false).put("error", error).put("permanent", permanent);
    }

    private static JSONObject send(JSONObject r, String recipient, boolean automatic) {
        // Before anything, not after: if the panel dies during the send, on restart the attempt is already recorded
        // and the pause after a failure applies; every early failure is recorded too (before, those retried every
        // quarter of an hour, with pkg update and pkg audit each time).
        if (automatic) {
            storeSetting("report_last_try", Instant.now().toString());
            storeSetting("report_last_result", SENDING);
        }
        if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(recipient))
            return failed(r, automatic, I18n.tr("server.rp.badRecipientLower"), true);
        // A real mailbox of the panel's domain (Settings): never a made-up no-reply@ that nobody reads, where bounces
        // and replies get lost and which may have no DKIM key.
        String sender = ReportSender.reportSender();
        if (sender.isEmpty())
            return failed(r, automatic, I18n.tr("server.rp.noSender"), true);
        if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(sender))
            return failed(r, automatic, I18n.tr("server.rp.badSenderLower", java.util.Map.of("m", String.valueOf(sender))), true);

        JSONObject data;
        try { data = UpdatesReport.reportData(); }
        catch (Exception e) {
            return failed(r, automatic, I18n.tr("server.rp.collectFailed", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("PeriodicReport", e))), false);
        }
        // Only this class knows the certificate: it is added to the things to do here,
        // and the list is sorted again, otherwise "expires in 3 days" would end up at the bottom.
        JSONArray df = data.optJSONArray("toDo");
        if (df == null) df = new JSONArray();

        JSONObject certWarning = ReportWarnings.certificateWarning();
        if (certWarning != null) df.put(certWarning);

        // News about the specifications and the deadlines ends up in the report instead of
        // being discovered by chance while doing something else. It is the reason the
        // monitoring exists: a warning nobody goes looking for is not a warning.
        for (JSONObject x : ReportWarnings.watchWarnings()) df.put(x);
        // A new version of the panel on GitHub: from the last saved check, without the network.
        JSONObject release = ReportWarnings.releaseWarning();
        if (release != null) df.put(release);
        // Cloudflare's lists not taken, or unreadable for three days (CloudflareRanges): the panel keeps the list it had.
        JSONObject cloudflare = ReportWarnings.cloudflareWarning();
        if (cloudflare != null) df.put(cloudflare);
        // Going out from the address of earlier versions (a server upgraded with the report on): the reader is asked
        // for a real sender in the report itself, not only on a page nobody opens.
        if (setting("report_from", "").isEmpty()) df.put(ReportSender.senderWarning(sender));
        JSONObject unsigned = ReportSender.dkimWarning(sender);
        if (unsigned != null) df.put(unsigned);
        data.put("toDo", ReportWarnings.sortedByUrgency(df)).put("certificate", ReportWarnings.certificateState());

        String server = PanelMail.serverName();
        int howMany = data.getJSONArray("toDo").length();
        PanelMail.Message message = ReportMail.message(new ReportMail.Context(I18n.current(), server, recipient,
                automatic, normalizedFrequency(setting("report_freq", "weekly")), java.time.ZonedDateTime.now()), data);

        JSONObject outcome = ReportDelivery.delivery(sender, recipient, message, server, "report");
        r.put("subject", message.subject()).put("body", message.text()).put("sender", sender)
         .put("thingsToDo", howMany).put("output", outcome.optString("output", ""));
        if (outcome.optBoolean("success")) {
            Instant now = Instant.now();
            if (automatic) {
                storeSetting("report_last", now.toString());
                storeSetting("report_last_result", outcome.optString("outcome", I18n.tr("server.rp.lastSucceeded")));
            }
            return r.put("success", true).put("when", PanelMail.longDateTime(I18n.current(), now.atZone(ZoneId.systemDefault())))
                    .put("warning", outcome.optBoolean("warning", false))
                    .put("note", outcome.optString("note", ""));
        }
        return failed(r, automatic, outcome.optString("error", I18n.tr("server.rp.sendFailed")), outcome.optBoolean("permanent"));
    }

    /**
     * A message from the panel to an administrator (the codes), with the same sender and the
     * same Postfix sendmail as the report. It returns only whether it went out: the body contains
     * a one-time code and must not end up in any log, so sendmail's output and the lines of
     * the mail log are not returned here.
     */
    public static boolean sendPanelMessage(String recipient, PanelMail.Message message) {
        String sender = setting("report_from", "no-reply@" + panelDomain());
        if (!org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(sender)
                || !org.daemoxcp.mail.webserver.SecurityUtils.isValidEmail(recipient)) return false;
        return ReportDelivery.delivery(sender, recipient, message, PanelMail.serverName(), "code").optBoolean("success", false);
    }

    /**
     * The certificate manager is WIRED IN by whoever starts the panel, not looked up through
     * reflection: this way the compiler checks the names. The first version looked up a field
     * "Main.acmeManager" that does not exist - it is private inside SSLMailServer - so the
     * report would have written "I cannot read the certificate" forever, without anything
     * flagging it.
     */
    static org.daemoxcp.mail.security.AcmeManager acme;

    public static void link(org.daemoxcp.mail.security.AcmeManager a) { acme = a; }
}
