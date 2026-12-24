package org.daemoxcp.mail.system;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.TimeUnit;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * A report handed to Postfix and followed in its log: the sendmail it uses, the message's id, the lines that say
 * where it went and the verdict shown on the page.
 *
 * <p>Split out of {@link PeriodicReport} (CLASS-SPLIT.md, stage 4c).
 */
final class ReportDelivery {

    private ReportDelivery() {}


    // ===================== which sendmail =====================

    /** The sendmail installed by the Postfix port: tried when postconf does not answer. */
    static final String PORTS_SENDMAIL = "/usr/local/sbin/sendmail";

    /** mailwrapper(8). On FreeBSD /usr/sbin/sendmail is this one, not Postfix. */
    static final String MAILWRAPPER = "/usr/sbin/mailwrapper";

    // ===================== how it went =====================

    /** How long the message is followed in the log, before giving up watching. */
    static final int SECONDS_IN_LOG = 30;

    /** At most 4 MB of new log is read: a server under load writes a lot of it. */
    private static final int MAX_LOG = 4 << 20;

    private static final java.util.regex.Pattern LINE_5424 = java.util.regex.Pattern.compile(
            "^<\\d{1,3}>1 \\S+ \\S+ (\\S+) ([0-9]+) \\S+ (?:-|(?:\\[[^\\]]*\\])+) ?(.*)$");
    private static final java.util.regex.Pattern LINE_CLASSIC = java.util.regex.Pattern.compile(
            "(?:^|\\s)([^\\s\\[\\]]+)\\[([0-9]+)\\]: (.*)$");

    /**
     * Hands the message to Postfix with its sendmail(1), then follows it in the mail log.
     * The envelope (headers, text and HTML, encodings) is built by PanelMail. The Message-ID is
     * chosen by the panel: it is the thread that ties the message to the lines Postfix writes
     * in the log.
     */
    static JSONObject delivery(String from, String to, PanelMail.Message m, String server, String kind) {
        JSONObject r = new JSONObject();
        JSONObject chosen = postfixSendmail();
        if (!chosen.optBoolean("success")) return r.put("success", false).put("error", chosen.optString("error"));
        String sendmail = chosen.getString("path");

        String messageId = newMessageId(kind, from);
        String message = PanelMail.compose(PanelMail.senderName(m.lang(), server), from, to, m, messageId,
                java.time.ZonedDateTime.now());
        StringBuilder output = new StringBuilder()
                .append("* ").append(I18n.tr("server.rp.postfixSendmail", java.util.Map.of("p", String.valueOf(sendmail)))).append('\n')
                .append("* Message-ID: <").append(messageId).append(">\n");

        // Where the log ends now: the lines of this message all come after this point.
        long logStart = logSize();
        try {
            ProcessBuilder pb = new ProcessBuilder(sendmail, "-t", "-i", "-f", from);
            Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            // What sendmail says is read by a thread of its own: reading it here waited for sendmail to end, so the
            // 60-second limit below was never reached and a hung sendmail froze the scheduler for good.
            java.io.ByteArrayOutputStream saidBytes = new java.io.ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try { p.getInputStream().transferTo(saidBytes); } catch (java.io.IOException ignored) { }
            }, "sendmail-output");
            reader.setDaemon(true);
            reader.start();
            try (OutputStream os = p.getOutputStream()) {
                os.write(message.getBytes(StandardCharsets.UTF_8));
            }
            boolean finished = p.waitFor(60, TimeUnit.SECONDS);
            if (!finished) {
                org.daemoxcp.mail.util.ProcessStop.force(p);
                reader.join(2000);
                return r.put("output", output.toString()).put("success", false).put("error", I18n.tr("server.rp.sendmailTimeout"));
            }
            reader.join(5000);
            String said = saidBytes.toString(StandardCharsets.UTF_8).trim();
            if (!said.isEmpty()) output.append(said).append('\n');
            r.put("output", output.toString());
            int code = p.exitValue();
            r.put("code", code);
            if (code != 0)
                return r.put("success", false).put("error", I18n.tr("server.rp.sendmailExit", java.util.Map.of("c", String.valueOf(code)))
                        + (said.isEmpty() ? "" : ": " + said));
        } catch (Exception e) {
            return r.put("output", output.toString()).put("success", false)
                    .put("error", I18n.tr("server.rp.cannotRun", java.util.Map.of("p", String.valueOf(sendmail), "m", org.daemoxcp.mail.util.ErrorText.detail("ReportDelivery", e))));
        }

        // Exit code 0 only says that the message is in Postfix's incoming queue.
        // Where it ended up is what the log says.
        JSONObject log = followInLog(logStart, messageId, to);
        JSONArray lines = log.optJSONArray("lines");
        if (lines != null && lines.length() > 0) {
            output.append("* ").append(I18n.tr("server.rp.fromMaillog", java.util.Map.of("f", String.valueOf(org.daemoxcp.mail.monitoring.LogManager.MAILLOG)))).append('\n');
            for (int i = 0; i < lines.length(); i++) output.append(lines.getString(i)).append('\n');
        } else {
            output.append("* ").append(I18n.tr("server.rp.noLogLine")).append('\n');
        }
        return verdict(log).put("output", output.toString());
    }

    /**
     * Postfix's OWN sendmail, not "the first sendmail found in the PATH".
     *
     * Until 2026-09-25 it was looked up in the PATH, where /usr/sbin comes before /usr/local/sbin.
     * That found /usr/sbin/sendmail, which on FreeBSD is mailwrapper(8): it hands the message to
     * whatever mailer.conf says, and if nobody has changed it - the Postfix package does not change
     * it by itself - since FreeBSD 14 that is dma(8). dma accepted, returned 0, and delivered by
     * itself to the recipient's MX: without going through the milter, so without a DKIM signature,
     * and without STARTTLS. The panel wrote "succeeded"; Gmail received an unencrypted, unsigned
     * message, other recipients did not show it at all.
     *
     * Postfix knows where its sendmail is: it is sendmail_path. If postconf does not answer, the
     * port's path is tried. A candidate that is mailwrapper is discarded, and if nothing is left
     * there is NO fallback to another sendmail: an error that says what is missing is better than
     * a send that goes out of the wrong door and declares itself successful.
     *
     * Since 2026-10-24 the installer writes mailer.conf for Postfix (scripts/LocalMtaScript), and
     * on a server installed since then mailwrapper too would reach Postfix. This choice stays as it
     * is all the same: the servers installed earlier still hand over to dma, and the report must
     * not depend on how someone has left mailer.conf.
     */
    static JSONObject postfixSendmail() {
        String declared = Shell.runShell(java.time.Duration.ofSeconds(10),
                "postconf -h sendmail_path 2>/dev/null").outputTrim();
        return sendmailChoice(declared, PORTS_SENDMAIL, MAILWRAPPER);
    }

    /** The actual choice, kept apart from postconf and from the real paths so that it can be tested. */
    static JSONObject sendmailChoice(String declared, String fromPort, String mailwrapper) {
        java.util.LinkedHashSet<String> candidates = new java.util.LinkedHashSet<>();
        if (declared != null && declared.startsWith("/") && declared.indexOf('\n') < 0)
            candidates.add(declared);
        candidates.add(fromPort);
        java.util.List<String> discarded = new java.util.ArrayList<>();
        for (String c : candidates) {
            String no = notPostfix(c, mailwrapper);
            if (no == null) return new JSONObject().put("success", true).put("path", c);
            discarded.add(no);
        }
        return new JSONObject().put("success", false)
                .put("error", I18n.tr("server.rp.noPostfixSendmail", java.util.Map.of("reasons", String.valueOf(String.join("; ", discarded)))));
    }

    /** null if the path can be Postfix's sendmail, otherwise the reason why it is not. */
    static String notPostfix(String path, String mailwrapper) {
        java.nio.file.Path p = java.nio.file.Path.of(path);
        if (!java.nio.file.Files.isRegularFile(p) || !java.nio.file.Files.isExecutable(p))
            return I18n.tr("server.rp.notExecutable", java.util.Map.of("p", String.valueOf(path)));
        try {
            // Same file, whether through a symbolic link or a hard link: it is mailwrapper.
            java.nio.file.Path mw = java.nio.file.Path.of(mailwrapper);
            if (java.nio.file.Files.exists(mw) && java.nio.file.Files.isSameFile(p, mw))
                return I18n.tr("server.rp.isMailwrapper", java.util.Map.of("p", String.valueOf(path)));
        } catch (java.io.IOException e) {
            return I18n.tr("server.rp.cannotCheck", java.util.Map.of("p", String.valueOf(path), "m", org.daemoxcp.mail.util.ErrorText.detail("ReportDelivery", e)));
        }
        return null;
    }

    /** A Message-ID that no other message has: type, UTC time, 12 random bytes, sender's domain. */
    static String newMessageId(String kind, String sender) {
        byte[] randomBytes = new byte[12];
        new java.security.SecureRandom().nextBytes(randomBytes);
        return kind + "." + LocalDateTime.now(java.time.ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyyMMddHHmmss"))
                + "." + java.util.HexFormat.of().formatHex(randomBytes)
                + "@" + sender.substring(sender.indexOf('@') + 1);
    }

    private static long logSize() {
        try { return java.nio.file.Files.size(java.nio.file.Path.of(org.daemoxcp.mail.monitoring.LogManager.MAILLOG)); }
        catch (Exception e) { return -1; }
    }

    /** The lines written to the mail log from 'from' onwards. If it was rotated in the meantime, from the start. */
    private static java.util.List<String> logLines(long from) {
        try (java.io.RandomAccessFile f = new java.io.RandomAccessFile(org.daemoxcp.mail.monitoring.LogManager.MAILLOG, "r")) {
            long end = f.length();
            long start = from < 0 || from > end ? 0 : from;
            start = Math.max(start, end - MAX_LOG);
            byte[] b = new byte[(int) (end - start)];
            f.seek(start);
            f.readFully(b);
            return new String(b, StandardCharsets.UTF_8).lines().toList();
        } catch (Exception e) {
            return java.util.List.of();
        }
    }

    /**
     * Watches the log until Postfix says how it went, for at most SECONDS_IN_LOG.
     * A normal delivery completes in a couple of seconds; if the recipient's server does not
     * answer, Postfix takes its own time and the outcome stays "queued".
     */
    private static JSONObject followInLog(long from, String messageId, String recipient) {
        long expiry = System.nanoTime() + TimeUnit.SECONDS.toNanos(SECONDS_IN_LOG);
        while (true) {
            JSONObject e = outcomeInLog(logLines(from), messageId, recipient);
            String state = e.optString("state", "");
            if ((!state.isEmpty() && !"queued".equals(state)) || System.nanoTime() >= expiry) return e;
            try { Thread.sleep(1000); }
            catch (InterruptedException ie) { Thread.currentThread().interrupt(); return e; }
        }
    }

    /**
     * What Postfix's log says about the message with this Message-ID. It receives the lines instead
     * of reading the file, so that it can be tested with real lines.
     *
     * cleanup writes the Message-ID next to the queue number ("4hB2Kq3Xz9: message-id=<...>"),
     * and every later line about the same message carries that number. dma and the other MTAs do not
     * write that line: if it is missing, Postfix has not seen the message, and the "state" stays
     * empty instead of becoming "successful".
     *
     * States: "" (Postfix has not seen it), "queued" (seen, outcome not written yet),
     * "delivered", "deferred" (Postfix will retry by itself), "rejected" (by the recipient's
     * server), "refused" (by Postfix itself, before leaving: milter or checks).
     */
    static JSONObject outcomeInLog(java.util.List<String> lines, String messageId, String recipient) {
        JSONObject r = new JSONObject().put("state", "").put("lines", new JSONArray());
        java.util.regex.Pattern withId = java.util.regex.Pattern.compile(
                "(?:^|\\s)([0-9A-Za-z]+): message-id=<" + java.util.regex.Pattern.quote(messageId) + ">");
        String queue = null;
        for (String line : lines) {
            java.util.regex.Matcher m = withId.matcher(line);
            if (m.find()) { queue = m.group(1); break; }
        }
        if (queue == null) return r;
        r.put("queue", queue).put("state", "queued");

        // The lines of THIS message: the queue number as a whole word, followed by ": ".
        java.util.regex.Pattern ownPattern = java.util.regex.Pattern.compile(
                "(?:^|\\s)" + java.util.regex.Pattern.quote(queue) + ": (.*)$");
        java.util.regex.Pattern state = java.util.regex.Pattern.compile(", status=([a-z]+) \\((.*)\\)\\s*$");
        java.util.List<Integer> indexes = new java.util.ArrayList<>();
        int delivery = -1;              // the "to=<...> ... status=" line that decides
        boolean forRecipient = false;
        String refusal = null;
        for (int i = 0; i < lines.size(); i++) {
            java.util.regex.Matcher m = ownPattern.matcher(lines.get(i));
            if (!m.find()) continue;
            indexes.add(i);
            String rest = m.group(1);
            for (String type : new String[]{"milter-reject: ", "reject: ", "milter-discard: ", "discard: "})
                if (rest.startsWith(type)) refusal = rest.substring(type.length());
            if (!rest.startsWith("to=<") || !state.matcher(rest).find()) continue;
            // With several recipients (an alias, a blind copy) what counts is the line of the
            // report's recipient; among those, the last one, because a "deferred" can be followed
            // by a "delivered".
            boolean its = recipient.equalsIgnoreCase(between(rest, "to=<", ">"))
                       || recipient.equalsIgnoreCase(between(rest, "orig_to=<", ">"));
            if (its || !forRecipient) { delivery = i; forRecipient = its; }
        }

        if (delivery >= 0) {
            java.util.regex.Matcher m = ownPattern.matcher(lines.get(delivery));
            m.find();
            String rest = m.group(1);
            java.util.regex.Matcher s = state.matcher(rest);
            s.find();
            String relay = between(rest, "relay=", ",");
            r.put("relay", relay).put("answer", s.group(2)).put("state", switch (s.group(1)) {
                case "sent" -> "delivered";
                case "deferred" -> "deferred";
                case "bounced", "expired" -> "rejected";
                default -> "queued";
            });
            // If the connection was encrypted, the smtp process that delivered writes so when it
            // opens it (with smtp_tls_loglevel >= 1). It is what Gmail calls "standard encryption".
            // If the evidence is not there nothing is claimed: its absence does not prove the opposite.
            int opening = tlsOpening(lines, delivery, queue, relay);
            if (opening >= 0) {
                String line = lines.get(opening);
                String tls = "TLS connection established to " + relay + ": ";
                java.util.regex.Matcher t = java.util.regex.Pattern.compile("^(\\S+) with cipher (\\S+)")
                        .matcher(line.substring(line.indexOf(tls) + tls.length()));
                if (t.find()) r.put("tls", t.group(1) + " (" + t.group(2) + ")");
                indexes.add(opening);
            }
        } else if (refusal != null) {
            // A temporary rejection (4.x.x) is not the end: Postfix tries again.
            boolean temporary = java.util.regex.Pattern.compile("(?:^|\\s)4\\.\\d{1,3}\\.\\d{1,3}(?:\\s|$)")
                    .matcher(refusal).find();
            r.put("state", temporary ? "deferred" : "refused").put("answer", refusal);
        }

        java.util.Collections.sort(indexes);
        JSONArray text = new JSONArray();
        for (int i : indexes) if (text.length() < 30) text.put(lines.get(i));
        return r.put("lines", text);
    }

    /** Who wrote a log line (program and pid: "postfix/smtp[81242]") and what. */
    record Row(String process, String text) {}

    /** The line split into its parts, in classic syslog format or in RFC 5424; null if it is neither. */
    static Row line(String r) {
        java.util.regex.Matcher m = LINE_5424.matcher(r);
        if (!m.find()) {
            m = LINE_CLASSIC.matcher(r);
            if (!m.find()) return null;
        }
        return new Row(m.group(1) + "[" + m.group(2) + "]", m.group(3));
    }

    /**
     * The line in which the smtp process that delivered opened the encrypted connection the
     * message left on, or -1 if it cannot be pointed out with certainty.
     *
     * The relay alone is not enough: another smtp process can open, at the same moment, a
     * connection of its own to the same server, encrypted while this one is not. So only the
     * lines of the process that wrote the delivery count (same program, same pid), going back up
     * the log. The deliveries of the same message to the other recipients (same connection) are
     * skipped, and so are the TLS session lines that smtp writes after the opening with
     * smtp_tls_loglevel 2 or higher. The first different line decides: if it is the TLS opening
     * towards the same relay, it is this connection. Anything else (another message, a dropped
     * connection, the fallback to plaintext after a failed TLS) means that an opening written
     * further up belonged to another connection.
     *
     * A reused connection (conn_use= in the delivery) was opened earlier, for another message
     * and possibly by another process: its opening is not tied to this delivery.
     */
    static int tlsOpening(java.util.List<String> lines, int delivery, String queue, String relay) {
        Row who = line(lines.get(delivery));
        if (who == null || relay.isEmpty() || "none".equals(relay) || who.text().contains(", conn_use=")) return -1;
        java.util.regex.Pattern opening = java.util.regex.Pattern.compile(
                "^(?:Anonymous|Untrusted|Trusted|Verified) TLS connection established to "
                + java.util.regex.Pattern.quote(relay) + ": \\S+ with cipher ");
        java.util.regex.Pattern ownDelivery = java.util.regex.Pattern.compile(
                "^" + java.util.regex.Pattern.quote(queue) + ": to=<.*, status=[a-z]+ \\(");
        for (int i = delivery - 1; i >= 0; i--) {
            Row r = line(lines.get(i));
            if (r == null || !who.process().equals(r.process())) continue;
            String t = r.text();
            if (ownDelivery.matcher(t).find() || t.startsWith("SSL_connect:")
                    || t.startsWith("save session ") || t.startsWith("remove session ")) continue;
            return opening.matcher(t).find() ? i : -1;
        }
        return -1;
    }

    /** The text between 'after' and the first 'until' that follows it; "" if 'after' is not there. */
    private static String between(String s, String after, String until) {
        int i = s.indexOf(after);
        if (i < 0) return "";
        i += after.length();
        int j = s.indexOf(until, i);
        return (j < 0 ? s.substring(i) : s.substring(i, j)).trim();
    }

    /**
     * From the log to the verdict: what is recorded as the outcome and what is told to whoever
     * pressed the button.
     *
     * "success" means that the panel must not send it again. It also applies to a message that
     * Postfix keeps in the queue and will retry by itself: sending it again would deliver two
     * reports. It is false only when the message will certainly not arrive. "warning" means
     * that it has not arrived yet, or that it is not known.
     */
    static JSONObject verdict(JSONObject log) {
        String queue = log.optString("queue", "");
        String relay = log.optString("relay", "");
        String answer = log.optString("answer", "");
        String tls = log.optString("tls", "");
        JSONObject v = new JSONObject();
        switch (log.optString("state", "")) {
            case "delivered" -> {
                String where = relay + (tls.isEmpty() ? "" : " " + I18n.tr("server.rp.withTls", java.util.Map.of("tls", String.valueOf(tls))));
                return v.put("success", true).put("warning", false)
                        .put("outcome", brief(I18n.tr("server.rp.deliveredTo", java.util.Map.of("where", String.valueOf(where), "answer", String.valueOf(answer)))))
                        .put("note", I18n.tr("server.rp.deliveredNote", java.util.Map.of("where", String.valueOf(where), "answer", String.valueOf(answer))));
            }
            case "deferred" -> {
                return v.put("success", true).put("warning", true)
                        .put("outcome", brief(I18n.tr("server.rp.deferred", java.util.Map.of("answer", String.valueOf(answer)))))
                        .put("note", I18n.tr("server.rp.deferredNote", java.util.Map.of("queue", String.valueOf(queue), "answer", String.valueOf(answer))));
            }
            case "rejected" -> {
                return v.put("success", false).put("permanent", true).put("error", brief(relay.isEmpty() || "none".equals(relay)
                        ? I18n.tr("server.rp.bounced", java.util.Map.of("answer", String.valueOf(answer)))
                        : I18n.tr("server.rp.bouncedBy", java.util.Map.of("relay", String.valueOf(relay), "answer", String.valueOf(answer)))));
            }
            case "refused" -> {
                return v.put("success", false).put("permanent", true).put("error", brief(I18n.tr("server.rp.rejected", java.util.Map.of("answer", String.valueOf(answer)))));
            }
            case "queued" -> {
                return v.put("success", true).put("warning", true)
                        .put("outcome", I18n.tr("server.rp.accepted", java.util.Map.of("queue", String.valueOf(queue))))
                        .put("note", I18n.tr("server.rp.acceptedNote", java.util.Map.of("queue", String.valueOf(queue), "s", String.valueOf(SECONDS_IN_LOG), "log", String.valueOf(org.daemoxcp.mail.monitoring.LogManager.MAILLOG))));
            }
            default -> {
                return v.put("success", true).put("warning", true)
                        .put("outcome", I18n.tr("server.rp.notInLog"))
                        .put("note", I18n.tr("server.rp.notInLogNote", java.util.Map.of("s", String.valueOf(SECONDS_IN_LOG), "log", String.valueOf(org.daemoxcp.mail.monitoring.LogManager.MAILLOG))));
            }
        }
    }

    /** The outcome ends up in one line of the tab: a long answer from the server is shortened. */
    private static String brief(String s) {
        return s.length() <= 300 ? s : s.substring(0, 297) + "...";
    }
}
