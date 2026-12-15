package org.daemoxcp.mail.integration;

import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.logging.Logger;

/**
 * What the panel's pages read from Rspamd's controller: its statistics and whether it answers.
 *
 * <p>Until 15/12/2026 this class also trained Rspamd and scanned a message for the API (train_spam, train_ham, scan),
 * with no page using them: the training always said "failed", because the controller answers 204 when it has learned
 * and only 200 counted. Rspamd learns from the users' own moves to and from Junk (SpamLearner), and the statistics page
 * counts those. The fuzzy-hash calls were never used.
 */
public class RspamdManager {

    private static final Logger LOGGER = Logger.getLogger(RspamdManager.class.getName());

    private static final String RSPAMD_HOST = "http://127.0.0.1:11334";

    /**
     * How long to wait for the controller to accept, and then to answer: it is on this machine. Until 15/12/2026 there
     * was no limit, and an HttpURLConnection waits for ever by default, so a Rspamd that accepted and did not answer
     * held the statistics page, and the home page's report, for good.
     */
    static final int CONNECT_MS = 3000, READ_MS = 10000;

    /** Past this, the controller's answer is not read: /stat is a few kilobytes. */
    static final int MAX_ANSWER = 1 << 20;

    private static volatile Instant lastWarning = Instant.EPOCH;

    /**
     * The controller's password, from root's secrets (RspamdController, finding 236); "" if there is none yet.
     * Before, it was an empty constant: the panel got in only because the controller let anyone in from 127.0.0.1.
     * The handlers that use this class run in the root part.
     */
    private static String password() {
        try {
            return org.daemoxcp.mail.security.PanelSecrets.text(org.daemoxcp.mail.security.PanelSecrets.RSPAMD_CONTROLLER_PASSWORD);
        } catch (RuntimeException e) {
            return "";
        }
    }

    public static class RspamdStats {
        public long scanned;
        public long learned;
        public long spamCount;
        public long hamCount;
        public double spamPercent;
        public long uptime;
        public String version;
    }

    /** Rspamd's statistics; null if the controller did not answer them. */
    public RspamdStats getStatistics() {
        return statistics(RSPAMD_HOST, password(), CONNECT_MS, READ_MS);
    }

    static RspamdStats statistics(String base, String password, int connectMs, int readMs) {
        try {
            HttpURLConnection conn = open(base + "/stat", password, connectMs, readMs);
            int code = conn.getResponseCode();
            if (code != 200) {
                warn("the statistics were not read: the controller answered " + code);
                return null;
            }
            JSONObject json = new JSONObject(answer(conn.getInputStream()));
            RspamdStats stats = new RspamdStats();
            stats.scanned = json.optLong("scanned", 0);
            stats.learned = json.optLong("learned", 0);
            // Rspamd returns spam_count and ham_count directly
            stats.spamCount = json.optLong("spam_count", 0);
            stats.hamCount = json.optLong("ham_count", 0);
            if (stats.scanned > 0) stats.spamPercent = (stats.spamCount * 100.0) / stats.scanned;
            stats.uptime = json.optLong("uptime", 0);
            stats.version = json.optString("version", "unknown");
            return stats;
        } catch (Exception e) {
            warn("the statistics were not read: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            return null;
        }
    }

    /** Does the controller answer its ping? */
    public boolean isRunning() {
        return running(RSPAMD_HOST, CONNECT_MS, READ_MS);
    }

    static boolean running(String base, int connectMs, int readMs) {
        try {
            HttpURLConnection conn = open(base + "/ping", null, connectMs, readMs);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }

    private static HttpURLConnection open(String url, String password, int connectMs, int readMs) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) URI.create(url).toURL().openConnection();
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        conn.setRequestMethod("GET");
        if (password != null && !password.isEmpty()) conn.setRequestProperty("Password", password);
        return conn;
    }

    private static String answer(InputStream is) throws IOException {
        try (is) {
            return new String(is.readNBytes(MAX_ANSWER), StandardCharsets.UTF_8);
        }
    }

    /** At most one warning an hour: a page opened every few seconds with Rspamd stopped must not fill the log. */
    private static void warn(String what) {
        Instant now = Instant.now();
        if (now.isBefore(lastWarning.plus(Duration.ofHours(1)))) return;
        lastWarning = now;
        LOGGER.warning("[Rspamd] " + what);
    }
}
