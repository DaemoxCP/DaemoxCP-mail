package org.daemoxcp.mail.integration;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Rspamd Integration Manager
 * Handles spam/ham training, statistics, and quarantine management
 */
public class RspamdManager {

    private static final String RSPAMD_HOST = "http://127.0.0.1:11334";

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

    // ========== TRAINING ==========

    public static class TrainingResult {
        public boolean success;
        public String message;
        public int learned;

        public TrainingResult(boolean success, String message) {
            this.success = success;
            this.message = message;
            this.learned = 0;
        }
    }

    /**
     * Train Rspamd with a message as spam
     */
    public TrainingResult trainSpam(String messageContent) {
        return train(messageContent, "learnspam");
    }

    /**
     * Train Rspamd with a message as ham (not spam)
     */
    public TrainingResult trainHam(String messageContent) {
        return train(messageContent, "learnham");
    }

    private TrainingResult train(String messageContent, String endpoint) {
        try {
            URL url = new URL(RSPAMD_HOST + "/" + endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "message/rfc822");

            String password = password();
            if (!password.isEmpty()) {
                conn.setRequestProperty("Password", password);
            }

            try (OutputStream os = conn.getOutputStream()) {
                os.write(messageContent.getBytes(StandardCharsets.UTF_8));
            }

            int responseCode = conn.getResponseCode();

            if (responseCode == 200) {
                String response = readResponse(conn.getInputStream());
                JSONObject json = new JSONObject(response);
                TrainingResult result = new TrainingResult(true, "Trained successfully");
                result.learned = json.optInt("success", 1);
                return result;
            } else {
                String error = readResponse(conn.getErrorStream());
                return new TrainingResult(false, "Training failed: " + error);
            }

        } catch (Exception e) {
            return new TrainingResult(false, "Error: " + e.getMessage());
        }
    }

    // ========== STATISTICS ==========

    public static class RspamdStats {
        public long scanned;
        public long learned;
        public long spamCount;
        public long hamCount;
        public double spamPercent;
        public long uptime;
        public String version;
    }

    /**
     * Get Rspamd statistics
     */
    public RspamdStats getStatistics() {
        try {
            URL url = new URL(RSPAMD_HOST + "/stat");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");

            String password = password();
            if (!password.isEmpty()) {
                conn.setRequestProperty("Password", password);
            }

            if (conn.getResponseCode() == 200) {
                String response = readResponse(conn.getInputStream());
                JSONObject json = new JSONObject(response);

                RspamdStats stats = new RspamdStats();
                stats.scanned = json.optLong("scanned", 0);
                stats.learned = json.optLong("learned", 0);

                // Rspamd returns spam_count and ham_count directly
                stats.spamCount = json.optLong("spam_count", 0);
                stats.hamCount = json.optLong("ham_count", 0);

                if (stats.scanned > 0) {
                    stats.spamPercent = (stats.spamCount * 100.0) / stats.scanned;
                }

                stats.uptime = json.optLong("uptime", 0);
                stats.version = json.optString("version", "unknown");

                return stats;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

    // ========== FUZZY HASHES ==========

    /**
     * Add a message to fuzzy hash storage (for spam patterns)
     */
    public TrainingResult addFuzzySpam(String messageContent, int weight) {
        return fuzzyAction(messageContent, "fuzzyadd", weight, 1); // flag 1 = spam
    }

    /**
     * Delete a message from fuzzy hash storage
     */
    public TrainingResult deleteFuzzy(String messageContent) {
        return fuzzyAction(messageContent, "fuzzydel", 0, 1);
    }

    private TrainingResult fuzzyAction(String messageContent, String endpoint, int weight, int flag) {
        try {
            URL url = new URL(RSPAMD_HOST + "/" + endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "message/rfc822");
            conn.setRequestProperty("Flag", String.valueOf(flag));
            conn.setRequestProperty("Weight", String.valueOf(weight));

            String password = password();
            if (!password.isEmpty()) {
                conn.setRequestProperty("Password", password);
            }

            try (OutputStream os = conn.getOutputStream()) {
                os.write(messageContent.getBytes(StandardCharsets.UTF_8));
            }

            int responseCode = conn.getResponseCode();

            if (responseCode == 200) {
                return new TrainingResult(true, "Fuzzy hash updated");
            } else {
                String error = readResponse(conn.getErrorStream());
                return new TrainingResult(false, "Fuzzy action failed: " + error);
            }

        } catch (Exception e) {
            return new TrainingResult(false, "Error: " + e.getMessage());
        }
    }

    // ========== SCAN MESSAGE ==========

    public static class ScanResult {
        public boolean isSpam;
        public double score;
        public double requiredScore;
        public String action;
        public List<String> symbols;

        public ScanResult() {
            symbols = new ArrayList<>();
        }
    }

    /**
     * Scan a message and get spam score
     */
    public ScanResult scanMessage(String messageContent) {
        try {
            URL url = new URL(RSPAMD_HOST + "/checkv2");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "message/rfc822");

            String password = password();
            if (!password.isEmpty()) {
                conn.setRequestProperty("Password", password);
            }

            try (OutputStream os = conn.getOutputStream()) {
                os.write(messageContent.getBytes(StandardCharsets.UTF_8));
            }

            if (conn.getResponseCode() == 200) {
                String response = readResponse(conn.getInputStream());
                JSONObject json = new JSONObject(response);

                ScanResult result = new ScanResult();
                result.score = json.optDouble("score", 0);
                result.requiredScore = json.optDouble("required_score", 15);
                result.action = json.optString("action", "no action");
                result.isSpam = result.action.equals("reject") ||
                               result.action.equals("add header") ||
                               result.action.equals("rewrite subject");

                JSONObject symbols = json.optJSONObject("symbols");
                if (symbols != null) {
                    for (String key : symbols.keySet()) {
                        JSONObject sym = symbols.getJSONObject(key);
                        double symScore = sym.optDouble("score", 0);
                        result.symbols.add(String.format("%s (%.2f)", key, symScore));
                    }
                }

                return result;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

    // ========== UTILITIES ==========

    /**
     * Check if Rspamd is running
     */
    public boolean isRunning() {
        try {
            URL url = new URL(RSPAMD_HOST + "/ping");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2000);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Reload Rspamd configuration
     */
    public boolean reloadConfig() {
        try {
            // TODO: migrate to Shell.run when touched
            ProcessBuilder pb = new ProcessBuilder("service", "rspamd", "reload");
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            Process p = pb.start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private String readResponse(InputStream is) throws IOException {
        if (is == null) return "";
        BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
        StringBuilder response = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            response.append(line);
        }
        return response.toString();
    }
}
