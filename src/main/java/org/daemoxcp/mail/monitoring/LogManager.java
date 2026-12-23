package org.daemoxcp.mail.monitoring;

import java.io.*;
import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
import java.util.stream.*;

/**
 * Log Manager for DaemoxCP Mail
 *
 * Handles reading, parsing, and streaming of mail server logs:
 * - Postfix: /var/log/maillog
 * - Dovecot: /var/log/dovecot.log, /var/log/dovecot-info.log
 * - Rspamd: /var/log/rspamd/rspamd.log
 * - ClamAV: /var/log/clamav/clamd.log
 *
 * Provides:
 * - Real-time log streaming (tail -f equivalent)
 * - Log parsing with structured data
 * - Statistics aggregation
 * - Search functionality
 */
public class LogManager {
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger(LogManager.class.getName());


    // Log file paths
    public static final String MAILLOG = "/var/log/maillog";
    public static final String DOVECOT_LOG = "/var/log/dovecot.log";
    public static final String DOVECOT_INFO_LOG = "/var/log/dovecot-info.log";
    public static final String RSPAMD_LOG = "/var/log/rspamd/rspamd.log";
    public static final String CLAMAV_LOG = "/var/log/clamav/clamd.log";
    /** Fail2ban's own: the page's "Panel brute force" and "Fail2ban events" filters read it. */
    public static final String FAIL2BAN_LOG = "/var/log/fail2ban.log";

    // Log file registry
    private final Map<String, LogFile> logFiles;

    // Active tail processes
    private final Map<String, Process> tailProcesses;

    // Statistics cache
    private MailStats cachedStats;
    private LocalDateTime lastStatsUpdate;
    private static final int STATS_CACHE_SECONDS = 60;

    public LogManager() {
        this.logFiles = new LinkedHashMap<>();
        this.tailProcesses = new ConcurrentHashMap<>();

        // Register log files
        registerLogFile("maillog", MAILLOG, "server.log.maillog", LogType.SMTP);
        registerLogFile("dovecot", DOVECOT_LOG, "server.log.dovecot", LogType.IMAP);
        registerLogFile("dovecot-info", DOVECOT_INFO_LOG, "server.log.dovecot-info", LogType.IMAP);
        registerLogFile("rspamd", RSPAMD_LOG, "server.log.rspamd", LogType.ANTISPAM);
        registerLogFile("clamav", CLAMAV_LOG, "server.log.clamav", LogType.ANTIVIRUS);
        registerLogFile("fail2ban", FAIL2BAN_LOG, "server.log.fail2ban", LogType.SYSTEM);
    }

    /** description is a language key (server.log.<id>): it is translated when it goes out to the page. */
    private void registerLogFile(String id, String path, String description, LogType type) {
        LogFile logFile = new LogFile();
        logFile.id = id;
        logFile.path = path;
        logFile.description = description;
        logFile.type = type;
        logFile.exists = Files.exists(Paths.get(path));
        logFiles.put(id, logFile);
    }

    /**
     * Get list of available log files
     */
    public List<LogFile> getAvailableLogFiles() {
        // Update existence status
        logFiles.values().forEach(lf -> lf.exists = Files.exists(Paths.get(lf.path)));
        return new ArrayList<>(logFiles.values());
    }

    /** The most lines a reading or a search gives back: the page asks for 200. */
    static final int MAX_LINES = 5000;

    static int boundedLines(int lines) {
        return Math.max(1, Math.min(lines, MAX_LINES));
    }

    /**
     * The command that reads the last {@code lines} lines of a log, only those matching {@code filter}
     * (an extended regular expression, without minding case) when one is given. Extended, as the page
     * says ("Filter (regular expression)") and as its ready filters are written: before, grep read the
     * filter as a basic expression, where {@code |} and parentheses are plain characters, so twelve of
     * the thirteen ready filters ({@code postfix/anvil|max connection}...) found nothing on any server. The path and the filter are the script's positional
     * parameters, never part of its text: a quote, a semicolon or a dollar in the filter are something to
     * look for, not shell. Before, the filter went between single quotes with {@code \'} for its own
     * quotes, which sh does not take as an escape inside single quotes: a filter like {@code x'; id #}
     * ran its command in the root part, for anyone allowed to see the system. grep gets the filter after
     * {@code -e}, so a filter starting with a dash is not taken for an option.
     */
    static List<String> readCommand(String path, int lines, String filter) {
        int n = boundedLines(lines);
        if (filter == null || filter.isEmpty())
            return List.of("tail", "-n", String.valueOf(n), "--", path);
        // twice the lines before filtering, as before: a filter keeps fewer than it reads
        return List.of("/bin/sh", "-c", "tail -n \"$1\" -- \"$2\" | grep -i -E -e \"$3\"", "sh",
                String.valueOf(2 * n), path, filter);
    }

    /**
     * The command that searches a log with an extended regular expression and keeps the last
     * {@code maxResults} lines found. The same rule as {@link #readCommand}: the values are positional
     * parameters (this one already quoted its pattern well), and the pattern comes after {@code -e}.
     * Before, a pattern starting with a dash was an option: {@code -v} took the log's path for the
     * pattern, and grep waited for ever on a standard input nobody closed, with the request's thread
     * (Shell gives /dev/null and a timeout).
     */
    static List<String> searchCommand(String path, String pattern, int maxResults) {
        return List.of("/bin/sh", "-c", "grep -E -e \"$1\" -- \"$2\" | tail -n \"$3\"", "sh",
                pattern, path, String.valueOf(boundedLines(maxResults)));
    }

    /**
     * The user that reads a log: null (root) for a log in a folder of root's, the folder's owner for a log in a service's
     * own folder (/var/log/rspamd is rspamd's, /var/log/clamav clamav's). That user can put in the log's place a link, or
     * a hard link, to any file, and root showed it on the Logs page: the panel's secrets too, to anyone allowed to see
     * the logs. Read by the folder's owner, with its own group, a link shows only what that user can read anyway.
     */
    public static String[] reader(String path) {
        try {
            Path dir = Paths.get(path).toAbsolutePath().getParent();
            java.nio.file.attribute.PosixFileAttributes a = Files.readAttributes(dir,
                    java.nio.file.attribute.PosixFileAttributes.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            String owner = a.owner().getName();
            if (owner.equals("root")) return null;
            org.daemoxcp.mail.util.Shell.Result g = org.daemoxcp.mail.util.Shell.run(Duration.ofSeconds(10), "id", "-gn", "--", owner);
            return new String[] {owner, g.success() ? g.outputTrim() : "nobody"};
        } catch (Exception e) {
            return null;
        }
    }

    /** The command as {@link #reader}'s user, or as it is when root reads. */
    public static List<String> asReader(String path, List<String> command) {
        String[] who = reader(path);
        if (who == null) return command;
        return List.of(org.daemoxcp.mail.security.RunAs.line(who[0], who[1], command.toArray(String[]::new)));
    }

    /** The output of a reading or a search, a line per element; at most a minute, like a big log's grep. */
    static List<String> outputLines(List<String> command) {
        org.daemoxcp.mail.util.Shell.Result r =
                org.daemoxcp.mail.util.Shell.run(Duration.ofSeconds(60), command.toArray(String[]::new));
        return r.output().isEmpty() ? List.of() : r.output().lines().toList();
    }

    /**
     * Read last N lines from a log file
     */
    public List<LogEntry> readLog(String logId, int lines, String filter) {
        LogFile logFile = logFiles.get(logId);
        if (logFile == null || !logFile.exists) {
            return Collections.emptyList();
        }

        try {
            // Parse lines based on log type
            return outputLines(asReader(logFile.path, readCommand(logFile.path, lines, filter))).stream()
                .map(line -> parseLogLine(line, logFile.type))
                .filter(Objects::nonNull)
                .limit(boundedLines(lines))
                .collect(Collectors.toList());

        } catch (Exception e) {
            LOGGER.warning("Error reading log " + logId + ": " + e.getMessage());
            return Collections.emptyList();
        }
    }

    /**
     * Search logs with regex pattern
     */
    public List<LogEntry> searchLogs(String logId, String pattern, int maxResults, LocalDateTime from, LocalDateTime to) {
        LogFile logFile = logFiles.get(logId);
        if (logFile == null || !logFile.exists) {
            return Collections.emptyList();
        }

        try {
            List<LogEntry> results = new ArrayList<>();
            for (String line : outputLines(asReader(logFile.path, searchCommand(logFile.path, pattern, maxResults)))) {
                LogEntry entry = parseLogLine(line, logFile.type);
                if (entry != null) {
                    // Filter by time if specified
                    if ((from == null || entry.timestamp == null || !entry.timestamp.isBefore(from)) &&
                        (to == null || entry.timestamp == null || !entry.timestamp.isAfter(to))) {
                        results.add(entry);
                    }
                }
            }
            return results;

        } catch (Exception e) {
            LOGGER.warning("Error searching log: " + e.getMessage());
            return Collections.emptyList();
        }
    }

    /**
     * Start real-time log streaming
     * Returns a reader that can be polled for new lines
     */
    public BufferedReader startLogStream(String logId) {
        LogFile logFile = logFiles.get(logId);
        if (logFile == null || !logFile.exists) {
            return null;
        }

        try {
            // Stop any existing stream for this log
            stopLogStream(logId);

            // Built here, not with Shell.run: tail -f is a stream that runs until stopLogStream, and Shell.run waits
            // for the end
            ProcessBuilder pb = new ProcessBuilder(asReader(logFile.path, List.of("tail", "-f", "-n", "0", "--", logFile.path)));
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            Process process = pb.start();
            tailProcesses.put(logId, process);

            return new BufferedReader(new InputStreamReader(process.getInputStream()));

        } catch (Exception e) {
            LOGGER.warning("Error starting log stream: " + e.getMessage());
            return null;
        }
    }

    /**
     * Stop log streaming
     */
    public void stopLogStream(String logId) {
        Process process = tailProcesses.remove(logId);
        if (process != null) {
            org.daemoxcp.mail.util.ProcessStop.ask(process);
        }
    }

    /**
     * Stop all log streams
     */
    public void stopAllStreams() {
        tailProcesses.values().forEach(org.daemoxcp.mail.util.ProcessStop::ask);
        tailProcesses.clear();
    }

    /**
     * Parse a log line based on log type
     */
    public LogEntry parseLogLine(String line, LogType type) {
        if (line == null || line.isEmpty()) {
            return null;
        }

        LogEntry entry = new LogEntry();
        entry.raw = line;
        entry.logType = type;

        try {
            switch (type) {
                case SMTP -> parseSmtpLogLine(line, entry);
                case IMAP -> parseDovecotLogLine(line, entry);
                case ANTISPAM -> parseRspamdLogLine(line, entry);
                case ANTIVIRUS -> parseClamavLogLine(line, entry);
                default -> {
                    entry.message = line;
                    entry.level = LogLevel.INFO;
                }
            }
        } catch (Exception e) {
            entry.message = line;
            entry.level = LogLevel.INFO;
        }

        return entry;
    }

    /**
     * Parse Postfix/maillog line
     * Format: Dec 27 10:30:45 hostname postfix/smtpd[1234]: message
     */
    private void parseSmtpLogLine(String line, LogEntry entry) {
        // Pattern: timestamp hostname process[pid]: message
        Pattern pattern = Pattern.compile(
            "^(\\w+\\s+\\d+\\s+\\d+:\\d+:\\d+)\\s+(\\S+)\\s+(\\S+)\\[(\\d+)\\]:\\s*(.*)$"
        );

        Matcher matcher = pattern.matcher(line);
        if (matcher.matches()) {
            entry.timestamp = parseMaillogTimestamp(matcher.group(1));
            entry.hostname = matcher.group(2);
            entry.process = matcher.group(3);
            entry.pid = matcher.group(4);
            entry.message = matcher.group(5);

            // Determine level and event type
            String msg = entry.message.toLowerCase();
            if (msg.contains("error") || msg.contains("failed") || msg.contains("reject")) {
                entry.level = LogLevel.ERROR;
            } else if (msg.contains("warn")) {
                entry.level = LogLevel.WARNING;
            } else {
                entry.level = LogLevel.INFO;
            }

            // Parse SMTP events (Postfix format)
            // Distinguish between outgoing (smtp) and local delivery (lmtp/local/virtual/dovecot)
            String proc = entry.process != null ? entry.process.toLowerCase() : "";
            if (msg.contains("status=sent")) {
                // Check if it's outgoing (smtp client) or local delivery
                if (proc.contains("smtp") && !proc.contains("smtpd")) {
                    // postfix/smtp or smtp = Outgoing mail to external server
                    entry.eventType = "sent";
                } else if (proc.contains("lmtp") || proc.contains("local") ||
                           proc.contains("virtual") || proc.contains("dovecot") ||
                           msg.contains("delivered to maildir") || msg.contains("saved to")) {
                    // Local delivery = incoming mail received
                    entry.eventType = "received";
                }
            } else if (msg.contains("status=deferred")) {
                entry.eventType = "deferred";
            } else if (msg.contains("status=bounced")) {
                entry.eventType = "bounced";
            } else if (msg.contains("reject") || msg.contains("rejected") || msg.contains("noqueue: reject")) {
                entry.eventType = "rejected";
            }

            // Extract email addresses
            Pattern emailPattern = Pattern.compile("from=<([^>]*)>");
            Matcher emailMatcher = emailPattern.matcher(entry.message);
            if (emailMatcher.find()) {
                entry.from = emailMatcher.group(1);
            }

            emailPattern = Pattern.compile("to=<([^>]*)>");
            emailMatcher = emailPattern.matcher(entry.message);
            if (emailMatcher.find()) {
                entry.to = emailMatcher.group(1);
            }

        } else {
            entry.message = line;
            entry.level = LogLevel.INFO;
        }
    }

    /**
     * Parse Dovecot log line
     * Format: 2024-12-27 10:30:45 service(user)<pid>: message
     */
    private void parseDovecotLogLine(String line, LogEntry entry) {
        Pattern pattern = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+(\\w+)\\(([^)]+)\\)<(\\d+)>:\\s*(.*)$"
        );

        Matcher matcher = pattern.matcher(line);
        if (matcher.matches()) {
            try {
                entry.timestamp = LocalDateTime.parse(matcher.group(1),
                    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            } catch (Exception e) {
                // ignore
            }
            entry.process = matcher.group(2);
            entry.user = matcher.group(3);
            entry.pid = matcher.group(4);
            entry.message = matcher.group(5);

            String msg = entry.message.toLowerCase();
            if (msg.contains("error") || msg.contains("failed")) {
                entry.level = LogLevel.ERROR;
            } else if (msg.contains("warn")) {
                entry.level = LogLevel.WARNING;
            } else {
                entry.level = LogLevel.INFO;
            }

            // Event types
            if (msg.contains("login")) {
                entry.eventType = "login";
            } else if (msg.contains("logout") || msg.contains("disconnected")) {
                entry.eventType = "logout";
            } else if (msg.contains("auth failed")) {
                entry.eventType = "auth_failed";
                entry.level = LogLevel.WARNING;
            }

        } else {
            entry.message = line;
            entry.level = LogLevel.INFO;
        }
    }

    /**
     * Parse Rspamd log line
     */
    private void parseRspamdLogLine(String line, LogEntry entry) {
        // Rspamd uses JSON or custom format
        Pattern pattern = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+#\\d+\\s+(\\w+)\\s+(.*)$"
        );

        Matcher matcher = pattern.matcher(line);
        if (matcher.matches()) {
            try {
                entry.timestamp = LocalDateTime.parse(matcher.group(1),
                    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            } catch (Exception e) {
                // ignore
            }
            entry.process = "rspamd";
            String levelStr = matcher.group(2).toLowerCase();
            entry.level = switch (levelStr) {
                case "error" -> LogLevel.ERROR;
                case "warn", "warning" -> LogLevel.WARNING;
                case "debug" -> LogLevel.DEBUG;
                default -> LogLevel.INFO;
            };
            entry.message = matcher.group(3);

            // Parse spam detection
            String msg = entry.message.toLowerCase();
            if (msg.contains("spam")) {
                entry.eventType = "spam_detected";
            } else if (msg.contains("ham")) {
                entry.eventType = "ham";
            } else if (msg.contains("reject")) {
                entry.eventType = "rejected";
            }

            // Extract spam score
            Pattern scorePattern = Pattern.compile("score:\\s*(\\d+\\.?\\d*)");
            Matcher scoreMatcher = scorePattern.matcher(entry.message);
            if (scoreMatcher.find()) {
                entry.spamScore = Double.parseDouble(scoreMatcher.group(1));
            }

        } else {
            entry.message = line;
            entry.level = LogLevel.INFO;
        }
    }

    /**
     * Parse ClamAV log line
     */
    private void parseClamavLogLine(String line, LogEntry entry) {
        Pattern pattern = Pattern.compile(
            "^(\\w+\\s+\\w+\\s+\\d+\\s+\\d+:\\d+:\\d+\\s+\\d{4})\\s+->\\s+(.*)$"
        );

        Matcher matcher = pattern.matcher(line);
        if (matcher.matches()) {
            entry.timestamp = parseFlexibleTimestamp(matcher.group(1));
            entry.process = "clamd";
            entry.message = matcher.group(2);

            String msg = entry.message.toLowerCase();
            if (msg.contains("virus") || msg.contains("found")) {
                entry.level = LogLevel.ERROR;
                entry.eventType = "virus_found";
            } else if (msg.contains("error")) {
                entry.level = LogLevel.ERROR;
            } else {
                entry.level = LogLevel.INFO;
            }

        } else {
            entry.message = line;
            entry.level = LogLevel.INFO;
        }
    }

    /**
     * Parse maillog timestamp (e.g., "Dec 27 10:30:45")
     */
    private LocalDateTime parseMaillogTimestamp(String timestamp) {
        try {
            // Add current year since maillog doesn't include it
            int year = LocalDateTime.now().getYear();
            DateTimeFormatter formatter = DateTimeFormatter.ofPattern("MMM dd HH:mm:ss yyyy", Locale.ENGLISH);
            return LocalDateTime.parse(timestamp + " " + year, formatter);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Parse flexible timestamp formats
     */
    private LocalDateTime parseFlexibleTimestamp(String timestamp) {
        String[] patterns = {
            "EEE MMM dd HH:mm:ss yyyy",
            "yyyy-MM-dd HH:mm:ss",
            "MMM dd HH:mm:ss yyyy"
        };

        for (String pattern : patterns) {
            try {
                return LocalDateTime.parse(timestamp, DateTimeFormatter.ofPattern(pattern, Locale.ENGLISH));
            } catch (Exception e) {
                // Try next pattern
            }
        }
        return null;
    }

    // ============== Statistics ==============

    /**
     * Get mail statistics
     */
    public MailStats getStats() {
        // Return cached if recent
        if (cachedStats != null && lastStatsUpdate != null &&
            Duration.between(lastStatsUpdate, LocalDateTime.now()).getSeconds() < STATS_CACHE_SECONDS) {
            return cachedStats;
        }

        MailStats stats = new MailStats();
        stats.generatedAt = LocalDateTime.now();
        stats.period = "last_24h";

        try {
            // Parse maillog for SMTP stats
            List<LogEntry> mailEntries = readLog("maillog", 10000, null);

            LocalDateTime yesterday = LocalDateTime.now().minusDays(1);

            for (LogEntry entry : mailEntries) {
                if (entry.timestamp != null && entry.timestamp.isBefore(yesterday)) {
                    continue;
                }

                switch (entry.eventType != null ? entry.eventType : "") {
                    case "received" -> stats.messagesReceived++;
                    case "sent" -> stats.messagesSent++;
                    case "rejected" -> stats.messagesRejected++;
                    case "bounced" -> stats.messagesBounced++;
                    case "deferred" -> stats.messagesDeferred++;
                }
            }

            // Parse Dovecot for IMAP stats
            List<LogEntry> imapEntries = readLog("dovecot", 5000, null);
            Set<String> uniqueUsers = new HashSet<>();

            for (LogEntry entry : imapEntries) {
                if (entry.timestamp != null && entry.timestamp.isBefore(yesterday)) {
                    continue;
                }

                if ("login".equals(entry.eventType)) {
                    stats.imapLogins++;
                    if (entry.user != null) {
                        uniqueUsers.add(entry.user);
                    }
                } else if ("auth_failed".equals(entry.eventType)) {
                    stats.authFailures++;
                }
            }
            stats.activeUsers = uniqueUsers.size();

            // Parse Rspamd for spam stats
            List<LogEntry> spamEntries = readLog("rspamd", 5000, null);
            for (LogEntry entry : spamEntries) {
                if (entry.timestamp != null && entry.timestamp.isBefore(yesterday)) {
                    continue;
                }

                if ("spam_detected".equals(entry.eventType)) {
                    stats.spamDetected++;
                }
            }

            // Parse ClamAV for virus stats
            List<LogEntry> virusEntries = readLog("clamav", 1000, null);
            for (LogEntry entry : virusEntries) {
                if ("virus_found".equals(entry.eventType)) {
                    stats.virusesFound++;
                }
            }

            // Calculate totals
            stats.totalMessages = stats.messagesReceived + stats.messagesSent;
            if (stats.totalMessages > 0) {
                stats.spamPercentage = (stats.spamDetected * 100.0) / stats.messagesReceived;
                stats.rejectionRate = (stats.messagesRejected * 100.0) / (stats.messagesReceived + stats.messagesRejected);
            }

        } catch (Exception e) {
            LOGGER.warning("Error calculating stats: " + e.getMessage());
        }

        cachedStats = stats;
        lastStatsUpdate = LocalDateTime.now();

        return stats;
    }

    /**
     * Get hourly message distribution (for charts)
     */
    public Map<Integer, Integer> getHourlyDistribution() {
        Map<Integer, Integer> distribution = new LinkedHashMap<>();
        for (int i = 0; i < 24; i++) {
            distribution.put(i, 0);
        }

        try {
            List<LogEntry> entries = readLog("maillog", 5000, null);
            LocalDateTime yesterday = LocalDateTime.now().minusDays(1);

            for (LogEntry entry : entries) {
                if (entry.timestamp != null && entry.timestamp.isAfter(yesterday)) {
                    if ("received".equals(entry.eventType) || "sent".equals(entry.eventType)) {
                        int hour = entry.timestamp.getHour();
                        distribution.merge(hour, 1, Integer::sum);
                    }
                }
            }

        } catch (Exception e) {
            LOGGER.warning("Error calculating hourly distribution: " + e.getMessage());
        }

        return distribution;
    }

    // ============== Model Classes ==============

    public enum LogType {
        SMTP, IMAP, ANTISPAM, ANTIVIRUS, SYSTEM
    }

    public enum LogLevel {
        DEBUG, INFO, WARNING, ERROR
    }

    public static class LogFile {
        public String id;
        public String path;
        public String description;
        public LogType type;
        public boolean exists;
    }

    public static class LogEntry {
        public String raw;
        public LocalDateTime timestamp;
        public LogLevel level;
        public LogType logType;
        public String hostname;
        public String process;
        public String pid;
        public String user;
        public String message;
        public String eventType;  // received, sent, rejected, login, spam_detected, etc.
        public String from;
        public String to;
        public String messageId;
        public Double spamScore;
    }

    public static class MailStats {
        public LocalDateTime generatedAt;
        public String period;

        // SMTP stats
        public int messagesReceived;
        public int messagesSent;
        public int messagesRejected;
        public int messagesBounced;
        public int messagesDeferred;
        public int totalMessages;

        // IMAP stats
        public int imapLogins;
        public int activeUsers;
        public int authFailures;

        // Security stats
        public int spamDetected;
        public int virusesFound;
        public double spamPercentage;
        public double rejectionRate;
    }
}
