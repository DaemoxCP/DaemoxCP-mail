package org.daemoxcp.mail.security;

import java.nio.file.*;
import java.util.*;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.FileText;

/**
 * A jail's state as the running fail2ban reports it.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in liveState.
 */
public final class Fail2banLiveState {

    private final Fail2banManager manager;

    Fail2banLiveState(Fail2banManager manager) {
        this.manager = manager;
    }

    /**
     * Runs the following commands for a specific jail:
     *   fail2ban-client get <jail> maxretry
     *   fail2ban-client get <jail> findtime
     *   fail2ban-client get <jail> bantime
     *   fail2ban-client get <jail> logpath
     *   fail2ban-client get <jail> ignoreip
     *   fail2ban-client get <jail> filter
     *   fail2ban-client status <jail>
     *
     * Returns a structured object with the text output of each command
     * + the parsed values of the statistics for the UI.
     */
    public Fail2banManager.JailLiveState getJailLiveState(String jailName) {
        Fail2banManager.JailLiveState s = new Fail2banManager.JailLiveState();
        s.name = jailName;
        if (!manager.isValidJailName(jailName)) {
            s.error = I18n.tr("server.f2bm.badJailNamed", java.util.Map.of("j", String.valueOf(jailName)));
            return s;
        }
        // PARALLELIZATION: each of the 6 "fail2ban-client get" + the "status" starts on
        // a separate virtual thread. Total time = time of the slowest command
        // (~150ms) instead of the sum (~900ms).
        // We use CompletableFuture + virtual threads (stable API, no preview flags).
        try (var executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            var maxretryF = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "maxretry")), executor);
            var findtimeF = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "findtime")), executor);
            var bantimeF  = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "bantime")),  executor);
            var logpathF  = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "logpath")),  executor);
            var ignoreipF = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "ignoreip")), executor);
            // Note: `fail2ban-client get <jail> filter` is not supported in all
            // versions of fail2ban-client. We read from config (file I/O, fast).
            var selfF     = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> runGetCommand(jailName, "ignoreself")), executor);
            var filterF   = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> readFilterNameFromConfig(jailName)), executor);
            // Status: multiline text, we keep it whole for parsing
            // In the request's language too, as the others: its error is the one the page shows
            var statusF   = java.util.concurrent.CompletableFuture.supplyAsync(I18n.withCurrentSupplier(() -> {
                try { return manager.client("status", jailName); }
                catch (Exception e) { throw new java.util.concurrent.CompletionException(e); }
            }), executor);

            // Wait for all -- join() rethrows any exceptions. 45 seconds, as long as a page waits elsewhere: since the
            // places of Fail2banClient a read also waits for its turn, and with the panel just started on the VM the
            // whole page's reads took 14 seconds; before, with 15, the card showed the time-out for every jail.
            java.util.concurrent.CompletableFuture.allOf(
                maxretryF, findtimeF, bantimeF, logpathF, ignoreipF, selfF, filterF, statusF
            ).orTimeout(45, java.util.concurrent.TimeUnit.SECONDS).join();

            s.maxretry  = maxretryF.join();
            s.findtime  = findtimeF.join();
            s.bantime   = bantimeF.join();
            // Only the paths and the addresses: fail2ban writes them inside English sentences ("Current monitored log
            // file(s):", "No IP address/network is ignored"), and the page has its own words in the reader's language.
            s.logpath   = listed(logpathF.join(), Fail2banManager::pathsIn);
            s.ignoreip  = listed(ignoreipF.join(), Fail2banJailSettings::ignoredIn);
            s.ignoreself = "true".equalsIgnoreCase(selfF.join());
            s.filter    = filterF.join();
            s.statusRaw = statusF.join();
            parseStatusFields(s);
            s.success = true;
        } catch (Exception e) {
            // join() gives the command's exception inside a CompletionException: its own text (fail2ban did not
            // answer) is the one for the page
            Throwable cause = e instanceof java.util.concurrent.CompletionException && e.getCause() != null
                    ? e.getCause() : e;
            s.error = org.daemoxcp.mail.util.ErrorText.detail("Fail2banLiveState", cause);
        }
        return s;
    }

    /** The items of one of fail2ban's lists, or the error of runGetCommand, which is in brackets, as it is. */
    static String listed(String answer, java.util.function.Function<String, ? extends java.util.Collection<String>> items) {
        return answer.startsWith("(") ? answer : String.join(", ", items.apply(answer));
    }

    private String runGetCommand(String jailName, String key) {
        try {
            String out = manager.client("get", jailName, key);
            if (out == null) return "";
            String trimmed = out.trim();
            // fail2ban-client get sometimes returns prefixes like "`-" or "|-" for lists -- we clean them
            // Example: get <jail> ignoreip can return "127.0.0.1/8\n::1"
            return trimmed;
        } catch (Exception e) {
            return "(" + I18n.tr("server.f2bm.errorLower", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banLiveState", e))) + ")";
        }
    }

    private void parseStatusFields(Fail2banManager.JailLiveState s) {
        if (s.statusRaw == null) return;
        for (String line : s.statusRaw.split("\\r?\\n")) {
            String l = line.trim().replaceAll("[`|]-\\s+", "").replaceAll("[|]\\s+", "");
            int colon = l.indexOf(':');
            if (colon < 0) continue;
            String key = l.substring(0, colon).trim().toLowerCase();
            String val = l.substring(colon + 1).trim();
            // Switch arrow syntax (Java 14+): no fall-through, no break.
            switch (key) {
                case "currently failed" -> s.currentlyFailed = parseIntSafe(val);
                case "total failed"     -> s.totalFailed     = parseIntSafe(val);
                case "currently banned" -> s.currentlyBanned = parseIntSafe(val);
                case "total banned"     -> s.totalBanned     = parseIntSafe(val);
                case "banned ip list"   -> s.bannedIpsRaw    = val;
                case "file list"        -> s.fileListRaw     = val;
                default -> { /* ignore unknown keys */ }
            }
        }
    }

    /**
     * Looks for the value of "filter = ..." in the [jailName] section inside:
     *   /usr/local/etc/fail2ban/jail.local
     *   /usr/local/etc/fail2ban/jail.d/*.conf|local
     * Returns the filter name, "(default: jailName)" if the section exists but
     * does not specify filter (fail2ban uses the jail name as default), or
     * "(not found)" if the section is missing altogether.
     */
    private String readFilterNameFromConfig(String jailName) {
        List<Path> candidates = new ArrayList<>();
        candidates.add(Paths.get(Fail2banManager.JAIL_LOCAL));
        try {
            Path jd = Paths.get(Fail2banManager.JAIL_D);
            if (Files.isDirectory(jd)) {
                try (DirectoryStream<Path> ds = Files.newDirectoryStream(jd, "*.{conf,local}")) {
                    for (Path p : ds) candidates.add(p);
                }
            }
        } catch (Exception ignored) {}

        boolean sectionFound = false;
        for (Path file : candidates) {
            try {
                if (!Files.exists(file)) continue;
                List<String> lines = FileText.lines(file);
                boolean inSection = false;
                for (String raw : lines) {
                    String line = raw.trim();
                    if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
                    if (line.startsWith("[") && line.endsWith("]")) {
                        String section = line.substring(1, line.length() - 1).trim();
                        inSection = section.equals(jailName);
                        if (inSection) sectionFound = true;
                        continue;
                    }
                    if (inSection && line.toLowerCase().startsWith("filter")) {
                        int eq = line.indexOf('=');
                        if (eq > 0) {
                            String val = line.substring(eq + 1).trim();
                            if (!val.isEmpty()) return val;
                        }
                    }
                }
            } catch (Exception ignored) {}
        }
        return sectionFound ? "(default: " + jailName + ")" : I18n.tr("server.f2bm.notInConfig");
    }

    private int parseIntSafe(String s) {
        if (s == null) return 0;
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return 0; }
    }
}
