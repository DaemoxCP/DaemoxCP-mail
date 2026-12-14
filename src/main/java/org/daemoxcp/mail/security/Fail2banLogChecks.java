package org.daemoxcp.mail.security;

import java.io.*;
import java.util.*;
import java.util.regex.*;
import org.daemoxcp.mail.i18n.I18n;

/**
 * The checks on what the jails read: a filter tried on its log, and every watched log looked for where it is
 * written.
 *
 * <p>Split out of {@link Fail2banManager} (CLASS-SPLIT.md, stage 4b). Made with it, which it holds in manager; it
 * holds this in logChecks.
 */
public final class Fail2banLogChecks {

    private final Fail2banManager manager;

    Fail2banLogChecks(Fail2banManager manager) {
        this.manager = manager;
    }


    private static final String FAIL2BAN_REGEX = "/usr/local/bin/fail2ban-regex";

    /**
     * Does the jail really hook that log, or does it run idle?
     *
     * Why it is needed. "0 bans, 0 failed attempts" has two opposite readings: nobody has ever
     * attacked that service, or the filter matches no line and the jail is
     * on without seeing anything. The card showed the zero and nothing else, and a zero that
     * can mean two opposite things is not information.
     *
     * The answer comes from fail2ban-regex(1), which takes a log and a filter and says how many
     * lines match. Comparing with how many lines the log has, the two cases can be told apart:
     *   - empty log            -> nothing can be said, and that is what is said
     *   - full log, 0 matches  -> the filter does not see that format: the jail is blind
     *   - matches > 0          -> the jail works, and there simply have been no attacks
     *
     * It only reads. The regex does NOT go through a shell: the command line is built as a
     * list of arguments, otherwise its metacharacters would be interpreted twice.
     */
    public Fail2banManager.FilterCheck verifyFilter(String jailName) {
        Fail2banManager.FilterCheck c = new Fail2banManager.FilterCheck();
        c.jail = jailName;
        try {
            if (!manager.isValidJailName(jailName)) { c.message = I18n.tr("server.f2bm.badJailLower"); return c; }

            java.util.List<String> logs = manager.logPathOf(jailName);
            if (logs.isEmpty()) { c.message = I18n.tr("server.f2bm.noLog"); return c; }
            String log = logs.get(0);
            c.log = log;

            java.io.File f = new java.io.File(log);
            if (!f.canRead()) { c.message = I18n.tr("server.f2bm.logUnreadable", java.util.Map.of("l", String.valueOf(log))); return c; }
            c.logLines2 = countLines(f);
            if (c.logLines2 == 0) {
                // An empty log has a third explanation, and it is the most insidious: the right
                // file is another one, one extension away. Before saying "I don't know"
                // we look next to it -- it is a check that costs one directory read and
                // turns a doubt into a diagnosis.
                String near = nearWritten(new java.io.File(log));
                if (near != null) {
                    c.message = I18n.tr("server.f2bm.logEmptyNeighbor", java.util.Map.of("v", String.valueOf(near)));
                    return c;
                }
                c.message = I18n.tr("server.f2bm.logEmpty");
                return c;
            }

            // The second argument of fail2ban-regex can be the NAME of a filter. We try
            // with the jail's one, which is the convention; if it does not exist we fall back on the
            // real failregex, asked of fail2ban.
            String output = runArgv(java.util.List.of(FAIL2BAN_REGEX, log, jailName));
            if (output == null || !output.contains("Lines:")) {
                String fr = firstFailregex(jailName);
                if (fr == null) {
                    c.message = I18n.tr("server.f2bm.noFilter");
                    return c;
                }
                output = runArgv(java.util.List.of(FAIL2BAN_REGEX, log, fr));
            }
            if (output == null || !output.contains("Lines:")) {
                c.message = I18n.tr("server.f2bm.regexUnreadable");
                return c;
            }
            c.output = output.length() > 3000 ? output.substring(output.length() - 3000) : output;

            java.util.regex.Matcher m = Pattern.compile("(\\d+)\\s+matched").matcher(output);
            c.hooks = m.find() ? Integer.parseInt(m.group(1)) : 0;
            c.verified = true;
            c.message = c.hooks > 0
                ? I18n.tr("server.f2bm.filterMatches", java.util.Map.of("n", String.valueOf(c.hooks)))
                : I18n.tr("server.f2bm.filterNoMatch", java.util.Map.of("n", String.valueOf(c.logLines2)));
            return c;
        } catch (Exception e) {
            c.message = I18n.tr("server.f2bm.checkError", java.util.Map.of("m", org.daemoxcp.mail.util.ErrorText.detail("Fail2banManager", e)));
            return c;
        }
    }

    /**
     * A "sibling" file in the same folder, with the same name apart from the extension, which
     * unlike the watched one contains something. Readable description, or null.
     *
     * It serves to single out the worst case among those that produce an empty log: not "nobody
     * has attacked", but "we are looking at the wrong file, one extension off". It happened with
     * roundcube-auth: the jail watched "userlogins" while Roundcube writes "userlogins.log".
     */
    private String nearWritten(java.io.File watched) {
        try {
            java.io.File dir = watched.getParentFile();
            if (dir == null || !dir.isDirectory()) return null;
            String name = watched.getName();
            String root = name.contains(".") ? name.substring(0, name.indexOf('.')) : name;
            java.io.File[] allItems = dir.listFiles();
            if (allItems == null) return null;
            for (java.io.File f : allItems) {
                if (f.equals(watched) || !f.isFile()) continue;
                String n = f.getName();
                if (!n.equals(root) && !n.startsWith(root + ".")) continue;
                if (f.length() <= 0) continue;
                return "\"" + n + "\" (" + f.length() + " byte)";
            }
        } catch (Exception ignore) { }
        return null;
    }

    /**
     * The names of the jails loaded in Fail2ban right now.
     *
     * The same "Jail list:" line was already read in two places with two different expressions.
     * A single reading, here, so that what checks and what shows look at the same list.
     */
    public java.util.List<String> activeJailNames() {
        java.util.List<String> out = new ArrayList<>();
        try {
            java.util.regex.Matcher m =
                Pattern.compile("Jail list:\\s*(.+)").matcher(manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " status"));
            if (m.find())
                for (String n : m.group(1).split(","))
                    if (!n.trim().isEmpty()) out.add(n.trim());
        } catch (Exception ignore) { }
        return out;
    }

    /**
     * The jails that watch a file incapable of telling them anything.
     *
     * Why it is a check of its own. The page's diagnosis asked "is the jail loaded in the
     * runtime?", and for roundcube-auth the answer was yes: the jail was there, on, and the page
     * showed green. It watched, however, "userlogins" while Roundcube wrote "userlogins.log"
     * in the same folder, and in that condition it would never have banned anyone. Loaded and
     * able to see are two different questions: as long as only one was asked, the green of the
     * first covered the second, and there was not even a button to fix it, because according to
     * the diagnosis there was nothing to fix.
     *
     * Here the files are looked at, not the names. The two cases that have no possible second
     * reading are flagged:
     *   - the watched file does not exist
     *   - it is empty, but next to it there is the same name one extension away, already written
     * The empty log without written siblings is left out on purpose: it can really mean that
     * nobody has attacked that service yet, and flagging it would turn the diagnosis into noise.
     *
     * It costs one directory read per jail: no process, no fail2ban-regex. So it can
     * be part of the health check that runs when the page opens.
     */
    public Fail2banManager.LogReview reviewWatchedLogs(java.util.Collection<String> jails) {
        Fail2banManager.LogReview e = new Fail2banManager.LogReview();
        for (String jail : jails) {
            if (!manager.isValidJailName(jail)) { e.skipped.add(jail); continue; }
            java.util.List<String> logs = manager.logPathOf(jail);
            if (logs.isEmpty()) { e.withoutLog.add(jail); continue; }
            e.reviewed.add(jail);
            for (String log : logs) {
                java.io.File f = new java.io.File(log);
                if (!f.exists()) {
                    e.issues.add(new Fail2banManager.WrongLog(jail, log, null,
                        I18n.tr("server.f2bm.watchesMissing", java.util.Map.of("l", String.valueOf(log)))));
                    continue;
                }
                if (f.length() > 0) continue;
                String near = nearWritten(f);
                if (near != null)
                    e.issues.add(new Fail2banManager.WrongLog(jail, log, near,
                        I18n.tr("server.f2bm.watchesWrong", java.util.Map.of("l", String.valueOf(log), "v", String.valueOf(near)))));
            }
        }
        return e;
    }

    /** All the jails loaded right now, not only the mail ones. */
    public Fail2banManager.LogReview reviewWatchedLogs() {
        return reviewWatchedLogs(activeJailNames());
    }

    private long countLines(java.io.File f) {
        try (BufferedReader r = new BufferedReader(new java.io.FileReader(f))) {
            long n = 0;
            while (r.readLine() != null) { n++; if (n > 200000) break; }
            return n;
        } catch (Exception e) { return 0; }
    }

    private String firstFailregex(String jail) {
        try {
            String out = manager.executeCommand(Fail2banManager.FAIL2BAN_CLIENT + " get " + jail + " failregex");
            java.util.regex.Matcher m = Pattern.compile("'(.+?)'", Pattern.DOTALL).matcher(out);
            return m.find() ? m.group(1) : null;
        } catch (Exception e) { return null; }
    }

    /** Runs without a shell: arguments stay arguments, metacharacters are not interpreted. */
    private String runArgv(java.util.List<String> argv) {
        try {
            ProcessBuilder pb = new ProcessBuilder(argv);
            org.daemoxcp.mail.util.Shell.applyPath(pb);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String l;
                while ((l = r.readLine()) != null) sb.append(l).append('\n');
            }
            if (!p.waitFor(120, java.util.concurrent.TimeUnit.SECONDS)) { p.destroyForcibly(); return null; }
            return sb.toString();
        } catch (Exception e) { return null; }
    }
}
