package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;

/**
 * What pkg prints after an installation: the messages that ask the administrator to do something, apart from its
 * notices, kept for the page.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
final class PkgMessages {

    private PkgMessages() {}


    /** "[4/4] Installing postfix-mysql-3.11.7_3,1...": pkg saying where it is. */
    private static final Pattern PKG_PROGRESS = Pattern.compile("^\\[\\d+/\\d+\\] .*");

    /** The lines with which pkg starts talking again, for example when an update relaunches itself. */
    private static final Pattern PKG_RESTARTS = Pattern.compile(
            "^(Checking integrity|Checking for upgrades|Updating .* repository catalogue).*");

    /** The edge of a box: "=====..." alone on the line. */
    private static final Pattern BOX_EDGE = Pattern.compile("^={10,}\\s*$");

    /**
     * Two sentences that pkg and the ports print at EVERY update and that during an update
     * ask for nothing. The first is pkg's, for every configuration file that differs from its
     * sample; the second is the ports', for every user or group of the package being
     * uninstalled, and here the package is reinstalled right after. Measured in the real
     * output of the postfix-mysql update of 2026-10-24: keeping them would mean printing
     * again as "to do" two things that are wrong to do.
     */
    private static final Pattern[] NOTICES_NOT_ACTIONS = {
        Pattern.compile("^You may need to manually remove \\S+ if it is no longer needed\\.?\\s*$"),
        Pattern.compile("^==> You should manually remove the \"[^\"]+\" (user|group)\\s*$"),
    };

    /** «Editing /usr/local/etc/postfix/master.cf, adding...», «COMPATIBILITY: editing .../main.cf». */
    private static final Pattern SCRIPT_EDITS_A_FILE = Pattern.compile("(?s).*\\bediting /.*");

    /**
     * Fishes out of the post-install messages the ones that ASK for an action.
     *
     * pkg prints them in the middle of hundreds of lines and then moves on: an "it is recommended
     * to remove the cache files" scrolls past and nobody does it. Rspamd 4.1 had one that
     * concerned spam classification, and it went unnoticed exactly that way.
     * Here the imperative phrasings are recognized and the message is printed again AT THE END,
     * where people really look.
     */
    static java.util.List<String> messagesAskingForAction(String outputPkg) {
        java.util.List<String> outside = new ArrayList<>();
        // The common indentation is removed, not only that of the first line: a script that
        // writes everything indented by four spaces, printed again with trim(), would have the
        // first line on the left and the others shifted.
        for (String block : outputBlocks(outputPkg))
            if (asksForAction(block)) outside.add(block.stripTrailing().stripIndent().strip());
        return outside;
    }

    /**
     * The pkg output split into the pieces that a reader would take for a message.
     *
     * Before, only the "Message from" blocks were read. But an installation script writes
     * while it runs, and pkg prints those lines wherever they fall, OUTSIDE any block. Measured
     * on the postfix-mysql update of 2026-10-24 (finding 42): 61 lines, and the two things
     * that mattered were both outside -- "COMPATIBILITY: editing main.cf, setting
     * inet_protocols=ipv4", that is IPv6 removed at the next restart, and the "Postfix was
     * *not* activated in mailer.conf" box. The only "Message from" block was the one of the
     * OLD version, which was being uninstalled. Result: zero messages.
     *
     * The pieces:
     *  - a "Message from" block, up to the next one or until pkg starts talking again;
     *  - a box between two lines of "=====", with its empty lines inside;
     *  - outside these, a paragraph: consecutive lines between two empty lines or two pkg
     *    progress lines. The lines of a script are between the progress line of its
     *    package and that of the next one.
     */
    static java.util.List<String> outputBlocks(String outputPkg) {
        java.util.List<String> blocks = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        String mode = "paragraph";   // "paragraph", "message", "box"
        for (String line : (outputPkg == null ? "" : outputPkg).split("\n")) {
            if (line.startsWith("Message from ")) {
                closeBlock(blocks, current);
                mode = "message";
                current.append(line).append('\n');
                continue;
            }
            boolean pkgSpeaks = PKG_PROGRESS.matcher(line).matches() || PKG_RESTARTS.matcher(line).matches();
            if ("message".equals(mode)) {
                if (!pkgSpeaks) { current.append(line).append('\n'); continue; }
                closeBlock(blocks, current);
                mode = "paragraph";
            }
            if (BOX_EDGE.matcher(line).matches()) {
                closeBlock(blocks, current);
                mode = "box".equals(mode) ? "paragraph" : "box";
                continue;
            }
            if (pkgSpeaks) {
                closeBlock(blocks, current);
                mode = "paragraph";
                continue;
            }
            boolean notice = false;
            for (Pattern p : NOTICES_NOT_ACTIONS) if (p.matcher(line).matches()) notice = true;
            if (notice) continue;
            if (line.trim().isEmpty() && "paragraph".equals(mode)) { closeBlock(blocks, current); continue; }
            current.append(line).append('\n');
        }
        closeBlock(blocks, current);
        return blocks;
    }

    private static void closeBlock(java.util.List<String> blocks, StringBuilder current) {
        if (!current.toString().trim().isEmpty()) blocks.add(current.toString());
        current.setLength(0);
    }

    private static boolean asksForAction(String text) {
        String t = text.toLowerCase();
        return t.contains("it is recommended") || t.contains("you should") || t.contains("you may need")
            || t.contains("you need to") || t.contains("remember to")
            || t.contains("following command") || t.contains("action is needed")
            // A script that says it modified a file, or changed a default value for
            // compatibility, does not ask for anything in words: it has already done it.
            // It is the first thing to read, because what it did takes effect at the
            // restart (finding 42: "Specify inet_protocols explicitly if you want to
            // enable IPv6").
            || t.contains("compatibility:") || t.contains("explicitly")
            || SCRIPT_EDITS_A_FILE.matcher(t).matches();
    }

    /**
     * Prints again at the end of the log the messages that ask for an action or say they changed
     * something. The three jobs that update packages ask for it: before, only the guided update
     * did it, and the full maintenance -- the one that updates everything -- let the messages
     * of all the packages scroll by in the middle of the pkg output.
     */
    static void writeActionMessages(UpdateManager.Job job, String pkgOutput) {
        java.util.List<String> messages = messagesAskingForAction(pkgOutput);
        if (messages.isEmpty()) return;
        job.write("");
        job.write(I18n.tr("server.um.runGuidedUpdate.33"));
        job.write(I18n.tr("server.um.runGuidedUpdate.34"));
        for (String m : messages) {
            for (String l : m.split("\n")) if (!l.trim().isEmpty()) job.write("  " + l);
            job.write("");
        }
    }
}
