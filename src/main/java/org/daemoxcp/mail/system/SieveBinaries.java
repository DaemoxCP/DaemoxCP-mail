package org.daemoxcp.mail.system;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * The panel's Sieve rules compiled by the Pigeonhole that is installed now (finding 241).
 *
 * <p>The compiled file (.svbin) beside each panel rule is made by the panel with sievec (SieveCompiler, finding
 * 218): Dovecot delivers as vmail and cannot write it in root's folder. When Pigeonhole changes format, as in the
 * switch from 2.3 to 2.4 (header 02 versus 03, measured on the VM), the previous compiled file is no longer
 * valid: Dovecot recompiles the rule in memory for every message, the mail arrives and the rules work, but for
 * every message it writes two errors in the log ("binary ... save: failed to create temporary file", "The LDA
 * Sieve plugin does not have permission to save global Sieve script binaries"). The text of the rules does not
 * change, so nothing rewrote them, and neither the switch to Dovecot 2.4 nor the panel
 * restart noticed it.
 *
 * <p>Here every panel rule (/var/mail/sieve/domain/name/.dovecot.sieve that starts with the panel's require
 * lines: a hand-made script stays as it is) is compiled with the installed sievec, and the compiled file is
 * replaced only if it is different. The compiled file is deterministic (measured: two 2.4.5 compilations equal
 * byte for byte), so the second time round nothing is written. It is done at the start of the root part, after
 * the filters' own place (HandPlaces); in the switch to Dovecot 2.4 as soon as 2.4 has started; again if the switch goes back
 * to 2.3; and after every update that changed Pigeonhole. The folders are walked without following links; compiling
 * and writing is SieveCompiler (sievec as the sievec user, RootOnlyPath). In the log only the counts, never the
 * addresses.
 *
 * <p>With them the three rules the panel gives to the whole server ({@link #serverScripts}): spam into Junk, which runs
 * on every message, and the two that teach Rspamd. Until 26/12/2026 only the panel's start compiled those again, so
 * after the switch, and after going back, every message logged the errors above until the panel was restarted
 * (measured with the switch made from the page: spam-to-junk.svbin still of 2.3 on Dovecot 2.4).
 */
public final class SieveBinaries {

    private static final Logger LOGGER = Logger.getLogger(SieveBinaries.class.getName());

    private SieveBinaries() {}

    static final Path ROOT = Path.of("/var/mail/sieve");
    static final String SCRIPT = ".dovecot.sieve";
    /** A panel rules file is small: a bigger one is not the panel's. */
    static final long MAX_SCRIPT = 64 << 10;

    /** What is needed, to test it without sievec or /var/mail. */
    interface Compiler {
        /** The rules of the mailboxes and of the whole server; empty if Pigeonhole is not there. */
        List<Path> scripts() throws IOException;
        /** Compiles and replaces the compiled file only if it is different (SieveCompiler.refresh). */
        SieveCompiler.Outcome refresh(Path script);
    }

    /** How many recompiled, how many already right, and the state of those that did not compile. */
    public record Result(int recompiled, int unchanged, List<String> failed) {}

    /** Pure with respect to {@link Compiler}. */
    static Result run(Compiler c) {
        List<Path> scripts;
        try {
            scripts = c.scripts();
        } catch (IOException e) {
            return new Result(0, 0, List.of("the rules could not be listed: " + e.getClass().getSimpleName()));
        }
        int recompiled = 0, unchanged = 0;
        List<String> failed = new ArrayList<>();
        for (Path s : scripts) {
            SieveCompiler.Outcome o = c.refresh(s);
            switch (o.status()) {
                case COMPILED -> recompiled++;
                case UNCHANGED -> unchanged++;
                default -> failed.add(o.status().name().toLowerCase());
            }
        }
        return new Result(recompiled, unchanged, failed);
    }

    /** The panel's rules on the server, with the installed sievec. */
    public static Result refreshNow() {
        return run(real());
    }

    /** Pigeonhole's package, of 2.3 (dovecot-pigeonhole-mysql) and of later ones (dovecot24-pigeonhole-mysql). Pure. */
    static boolean pigeonhole(String pkg) {
        return pkg != null && pkg.matches("dovecot[0-9]*-pigeonhole(-.*)?");
    }

    /**
     * After an update: when Pigeonhole is among the packages it changed, the rules compiled by the one installed now, with
     * a line in the job's log. Without this, a new format waited for the panel's next start.
     */
    static void afterUpdate(java.util.Collection<String> changed, java.util.function.Consumer<String> log) {
        afterUpdate(changed, log, real());
    }

    static void afterUpdate(java.util.Collection<String> changed, java.util.function.Consumer<String> log, Compiler c) {
        if (changed.stream().noneMatch(SieveBinaries::pigeonhole)) return;
        try {
            Result r = run(c);
            log.accept("    " + org.daemoxcp.mail.i18n.I18n.tr("server.um.dv24move.sieveBinaries", java.util.Map.of(
                    "done", String.valueOf(r.recompiled()), "same", String.valueOf(r.unchanged()))));
            // Not the update's failure: the rules work, compiled again at every message until they compile here
            if (!r.failed().isEmpty())
                log.accept("    " + org.daemoxcp.mail.i18n.I18n.tr("server.um.x.sieveNotCompiled",
                        java.util.Map.of("n", String.valueOf(r.failed().size()))));
        } catch (Throwable t) {
            LOGGER.warning("[SieveBinaries] after an update: " + t);
        }
    }

    /** At the start of the root part, after the places looked after (HandPlaces). */
    public static void ensureAtBoot() {
        try {
            Result r = refreshNow();
            if (r.recompiled() > 0)
                LOGGER.info("[SieveBinaries] DONE: " + r.recompiled() + " Sieve rule file(s) of the panel compiled again by the"
                        + " Pigeonhole installed now (the compiled ones were of another version: Dovecot compiled them again at"
                        + " every message and logged errors); " + r.unchanged() + " already right");
            if (!r.failed().isEmpty())
                LOGGER.warning("[SieveBinaries] " + r.failed().size() + " Sieve rule file(s) of the panel not compiled ("
                        + String.join(", ", r.failed()) + "): Dovecot compiles them at every message");
        } catch (Throwable t) {
            LOGGER.warning("[SieveBinaries] failed: " + t);
        }
    }

    // ===================== The production server =====================

    static Compiler real() {
        return new Compiler() {
            @Override public List<Path> scripts() throws IOException {
                if (SieveCompiler.sievec() == null) return List.of();
                List<Path> all = new ArrayList<>(serverScripts().keySet());
                all.removeIf(p -> !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS));
                all.addAll(panelScripts(ROOT));
                return all;
            }
            @Override public SieveCompiler.Outcome refresh(Path script) {
                return SieveCompiler.refresh(script, serverScripts().getOrDefault(script, List.of()));
            }
        };
    }

    /** The rules of the whole server, each with what sievec needs to compile it. The classes that write them say it. */
    static java.util.Map<Path, List<String>> serverScripts() {
        java.util.Map<Path, List<String>> m = new java.util.LinkedHashMap<>();
        m.put(SpecialFolders.SCRIPT, List.of());
        m.put(SpamLearning.spamScriptPath(), SpamLearning.SIEVEC_OPTIONS);
        m.put(SpamLearning.hamScriptPath(), SpamLearning.SIEVEC_OPTIONS);
        return m;
    }

    /** domain/name/.dovecot.sieve under root, without following links, only those the panel has written. */
    static List<Path> panelScripts(Path root) throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) return out;
        try (DirectoryStream<Path> domains = Files.newDirectoryStream(root)) {
            for (Path d : domains) {
                if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) continue;
                try (DirectoryStream<Path> names = Files.newDirectoryStream(d)) {
                    for (Path n : names) {
                        if (!Files.isDirectory(n, LinkOption.NOFOLLOW_LINKS)) continue;
                        Path s = n.resolve(SCRIPT);
                        if (!Files.isRegularFile(s, LinkOption.NOFOLLOW_LINKS) || Files.size(s) > MAX_SCRIPT) continue;
                        if (SieveForcedKeep.panelScript(Files.readString(s, StandardCharsets.UTF_8))) out.add(s);
                    }
                }
            }
        }
        out.sort(null);
        return out;
    }
}
