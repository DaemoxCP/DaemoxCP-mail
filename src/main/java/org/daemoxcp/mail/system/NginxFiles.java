package org.daemoxcp.mail.system;

import org.daemoxcp.mail.util.FileText;
import org.daemoxcp.mail.util.Shell;
import org.daemoxcp.mail.util.WholeFile;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A line put right in the files nginx reads, on servers where they were written before: only the files that change, each
 * with its copy, nginx -t, a reload if nginx runs. If nginx does not take them, all of them go back as they were.
 */
final class NginxFiles {

    private static final Logger LOGGER = Logger.getLogger(NginxFiles.class.getName());

    private NginxFiles() {}

    /** What a file should say, from its path and what it says now. */
    @FunctionalInterface
    interface Right {
        String of(Path file, String now);
    }

    /** The files nginx reads (nginx -T) that should say something else, each as it should be. Pure but for the reading. */
    static Map<Path, String> wrong(String dump, Right right) throws java.io.IOException {
        Map<Path, String> out = new LinkedHashMap<>();
        Matcher m = Pattern.compile("(?m)^# configuration file (\\S+):").matcher(dump);
        while (m.find()) {
            Path file = Path.of(m.group(1));
            if (!Files.isRegularFile(file)) continue;
            String now = FileText.read(file), then = right.of(file, now);
            if (!then.equals(now)) out.put(file, then);
        }
        return out;
    }

    /** The files nginx reads now, with what each says; none when nginx is not there or refuses its configuration. */
    static Map<Path, String> now() throws java.io.IOException {
        Map<Path, String> out = new LinkedHashMap<>();
        if (Shell.resolve("nginx") == null) return out;
        Shell.Result dump = Shell.run(Duration.ofSeconds(20), "nginx", "-T");
        Matcher m = Pattern.compile("(?m)^# configuration file (\\S+):").matcher(dump.success() ? dump.output() : "");
        while (m.find()) {
            Path file = Path.of(m.group(1));
            if (Files.isRegularFile(file)) out.put(file, FileText.read(file));
        }
        return out;
    }

    /** At the panel's start. who and what are for the log. */
    static void putRight(String who, Right right, String what) {
        Map<Path, String> before = new LinkedHashMap<>();
        try {
            if (Shell.resolve("nginx") == null) return;
            Shell.Result dump = Shell.run(Duration.ofSeconds(20), "nginx", "-T");
            Map<Path, String> wrong = dump.success() ? wrong(dump.output(), right) : Map.of();
            if (wrong.isEmpty()) return;
            for (Path f : wrong.keySet()) before.put(f, FileText.read(f));
            for (Map.Entry<Path, String> e : wrong.entrySet()) {
                ConfigBackups.copy(e.getKey(), StandardCopyOption.COPY_ATTRIBUTES);
                WholeFile.write(e.getKey(), e.getValue());
            }
            Shell.Result test = Shell.run(Duration.ofSeconds(30), "nginx", "-t");
            boolean running = Shell.run(Duration.ofSeconds(15), "service", "nginx", "status").success();
            Shell.Result reload = test.success() && running ? NginxReload.run(Duration.ofSeconds(30), "reload") : null;
            if (test.success() && (reload == null || reload.success())) {
                LOGGER.info("[" + who + "] DONE: " + what + " (" + wrong.keySet() + ")");
                return;
            }
            for (Map.Entry<Path, String> e : before.entrySet()) WholeFile.write(e.getKey(), e.getValue());
            if (running) NginxReload.run(Duration.ofSeconds(30), "reload");
            LOGGER.warning("[" + who + "] ROLLED_BACK: nginx did not take it: " + (reload == null ? test : reload).outputTrim());
        } catch (Exception e) {
            // Whatever it stopped at (a file that cannot be written, a full disk), nothing is left half changed.
            List<Path> not = new ArrayList<>();
            before.forEach((f, text) -> {
                try {
                    if (!FileText.read(f).equals(text)) WholeFile.write(f, text);
                } catch (Exception again) {
                    not.add(f);
                }
            });
            LOGGER.warning("[" + who + "] ROLLED_BACK: " + e.getMessage() + (not.isEmpty() ? "" : "; not put back as they were: " + not));
        }
    }
}
