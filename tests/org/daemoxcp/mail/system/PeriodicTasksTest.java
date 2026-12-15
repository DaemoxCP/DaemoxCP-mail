package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Every periodic task of the panel (scheduleAtFixedRate, scheduleWithFixedDelay) catches Throwable around its work.
 * What leaves such a task stops all its later runs, without a word: that is how ScheduledExecutorService works. Until
 * 15/12/2026 five of them caught only Exception or RuntimeException (Cloudflare's address lists, the ACME renewals, the
 * sending limits' save, the release check, the firewall's country lists), so an Error (a class that no longer loads
 * once the jar has changed on the disk, a stack overflow) stopped them until the next restart; the DKIM scheduler
 * caught nothing at the top of its tick (DkimSchedulerTest measures it).
 *
 * The tasks are found in the sources, so a new one is checked too: a lambda's body, or the method a method reference
 * names (in its own file, or in the file of the class it names).
 *
 * It runs anywhere (it reads the sources), from the project root:
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PeriodicTasksTest
 */
public class PeriodicTasksTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    static final Pattern SCHEDULE = Pattern.compile("\\.\\s*(?:scheduleAtFixedRate|scheduleWithFixedDelay)\\s*\\(");
    static final Pattern REFERENCE = Pattern.compile("\\G\\s*([A-Za-z_][A-Za-z0-9_.]*)\\s*::\\s*([A-Za-z_][A-Za-z0-9_]*)");
    static final Pattern LAMBDA = Pattern.compile("\\G\\s*\\(\\s*\\)\\s*->\\s*\\{");

    /** The source with its comments and its string, text block and char literals made blanks, the same length. */
    static String code(String src) {
        StringBuilder out = new StringBuilder(src);
        int i = 0, n = src.length();
        while (i < n) {
            char c = src.charAt(i);
            int end;
            if (src.startsWith("//", i)) {
                end = src.indexOf('\n', i);
                if (end < 0) end = n;
            } else if (src.startsWith("/*", i)) {
                end = src.indexOf("*/", i + 2);
                end = end < 0 ? n : end + 2;
            } else if (src.startsWith("\"\"\"", i)) {
                end = src.indexOf("\"\"\"", i + 3);
                end = end < 0 ? n : end + 3;
            } else if (c == '"' || c == '\'') {
                end = i + 1;
                while (end < n && src.charAt(end) != c) end += src.charAt(end) == '\\' ? 2 : 1;
                end = Math.min(end + 1, n);
            } else {
                i++;
                continue;
            }
            for (int k = i; k < end; k++) if (out.charAt(k) != '\n') out.setCharAt(k, ' ');
            i = end;
        }
        return out.toString();
    }

    /** From the '{' at code[open], the text up to its matching '}', both included; empty if it does not close. */
    static String block(String code, int open) {
        int depth = 0;
        for (int i = open; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return code.substring(open, i + 1);
        }
        return "";
    }

    /** The body of method name in this code (the first one declared with that name), empty if not found. */
    static String method(String code, String name) {
        Matcher m = Pattern.compile("\\b" + Pattern.quote(name) + "\\s*\\(\\s*\\)\\s*(?:throws[^{]*)?\\{").matcher(code);
        while (m.find()) {
            // A declaration, not a call: what is before the name is a type (void), not a dot or an operator
            String before = code.substring(Math.max(0, m.start() - 40), m.start()).trim();
            if (before.endsWith("void")) return block(code, m.end() - 1);
        }
        return "";
    }

    /** The bodies of the periodic tasks of one file, by where they are scheduled; the file of another class read from files. */
    static Map<String, String> tasks(String file, String code, Map<String, String> files) {
        Map<String, String> out = new LinkedHashMap<>();
        Matcher m = SCHEDULE.matcher(code);
        while (m.find()) {
            String where = file + ":" + (code.substring(0, m.start()).split("\n", -1).length);
            Matcher lambda = LAMBDA.matcher(code);
            Matcher ref = REFERENCE.matcher(code);
            if (lambda.find(m.end()) && lambda.start() == m.end()) {
                out.put(where, block(code, lambda.end() - 1));
            } else if (ref.find(m.end()) && ref.start() == m.end()) {
                String owner = ref.group(1), name = ref.group(2);
                String in = owner.equals("this") ? code : files.getOrDefault(owner.substring(owner.lastIndexOf('.') + 1), code);
                out.put(where + " (" + owner + "::" + name + ")", method(in, name));
            } else {
                out.put(where + " (a task this test cannot read)", "");
            }
        }
        return out;
    }

    static boolean catchesThrowable(String body) {
        return Pattern.compile("catch\\s*\\(\\s*(?:final\\s+)?Throwable\\b").matcher(body).find();
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== 1. The check can fail ==");
        String sample = code("""
                class A {
                    void start() {
                        s.scheduleAtFixedRate(() -> { try { work(); } catch (Exception e) { log(e); } }, 1, 1, SECONDS);
                        s.scheduleWithFixedDelay(this::tick, 1, 1, SECONDS);
                        s.scheduleWithFixedDelay(B::save, 1, 1, SECONDS);
                    }
                    // void tick() { catch (Throwable t) } in a comment is not the method
                    private void tick() { try { work("catch (Throwable"); } catch (RuntimeException e) { } }
                }
                """);
        Map<String, String> other = Map.of("B", code("class B { static void save() { try { w(); } catch (Throwable t) { } } }"));
        Map<String, String> found = tasks("A.java", sample, other);
        List<Boolean> safe = found.values().stream().map(b -> !b.isEmpty() && catchesThrowable(b)).toList();
        check("three tasks found: a lambda that catches Exception, a method of its own that catches RuntimeException"
                + " (Throwable only in a string and a comment), another class's that catches Throwable " + safe,
                safe.equals(List.of(false, false, true)));

        System.out.println("\n== 2. The panel's periodic tasks ==");
        Map<String, String> sources = new LinkedHashMap<>(), byClass = new LinkedHashMap<>();
        try (Stream<Path> s = Files.walk(Path.of("src/main/java"))) {
            for (Path p : s.filter(x -> x.toString().endsWith(".java")).sorted().toList()) {
                String rel = p.toString().replaceFirst("^src/main/java/org/daemoxcp/mail/", "");
                String c = code(Files.readString(p));
                sources.put(rel, c);
                byClass.put(p.getFileName().toString().replace(".java", ""), c);
            }
        }
        List<String> unsafe = new ArrayList<>();
        int count = 0;
        for (Map.Entry<String, String> f : sources.entrySet()) {
            for (Map.Entry<String, String> t : tasks(f.getKey(), f.getValue(), byClass).entrySet()) {
                count++;
                boolean ok = !t.getValue().isEmpty() && catchesThrowable(t.getValue());
                System.out.println("    " + (ok ? "catches Throwable  " : "DOES NOT           ") + t.getKey());
                if (!ok) unsafe.add(t.getKey());
            }
        }
        check(count + " periodic tasks found (the panel had 9 on 15/12/2026)", count >= 9);
        check("every one catches Throwable around its work " + unsafe, unsafe.isEmpty());

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
