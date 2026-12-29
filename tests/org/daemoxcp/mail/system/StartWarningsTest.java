package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What somebody made of their server is never a WARNING of a start (29/12/2026): the program of the updates goes back when the new
 * panel's first start writes one, so a file of somebody's that the panel leaves alone would keep every new version out for ever.
 * In the sources, a warning that says something was left as it is, or that a file was not written, is a fault of something, with its
 * reason here; the others are INFO, and a file the panel does not write because of a link asks LinkTarget.level().
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.StartWarningsTest      (in the sources' folder)
 */
public class StartWarningsTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static final Pattern SAYS = Pattern.compile("left (alone|there|as (it is|it was|they are))|not the panel's|not written by the panel|is a link|LEFT");
    private static final Pattern NOT_WRITTEN = Pattern.compile("not written: \" \\+ \\w+\\.getMessage\\(\\)$");
    private static final Pattern STRING = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");

    /** The classes whose warnings of this kind are faults, and of what. */
    private static final Map<String, String> FAULTS = Map.ofEntries(
            Map.entry("DovecotAuthWorker", "nobody can sign in to their mail"),
            Map.entry("DovecotQuota", "nobody can sign in, or the quotas do not answer"),
            Map.entry("DovecotSockets", "nobody can sign in to their mail"),
            Map.entry("Fail2banAutoSetup", "pfctl refuses the rules: no address can be banned"),
            Map.entry("MailCertificate", "asked by a person"),
            Map.entry("ManageSieveLocal", "nobody can sign in to their mail"),
            Map.entry("PanelUpdate", "the panel's own folder cannot be written"),
            Map.entry("PasswordVault", "a change of the key, asked by a person"),
            Map.entry("ProductRename", "only with the names of before 1.0: two panels, or a folder that cannot be moved"),
            Map.entry("RspamdUser", "Rspamd does not look at the mail"),
            Map.entry("SendingLimits", "the panel's own service does not answer"),
            Map.entry("SpecialFolders", "nobody can sign in to their mail"),
            Map.entry("database", "the database cannot be written"));

    public static void main(String[] a) throws Exception {
        List<Path> files;
        try (var walk = Files.walk(Path.of("src/main/java/org/daemoxcp/mail"))) { files = walk.filter(f -> f.toString().endsWith(".java")).sorted().toList(); }
        Set<String> wrong = new TreeSet<>(), met = new TreeSet<>();
        int seen = 0;
        for (Path f : files) {
            String name = f.getFileName().toString().replace(".java", "");
            for (String said : warnings(Files.readString(f))) {
                seen++;
                if (!states(said)) continue;
                met.add(name);
                if (!FAULTS.containsKey(name)) wrong.add(name + ": " + said);
            }
        }
        check("the warnings of the sources are read (" + seen + ")", seen > 200);
        check("none says how somebody made their server", wrong.isEmpty());
        wrong.forEach(s -> System.out.println("           " + s));
        Set<String> idle = new TreeSet<>(FAULTS.keySet());
        idle.removeAll(met);
        check("every class of the list still has one " + idle, idle.isEmpty());

        // "[Tag] LEFT: ..." is a change made at that start, for the program of the updates: at the second one there must be none.
        Set<String> capitals = new TreeSet<>();
        Pattern inCapitals = Pattern.compile("\\binfo\\(\\s*\"\\[\\w+] (LEFT|NOT_OURS|BOTH_PLACES|LINK): ");
        for (Path f : files) for (Matcher m = inCapitals.matcher(Files.readString(f)); m.find(); ) capitals.add(f.getFileName().toString());
        capitals.remove("SitesBeforeUpdate.java");   // at a site's isolation, once
        check("what is left as it is, said at every start, is not said as a change " + capitals, capitals.isEmpty());
        Set<String> outcomes = new TreeSet<>();
        for (Path f : files) {
            String s = Files.readString(f);
            // An enum with an outcome of this kind, and its line logged: only with AsItIs, or as a warning.
            if (s.matches("(?s).*enum Outcome \\{[^}]*\\b(LEFT|NOT_OURS|BOTH_PLACES|LINK)\\b.*") && s.contains("+ r.outcome() + \": \" + r.detail()")
                    && !s.contains("AsItIs.line(") && !s.matches("(?s).*if \\(r\\.outcome\\(\\) == Outcome\\.DONE\\) LOGGER\\.info\\(line\\);\\s*else LOGGER\\.warning\\(line\\);.*")
                    && !s.contains("LOGGER.warning(\"[" + f.getFileName().toString().replace(".java", "") + "] \" + r.outcome()")) outcomes.add(f.getFileName().toString());
        }
        check("  nor by its outcome " + outcomes, outcomes.isEmpty());

        System.out.println("== The reading itself");
        check("one that leaves a file alone is found", states(warnings("LOGGER.warning(\"[X] \" + f + \" is not the panel's: left as it is\");").get(0)));
        check("over two lines", states(warnings("LOGGER.warning(\"[X] \" + f\n    + \" is a link\");").get(0)));
        check("a file not written", states(warnings("LOGGER.warning(\"[X] \" + f + \" not written: \" + e.getMessage());").get(0)));
        check("another fault is not", !states(warnings("LOGGER.warning(\"[X] failed: \" + t);").get(0)));
        check("an INFO line is not read", warnings("LOGGER.info(\"[X] left as it is\");").isEmpty());
        // A package its administrator took away: the program is missed at every start, and it is no fault.
        List<java.util.logging.Level> said = new java.util.ArrayList<>();
        java.util.logging.Logger shell = java.util.logging.Logger.getLogger(org.daemoxcp.mail.util.Shell.class.getName());
        java.util.logging.Handler ear = new java.util.logging.Handler() {
            @Override public void publish(java.util.logging.LogRecord r) { said.add(r.getLevel()); }
            @Override public void flush() {}
            @Override public void close() {}
        };
        shell.addHandler(ear);
        int none = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "/usr/local/bin/no-such-program").exitCode();
        int folder = org.daemoxcp.mail.util.Shell.run(java.time.Duration.ofSeconds(5), "/etc").exitCode();
        shell.removeHandler(ear);
        check("a program that is not on the server: INFO; one that cannot be run: WARNING " + said, none == -2 && folder == -2
                && said.equals(List.of(java.util.logging.Level.INFO, java.util.logging.Level.WARNING)));
        check("a link not written through is INFO, anything else WARNING",
                org.daemoxcp.mail.util.LinkTarget.level(new java.io.IOException("no space")) == java.util.logging.Level.WARNING);

        System.out.println(failed == 0 ? "ALL OK" : failed + " FAILED");
        if (failed > 0) System.exit(1);
    }

    private static boolean states(String said) {
        StringBuilder words = new StringBuilder();
        for (Matcher m = STRING.matcher(said); m.find(); ) words.append(m.group(1)).append(' ');
        return SAYS.matcher(words).find() || NOT_WRITTEN.matcher(said).find();
    }

    /** What is between the brackets of each warning of a source. */
    private static List<String> warnings(String source) {
        List<String> out = new java.util.ArrayList<>();
        for (Matcher m = Pattern.compile("\\bwarning\\(|\\blog\\(Level\\.WARNING, ?").matcher(source); m.find(); ) {
            int i = m.end(), depth = 1;
            boolean string = false;
            for (; i < source.length() && depth > 0; i++) {
                char c = source.charAt(i);
                if (string) {
                    if (c == '\\') i++;
                    else if (c == '"') string = false;
                } else if (c == '"') string = true;
                else if (c == '(') depth++;
                else if (c == ')') depth--;
            }
            if (depth == 0) out.add(source.substring(m.end(), i - 1).replaceAll("\\s+", " "));
        }
        return out;
    }
}
