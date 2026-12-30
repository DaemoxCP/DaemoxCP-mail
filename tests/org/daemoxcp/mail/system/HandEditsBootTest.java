package org.daemoxcp.mail.system;

import org.json.JSONObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * No start of the panel, and no work of its own, writes over what somebody changed by hand (29/12/2026): what is changed in the
 * server's configuration goes through HandPlaces, and this test refuses a repair called on its own without a reason written here.
 *  1. every ensureAtBoot() and ensureQuietly() called in the sources is called by a place, or is in the list below;
 *  2. each place has its name, once, and its sentence in both languages; the start tends each of them;
 *  3. no file written by the panel says that what one writes in it is lost.
 *   java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.HandEditsBootTest      (in the sources' folder)
 */
public class HandEditsBootTest {

    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    private static final String OWN = "the panel's own files, folders or users", RIGHTS = "owners and permissions, not what a file says",
            MOVES = "from an old version's form to today's, once; a text somebody changed is left", SECRET = "its own password, with the service that uses it",
            RULES = "keeps the prints of what it wrote (PfWritten): a pf.conf of somebody's is left";

    /** Who moves a file into place without looking for a link there, and why it may. */
    private static final Map<String, String> OWN_MOVES = Map.ofEntries(
            Map.entry("HandEdits", "asked by a person: the link gives way to a copy"), Map.entry("SendingLimits", "the counters of the panel's own"),
            Map.entry("Fail2banAutoSetup", "only a file that is not there"), Map.entry("NginxMain", "over a file; a link through WholeFile"));

    /** Repairs that need no place, and why. */
    private static final Map<String, String> ALONE = new TreeMap<>(Map.ofEntries(
            Map.entry("CloudflareTokens", OWN), Map.entry("PfPolicy", RULES), Map.entry("PublicSurfaceRename", MOVES), Map.entry("PublicPolicyAccess", RIGHTS),
            Map.entry("PanelMarker", MOVES), Map.entry("CommentRepair", MOVES), Map.entry("ForwardConfUnlocked", RIGHTS), Map.entry("ConfigBackups", RIGHTS),
            Map.entry("MysqlRoot", SECRET), Map.entry("SieveRulesOwner", RIGHTS), Map.entry("MailSpoolSticky", RIGHTS), Map.entry("DovecotHome", MOVES),
            Map.entry("UnusedMaildir", OWN), Map.entry("LmtpSocket", MOVES), Map.entry("SieveStorage", MOVES), Map.entry("SieveForcedKeep", OWN),
            Map.entry("VacationTracking", RIGHTS), Map.entry("SieveBinaries", "compiles the rules that are there"), Map.entry("MailDbUsers", SECRET),
            Map.entry("VmailPermissions", RIGHTS), Map.entry("PostfixAliasesManager", "adds only the names that are missing"),
            Map.entry("CloudflareCommentsEnglish", "comments of the panel's own DNS records"), Map.entry("PostfixInetProtocols", MOVES), Map.entry("JarName", OWN),
            Map.entry("RoundcubeUser", MOVES), Map.entry("DovecotMasterUser", SECRET), Map.entry("PanelUpdate", OWN), Map.entry("RoundcubeDbUser", SECRET),
            Map.entry("PanelDbPassword", SECRET), Map.entry("AcmeUser", OWN), Map.entry("AcmeCloudflareCopy", OWN), Map.entry("RcScriptRepair", OWN),
            Map.entry("MysqlRename", OWN), Map.entry("DkimFallback", "called by the place of the signing file")));

    /** A place's repair called outside the start, where the panel has just written that file itself. */
    private static final Set<String> JUST_WRITTEN = Set.of("ServerInstallation: MysqlListen");

    /** Places whose first look asks nothing of the version before, and why. */
    private static final Map<String, String> NO_SINCE = Map.of(
            "dane", "the repair leaves a value that is not Postfix's own", "nginx-visitors", "a new line of 1.1.0's",
            "webmail-name", "the repair leaves a name that is not the package's or the panel's");

    public static void main(String[] a) throws Exception {
        Path src = Path.of("src/main/java/org/daemoxcp/mail");
        System.out.println("== 1. Who calls the repairs");
        Pattern call = Pattern.compile("(?:\\b([A-Z][A-Za-z0-9]*)(?:\\(\\))?\\.)?\\b(?:ensureAtBoot|ensureQuietly)\\(");
        Set<String> met = new TreeSet<>(), wrong = new TreeSet<>();
        List<Path> files;
        try (var walk = Files.walk(src)) { files = walk.filter(f -> f.toString().endsWith(".java")).sorted().toList(); }
        for (Path f : files) {
            String name = f.getFileName().toString().replace(".java", "");
            if (name.equals("HandPlaces") || name.equals("BanPlaces")) continue;
            for (String l : Files.readAllLines(f)) {
                String line = l.strip();
                if (line.startsWith("*") || line.startsWith("//") || line.startsWith("/*") || line.contains(" void ensure")) continue;
                Matcher m = call.matcher(line.replaceFirst("\\s//.*", ""));
                while (m.find()) {
                    String of = m.group(1) == null ? name : m.group(1);
                    met.add(of);
                    if (!ALONE.containsKey(of) && !JUST_WRITTEN.contains(name + ": " + of)) wrong.add(name + " calls " + of);
                }
            }
        }
        check("each through its place, or in the list with its reason: " + wrong, wrong.isEmpty());
        TreeSet<String> gone = new TreeSet<>(ALONE.keySet());
        gone.removeAll(met);
        gone.removeIf(n -> n.equals("DkimFallback"));
        check("  and the list has nobody more: " + gone, gone.isEmpty());

        System.out.println("\n== 2. The places");
        String places = Files.readString(src.resolve("system/HandPlaces.java")), bans = Files.readString(src.resolve("security/BanPlaces.java")),
                boot = Files.readString(src.resolve("webserver/BootSequence.java")), all = places + bans + Files.readString(src.resolve("security/DkimManager.java"))
                + Files.readString(src.resolve("security/PfFirewallManager.java"));
        TreeSet<String> ids = new TreeSet<>(), listed = new TreeSet<>(), tended = new TreeSet<>();
        List<String> twice = new ArrayList<>();
        Matcher m = Pattern.compile("(?:Place\\.(?:part|whole|change|elsewhere)|return setting)\\(\\s*\"([a-z0-9-]+)\"").matcher(all);
        while (m.find()) if (!ids.add(m.group(1).replaceFirst("-$", ""))) twice.add(m.group(1));
        m = Pattern.compile("PLACES\\.put\\(\"([a-z0-9-]+)\"").matcher(places);
        while (m.find()) listed.add(m.group(1));
        check("each name once (" + ids.size() + "): " + twice, twice.isEmpty() && ids.size() > 40);
        TreeSet<String> unknown = new TreeSet<>(listed);
        unknown.removeAll(ids);
        check("the list has the places' own names: " + unknown, unknown.isEmpty() && listed.size() > 30);
        m = Pattern.compile("tend\\(\"([a-z0-9-]+)\"").matcher(boot);
        while (m.find()) tended.add(m.group(1));
        TreeSet<String> not = new TreeSet<>(listed);
        not.removeAll(tended);
        check("the start tends each of them, but the one a button writes: " + not, not.equals(Set.of("antivirus")) && listed.containsAll(tended));
        for (String lang : List.of("en", "it")) {
            JSONObject t = new JSONObject(Files.readString(Path.of("src/main/resources/lang/" + lang + ".json")));
            TreeSet<String> missing = new TreeSet<>(), more = new TreeSet<>();
            for (String id : ids) if (!t.has("hand." + id.replaceFirst("-[0-9]+$", ""))) missing.add(id);
            for (String k : t.keySet()) if (k.startsWith("hand.") && ids.stream().noneMatch(i -> k.equals("hand." + i.replaceFirst("-[0-9]+$", "")))) more.add(k);
            check("each has its sentence, in " + lang + ": missing " + missing + ", of nobody " + more, missing.isEmpty() && more.isEmpty());
        }

        System.out.println("\n== The antivirus file, as the versions before wrote it");
        String av = HandPlaces.ANTIVIRUS_TEXT, settings = av.substring(av.indexOf('\n') + 1);
        String installed = settings.replaceAll("(?m)^  scan_.*\n", ""), button = "# Managed by DaemoxCP Mail: Rspamd \u2192 ClamAV\n" + settings;
        check("the installation's and the button's: nobody's by hand", !installed.equals(settings) && HandPlaces.antivirusWanted(installed).equals(installed)
                && HandPlaces.antivirusWanted(button).equals(button) && HandPlaces.antivirusWanted(av).equals(av));
        check("one line another, and it is somebody's; without the file, nothing", HandPlaces.antivirusWanted(button.replace("reject", "add header")).equals(av)
                && HandPlaces.antivirusWanted(null) == null);

        System.out.println("\n== 3. What the files say");
        Pattern lost = Pattern.compile("(?i)rewrit\\w+ (?:by the panel |by it )?at (?:every|each|startup|start)|written again at every start|do not (?:edit|touch|change)|(?:is|are|will be) lost at");
        List<String> says = new ArrayList<>();
        for (Path f : files) {
            int n = 0;
            boolean text = false;   // inside a text block a line of comment is the file's, not the source's
            for (String l : Files.readAllLines(f)) {
                n++;
                String line = l.strip();
                boolean was = text;
                if (l.split("\"\"\"", -1).length % 2 == 0) text = !text;
                if (!was && (line.startsWith("*") || line.startsWith("//") || line.startsWith("/*"))) continue;
                if (lost.matcher(line.replaceAll("/\\*.*?\\*/", "")).find()) says.add(f.getFileName() + ":" + n);
            }
        }
        check("none says that what one writes in it is lost: " + says, says.isEmpty());

        System.out.println("\n== 4. A link of somebody's in the place of a file");
        List<String> over = new ArrayList<>();
        Map<String, String> sources = new TreeMap<>();
        for (Path f : files) sources.put(f.getFileName().toString().replace(".java", ""), Files.readString(f));
        // Of the firewall's class only its place is a repair: what else it names writes files of the panel's own.
        String named = places + bans + sources.get("DkimManager") + " PfFirewallManager";
        for (String c : new TreeSet<>(List.of(named.split("[^A-Za-z0-9]+"))))
            if (sources.containsKey(c) && sources.get(c).contains("Files.move(") && !sources.get(c).contains("LinkTarget") && !OWN_MOVES.containsKey(c)) over.add(c);
        check("each class of the page's list that puts a file in its place writes through it (LinkTarget), or is here with its reason: " + over, over.isEmpty());

        System.out.println("\n== 5. The first start after a version that kept no notes");
        TreeSet<String> silent = new TreeSet<>();
        int places5 = 0;
        for (Path f : files) {
            if (f.getFileName().toString().equals("HandEdits.java")) continue;
            String source = Files.readString(f);
            Matcher p = Pattern.compile("Place\\.(?:whole|part|change|elsewhere)\\(\\s*(\"[^\"]*\"|[\\w.]+)").matcher(source);
            while (p.find()) {
                places5++;
                String s = statement(source, p.start());
                if (!s.contains(".since(") && !s.contains(".mine(") && !s.contains(".shownOnly(")) silent.add(p.group(1).replace("\"", ""));
            }
        }
        check("each place (" + places5 + ") says since which version it is written so, or is here with its reason: " + silent, places5 > 40 && silent.equals(NO_SINCE.keySet()));

        System.out.println(failed == 0 ? "\nALL OK" : "\n" + failed + " CHECKS FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** From there to where it ends: a comma, a semicolon or a bracket of whoever is around it. */
    private static String statement(String source, int from) {
        int depth = 0;
        boolean quoted = false;
        for (int i = from; i < source.length(); i++) {
            char c = source.charAt(i);
            if (quoted) {
                if (c == '\\') i++;
                else if (c == '"') quoted = false;
            } else if (c == '"') quoted = true;
            else if ("({".indexOf(c) >= 0) depth++;
            else if (")}".indexOf(c) >= 0) { if (--depth < 0) return source.substring(from, i); }
            else if ((c == ';' || c == ',') && depth == 0) return source.substring(from, i);
        }
        return source.substring(from);
    }
}
