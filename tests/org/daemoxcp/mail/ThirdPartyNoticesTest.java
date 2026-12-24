package org.daemoxcp.mail;

import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * The third-party software the panel ships, against what the jar really holds (18/12/2026).
 *
 * The libraries' licences ask that their text (and, for the Apache-licensed ones, their NOTICE) go with every copy:
 * THIRD-PARTY-NOTICES.md lists each library with its version and licence, licenses/ keeps the texts, and the jar
 * carries all of them under META-INF/licenses with the panel's own licence as META-INF/LICENSE.
 *
 *  1. Every library inside the jar has its row, with the version the jar holds; no row for a library that is not
 *     there. The libraries whose jar has no pom.properties are found by their packages.
 *  2. No alpha, beta, release candidate, milestone or snapshot inside a release (the WebAuthn library's version ranges
 *     brought some in until 18/12/2026; pom.xml pins the stable ones).
 *  3. Every class of the jar outside the panel belongs to a library of the list: a new dependency cannot come in
 *     without its notice.
 *  4. The texts: every licence file the list links to is there, the jar holds licenses/ byte for byte under
 *     META-INF/licenses, META-INF/LICENSE is the panel's AGPL-3.0, and no library's LICENSE, NOTICE or COPYING lies
 *     anywhere else in the jar (one would overwrite another at the same path).
 *  5. The pages' files (vendor/, fa/) each listed, their headers with the attribution intact.
 *
 * Usage (from the project root, after mvn package): java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.ThirdPartyNoticesTest
 */
public class ThirdPartyNoticesTest {

    static final Path JAR = Path.of("target/daemoxcp-mail.jar");
    static final String OWN_GROUP = "org.daemoxcp.mail";
    /** The libraries whose jar carries no pom.properties: found by a package of theirs. */
    static final Map<String, String> WITHOUT_POM = Map.of(
            "com.mysql:mysql-connector-j", "com/mysql/cj/",
            "com.google.protobuf:protobuf-java", "com/google/protobuf/",
            "com.yubico:webauthn-server-core", "com/yubico/webauthn/",
            "com.yubico:yubico-util", "com/yubico/internal/util/",
            "org.checkerframework:checker-qual", "org/checkerframework/");
    /** Which library each top folder of classes belongs to (the longest match wins). */
    static final Map<String, String> PACKAGES = new TreeMap<>(Map.ofEntries(
            Map.entry("COSE/", "com.augustcellars.cose:cose-java"),
            Map.entry("com/fasterxml/jackson/annotation/", "com.fasterxml.jackson.core:jackson-annotations"),
            Map.entry("com/fasterxml/jackson/core/", "com.fasterxml.jackson.core:jackson-core"),
            Map.entry("com/fasterxml/jackson/databind/", "com.fasterxml.jackson.core:jackson-databind"),
            Map.entry("com/fasterxml/jackson/dataformat/cbor/", "com.fasterxml.jackson.dataformat:jackson-dataformat-cbor"),
            Map.entry("com/fasterxml/jackson/datatype/jdk8/", "com.fasterxml.jackson.datatype:jackson-datatype-jdk8"),
            Map.entry("com/fasterxml/jackson/datatype/jsr310/", "com.fasterxml.jackson.datatype:jackson-datatype-jsr310"),
            Map.entry("com/upokecenter/util/", "com.github.peteroupc:datautilities"),
            Map.entry("com/upokecenter/numbers/", "com.github.peteroupc:numbers"),
            Map.entry("com/upokecenter/cbor/", "com.upokecenter:cbor"),
            Map.entry("javax/annotation/", "com.google.code.findbugs:jsr305"),
            Map.entry("com/google/errorprone/", "com.google.errorprone:error_prone_annotations"),
            Map.entry("com/google/common/util/concurrent/internal/", "com.google.guava:failureaccess"),
            Map.entry("com/google/common/", "com.google.guava:guava"),
            Map.entry("com/google/thirdparty/", "com.google.guava:guava"),
            Map.entry("com/google/j2objc/", "com.google.j2objc:j2objc-annotations"),
            Map.entry("com/google/protobuf/", "com.google.protobuf:protobuf-java"),
            Map.entry("com/googlecode/lanterna/", "com.googlecode.lanterna:lanterna"),
            Map.entry("com/mysql/", "com.mysql:mysql-connector-j"),
            Map.entry("com/yubico/webauthn/", "com.yubico:webauthn-server-core"),
            Map.entry("com/yubico/internal/util/", "com.yubico:yubico-util"),
            Map.entry("com/yubico/fido/", "com.yubico:webauthn-server-core"),
            Map.entry("net/i2p/crypto/eddsa/", "net.i2p.crypto:eddsa"),
            Map.entry("org/apache/hc/client5/", "org.apache.httpcomponents.client5:httpclient5"),
            Map.entry("org/apache/hc/core5/http2/", "org.apache.httpcomponents.core5:httpcore5-h2"),
            Map.entry("org/apache/hc/core5/", "org.apache.httpcomponents.core5:httpcore5"),
            Map.entry("org/checkerframework/", "org.checkerframework:checker-qual"),
            Map.entry("org/json/", "org.json:json"),
            Map.entry("org/mindrot/", "org.mindrot:jbcrypt"),
            Map.entry("org/slf4j/nop/", "org.slf4j:slf4j-nop"),
            Map.entry("org/slf4j/", "org.slf4j:slf4j-api"),
            Map.entry("org/sqlite/", "org.xerial:sqlite-jdbc")));
    static final Pattern PRE_RELEASE = Pattern.compile("(?i)(alpha|beta|snapshot|[-.]rc\\d*|[-.]cr\\d*|[-.]m\\d+$|[-.]ea\\b)");
    static int failed = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "  OK     " : "  FAILED ") + what);
        if (!ok) failed++;
    }

    public static void main(String[] args) throws Exception {
        String notices = Files.readString(Path.of("THIRD-PARTY-NOTICES.md"));
        Map<String, String> listed = new TreeMap<>();
        Matcher row = Pattern.compile("(?m)^\\| [^|]*`([a-z0-9.\\-]+:[A-Za-z0-9.\\-_]+)` \\| ([^|]+?) \\|").matcher(notices);
        while (row.find()) listed.put(row.group(1), row.group(2).trim());
        String pom = Files.readString(Path.of("pom.xml"));

        try (ZipFile jar = new ZipFile(JAR.toFile())) {
            List<String> names = jar.stream().map(ZipEntry::getName).sorted().toList();

            System.out.println("== 1. Every library in the jar has its row, with its version ==");
            Map<String, String> inJar = new TreeMap<>();
            for (String n : names) {
                if (!n.startsWith("META-INF/maven/") || !n.endsWith("/pom.properties")) continue;
                Properties p = new Properties();
                try (var in = jar.getInputStream(jar.getEntry(n))) { p.load(in); }
                if (OWN_GROUP.equals(p.getProperty("groupId"))) continue;
                inJar.put(p.getProperty("groupId") + ":" + p.getProperty("artifactId"), p.getProperty("version"));
            }
            for (Map.Entry<String, String> e : WITHOUT_POM.entrySet()) {
                boolean there = names.stream().anyMatch(n -> n.startsWith(e.getValue()) && n.endsWith(".class"));
                check("  " + e.getKey() + " (no pom.properties) found by its classes " + e.getValue(), there);
                if (there) inJar.put(e.getKey(), listed.getOrDefault(e.getKey(), "?"));
            }
            List<String> wrong = new ArrayList<>();
            for (Map.Entry<String, String> e : inJar.entrySet())
                if (!e.getValue().equals(listed.get(e.getKey()))) wrong.add(e.getKey() + " " + e.getValue() + " (listed: " + listed.get(e.getKey()) + ")");
            check(inJar.size() + " libraries in the jar, each listed with the version the jar holds" + (wrong.isEmpty() ? "" : ": " + wrong),
                    inJar.size() > 20 && wrong.isEmpty());
            TreeSet<String> extra = new TreeSet<>(listed.keySet());
            extra.removeAll(inJar.keySet());
            check("no row for a library the jar does not hold" + (extra.isEmpty() ? "" : ": " + extra), extra.isEmpty());
            // The direct dependencies without pom.properties: their version from pom.xml
            for (String c : List.of("com.mysql:mysql-connector-j", "com.yubico:webauthn-server-core", "com.yubico:yubico-util")) {
                String a = c.substring(c.indexOf(':') + 1);
                Matcher v = Pattern.compile("<artifactId>" + Pattern.quote(a) + "</artifactId>\\s*<version>([^<]+)</version>").matcher(pom);
                check("  " + c + ": the version listed is pom.xml's", v.find() && v.group(1).equals(listed.get(c)));
            }

            System.out.println("\n== 2. No pre-release inside a release ==");
            List<String> pre = new ArrayList<>();
            for (Map.Entry<String, String> e : inJar.entrySet()) if (PRE_RELEASE.matcher(e.getValue()).find()) pre.add(e.getKey() + " " + e.getValue());
            for (Map.Entry<String, String> e : listed.entrySet()) if (PRE_RELEASE.matcher(e.getValue()).find()) pre.add(e.getKey() + " " + e.getValue() + " (listed)");
            check("no alpha, beta, rc, milestone or snapshot" + (pre.isEmpty() ? "" : ": " + pre), pre.isEmpty());
            check("  the four versions the WebAuthn library's ranges pulled in, pinned in pom.xml", pom.contains("<artifactId>cbor</artifactId>")
                    && pom.contains("<dependencyManagement>") && Stream.of("httpclient5", "httpcore5", "httpcore5-h2")
                            .allMatch(a -> pom.contains("<artifactId>" + a + "</artifactId>")));

            System.out.println("\n== 3. Every class outside the panel belongs to a listed library ==");
            TreeSet<String> orphans = new TreeSet<>();
            TreeSet<String> used = new TreeSet<>();
            for (String n : names) {
                if (!n.endsWith(".class")) continue;
                // A class for a newer Java (META-INF/versions/<n>/...) belongs where its path after the version says
                String path = n.startsWith("META-INF/versions/") ? n.substring(n.indexOf('/', "META-INF/versions/".length()) + 1) : n;
                if (path.equals("module-info.class") || path.startsWith("org/daemoxcp/")) continue;
                String best = null;
                for (String prefix : PACKAGES.keySet()) if (path.startsWith(prefix) && (best == null || prefix.length() > best.length())) best = prefix;
                if (best == null) orphans.add(path.contains("/") ? path.substring(0, path.lastIndexOf('/') + 1) : path);
                else used.add(PACKAGES.get(best));
            }
            check("no class of an unlisted library" + (orphans.isEmpty() ? "" : ": " + orphans), orphans.isEmpty());
            TreeSet<String> unlistedOwners = new TreeSet<>(used);
            unlistedOwners.removeAll(listed.keySet());
            check("  the libraries those classes belong to are all listed" + (unlistedOwners.isEmpty() ? "" : ": not " + unlistedOwners), unlistedOwners.isEmpty());

            System.out.println("\n== 4. The licence texts ==");
            List<String> missing = new ArrayList<>();
            Matcher link = Pattern.compile("\\]\\(((?:licenses|src/main/resources)/[^)]+)\\)").matcher(notices);
            int links = 0;
            while (link.find()) {
                links++;
                if (!Files.exists(Path.of(link.group(1)))) missing.add(link.group(1));
            }
            Matcher named = Pattern.compile("\\]\\((licenses/java/[^)]+)\\) \\(([^)]+)\\)").matcher(notices);
            while (named.find()) for (String f : named.group(2).split(", ")) if (!Files.isRegularFile(Path.of(named.group(1), f))) missing.add(named.group(1) + "/" + f);
            check(links + " licence texts linked, every one in the repository" + (missing.isEmpty() ? "" : ": not " + missing), links > 30 && missing.isEmpty());
            List<String> repoTexts = new ArrayList<>();
            try (Stream<Path> s = Files.walk(Path.of("licenses"), FileVisitOption.FOLLOW_LINKS)) {   // licenses/ may be a link (the kit's bench)
                s.filter(Files::isRegularFile).forEach(p -> repoTexts.add(p.toString().replace('\\', '/')));
            }
            repoTexts.sort(null);
            List<String> differ = new ArrayList<>();
            for (String f : repoTexts) {
                ZipEntry e = jar.getEntry("META-INF/" + f);
                if (e == null) { differ.add(f + " (not in the jar)"); continue; }
                try (var in = jar.getInputStream(e)) { if (!Arrays.equals(in.readAllBytes(), Files.readAllBytes(Path.of(f)))) differ.add(f); }
            }
            List<String> jarTexts = names.stream().filter(n -> n.startsWith("META-INF/licenses/") && !n.endsWith("/")).map(n -> n.substring("META-INF/".length())).toList();
            check(repoTexts.size() + " files of licenses/ in the jar under META-INF/licenses, byte for byte" + (differ.isEmpty() ? "" : ": " + differ),
                    !repoTexts.isEmpty() && differ.isEmpty() && jarTexts.equals(repoTexts));
            for (String own : List.of("LICENSE", "THIRD-PARTY-NOTICES.md", "TRADEMARKS.md")) {
                ZipEntry e = jar.getEntry("META-INF/" + own);
                boolean same = false;
                if (e != null) try (var in = jar.getInputStream(e)) { same = Arrays.equals(in.readAllBytes(), Files.readAllBytes(Path.of(own))); }
                check("  META-INF/" + own + " is the repository's " + own, same);
            }
            check("  META-INF/LICENSE is the panel's own: the GNU Affero General Public License 3", Files.readString(Path.of("LICENSE")).contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
            // LICENSE, NOTICE, COPYING, with a prefix (FastDoubleParser-LICENSE) or an extension (LICENSE.txt); not a
            // class that happens to be called so (MySQL Connector/J's LicenseConfiguration.class)
            Pattern licenceName = Pattern.compile("(?i)(^|/)([A-Za-z0-9_.]+-)?(licen[sc]e|notice|copying)([._-][A-Za-z0-9._-]*)?$");
            List<String> stray = names.stream().filter(n -> !n.endsWith("/") && !n.endsWith(".class") && licenceName.matcher(n).find())
                    .filter(n -> !n.startsWith("META-INF/licenses/") && !n.equals("META-INF/LICENSE") && !n.equals("fa/LICENSE.txt")
                            // the panel's own page scripts (check-notice.js, the installation's notice on Home)
                            && !(n.startsWith("pages/") && Files.exists(Path.of("src/main/resources", n)))).toList();
            check("no library's LICENSE, NOTICE or COPYING anywhere else in the jar" + (stray.isEmpty() ? "" : ": " + stray), stray.isEmpty());

            System.out.println("\n== 5. The pages' files ==");
            Map<String, String> headers = Map.of(
                    "src/main/resources/vendor/bootstrap.min.css", " * Bootstrap  v5.3.0 (https://getbootstrap.com/)",
                    "src/main/resources/vendor/bootstrap.bundle.min.js", "  * Bootstrap v5.3.0 (https://getbootstrap.com/)",
                    "src/main/resources/vendor/chart.umd.js", " * Chart.js v4.5.1",
                    "src/main/resources/fa/css/all.min.css", " * Font Awesome Free 7.3.1 by @fontawesome - https://fontawesome.com");
            for (Map.Entry<String, String> h : headers.entrySet()) {
                String text = Files.readString(Path.of(h.getKey()));
                String head = text.substring(0, Math.min(400, text.length()));
                check("  " + Path.of(h.getKey()).getFileName() + ": its header, with its licence", head.contains(h.getValue())
                        && (head.contains("MIT") || head.contains("License")));
            }
            check("  Chart.js still carries @kurkle/color's header", Files.readString(Path.of("src/main/resources/vendor/chart.umd.js")).contains("@kurkle/color v0.3.2"));
            List<String> unlistedFiles = new ArrayList<>();
            try (Stream<Path> s = Files.list(Path.of("src/main/resources/vendor"))) {
                for (Path p : s.sorted().toList()) {
                    String n = p.getFileName().toString();
                    if ((n.endsWith(".js") || n.endsWith(".css")) && !notices.contains("`vendor/" + n + "`")) unlistedFiles.add(n);
                }
            }
            check("every script and style sheet of vendor/ listed" + (unlistedFiles.isEmpty() ? "" : ": not " + unlistedFiles), unlistedFiles.isEmpty());
        }

        System.out.println("\n" + (failed == 0 ? "ALL PASSED" : failed + " CHECKS FAILED"));
        System.exit(failed == 0 ? 0 : 1);
    }
}
