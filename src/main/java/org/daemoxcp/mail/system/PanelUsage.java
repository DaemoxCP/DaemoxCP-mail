package org.daemoxcp.mail.system;

import java.util.ArrayList;
import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.Shell;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the panel's process really uses (its libraries, OpenSSL, the MySQL client), to tell what an update touches.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class PanelUsage {

    /**
     * The panel's classes, read from the jar "$1" with "$2" (tar, or unzip where tar cannot), the rest of the values
     * left as "$@" for what follows: a script starts with this text and goes on with " | ...".
     */
    static final String JAR_CLASSES = "j=$1; t=$2; shift 2; { if [ \"$t\" = unzip ]; then unzip -p \"$j\" "
            + "'org/daemoxcp/mail/*'; else tar -xOf \"$j\" 'org/daemoxcp/mail/*'; fi; } 2>/dev/null";

    private PanelUsage() {}

    /**
     * Whether the panel's own code uses the commands a package installs.
     *
     * The openssl case came up thanks to the owner's intuition, not because the panel
     * knew how to look for it: nobody declared the port, but a panel script installs it
     * and the panel runs its command. Asking intuition to repeat itself at
     * every removal is exactly the way to get it wrong the time nobody thinks of it.
     *
     * Here the question becomes a measurement, and it holds for ANY package: before removing it,
     * does the panel use it in its own scripts?
     *
     * No hand-written list is consulted, which would go stale at the first change:
     * the jar THAT IS RUNNING is read. The names of the commands the panel invokes are
     * string constants inside its classes, so the panel's classes are extracted from
     * the jar and searched for the names of the executables that the package installs.
     *
     * Two precautions, because a search can fail in ways that look like an answer:
     *  - the bytes read from the jar are counted: if they are zero, the read did not
     *    succeed and that must be said, instead of concluding "it does not use it";
     *  - very short names (tr, cut, ls) would appear everywhere by chance, so below
     *    four characters no decision is made and that is declared.
     */
    public static JSONObject panelUsage(String pkgName) {
        JSONObject r = new JSONObject().put("success", true).put("pkgName", pkgName);
        if (!UpdateManager.isValidName(pkgName))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.deepAnalysis.1"));
        if (!UpdateManager.ok("pkg info -e \"$1\"", 20, pkgName))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.panelUsage.1", java.util.Map.of("pkg", String.valueOf(pkgName))));

        // --- 1. which executables the package installs ---
        String list = UpdateManager.sh("pkg query '%Fp' \"$1\" 2>/dev/null", 60, pkgName);
        String asListed = "pkg query %Fp";
        if (list.isBlank()) {   // format not available: fall back on pkg info -l
            list = UpdateManager.sh("pkg info -l \"$1\" 2>/dev/null", 60, pkgName);
            asListed = "pkg info -l";
        }
        java.util.LinkedHashMap<String, String> runnables = new java.util.LinkedHashMap<>();
        for (String line : list.split("\n")) {
            String f = line.trim();
            if (!f.startsWith("/")) continue;
            if (!f.matches("(/usr)?(/local)?/(s?bin|libexec)(/[A-Za-z0-9._+-]{1,64}){1,2}")) continue;
            String name = f.substring(f.lastIndexOf('/') + 1);
            runnables.putIfAbsent(name, f);
        }
        r.put("asListed", asListed).put("runnablesFound", runnables.size());

        // --- 2. the panel's classes, from the running jar ---
        String jar = JavaUpdate.jarPath();
        r.put("jar", jar == null ? "" : jar);
        long bytesRead = 0;
        String reader = "tar";
        if (jar != null && !jar.isBlank() && UpdateManager.ok("test -r \"$1\"", 15, jar)) {
            // bsdtar (libarchive) is in the base system and reads zip archives, so jars too.
            String n = UpdateManager.sh(JAR_CLASSES + " | wc -c", 120, jar, reader).trim().replaceAll("[^0-9]", "");
            if (!n.isEmpty()) bytesRead = Long.parseLong(n);
            if (bytesRead == 0 && UpdateManager.ok("command -v unzip >/dev/null 2>&1", 15)) {
                reader = "unzip";
                n = UpdateManager.sh(JAR_CLASSES + " | wc -c", 120, jar, reader).trim().replaceAll("[^0-9]", "");
                if (!n.isEmpty()) bytesRead = Long.parseLong(n);
            }
        }
        boolean readSucceeded = bytesRead > 0;
        r.put("bytesRead", bytesRead).put("readSucceeded", readSucceeded);

        // --- 3. a single pass: which of those names appear in the classes ---
        // Two counts, not one. Searching by SUBSTRING is useless: "gif" appears 127
        // times in the panel's classes, but inside JSON.stringify and writeNewsyslogIfMissing,
        // never as a command. Searching by WHOLE WORD brings it down to zero, which is the truth.
        // The second count is stricter still: the name followed by a space, that is a
        // command with arguments. It serves to tell "openssl x509 -in ..." from the name appearing
        // by chance. The verdict is based on the whole word; the other number is there to get
        // an idea, because a name like "test" stays ambiguous by nature.
        java.util.Map<String, Integer> counts = new java.util.HashMap<>();
        java.util.Map<String, Integer> withArguments = new java.util.HashMap<>();
        java.util.List<String> tooShort = new ArrayList<>();
        if (readSucceeded && !runnables.isEmpty()) {
            for (String name : runnables.keySet()) if (name.length() < 4) tooShort.add(name);
            java.util.List<String> whole = Shell.grepPatterns(runnables.keySet(), 4, "");
            java.util.List<String> withSpace = Shell.grepPatterns(runnables.keySet(), 4, " ");
            if (!whole.isEmpty()) {
                java.util.List<String> v = new ArrayList<>(java.util.List.of(jar, reader));
                v.addAll(whole);
                UpdatesReport.countIn(UpdateManager.sh(JAR_CLASSES + " | grep -aowF \"$@\" | sort | uniq -c", 180,
                        v.toArray(String[]::new)), counts);
                v = new ArrayList<>(java.util.List.of(jar, reader));
                v.addAll(withSpace);
                UpdatesReport.countIn(UpdateManager.sh(JAR_CLASSES + " | grep -aoF \"$@\" | sort | uniq -c", 180,
                        v.toArray(String[]::new)), withArguments);
            }
        }

        // --- 4. for each command used: is there another copy that would remain? ---
        JSONArray used = new JSONArray();
        for (var e : runnables.entrySet()) {
            Integer c = counts.get(e.getKey());
            if (c == null || c == 0) continue;
            String elsewhere = "";
            for (String d : new String[]{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}) {
                String cand = d + "/" + e.getKey();
                if (cand.equals(e.getValue())) continue;
                if (UpdateManager.ok("test -x \"$1\"", 15, cand)) { elsewhere = cand; break; }
            }
            // Knowing that a second copy exists is not enough: one must know WHICH of the two
            // runs now. If the PATH already picks the other one, removing the package changes
            // nothing - saying "it would become another binary" would be false, and would contradict
            // the box above that has just measured who wins in the PATH.
            String inUseNow = UpdateManager.sh("command -v \"$1\" 2>/dev/null", 15, e.getKey()).trim();
            boolean isItsOwn = inUseNow.equals(e.getValue());
            used.put(new JSONObject().put("command", e.getKey()).put("path", e.getValue())
                    .put("occurrences", c)
                    .put("withArguments", withArguments.getOrDefault(e.getKey(), 0))
                    .put("otherCopy", elsewhere)
                    .put("inUseNow", inUseNow).put("isItsOwn", isItsOwn)
                    .put("wouldStay", !elsewhere.isEmpty())
                    .put("effect", isItsOwn
                            ? (elsewhere.isEmpty()
                               ? I18n.tr("server.um.panelUsage.2")
                               : I18n.tr("server.um.panelUsage.3", java.util.Map.of("elsewhere", String.valueOf(elsewhere))))
                            : (inUseNow.isEmpty()
                               ? I18n.tr("server.um.panelUsage.4")
                               : I18n.tr("server.um.panelUsage.5", java.util.Map.of("inUseNow", String.valueOf(inUseNow))))));
        }
        // A package may have no command at all and still be needed, because it is a
        // LIBRARY: nobody types it, but something links to it. giflib is exactly
        // this. Saying it here prevents "I do not use its commands" from being read as "it
        // can be removed": for a library the right question is a different one, and it is the
        // one asked by the tab of packages without the library they require.
        JSONArray libraries = new JSONArray();
        for (String l : UpdateManager.sh("pkg query %b \"$1\" 2>/dev/null", 30, pkgName).split("\n"))
            if (l.trim().matches("[A-Za-z0-9._+-]{1,128}")) libraries.put(l.trim());
        r.put("providesLibraries", libraries);
        r.put("commandsUsed", used).put("namesTooShort", new JSONArray(tooShort));

        String verdict, explanation;
        if (!readSucceeded) {
            verdict = "UNDETERMINED";
            explanation = I18n.tr("server.um.x.jarUnreadable", java.util.Map.of("jar", String.valueOf(jar == null || jar.isBlank() ? I18n.tr("server.um.x.jarUnknown") : jar)));
        } else if (used.length() == 0) {
            verdict = libraries.length() > 0 ? "LIBRARY_ONLY"
                                             : "PANEL_DOES_NOT_USE";
            explanation = I18n.tr("server.um.x.jarNoUse", java.util.Map.of("byte", String.valueOf(bytesRead), "n", String.valueOf(runnables.size()), "pkg", String.valueOf(pkgName)))
                    + (libraries.length() > 0
                       ? " " + I18n.tr("server.um.x.jarLibs", java.util.Map.of("n", String.valueOf(libraries.length()), "list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(libraries)))))
                       : "")
                    + (tooShort.isEmpty() ? ""
                       : " " + I18n.tr("server.um.x.jarShortNames", java.util.Map.of("n", String.valueOf(tooShort.size()), "list", String.valueOf(String.join(", ", tooShort)))));
        } else {
            int withoutReplacement = 0, reallyItsOwn = 0;
            for (int i = 0; i < used.length(); i++) {
                JSONObject u = used.getJSONObject(i);
                if (u.getBoolean("isItsOwn")) {
                    reallyItsOwn++;
                    if (!u.getBoolean("wouldStay")) withoutReplacement++;
                }
            }
            if (reallyItsOwn == 0) {
                // It names them, but it is not this package that provides the binaries that run.
                verdict = "NAMES_NOT_THEIRS";
                explanation = used.length() == 1
                        ? I18n.tr("server.um.x.namesOther.one", java.util.Map.of("pkg", String.valueOf(pkgName)))
                        : I18n.tr("server.um.x.namesOther.other", java.util.Map.of("n", String.valueOf(used.length()), "pkg", String.valueOf(pkgName)));
                return r.put("verdict", verdict).put("explanation", explanation)
                        .put("why", I18n.tr("server.um.panelUsage.10"));
            }
            verdict = withoutReplacement > 0 ? "USES_NO_SPARE" : "USES";
            explanation = (used.length() == 1
                    ? I18n.tr("server.um.x.usesCmds.one")
                    : I18n.tr("server.um.x.usesCmds.other", java.util.Map.of("n", String.valueOf(used.length()))))
                    + " " + (withoutReplacement > 0
                       ? (withoutReplacement == 1
                          ? I18n.tr("server.um.x.noSpare.one")
                          : I18n.tr("server.um.x.noSpare.other", java.util.Map.of("n", String.valueOf(withoutReplacement))))
                       : I18n.tr("server.um.x.allSpare"));
        }
        return r.put("verdict", verdict).put("explanation", explanation)
                .put("why", I18n.tr("server.um.panelUsage.10"));
    }

    /**
     * The parsing of the scan's output, separated from the command that produces it: that way it can be
     * tested without FreeBSD, which is the only way to know that it really reads what it believes it does.
     * A line is "pid TAB command TAB path [path ...]". The path in /usr/local
     * is the port; the one in /usr/lib is the base system.
     */
    static JSONArray analyzeMappings(String scan) {
        JSONArray processes = new JSONArray();
        if (scan == null) return processes;
        for (String line : scan.split("\n")) {
            String[] c = line.split("\t");
            if (c.length < 3 || c[0].trim().isEmpty()) continue;
            JSONArray libs = new JSONArray();
            boolean port = false;
            for (String v : c[2].trim().split("\\s+")) {
                if (v.isEmpty()) continue;
                libs.put(v);
                if (v.startsWith("/usr/local/")) port = true;
            }
            processes.put(new JSONObject().put("pid", c[0].trim())
                    .put("command", c[1].trim()).put("libraries", libs).put("usesThePort", port));
        }
        return processes;
    }

    /**
     * Whether the openssl port is really in use.
     *
     * "openssl: no package requires it, it can be removed" was a conclusion too
     * confident for the way it was calculated. `pkg query %rn` says who DECLARES it in the
     * pkg registry; it does not say who is really opening it.
     *
     * The difference matters because there are TWO OpenSSLs on the disk: the base system one in
     * /usr/lib, which is not a package, does not appear in pkg and is not touched, and the port in
     * /usr/local/lib. If the two copies carry the same soname, no reading of the registry
     * can tell which of the two gets opened, because the two names are identical.
     *
     * So four distinct things are measured, and a live process on the port's library weighs most:
     *   1. who declares the package                        -> pkg query %rn
     *   2. who requires its sonames                        -> pkg query %B  (ambiguous if the
     *      sonames of the port and those of base coincide)
     *   3. which LIVE processes have mapped a library in /usr/local/lib -> procstat -v
     *   4. which openssl command the PATH picks: the panel invokes it without an absolute path,
     *      and /usr/local/bin comes before /usr/bin
     *
     * procstat(1) shows "process virtual memory mappings, including [...] mapped object
     * information": it is what is open now, not what someone declared when
     * the package was built. However, it requires being the owner of the process
     * or root; if one is not, the list comes back empty and would look like "nobody uses it".
     * That is why the number of processes mapping any libssl/libcrypto is also counted: if
     * that total is zero on a mail server with TLS enabled, the measurement did not work
     * and that must be said, instead of passing silence off as an answer.
     */
    public static JSONObject opensslUsage() {
        JSONObject r = new JSONObject().put("success", true);
        if (!UpdateManager.ok("pkg info -e openssl", 20)) {
            return r.put("installed", false).put("verdict", "absent")
                    .put("explanation", I18n.tr("server.um.opensslUsage.1"));
        }
        r.put("installed", true).put("version", UpdateManager.sh("pkg query %v openssl", 20));

        // --- 1. who declares it in the registry ---
        JSONArray declare = new JSONArray();
        for (String s : UpdateManager.sh("pkg query %rn openssl 2>/dev/null", 30).split("\n"))
            if (UpdateManager.isValidName(s.trim())) declare.put(s.trim());
        r.put("declare", declare);

        // --- 2. the sonames of the two copies, and whether they overlap ---
        java.util.LinkedHashSet<String> sonPort = new java.util.LinkedHashSet<>();
        for (String s : UpdateManager.sh("pkg query %b openssl 2>/dev/null", 30).split("\n")) {
            String t = s.trim();
            if (t.matches("lib(ssl|crypto)\\.so(\\.[0-9]+)*")) sonPort.add(t);
        }
        java.util.LinkedHashSet<String> sonBase = new java.util.LinkedHashSet<>();
        for (String s : UpdateManager.sh("ls /usr/lib/libssl.so.* /usr/lib/libcrypto.so.* 2>/dev/null", 20).split("\n")) {
            String t = s.trim();
            int sl = t.lastIndexOf('/');
            if (sl >= 0 && sl + 1 < t.length()) sonBase.add(t.substring(sl + 1));
        }
        java.util.LinkedHashSet<String> common = new java.util.LinkedHashSet<>(sonPort);
        common.retainAll(sonBase);
        r.put("portSoname", new JSONArray(new ArrayList<>(sonPort)))
         .put("baseSoname", new JSONArray(new ArrayList<>(sonBase)))
         .put("sharedSoname", new JSONArray(new ArrayList<>(common)))
         .put("ambiguous", !common.isEmpty());

        // --- 2b. who requires those sonames (valid only if they are NOT shared with base) ---
        JSONArray require = new JSONArray();
        if (!sonPort.isEmpty()) {
            for (String line : UpdateManager.sh("pkg query '%n %B' 2>/dev/null", 120).split("\n")) {
                String t = line.trim();
                int sp = t.indexOf(' ');
                if (sp <= 0) continue;
                String name = t.substring(0, sp).trim(), lib = t.substring(sp + 1).trim();
                if (UpdateManager.isValidName(name) && sonPort.contains(lib))
                    require.put(new JSONObject().put("pkgName", name).put("library", lib));
            }
        }
        r.put("requireTheSoname", require);

        // --- 3. the measurement that decides: what is mapped NOW by live processes ---
        JSONArray processes = new JSONArray();
        JSONArray useThePort = new JSONArray();
        boolean hasProcstat = UpdateManager.ok("command -v procstat >/dev/null 2>&1", 15);
        int withLibssl = 0;
        if (hasProcstat) {
            String scan = UpdateManager.sh("for p in $(ps -axo pid=); do "
                    + "m=$(procstat -v $p 2>/dev/null | awk '/lib(ssl|crypto)\\.so/ {print $NF}' | sort -u | tr '\\n' ' '); "
                    + "[ -n \"$m\" ] && printf '%s\\t%s\\t%s\\n' \"$p\" \"$(ps -o comm= -p $p 2>/dev/null)\" \"$m\"; "
                    + "done", 240);
            processes = analyzeMappings(scan);
            withLibssl = processes.length();
            for (int i = 0; i < processes.length(); i++)
                if (processes.getJSONObject(i).getBoolean("usesThePort")) useThePort.put(processes.getJSONObject(i));
        }
        boolean reliableMeasure = hasProcstat && withLibssl > 0;

        // --- 4. the command, not just the libraries. procstat sees LIVE processes: an
        // "openssl x509" lasts milliseconds and is almost never caught. But the panel
        // certainly does invoke it (AcmeManager reads certificates this way, and the install
        // scripts generate passwords and keys with "openssl rand"), and it invokes it WITHOUT
        // an absolute path. In FreeBSD's PATH /usr/local/bin comes before /usr/bin,
        // so with the port installed it is its binary that wins. Ignoring this would
        // mean saying "nobody uses it" of a program that runs every time the
        // panel looks at a certificate.
        JSONArray binaries = new JSONArray();
        for (String path : new String[]{"/usr/local/bin/openssl", "/usr/bin/openssl"}) {
            if (!UpdateManager.ok("test -x \"$1\"", 15, path)) continue;
            binaries.put(new JSONObject().put("path", path)
                    .put("version", UpdateManager.sh("\"$1\" version 2>&1 | head -1", 20, path))
                    .put("pkgName", UpdateManager.sh("pkg which -q \"$1\" 2>/dev/null", 20, path))
                    .put("fromPort", path.startsWith("/usr/local/")));
        }
        String winner = UpdateManager.sh("command -v openssl 2>/dev/null", 15).trim();
        boolean portCommand = winner.startsWith("/usr/local/");
        boolean baseHasCommand = UpdateManager.ok("test -x /usr/bin/openssl", 15);
        r.put("binaries", binaries).put("commandInPath", winner)
         .put("portCommand", portCommand).put("baseHasCommand", baseHasCommand)
         .put("explicit", "0".equals(UpdateManager.sh("pkg query %a openssl 2>/dev/null", 20).trim()))
         .put("whoInvokesIt", I18n.tr("server.um.opensslUsage.2"));

        r.put("processes", processes).put("useThePort", useThePort)
         .put("processesWithTls", withLibssl).put("reliableMeasure", reliableMeasure)
         .put("howMeasured", hasProcstat
                 ? I18n.tr("server.um.opensslUsage.3", java.util.Map.of("withLibssl", String.valueOf(withLibssl)))
                 : I18n.tr("server.um.opensslUsage.4"));

        // --- the verdict, in the order in which the evidence weighs ---
        String verdict, explanation;
        if (useThePort.length() > 0) {
            verdict = "IN_USE_NOW";
            explanation = useThePort.length() == 1
                    ? I18n.tr("server.um.x.portLibOpen.one")
                    : I18n.tr("server.um.x.portLibOpen.other", java.util.Map.of("n", String.valueOf(useThePort.length())));
        } else if (declare.length() > 0) {
            verdict = "REQUIRED";
            explanation = I18n.tr("server.um.x.declaredBy", java.util.Map.of("list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(declare)))));
        } else if (portCommand) {
            verdict = "COMMAND_IS_ITS";
            explanation = I18n.tr("server.um.x.cmdIsPort", java.util.Map.of("winner", String.valueOf(winner))) + " "
                    + (baseHasCommand
                       ? I18n.tr("server.um.x.baseHasCmd")
                       : I18n.tr("server.um.x.baseNoCmd"));
        } else if (!reliableMeasure) {
            verdict = "UNDETERMINED";
            explanation = I18n.tr("server.um.opensslUsage.7");
        } else {
            verdict = "NOBODY_USES";
            explanation = I18n.tr("server.um.opensslUsage.9", java.util.Map.of("withLibssl", String.valueOf(withLibssl)));
        }
        r.put("verdict", verdict).put("explanation", explanation);

        r.put("note", I18n.tr("server.um.opensslUsage.10"));
        r.put("whyItIsHere", I18n.tr("server.um.opensslUsage.11"));
        r.put("panel", panelUsage("openssl"));
        // This text used to say to type "pkg unlock" and "pkg delete" on the command line.
        // Since removal became a button, dictating the commands is worse than useless:
        // the button redoes the checks and verifies afterwards, a human hand does not.
        r.put("howToRemove", I18n.tr("server.um.opensslUsage.12"));
        return r;
    }

    /**
     * Who declares what, on the MySQL clients. It serves to answer with facts a question that
     * would otherwise be answered by intuition: why was a 9.7 client installed when the
     * FreeBSD ports default (Mk/bsd.default-versions.mk, branches main and 2026Q3) is 8.4?
     *
     * Three distinct things are looked at, which are easy to confuse as one:
     *  - what the INSTALLED package declares
     *  - what the version in the REPOSITORY declares
     *  - which packages really provide the contested library
     */
    public static JSONObject mysqlClientDiagnostics() {
        JSONObject r = new JSONObject();
        JSONArray client = new JSONArray();
        for (String line : UpdateManager.sh("pkg query '%n %v' 2>/dev/null | grep -E '^mysql[0-9]+-(client|server) '", 30).split("\n")) {
            String t = line.trim();
            int sp = t.indexOf(' ');
            if (sp > 0) client.put(new JSONObject().put("name", t.substring(0, sp)).put("version", t.substring(sp + 1).trim()));
        }
        r.put("mysqlPackages", client);

        JSONArray dependents = new JSONArray();
        for (String pk : Mysql84Move.MAIL_MYSQL_PACKAGES) {
            if (!UpdateManager.ok("pkg info -e \"$1\"", 20, pk)) continue;
            dependents.put(new JSONObject().put("name", pk)
                    .put("version", UpdateManager.sh("pkg query %v \"$1\"", 20, pk))
                    .put("installedDependencies", UpdateManager.sh("pkg query %dn \"$1\" 2>/dev/null | tr '\n' ' '", 30, pk))
                    .put("repositoryDependencies", UpdateManager.sh("pkg rquery -U %dn \"$1\" 2>/dev/null | tr '\n' ' '", 30, pk))
                    .put("requiredLibraries", UpdateManager.sh("pkg query %B \"$1\" 2>/dev/null | tr '\n' ' '", 30, pk)));
        }
        r.put("dependents", dependents);

        // Who provides the contested library, and which package the file on the disk comes from.
        r.put("provideLib", UpdateManager.sh("pkg which -q /usr/local/lib/mysql/libmysqlclient.so.24 2>/dev/null", 20));
        r.put("fileLib", UpdateManager.sh("ls -l /usr/local/lib/mysql/libmysqlclient.so.24 2>/dev/null", 20));
        // Files the two packages fight over: how many of them 8.4 lost.
        r.put("hasConflicts", UpdateManager.sh("pkg check -s mysql84-client 2>&1 | head -20", 180));
        return r.put("success", true);
    }
}
