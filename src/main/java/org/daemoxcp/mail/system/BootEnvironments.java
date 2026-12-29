package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.daemoxcp.mail.util.ErrorText;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The ways back: the boot environments the panel made, listed and deleted.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class BootEnvironments {

    private BootEnvironments() {}

    /**
     * A boot environment of exactly that name is in bectl's list. The names are compared here, whole: not by grep,
     * which reads a name with a new line as two patterns, and a dot in a regular expression as any letter.
     */
    static boolean exists(String name) {
        if (name == null || name.isEmpty()) return false;
        for (String line : UpdateManager.sh("bectl list -H 2>/dev/null", 30).split("\n"))
            if (line.split("\t", 2)[0].equals(name)) return true;
        return false;
    }


    /**
     * External tools the panel depends on, with the folder in which the port puts them.
     * It is not a decorative list: if one of them cannot be reached, the function that uses it
     * fails far from here and with a message that talks about something else.
     */
    private static final String[][] TOOLS = {
        {"mysqldump",       "/usr/local/bin",  "server.um.removePackageNow.10"},
        {"mysql",           "/usr/local/bin",  "server.um.removePackageNow.11"},
        {"doveadm",         "/usr/local/bin",  "server.um.removePackageNow.12"},
        {"postmap",         "/usr/local/sbin", "server.um.removePackageNow.13"},
        {"postconf",        "/usr/local/sbin", "server.um.removePackageNow.14"},
        {"rspamadm",        "/usr/local/bin",  "server.um.removePackageNow.15"},
        {"fail2ban-client", "/usr/local/bin",  "server.um.tool.fail2ban"},
        {"nginx",           "/usr/local/sbin", "server.um.removePackageNow.16"},
        {"pkg",             "/usr/local/sbin", "server.um.removePackageNow.17"},
        {"openssl",         "/usr/bin",        "server.um.removePackageNow.18"},
        {"procstat",        "/usr/bin",        "server.um.removePackageNow.19"},
        {"bectl",           "/sbin",           "server.um.removePackageNow.20"},
    };

    // The keys and values that the jump state had before 2026-10-24 and 2026-10-29 are in the
    // data file (LegacyNames: jumpKeys, jumpStepKeys, jumpAsks, jumpPhases), not here.

    /** The prefix of the boot environments that the panel creates before a release jump. */
    static final String BE_PREFIX = "before-";

    /**
     * The environment in which the panel runs commands. It comes from a failure that took
     * half an hour to understand: the Roundcube preflight said "mysqldump is not installed
     * or is not in the panel's PATH" while mysql84-client was properly installed.
     * The two things that message lumped together are very different, and telling them apart
     * is trivial: one looks at whether the file is on the disk, and separately whether the PATH reaches it.
     */
    public static JSONObject panelBootEnvironment() {
        JSONObject r = new JSONObject().put("success", true)
                .put("inheritedPath", org.daemoxcp.mail.util.Shell.inheritedPath())
                .put("pathUsed", org.daemoxcp.mail.util.Shell.fullPath());
        JSONArray a = new JSONArray();
        int unreachable = 0, absent = 0;
        for (String[] t : TOOLS) {
            String resolved = UpdateManager.sh("command -v \"$1\" 2>/dev/null", 15, t[0]).trim();
            String expected = t[1] + "/" + t[0];
            boolean onDisk = UpdateManager.ok("test -x \"$1\"", 15, expected);
            String state;
            if (!resolved.isEmpty()) state = "reachable";
            else if (onDisk) { state = "NOT_IN_PATH"; unreachable++; }
            else { state = "not-installed"; absent++; }
            a.put(new JSONObject().put("command", t[0]).put("expectedIn", t[1]).put("purpose", t[2])
                    .put("resolved", resolved).put("onDisk", onDisk).put("state", state));
        }
        return r.put("tools", a).put("unreachable", unreachable).put("absent", absent)
                .put("explanation", unreachable > 0
                        ? I18n.tr("server.um.panelBootEnvironment.3", java.util.Map.of("unreachable", String.valueOf(unreachable)))
                        : (absent > 0
                           ? I18n.tr("server.um.panelBootEnvironment.4", java.util.Map.of("absent", String.valueOf(absent)))
                           : I18n.tr("server.um.panelBootEnvironment.5")));
    }

    /**
     * A boot environment created by the panel: with the current prefix or with that of the earlier
     * versions (data file), which is still there on servers already running.
     */
    static boolean panelBootEnvironment(String name) {
        if (name.startsWith(BE_PREFIX)) return true;
        for (String old : LegacyNames.oldNamesOf("bootEnvironmentPrefix", BE_PREFIX))
            if (!old.isEmpty() && name.startsWith(old)) return true;
        return false;
    }

    /**
     * The most recent way back, from "bectl list -H": the last one created with the current prefix
     * and, only if there is none, the last one with the earlier prefix. A current name is always more
     * recent than an earlier one, even if it comes first in the alphabetical list.
     */
    static String lastPanelBootEnvironment(String bectlList) {
        String now = "", before = "";
        for (String line : bectlList == null ? new String[0] : bectlList.split("\n")) {
            String name = line.split("\t")[0].trim();
            if (name.startsWith(BE_PREFIX)) now = name;
            else if (panelBootEnvironment(name)) before = name;
        }
        return now.isEmpty() ? before : now;
    }

    /**
     * The boot environments, explained instead of listed.
     *
     * "bectl list" is a table for whoever already knows what they are looking at: an Active column with
     * abbreviations (N, R, NR), names generated by different programs, and no indication of what
     * can be touched. Dumping it into a line with dashes in between, as the panel used to do,
     * is not informing: it is shifting the work of understanding to the other side.
     *
     * The abbreviations, from the bectl(8) manual: N = the one booted now, R = the one that will boot
     * at the next restart, NR = both. A dash means it just sits there.
     */
    public static JSONObject bootEnvironments() {
        JSONObject r = new JSONObject();
        try {
            if (!UpdateManager.ok("bectl check", 20))
                return r.put("success", false)
                        .put("error", I18n.tr("server.um.bootEnvironments.1"));
            JSONArray outside = new JSONArray();
            for (String line : UpdateManager.sh("bectl list -H 2>/dev/null", 60).split("\n")) {
                String[] c = line.split("\t");
                if (c.length < 5) continue;
                String name = c[0].trim(), active = c[1].trim(), space = c[3].trim(), created = c[4].trim();
                boolean inUse = active.contains("N");
                boolean atRestart = active.contains("R");

                // Who created it can be told from the name: the panel uses BE_PREFIX (or the prefix
                // of the earlier versions), and freebsd-update uses <version>_<date>. Knowing that
                // changes what keeping it means.
                String origin, explain;
                if (PackageWayBack.REINSTALL_OWN.matcher(name).matches()) {
                    // The way back from a full reinstallation from the menu: the previous server,
                    // configurations, mailboxes and databases included.
                    origin = I18n.tr("server.um.bootEnvironments.reinstallOrigin");
                    boolean halfway = PackageWayBack.reinstallCopies().stream().anyMatch(k -> k.halfway() && k.name().equals(name));
                    explain = I18n.tr(halfway ? "server.um.bootEnvironments.reinstallHalfway" : "server.um.bootEnvironments.reinstallExplain");
                    // Its "used" is 0 right after creation: the space it holds is in the snapshot it was
                    // born from (finding 170). This is said, or it looks free.
                    long pinned = PackageWayBack.pinnedBytes(name);
                    if (pinned >= 0) explain += " " + I18n.tr("server.um.bootEnvironments.keepsSpace",
                            java.util.Map.of("space", PackageWayBack.mb(pinned)));
                } else if (PackageWayBack.OWN.matcher(name).matches()) {
                    // The way back of a package job (PackageWayBack): without this
                    // branch it fell into "origin not recognized, look at it before touching it".
                    origin = I18n.tr("server.um.bootEnvironments.packagesOrigin");
                    explain = I18n.tr("server.um.bootEnvironments.packagesExplain");
                    long pinned = PackageWayBack.pinnedBytes(name);
                    if (pinned >= 0) explain += " " + I18n.tr("server.um.bootEnvironments.keepsSpace",
                            java.util.Map.of("space", PackageWayBack.mb(pinned)));
                } else if (panelBootEnvironment(name)) {
                    origin = I18n.tr("server.um.bootEnvironments.2");
                    explain = I18n.tr("server.um.bootEnvironments.3");
                } else if (name.matches("^[0-9]+\\.[0-9].*_[0-9]{4}-[0-9]{2}-[0-9]{2}.*")) {
                    origin = I18n.tr("server.um.bootEnvironments.4");
                    explain = I18n.tr("server.um.bootEnvironments.5");
                } else if ("default".equals(name)) {
                    origin = I18n.tr("server.um.bootEnvironments.6");
                    explain = I18n.tr("server.um.bootEnvironments.7");
                } else {
                    origin = I18n.tr("server.um.bootEnvironments.8");
                    explain = I18n.tr("server.um.bootEnvironments.9");
                }

                outside.put(new JSONObject()
                        .put("name", name).put("space", space).put("created", I18n.local(created))
                        .put("inUse", inUse).put("atRestart", atRestart).put("shortName", active)
                        .put("origin", origin).put("explanation", explain)
                        .put("state", inUse && atRestart ? I18n.tr("server.um.bootEnvironments.10")
                                    : inUse ? I18n.tr("server.um.bootEnvironments.11")
                                    : atRestart ? I18n.tr("server.um.bootEnvironments.12")
                                    : I18n.tr("server.um.bootEnvironments.13"))
                        .put("deletable", !inUse && !atRestart)
                        .put("why", inUse || atRestart
                                ? I18n.tr("server.um.bootEnvironments.14")
                                : I18n.tr("server.um.bootEnvironments.15")));
            }
            return r.put("success", true).put("environments", outside)
                    .put("whatTheyAre", I18n.tr("server.um.bootEnvironments.16"))
                    .put("howToGoBack", I18n.tr("server.um.bootEnvironments.17"))
                    .put("whenToDelete", I18n.tr("server.um.bootEnvironments.18"));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("bootEnvironments", e));
        }
    }

    /**
     * Deletes a boot environment, but only one that can be deleted.
     *
     * Three protections, and none is theoretical: the one in use is not touched (you would switch off
     * the system under your own feet), the one that would boot at the next restart is not touched (the
     * server would not get back up), and the name must be one of those that really exist - not a string
     * that came from outside. The check does not trust what the button asks for: it rereads the
     * list and decides on that.
     */
    public static JSONObject deleteBootEnvironment(String name) {
        try {
            if (name == null || !name.matches("[A-Za-z0-9._:-]{1,128}"))
                return new JSONObject().put("success", false).put("error", I18n.tr("server.um.deleteBootEnvironment.1"));
            JSONObject el = bootEnvironments();
            if (!el.optBoolean("success")) return el;
            JSONArray environment = el.getJSONArray("environments");
            JSONObject found = null;
            for (int i = 0; i < environment.length(); i++)
                if (name.equals(environment.getJSONObject(i).getString("name"))) found = environment.getJSONObject(i);
            if (found == null)
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.deleteBootEnvironment.2", java.util.Map.of("name", String.valueOf(name))));
            if (!found.getBoolean("deletable"))
                return new JSONObject().put("success", false)
                        .put("error", I18n.tr("server.um.x.beNoDelete", java.util.Map.of("name", String.valueOf(name), "state", String.valueOf(found.getString("state")), "why", String.valueOf(found.getString("why")))));

            // The space it holds, read before: the list's column says almost nothing right after a creation, and what
            // comes back is that only if the snapshot it was born from goes too.
            long held = PackageWayBack.heldBytes(name);
            String space = held < 0 ? found.getString("space") : PackageWayBack.mb(held) + " MB";
            String failed = PackageWayBack.remove(name), output = failed == null ? "" : failed;
            // The proof is that it no longer appears in the list, not that the command exited with zero.
            boolean via = !exists(name);
            return new JSONObject().put("success", via).put("name", name)
                    .put("space", space)
                    .put("output", output)
                    .put("note", via
                        ? I18n.tr("server.um.x.beDeleted", java.util.Map.of("name", String.valueOf(name), "space", space))
                        : I18n.tr("server.um.deleteBootEnvironment.3"))
                    .put("error", via ? "" : I18n.tr("server.um.deleteBootEnvironment.4", java.util.Map.of("output", String.valueOf(output))));
        } catch (Exception e) {
            return new JSONObject().put("success", false).put("error", ErrorText.forPage("deleteBootEnvironment", e));
        }
    }
}
