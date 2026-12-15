package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The branch of the packages (quarterly or latest): the repositories, the preview of the change and the change in a
 * job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class BranchChange {

    private BranchChange() {}

    /**
     * The branch for the defaults tab: PkgBranch reads it, like the "Package branch" tab.
     * Before, this took the first pkg.FreeBSD.org address, which could be the one for the
     * kernel modules, and a mixed branch could not be seen.
     *
     * The branch changes how long a fix takes to arrive. pkg merges /etc/pkg/FreeBSD.conf with the files in
     * /usr/local/etc/pkg/repos/, and only "pkg -vv", which PkgBranch reads, prints the configuration really in use.
     * From the FreeBSD Handbook: quarterly is cut from HEAD in January, April, July and October and still receives
     * security fixes, even as a version update; what it keeps out are new features.
     */
    public static JSONObject branchRepositories() {
        JSONObject st = PkgBranch.state(PkgBranch.real());
        if (!st.optBoolean("success"))
            return new JSONObject().put("success", true).put("branch", I18n.tr("server.um.branchRepositories.1")).put("url", "")
                    .put("explanation", st.optString("error")).put("where", "");
        String url = "";
        JSONArray repo = st.getJSONArray("repository");
        for (int i = 0; i < repo.length(); i++) {
            JSONObject x = repo.getJSONObject(i);
            if (x.optBoolean("enabled") && "packages".equals(x.optString("type"))) { url = x.optString("url"); break; }
        }
        return new JSONObject().put("success", true).put("branch", st.getString("branch")).put("url", url)
                .put("explanation", st.getString("explanation"))
                .put("where", I18n.tr("server.um.branchRepositories.2"));
    }

    public static JSONObject branchStatus() { return PkgBranch.state(PkgBranch.real()); }

    public static JSONObject branchPreview(String target) {
        if (!PkgBranch.BRANCHES.contains(target)) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.branchPreview.1"));
        return PkgBranch.preview(PkgBranch.real(), target);
    }

    /**
     * The branch change, on the package turn: rewriting where pkg gets the packages
     * from while another job is installing them would change the packages under its feet.
     */
    public static JSONObject startBranchChange(String target, String fingerprint) {
        if (!PkgBranch.BRANCHES.contains(target)) return new JSONObject().put("success", false).put("error", I18n.tr("server.um.branchPreview.1"));
        if (fingerprint == null || !fingerprint.matches("[0-9a-f]{16}"))
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.startBranchChange.1"));
        String id = "branch-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "pkg_branch");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.startBranchChange.2", java.util.Map.of("destination", String.valueOf(target))), "pkg-branch", () -> {
            j.status = "running";
            try {
                JSONObject r = PkgBranch.change(PkgBranch.real(), j::write, target, fingerprint);
                if (r.optBoolean("success")) {
                    j.outcome = r.optString("messageText");
                    j.status = "completed";
                } else {
                    j.errorMessage = r.optString("error");
                    j.status = "error";
                }
            } catch (RuntimeException e) {
                j.errorMessage = I18n.tr("server.um.startBranchChange.3", java.util.Map.of("message", org.daemoxcp.mail.util.ErrorText.detail("UpdateManager", e)));
                j.status = "error";
            } finally {
                j.finish();
            }
        });
    }
}
