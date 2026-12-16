package org.daemoxcp.mail.system;

import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * A MySQL client of another family removed and the right one put in its place, in a job.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
public final class ForeignClientCleanup {

    private ForeignClientCleanup() {}

    /**
     * Removes a stray MySQL client and restores the files of the correct client.
     *
     * The situation that makes it necessary: a "pkg install -f" pulled in mysql97-client
     * and with it overwrote 19 files of mysql84-client - the commands and the headers, NOT the shared
     * library, which in fact stayed the 8.4 one and is the reason why the mail
     * kept working.
     *
     * The order is deliberate: first the stray one is removed, then the right one is reinstalled.
     * That way any file the removal takes away is put back right after. The reverse order
     * would leave the removal free to delete what had just been restored.
     */
    public static JSONObject startForeignClientCleanup(String foreign, String correct) {
        if (!UpdateManager.isValidName(foreign) || !UpdateManager.isValidName(correct)
                || !foreign.matches("mysql[0-9]+-client") || !correct.matches("mysql[0-9]+-client")) {
            return new JSONObject().put("success", false).put("error", I18n.tr("server.um.startForeignClientCleanup.1"));
        }
        String id = "cleanclient-" + System.currentTimeMillis();
        UpdateManager.Job j = new UpdateManager.Job(id, "clean_client");
        return UpdateManager.startOnTurn(id, j, I18n.tr("server.um.startForeignClientCleanup.2"), "clean-client", () -> {
            j.status = "running";
            boolean unlocked = false;
            try {
                j.advance(1, 5);
                j.write(I18n.tr("server.um.startForeignClientCleanup.3", java.util.Map.of("foreign", String.valueOf(foreign), "correct", String.valueOf(correct))));
                j.write("");
                j.write(I18n.tr("server.um.startForeignClientCleanup.4", java.util.Map.of("foreign", String.valueOf(foreign))));
                String dependents = UpdateManager.sh("pkg query %rn \"$1\" 2>/dev/null", 30, foreign).trim();
                if (!dependents.isEmpty()) {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.x.someoneDepends", java.util.Map.of("pkg", String.valueOf(foreign), "dependents", String.valueOf(dependents.replace("\n", " "))));
                    j.write("    " + j.errorMessage);
                    return;
                }
                j.write(I18n.tr("server.um.startForeignClientCleanup.5", java.util.Map.of("foreign", String.valueOf(foreign))));
                String libBefore = UpdateManager.sh("pkg which -q /usr/local/lib/mysql/libmysqlclient.so.24 2>/dev/null", 20).trim();
                j.write("    " + I18n.tr("server.um.x.libOwner", java.util.Map.of("p", String.valueOf(libBefore.isEmpty() ? I18n.tr("server.um.x.nobodyP") : libBefore))));

                j.advance(2, 5);
                j.write("");
                j.write("[2/5] " + I18n.tr("server.um.x.removingPkg", java.util.Map.of("pkg", String.valueOf(foreign))));
                for (String l : UpdateManager.sh("pkg delete -y \"$1\" 2>&1", 300, foreign).split("\n")) {
                    if (!l.trim().isEmpty()) j.write("    " + l);
                }

                j.advance(3, 5);
                j.write("");
                j.write(I18n.tr("server.um.startForeignClientCleanup.6", java.util.Map.of("correct", String.valueOf(correct))));
                if (PackageLocks.locked(UpdateManager.sh("pkg lock -l 2>/dev/null"), correct)) {
                    // First the list on disk, then the unlock: if the list cannot be written, nothing is unlocked.
                    String stateError = PackageQueue.writeState(java.util.List.of(correct));
                    if (stateError != null)
                        throw new IllegalStateException("I could not save the list for the restore, so I do not unlock " + correct + ": " + stateError);
                    // From here on the finally re-locks and closes the list, even if the unlock failed halfway.
                    unlocked = true;
                    if (!UpdateManager.ok("pkg unlock -y \"$1\"", 30, correct)) throw new IllegalStateException("I could not unlock " + correct);
                    j.write("    " + I18n.tr("server.um.x.unlockedTemp"));
                }
                int code = UpdateManager.runLoggedWith(j, "pkg install -f -y \"$1\" 2>&1", 900, null, null, correct);
                if (code != 0) throw new IllegalStateException("pkg install exited with code " + code);

                j.advance(4, 5);
                j.write("");
                j.write(I18n.tr("server.um.startForeignClientCleanup.7"));
                String chk = UpdateManager.sh("pkg check -s \"$1\" 2>&1", 300, correct);
                long nonconforming = 0;
                for (String l : chk.split("\n")) if (l.contains("checksum mismatch")) nonconforming++;
                j.write(I18n.tr("server.um.startForeignClientCleanup.8", java.util.Map.of("nonconforming", String.valueOf(nonconforming))));
                if (nonconforming > 0) {
                    for (String l : chk.split("\n")) if (l.contains("checksum mismatch")) j.write("      " + l.trim());
                }

                j.advance(5, 5);
                j.write("");
                j.write(I18n.tr("server.um.startForeignClientCleanup.9"));
                String libAfter = UpdateManager.sh("pkg which -q /usr/local/lib/mysql/libmysqlclient.so.24 2>/dev/null", 20).trim();
                j.write("    " + I18n.tr("server.um.x.libOwner", java.util.Map.of("p", String.valueOf(libAfter.isEmpty() ? I18n.tr("server.um.x.nobodyMissing") : libAfter))));
                JSONArray broken = PackageRemoval.packagesWithMissingLibraries().getJSONArray("packages");
                j.write(I18n.tr("server.um.startForeignClientCleanup.10", java.util.Map.of("length", String.valueOf(broken.length()))));
                String mailbox = UpdateManager.mysqlOut(org.daemoxcp.mail.database.SqlCatalog.UM_FIRST_ACTIVE_MAILBOX).trim();
                boolean postfixOk = true;
                if (mailbox.matches("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}")) {
                    String q = UpdateManager.sh("postmap -q \"$1\" mysql:/usr/local/etc/postfix/mysql-virtual-mailboxes.cf 2>&1", 60, mailbox);
                    String ql = q.toLowerCase();
                    postfixOk = !q.trim().isEmpty() && !ql.contains("error") && !ql.contains("fatal")
                            && !ql.contains("not found") && !ql.contains("dlopen") && !ql.startsWith("postmap:");
                    j.write("    " + (postfixOk
                            ? I18n.tr("server.um.x.pfResolveYes", java.util.Map.of("mailbox", String.valueOf(mailbox), "r", String.valueOf(q.trim())))
                            : I18n.tr("server.um.x.pfResolveNo", java.util.Map.of("mailbox", String.valueOf(mailbox), "r", String.valueOf(q.trim())))));
                }
                if (nonconforming == 0 && broken.length() == 0 && !libAfter.isEmpty() && postfixOk) {
                    j.status = "completed";
                    j.write("");
                    j.write(I18n.tr("server.um.startForeignClientCleanup.11"));
                } else {
                    j.status = "error";
                    j.errorMessage = I18n.tr("server.um.startForeignClientCleanup.12");
                }
            } catch (Exception e) {
                j.status = "error";
                j.errorMessage = org.daemoxcp.mail.util.ErrorText.detail("ForeignClientCleanup", e);
                j.write(I18n.tr("server.um.startMtaStsActivation.1", java.util.Map.of("message", String.valueOf(e.getMessage()))));
            } finally {
                if (unlocked) {
                    boolean r = UpdateManager.ok("pkg info -e \"$1\"", 15, correct) && UpdateManager.ok("pkg lock -y \"$1\"", 30, correct);
                    j.write("");
                    j.write(r ? I18n.tr("server.um.x.reprotectOk", java.util.Map.of("pkg", String.valueOf(correct))) : I18n.tr("server.um.x.reprotectFail", java.util.Map.of("pkg", String.valueOf(correct))));
                    if (r) UpdateManager.clearState();
                }
                j.finish();
            }
        });
    }
}
