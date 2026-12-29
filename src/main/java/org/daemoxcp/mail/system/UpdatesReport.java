package org.daemoxcp.mail.system;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.daemoxcp.mail.i18n.I18n;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * What the periodic report says of the updates: what is waiting, how urgent, for how long.
 *
 * <p>Split out of {@link UpdateManager} (CLASS-SPLIT.md, stage 1).
 */
final class UpdatesReport {

    private UpdatesReport() {}

    /**
     * With updateDatabase = false it does not touch the network: it is the form for the preview.
     *
     * "pkg audit -F" downloads the vulnerability database. The preview used to call it, so
     * pressing "view the report" could hang on a slow network while the tab
     * promised a read. Whoever looks sees the number and, next to it, how old the
     * database is: that way they know what they are looking at instead of believing it up to date.
     *
     * This form is the real send's: the catalog refreshed first, waiting for it at most waitSeconds (CatalogRefresh).
     */
    public static JSONObject reportData(int waitSeconds) { return reportData(true, waitSeconds); }

    /**
     * How many stack packages have a newer version in the catalog, how many of
     * those are locked - that is, held back by the lock - and the list to show.
     *
     * Pure function: it receives the rows of {@link PackageOverview#packagesStatus()} and the map name ->
     * catalog version, so it can be tested without pkg. The keys it reads are the ones that
     * packagesStatus REALLY sets ("name", "version", "locked"), and the test checks them one
     * by one against a real row: it was precisely a wrong key that made this
     * count silent, and a wrong key is seen neither by the compiler nor by a test written on
     * made-up rows.
     */
    static JSONObject countUpdates(JSONArray lines, Map<String, String> available) {
        int totals = 0, protectedNames = 0, withUpdate = 0, heldBack = 0;
        JSONArray toUpdate = new JSONArray();
        for (int i = 0; lines != null && i < lines.length(); i++) {
            JSONObject x = lines.getJSONObject(i);
            totals++;
            boolean isProtected = x.optBoolean("locked");
            if (isProtected) protectedNames++;
            String name = x.optString("name", "");
            String installed = x.optString("version", "");
            String catalog = available == null ? "" : available.getOrDefault(name, "");
            if (catalog.isEmpty() || catalog.equals(installed)) continue;
            withUpdate++;
            if (isProtected) heldBack++;
            // Every one: until 28/12/2026 the list stopped at 25 and did not say so.
            toUpdate.put(name + " " + installed + " -> " + catalog
                    + (isProtected ? " " + I18n.tr("server.um.x.heldSuffix") : ""));
        }
        return new JSONObject().put("totals", totals).put("protectedNames", protectedNames)
                .put("withUpdate", withUpdate).put("heldBack", heldBack)
                .put("toUpdate", toUpdate);
    }

    /**
     * Everything a periodic report must be able to say, gathered in a single read.
     *
     * It lives here and not in the class that sends the email for a precise reason: here live the
     * tools that query the system, and duplicating them elsewhere would mean having two
     * versions that drift apart over time. The report class composes the text, this one
     * gathers the facts.
     *
     * The "toDo" key is the report's reason for being: a list of things to do,
     * sorted by urgency, already written in the report's language. If it is empty, there is nothing to do -
     * and that must be said too, otherwise an email that arrives every week becomes noise
     * that people stop reading.
     */
    public static JSONObject reportData(boolean updateDatabase) { return reportData(updateDatabase, 0); }

    private static JSONObject reportData(boolean updateDatabase, int waitSeconds) {
        JSONObject r = new JSONObject();
        JSONArray toDo = new JSONArray();

        // The automatic send updates the catalog, the preview does not.
        //
        // All the queries to the repository now have "-U", that is they do NOT download the catalog
        // on their own: that is right, because a read must not go to the network by surprise. But
        // without someone updating it, the line "N packages have a newer version" is
        // calculated on a catalog stuck at who knows when, and a report that says "nothing to
        // update" because it looks at old data is worse than a report that does not arrive.
        //
        // So the catalog update is HERE, explicit, and only in the real send - where
        // going to the network is expected. The preview stays a read, and its line on the age of
        // the catalog tells whoever looks how old the data they are seeing is.
        // The outcome is kept: a failed "pkg update" leaves the previous catalog, and the report
        // must be able to say so instead of presenting that catalog as just refreshed.
        CatalogRefresh.Outcome refresh = updateDatabase ? CatalogRefresh.refresh(waitSeconds) : null;
        boolean refreshedCatalog = refresh == CatalogRefresh.Outcome.REFRESHED;
        r.put("refreshedCatalog", refreshedCatalog);

        // --- sistema ---
        JSONObject os = SystemChecks.operatingSystem();
        r.put("system", os);
        String kernel = os.optString("installedKernel", ""), running = os.optString("runningKernel", "");
        if (!kernel.isEmpty() && !running.isEmpty() && !kernel.equals(running))
            toDo.put(new JSONObject().put("urgency", 1)
                    .put("title", I18n.tr("mail.report.title.restart"))
                    .put("what", I18n.tr("server.um.reportData.1", java.util.Map.of("kernel", String.valueOf(kernel), "running", String.valueOf(running))))
                    .put("where", I18n.tr("server.um.reportData.2")));
        String end = os.optString("endOfSupport", "");
        Long toEnd = daysToDate(end);
        long eolDays = toEnd == null ? -1 : toEnd;
        r.put("daysToEndOfSupport", eolDays).put("supportOver", toEnd != null && toEnd < 0);
        if (toEnd != null && toEnd < 0)
            toDo.put(new JSONObject().put("urgency", 0)
                    .put("title", I18n.tr("mail.report.title.endOfSupportPassed"))
                    .put("what", I18n.tr("server.um.x.supportOver", java.util.Map.of("date", end)))
                    .put("where", I18n.tr("server.um.reportData.4")));
        else if (toEnd != null && eolDays < 120)
            toDo.put(new JSONObject().put("urgency", eolDays < 45 ? 1 : 3)
                    .put("title", I18n.tr("mail.report.title.endOfSupport"))
                    .put("what", I18n.tr("server.um.reportData.3", java.util.Map.of("eolDays", String.valueOf(eolDays), "end", String.valueOf(end))))
                    .put("where", I18n.tr("server.um.reportData.4")));

        // --- packages ---
        //
        // The catalog versions are asked of pkg: they are not in the rows of packagesStatus,
        // and the report line read them from two keys that those rows never
        // had ("current" and "available"), so it was ALWAYS zero. Measured on the VM on
        // 2026-10-23: "with update: 0" while at the same moment packagesOverview,
        // which does ask for the versions, counted 2 in the stack and 5 in total. A line that
        // cannot say anything but zero is worse than a missing line: it reassures.
        JSONObject pk = PackageOverview.packagesStatus();
        r.put("packages", pk);
        JSONObject count = countUpdates(pk.optJSONArray("packages"),
                PackagePlan.toUpdate(PackagePlan.readToUpdate().output()));
        int withUpdate = count.getInt("withUpdate");
        int heldBack = count.getInt("heldBack");
        JSONArray toUpdate = count.getJSONArray("toUpdate");
        r.put("totalPackages", count.getInt("totals")).put("lockedPackageCount", count.getInt("protectedNames"))
         .put("packagesWithUpdate", withUpdate).put("toUpdate", toUpdate)
         .put("heldBackPackages", heldBack);
        // Those that the lock holds back have their own entry below, with the right place to
        // apply them: counting them here too made it say the same thing twice ("update 1
        // package" and "apply 1 held-back update", for the same openjdk25 on the VM on
        // 2026-11-06), with two different indications of where to do it.
        int freeUpdates = withUpdate - heldBack;
        if (freeUpdates > 0)
            toDo.put(new JSONObject().put("urgency", 2)
                    .put("title", I18n.trn("mail.report.title.updates", freeUpdates, java.util.Map.of()))
                    .put("what", freeUpdates == 1
                            ? I18n.tr("server.um.x.newerInRepo.one")
                            : I18n.tr("server.um.x.newerInRepo.other", java.util.Map.of("n", String.valueOf(freeUpdates))))
                    .put("where", I18n.tr("server.um.reportData.5")));
        // An update that exists and that the lock holds back is different news from an
        // available update: `pkg upgrade`, from here or from SSH, skips it and exits 0.
        // Measured on the VM on 2026-10-23: with nginx and postfix-mysql locked, `pkg upgrade -n`
        // names them in a passing line, does not put them in the summary and ends with exit
        // ZERO. Whoever reads only the exit code concludes that there was nothing to do.
        if (heldBack > 0)
            toDo.put(new JSONObject().put("urgency", 2)
                    .put("title", I18n.trn("mail.report.title.held", heldBack, java.util.Map.of()))
                    .put("what", heldBack == 1
                            ? I18n.tr("server.um.x.heldByLock.one")
                            : I18n.tr("server.um.x.heldByLock.other", java.util.Map.of("n", String.valueOf(heldBack))))
                    .put("where", I18n.tr("server.um.x.updatesServer")));

        // --- vulnerabilities, separating those that can be remedied ---
        //
        // No "tail": it was there, and it was a silent loss. Each pkg audit block takes
        // four or five lines, so beyond ~8 vulnerabilities the first ones fell out of the
        // window and disappeared from BOTH lists - the one with a fix and the one without. The
        // report looked calmer than the server was, and nothing flagged it.
        //
        // "-F" downloads the vulnerability database from the network, so only the real send
        // does it: the preview promises a read and must remain a read.
        // A site that does not answer is asked again before saying so: the automatic send has nobody waiting.
        VulnerabilityList.Download list = updateDatabase
                ? VulnerabilityList.download(waitSeconds > CatalogRefresh.PAGE_WAIT_SECONDS ? 3 : 1, java.time.Duration.ofSeconds(60)) : null;
        VulnerabilityList.Audit looked = VulnerabilityList.audit(list);
        String audit = looked.text();
        r.put("audit", audit).put("vulnRead", looked.read());
        r.put("vulnDbHours", UpdateManager.hoursSince("/var/db/pkg/vuln.xml"));
        r.put("vulnDbAsked", updateDatabase).put("vulnDbUpdatedNow", list != null && list.done());
        if (!looked.read())
            toDo.put(new JSONObject().put("urgency", 2)
                    .put("title", I18n.tr("mail.report.title.vulnUnchecked"))
                    .put("what", I18n.tr("server.um.x.vulnUnchecked", java.util.Map.of("why", audit.isEmpty() ? "pkg audit" : org.daemoxcp.mail.util.LastLine.in(audit, 300))))
                    .put("where", I18n.tr("server.um.reportData.8")));
        else if (list != null && !list.done())
            toDo.put(new JSONObject().put("urgency", 2)
                    .put("title", I18n.tr("mail.report.title.vulnDbNotDownloaded"))
                    .put("what", I18n.tr("server.um.x.vulnDbNotDownloaded", java.util.Map.of("why", list.why())))
                    .put("where", I18n.tr("server.um.reportData.8")));
        // With "-U" the queries to the repository read the catalog that is there: its age
        // is part of the result, otherwise "the repository has version X" sounds like
        // a check just made on the pkg servers, which it is not.
        //
        // The date comes from PkgCatalog, and it is the publication date on the server. Before, this
        // looked at /var/db/pkg/repo-FreeBSD.sqlite, which does not exist on FreeBSD 15: every
        // report said "age unknown".
        JSONObject cat = PkgCatalog.read();
        long catalogDays = cat.optLong("days", -1);
        r.put("catalog", cat).put("catalogDays", catalogDays).put("catalogDate", cat.optString("data"));
        if (updateDatabase && !refreshedCatalog) {
            // Why it was not refreshed: pkg failed, it is still downloading (it goes on by itself and the next look
            // finds it), or another package job held the turn (CatalogRefresh). Only a failure needs a look.
            java.util.Map<String, String> when = java.util.Map.of("howMuch", String.valueOf(PkgCatalog.howMuch(catalogDays)),
                    "data", String.valueOf(cat.optString("data")));
            boolean dated = catalogDays >= 0;
            String what = switch (refresh) {
                case STILL_RUNNING -> dated ? I18n.tr("server.um.x.pkgUpdateRunningDated", when) : I18n.tr("server.um.x.pkgUpdateRunning");
                case BUSY -> dated ? I18n.tr("server.um.x.pkgUpdateBusyDated", when) : I18n.tr("server.um.x.pkgUpdateBusy");
                default -> dated ? I18n.tr("server.um.x.pkgUpdateFailedDated", when) : I18n.tr("server.um.x.pkgUpdateFailed");
            };
            boolean failed = refresh == CatalogRefresh.Outcome.FAILED;
            toDo.put(new JSONObject().put("urgency", failed ? 2 : 3)
                    .put("title", failed ? I18n.tr("mail.report.title.catalogNotRefreshed") : I18n.tr("mail.report.title.catalogNotYet"))
                    .put("what", what)
                    .put("where", I18n.tr("server.um.x.updatesPage")));
        } else if (catalogDays < 0)
            toDo.put(new JSONObject().put("urgency", 3)
                    .put("title", I18n.tr("mail.report.title.catalogUnknown"))
                    .put("what", cat.optString("note") + " " + I18n.tr("server.um.x.noCatalogDate"))
                    .put("where", I18n.tr("server.um.x.updatesPage")));
        else if (catalogDays >= 7 && !refreshedCatalog)
            // After a successful "pkg update", an old catalog is the latest the server offers:
            // there is nothing to do. Without it (the preview), there may be a newer catalog.
            toDo.put(new JSONObject().put("urgency", catalogDays >= 28 ? 2 : 3)
                    .put("title", I18n.tr("mail.report.title.catalogOld"))
                    .put("what", I18n.tr("server.um.x.catalogOld", java.util.Map.of("howMuch", String.valueOf(PkgCatalog.howMuch(catalogDays)), "data", String.valueOf(cat.optString("data")))))
                    .put("where", I18n.tr("server.um.x.updatesPage")));

        JSONArray withRemedy = new JSONArray(), withoutRemedy = new JSONArray();
        JSONArray notUnderstood = new JSONArray();
        int found = 0;
        // "There is a fix" without saying that the package is locked is false
        // reassurance: the fix exists in the catalog and no `pkg upgrade` will ever apply it,
        // because the lock skips it. On the VM, on 2026-10-23, that was exactly the case of
        // nginx: catalog 1.30.6,3, that is the version from which VuXML considers the
        // problem fixed, and the package locked by the panel.
        Set<String> lockedNow = UpdateManager.lockedNames();
        for (String line : audit.split("\n")) {
            Matcher m = Pattern.compile("^([A-Za-z0-9._+-]+)-([0-9][^\\s]*) is vulnerable").matcher(line.trim());
            if (!m.find()) continue;
            found++;
            String name = m.group(1), installed = m.group(2);
            if (!UpdateManager.isValidName(name)) {
                // A name that the filter does not accept must not disappear: if it did, it would
                // end up neither among those with a fix nor among those without, and the count
                // would still add up. Today pkg's names all fit the filter and this branch never
                // fires - but an element the program does not understand is counted and reported.
                notUnderstood.put(line.trim());
                continue;
            }
            String inRepo = UpdateManager.sh("pkg rquery -U %v \"$1\" 2>/dev/null", 30, name).trim();
            if (!inRepo.isEmpty() && !inRepo.equals(installed))
                withRemedy.put(name + ": " + installed + " -> " + inRepo
                        + (lockedNow.contains(name) ? " " + I18n.tr("server.um.x.heldSuffixFix") : ""));
            else
                withoutRemedy.put(name + " " + installed);
        }

        // The cross-check that pkg audit gives for free: at the end it prints "N problem(s) in M
        // package(s) found.". If what we read does not match those totals, the
        // result is not shown as if it were complete - it says that it does not add up. A partial
        // list passed off as whole is worse than no list.
        Matcher tot = Pattern.compile("(\\d+)\\s+problem\\(s\\)\\s+in\\s+(\\d+)\\s+[^\\n]*package\\(s\\)\\s+found")
                .matcher(audit);
        if (tot.find()) {
            int declaredPackages = Integer.parseInt(tot.group(2));
            r.put("vulnDeclaredPackages", declaredPackages);
            if (declaredPackages != found)
                r.put("vulnCountMismatch", I18n.tr("server.um.reportData.6", java.util.Map.of("declaredPackages", String.valueOf(declaredPackages), "foundCount", String.valueOf(found))));
        } else {
            r.put("vulnCountMismatch", I18n.tr("server.um.reportData.7"));
            // Without its totals line the list may be cut or empty for a reason that is not "no vulnerability": not
            // "All good". Not read at all: that is said above, once.
            if (looked.read()) toDo.put(new JSONObject().put("urgency", 2)
                    .put("title", I18n.tr("mail.report.title.vulnUnchecked"))
                    .put("what", I18n.tr("server.um.reportData.7"))
                    .put("where", I18n.tr("server.um.reportData.8")));
        }
        if (notUnderstood.length() > 0) r.put("vulnNotUnderstood", notUnderstood);

        r.put("vulnWithRemedy", withRemedy).put("vulnWithoutRemedy", withoutRemedy);
        if (withRemedy.length() > 0)
            toDo.put(new JSONObject().put("urgency", 1)
                    .put("title", I18n.trn("mail.report.title.securityFixes", withRemedy.length(), java.util.Map.of()))
                    .put("what", withRemedy.length() == 1
                            ? I18n.tr("server.um.x.vulnFix.one", java.util.Map.of("list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(withRemedy)))))
                            : I18n.tr("server.um.x.vulnFix.other", java.util.Map.of("n", String.valueOf(withRemedy.length()), "list", String.valueOf(String.join(", ", UpdateManager.jsonArrayToList(withRemedy))))))
                    .put("where", I18n.tr("server.um.reportData.8")));

        // --- missing libraries ---
        JSONArray broken = PackageRemoval.packagesWithMissingLibraries().optJSONArray("packages");
        r.put("missingLibraries", broken == null ? new JSONArray() : broken);
        if (broken != null && broken.length() > 0)
            toDo.put(new JSONObject().put("urgency", 1)
                    .put("title", I18n.tr("mail.report.title.missingLibraries"))
                    .put("what", I18n.tr("server.um.reportData.9", java.util.Map.of("length", String.valueOf(broken.length()))))
                    .put("where", I18n.tr("server.um.reportData.10")));

        // --- services ---
        JSONArray services = servicesJson();
        r.put("services", services);
        JSONObject stopped = ReportServices.down(services, java.util.Set.of("postfix", "dovecot", "mysql-server", "rspamd", "redis",
                "clamav_clamd", "clamav-clamd", "nginx", "php_fpm", "php-fpm"), I18n.tr("server.report.where.services"));
        if (stopped != null) toDo.put(stopped);
        JSONObject notAtStart = ReportServices.notAtStart(services);
        if (notAtStart != null) toDo.put(notAtStart);

        // --- an interrupted package job, and the stack packages left without a lock ---
        //
        // The report is the only channel that reaches whoever does not open the panel. Measured on the VM
        // on 2026-11-06 (finding 147): with a stack package unlocked and the list of an
        // interrupted job on disk, the things to do did not mention them.
        List<String> stillUnprotected = PackageRecovery.statePackages();
        if (PackageQueue.statePresent() && !PackageQueue.listAtWork())
            toDo.put(new JSONObject().put("urgency", 0)
                    .put("title", I18n.tr("server.recovery.unprotectedTitle"))
                    .put("what", I18n.tr("server.recovery.unprotected", java.util.Map.of(
                            "n", String.valueOf(stillUnprotected.size()),
                            "list", String.join(" ", stillUnprotected))))
                    .put("where", I18n.tr("server.um.x.updatesPage")));
        // The warning of an interrupted job; the reinstallation with its urgency and its title (finding 172).
        JSONObject interrupted = PackageRecovery.reportItem();
        if (interrupted != null) toDo.put(interrupted);
        Set<String> byHand = UpdateManager.unlockedByHand();
        List<String> loose = new ArrayList<>();
        JSONArray stack = pk.optJSONArray("packages");
        for (int i = 0; stack != null && i < stack.length(); i++) {
            JSONObject x = stack.getJSONObject(i);
            String n = x.optString("name");
            if (!x.optBoolean("locked") && !byHand.contains(n) && !stillUnprotected.contains(n)) loose.add(n);
        }
        if (!loose.isEmpty())
            toDo.put(new JSONObject().put("urgency", 1)
                    .put("title", I18n.tr("server.recovery.looseTitle"))
                    .put("what", I18n.tr("server.recovery.loose", java.util.Map.of(
                            "n", String.valueOf(loose.size()), "list", String.join(" ", loose))))
                    .put("where", I18n.tr("server.um.x.updatesPage")));

        // --- space ---
        String df = UpdateManager.sh("df -h / 2>/dev/null | tail -1", 30);
        r.put("space", df);
        Matcher mp = Pattern.compile("([0-9]+)%").matcher(df);
        if (mp.find()) {
            int used = Integer.parseInt(mp.group(1));
            r.put("usedPercent", used);
            if (used >= 85)
                toDo.put(new JSONObject().put("urgency", used >= 92 ? 0 : 2)
                        .put("title", I18n.tr("mail.report.title.disk", java.util.Map.of("used", String.valueOf(used))))
                        .put("what", I18n.tr("server.um.reportData.12", java.util.Map.of("used", String.valueOf(used))))
                        .put("where", I18n.tr("server.um.reportData.13")));
        }

        // --- boot environments ---
        JSONObject be = BootEnvironments.bootEnvironments();
        r.put("environments", be);

        r.put("branch", BranchChange.branchRepositories());
        r.put("toDo", sortByUrgency(toDo));
        return r;
    }

    /** Days from today to a date written as dd/mm/yyyy, less than zero when it has passed; null if not readable. */
    static Long daysToDate(String dd_mm_yyyy) {
        Matcher m = Pattern.compile("([0-9]{2})/([0-9]{2})/([0-9]{4})").matcher(dd_mm_yyyy == null ? "" : dd_mm_yyyy);
        if (!m.find()) return null;
        try {
            java.time.LocalDate d = java.time.LocalDate.of(Integer.parseInt(m.group(3)),
                    Integer.parseInt(m.group(2)), Integer.parseInt(m.group(1)));
            return java.time.temporal.ChronoUnit.DAYS.between(java.time.LocalDate.now(), d);
        } catch (Exception e) { return null; }
    }

    /** The things to do, most urgent first. 0 = a service is down, 3 = to be scheduled. */
    private static JSONArray sortByUrgency(JSONArray a) {
        java.util.List<JSONObject> l = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) l.add(a.getJSONObject(i));
        l.sort(java.util.Comparator.comparingInt(x -> x.optInt("urgency", 9)));
        JSONArray out = new JSONArray();
        for (JSONObject x : l) out.put(x);
        return out;
    }

    /** What the mail needs, then what protects the server. */
    static final List<ReportServices.Service> SERVICES = java.util.stream.Stream.concat(java.util.stream.Stream.of(
            new ReportServices.Service("mail.report.service.postfix", ReportServices.Off.NEWS, "postfix"),
            new ReportServices.Service("mail.report.service.dovecot", ReportServices.Off.NEWS, "dovecot"),
            new ReportServices.Service("mail.report.service.rspamd", ReportServices.Off.NEWS, "rspamd"),
            new ReportServices.Service("mail.report.service.redis", ReportServices.Off.NEWS, "redis"),
            new ReportServices.Service("mail.report.service.clamd", ReportServices.Off.SAID, "clamav_clamd", "clamav-clamd"),
            new ReportServices.Service("mail.report.service.freshclam", ReportServices.Off.SAID, "clamav_freshclam", "clamav-freshclam"),
            new ReportServices.Service("mail.report.service.database", ReportServices.Off.NEWS, "mysql-server"),
            new ReportServices.Service("mail.report.service.nginx", ReportServices.Off.NEWS, "nginx"),
            new ReportServices.Service("mail.report.service.php", ReportServices.Off.NEWS, "php_fpm", "php-fpm")), ReportServices.GUARDS.stream()).toList();

    /** The services as they are now, for the report and for the page that removes a package. */
    static JSONArray servicesJson() { return ReportServices.look(SERVICES); }

    static int countLines(String s) {
        int n = 0;
        for (String l : s.split("\n")) if (!l.isBlank()) n++;
        return n;
    }

    /** Reads the output of "sort | uniq -c": count, space, value. */
    static void countIn(String output, java.util.Map<String, Integer> where) {
        for (String line : output.split("\n")) {
            String t = line.trim();
            int sp = t.indexOf(' ');
            if (sp <= 0) continue;
            try { where.put(t.substring(sp + 1).trim(), Integer.parseInt(t.substring(0, sp))); }
            catch (NumberFormatException ignored) { }
        }
    }

}
