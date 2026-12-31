# The panel's tests

They are not part of the build: Maven does not look at this folder, and the jar does not contain
them. They are classes with a `main`, compiled against the jar already built and run by hand.

Numbers such as «finding 183» refer to the list of problems found on the test machine during development, which is
kept outside this repository.

The jar is compiled for Java 25 (`<release>25</release>` in the pom). With a newer JDK on the Mac,
the tests must be compiled with `--release 25`, otherwise they do not start on the VM:
«has been compiled by a more recent version of the Java Runtime (class file version 70.0),
this version ... recognizes class file versions up to 69.0». The jar instead is fine, because
Maven declares the release.

And the outcome of a test is its **exit code**: `java ... | tail -4` returns that of `tail`, that
is always zero. A test that does not start at all, read that way, looks passed.

    mvn -o -q package -DskipTests
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/system/*.java
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/webserver/*.java
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/database/*.java
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/security/PasswordGeneratorTest.java
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/security/MtaStsRecordTest.java
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MtaStsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MtaStsCnameReviewTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PackageCatalogTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.MtaStsRecordTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PropagationWaitTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MtaStsSequenceTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AutoconfigTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MtaStsOldLogicTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.SrvRecordTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReportDeliveryTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelMailTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PackagePlanTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PackageQueueTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallLocksTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PendingDbPasswordTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PendingDbPasswordE2ETest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.sqli.SqliteSharedTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.MysqlReconnectTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallWayBackTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReinstallWayBackE2ETest
    javac -cp target/daemoxcp-mail.jar -d tests/planted tests/planted/org/daemoxcp/mail/scripts/FullMailServerScript.java
    java -De2e.vm=yes -cp "tests/planted:tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReinstallJobTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InterruptionWatchTest
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.InstallScriptsTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.InstallScriptVersionTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReinstallReturnE2ETest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NoBootEnvironmentTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.WayBackTextsTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.WayBackDeletionE2ETest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveRulesLeftBehindTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banKeepChosenTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeRenewalThresholdTest
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InterruptionReportTest
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.LockMarksTest
    zsh tests/menu-maintenance.zsh <ssh key> <clone host> <panel folder on the clone> <jar> [restart]
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PackageTurnAcrossProcessesTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ShellShortPathTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.AliasMessagesTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PasswordGeneratorTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SoftwareVersionsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AddressConversionTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PkgBranchTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ChildStdinTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.HeldUpdatesReportTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PlanDivergenceTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PlanAfterFetchTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceFallTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AuditReportTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.LockTraceTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallSideEffectsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallScriptDriftTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.EverythingTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PostfixInetProtocolsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.CloudflareCommentsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.CloudflareTokensTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RcScriptRepairTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SafeOwnershipTest   (VM, as root)
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeCloudflareCopyTest   (VM, as root)
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceFolderLinksTest   (VM, as root)
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DovecotSocketsTest   (VM, as root: it restarts Dovecot)
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DovecotMoveTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveStorageTest
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/integration/*.java
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.integration.SieveGeneratorTest
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveForcedKeepTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveActionsE2ETest   (VM, as root, real deliveries)
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveCompilerTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveCompilerE2ETest   (VM, as root, real deliveries)
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveFolderOwnerTest   (VM, as root, real deliveries)
    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveGroupMailTest   (VM, as root, real deliveries)
    su -m nobody -c 'java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.SieveRulesNotWrittenTest'   (VM, test MySQL, unprivileged)
    su -m nobody -c 'java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.SieveDialogFieldsTest'   (VM, test MySQL, unprivileged)
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SieveRulesOwnerTest   (VM, as root)
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.FreshInstallDovecotTest

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DovecotHomeTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DovecotHomeE2ETest   (VM, Dovecot 2.3 or 2.4, home of before)

    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AddressTransformLinksTest   (VM, as root, real /var/vmail)


    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DovecotMasterUserTest   (VM, as root, real doveadm)

    cd /home/panel && java -De2e.vm=yes -cp "<tests>:<jar>" org.daemoxcp.mail.system.Dovecot24MoveE2ETest   (VM, Dovecot 2.3, changes it)
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RunningJobTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RestartServicesTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.ResetDatabaseTest
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/monitoring/*.java
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.monitoring.MailQueueTest
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/sqli/*.java
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.sqli.ConfigSecretsTest
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/scripts/*.java
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.LocalMtaTest
    sh tests/pkg-simulation-test.sh
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallPackagesTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.MysqlDataFolderTest   # as root on the VM: a MySQL of its own on folders of its own

Every test is in English, comments and messages included. When a check needs an Italian text of the
panel, it reads it from `src/main/resources/lang/it.json` by key (in Java with `I18n.t("it", key)`,
in the browser tests from the parsed file), never writes it out; the Java tests that read the
panel's messages set `I18n.setCurrent("en")`, because outside a request the panel speaks Italian.

## The tests of the updates area

`ChildStdinTest`, `HeldUpdatesReportTest`, `PlanDivergenceTest`, `PlanAfterFetchTest`,
`ServiceFallTest`, `AuditReportTest` and `LockTraceTest` must be run **on the FreeBSD VM**, not on
the Mac: part of them asks `pkg` what the machine is really like (the keys `packagesStatus` sets,
the packages `pkg audit` calls vulnerable, the locked packages) and on the Mac that part **is
skipped, saying so**, because a test skipped in silence counts as green without having tested
anything.

Two of them touch the system and put everything back as it was: `LockTraceTest` writes the
`daemoxcp_mail_lock` annotation on a package and removes it, and writes the locks note in a temporary
folder (not in `/var/db`, like `PackageQueueTest` with its list). `AuditReportTest` asks `pkg audit`
about the installed packages and changes nothing. They are fine on a test machine, not on a real
mail server.

`InstallScriptDriftTest` is the test of finding 42 (postfix's install script removing IPv6 from
main.cf) and has two parts. The first reads the real output of that update and runs anywhere. The
second runs the three real jobs — guided update, unprotected packages, full maintenance — on a fake
package, `drift-probe`, which it builds by itself with `pkg create`: it is turned on only with
`-De2e.vm=yes`, as root, on FreeBSD. For the duration of the test it turns off the FreeBSD-ports
and FreeBSD-ports-kmods repositories (a file in `/usr/local/etc/pkg/repos`), puts an `nc` listening
on port 47425 of 127.0.0.1 and ::1, and the maintenance unlocks and locks again the protected
packages as always; before every job it checks that the plan contains only `drift-probe`, and at
the end it checks that packages, protections and repositories are those of before. Only on a test
machine. It takes a few minutes: a missing address is waited for sixty seconds before it is called
lost.

    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallScriptDriftTest

`UpdaterRobustnessE2ETest` tests the edges of the package update with real jobs on fake packages
(`nginx-robust-probe`, `robust-probe-other`) from a `file://` catalog, with the real repositories
turned off: the way back (M1), the turn across processes (M2, M2b), an external pkg holding the
lock (M3), the panel killed halfway through pkg (M4), the timeout (M5), the report after an
interrupted job (M6), and the job completed by the panel service by itself (M8: a guided update killed
halfway, nginx restarted with a new pid, everything verified; M8b: the same for the update of the
unprotected packages, which unlocks nothing). M8 needs the panel service running the build under test:
with an older one its four completion checks fail. It creates and removes `packages-before-*` boot
environments. M7 (the machine
switched off abruptly during pkg) comes in two steps: `-Dmeasure=m7`, then `reboot -nq` when it
prints "M7 IN PKG", then, with the panel started again, the `m7-after` mode. Only on a test machine.

    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.UpdaterRobustnessE2ETest

`SignedJobsE2ETest` runs the three dedicated package jobs end to end under the signed plan: the
Roundcube update, the Python transition and the MySQL 8.4 migration. For each one: the checks and
the plan (measured, with a fingerprint; the two jobs that remove packages first say it at the top of
the plan), the job refused without a fingerprint, the job refused with a fingerprint that is not the
plan's BEFORE touching anything (same packages, same protections, no list of unlocked packages), then
the real run: the approved plan, nothing changed outside it, every line where it said, the
protections back. Each mode needs the old situation prepared by `tests/signed-jobs-setup.sh` with the
same mode (`roundcube`: Roundcube recorded one version behind the catalog; `python`: `py311-build`
installed and protected; `mysql84`: MySQL 8.0 in place of the 8.4, with the data and the accounts
loaded back), and puts it back with `restore-python` / `restore-mysql84`; `cleanup` removes the
`packages-before-*` boot environments the jobs created. It starts from the panel's folder, because
the jobs read the panel's configuration (read-only here). Only on a test machine; the full log of
each job goes to a file of its own, `/var/tmp/signed-jobs-<mode>-<attempt>.<random>.log`, which the test names. How
it went on the VM: finding 189.

    sh tests/signed-jobs-setup.sh roundcube
    cd /home/panel && java -De2e.vm=yes -cp "<compiled tests>:<jar>" org.daemoxcp.mail.system.SignedJobsE2ETest roundcube

With `-Doutside=tree` the real run also gets a change outside its plan: a real package installed between the
inventory photo and pkg (`UpdateManager.PlanWatch.afterTaken`, null in the service), as someone running pkg from SSH.
The job must end in error naming it, with every line of the plan still where it said; with `-Doutside.when=before`
the package goes in before the job instead, and those three checks must fail (finding 190).

`StateBefore` puts one part of a throwaway server back as the panel's older versions left it, for the five tests that start
there and that every new installation refuses with STOPPED: `rspamd` for RspamdBackendsE2ETest, `php` for
PhpRoundcubeE2ETest, `lmtp` for LmtpSocketE2ETest, `home` for DovecotHomeE2ETest, `dovecot23` (Dovecot 2.3 from the catalog
in place of 2.4) for Dovecot24MoveE2ETest. Only on a clone made to be deleted.

    cd /home/panel && java -De2e.vm=yes -cp "<compiled tests>:<jar>" org.daemoxcp.mail.system.StateBefore rspamd

`signed-jobs-browser-test.js` uses two of the same procedures, Python's move and the move to MySQL 8.4 (from their rows of "Update the server", finding 197; Roundcube is a step of "Update everything" since finding 207) in a real browser (Playwright with the Chrome installed on
the Mac), against the panel of the test VM through an SSH tunnel: "Check prerequisites", the plan and its
fingerprint in the card, start from the panel's window (the word goes in the request), the log to the end. It checks that the start request
carries the fingerprint the card showed and that the job ran that one. It signs in with a console code and gives
its session the fresh confirmation with the `confirm` mode of `signed-jobs-setup.sh` (VM only). It also reports
every JavaScript error of the pages it opens.

`os-patch-browser-test.js` does the FreeBSD patches on the test VM as a person would (finding 196), in phases:
`install` (check for updates if none is known; the FreeBSD row with the patches ready and no button of its own, the
patches as the first step of "Update everything" at the top, finding 207; the confirmation, the progress in one line
with the details closed, the outcome with what is installed and the restart left, the FreeBSD row with the restart's
button; the operation logs in Diagnostics with the job's log on disk; the restart from the panel's window; when the
panel's Java is among the updates, the panel that stops to change it, and the sign-in again), `restart` (from there on,
on a VM that has only the restart left) and
`after` (once the VM is back: nothing left in the FreeBSD row, the logs written before the restart still there). It
changes the VM: patches, a boot environment, a restart.

`everything-browser-test.js` does "Update everything" on the test VM as a person would (finding 207): the row at
the top with the steps in order and one button, "Cancel" that leaves the button where it is, the confirmation with
every step numbered, the request with the fingerprints read and the changes shown, the one job to its end with the
end as the last line of its log. With the panel's Java last (it took the place of `java-update-browser-test.js`): the
page reloaded while the Java script works says "In progress: the update of the panel's Java", where it is ("Now: [n/7]
..."), offers nothing and warns of no job that did not finish (finding 210); then the
page that reloads by itself on the sign-in page when the panel comes back (a restart ends every session), the sign-in
again, the Java report in Diagnostics, and on the VM through `java-update-state.sh` the service that sees the panel
again (its pidfile is the root part), the web part as daemoxcp_mail holding the port, the JVM new and protected again.
Afterwards: nothing left to update, Update everything completed in the operation logs, every service up, the
protected packages protected again, postfix's `inet_protocols` written and postfix listening as before. It needs
updates waiting on the VM; the way back is the boot environment the job makes before the first step. With nothing
waiting (the row says so, and `pkg version` agrees; if pkg finds updates the row does not show, that is a failure) it
changes nothing, says NOT RUN with the row's text and ends with 3: before, it waited 60 seconds for a button that is
not there and failed, so every round of the live tests on an up-to-date VM had one failure that was not the panel's.

`dovecot24-move-browser-test.js` does the move to Dovecot 2.4 on the test VM from the page (finding 213): Diagnostics
before (Dovecot to look at, pointing to Updates), the row "Dovecot 2.4" with Prepare, the checks with the exact plan
(2.3 removed first, 2.4 installed, no second MySQL client), the tests and the mailbox they run on, one confirmation,
the job to its end with its eight steps and the same mail tests passing on 2.3 before and on 2.4 after (IMAP login,
LMTP delivery, the password process not root, Dovecot's own MySQL user), no way back taken; Diagnostics after, with
the compatibility card saying 2.4 is installed. It needs Dovecot 2.3 on the VM and it changes it; the way back is the
boot environment the job makes, or the one made before.

`database-restart-browser-test.js` stops MySQL on the test VM for about 25 seconds with the panel open (finding 209):
a read asked meanwhile waits with the strip that says the database is restarting and gets its answer when it is back;
a page opened in that moment answers 503 "the database is restarting" and reloads by itself into the page, not the
sign-in; afterwards the session is the same. With the jar of main three of its checks fail (the page opened during the
stop lands on the sign-in page).

`diagnostics-browser-test.js` presses "Check everything" in Diagnostics on the panel of the test VM (finding 199):
the ten read-only checks one after the other, each with its verdict, what needs a look first and the most important
first, its state in words and at most one button, what is fine closed below; "Open the details" brings its card into
view. Read only.

`restart-lock-browser-test.js` schedules a restart on the test VM with a stand-in (finding 200): a program called
`shutdown` that only sleeps, compiled with cc and started as `shutdown -r +7`, so nothing can restart the VM. On the
real panel: the strip with the time and "only reads", a button of the page that does nothing and says why; 409 on a
route of the web part, on one of the root and on one that asks for a recent confirmation (without asking for it
first); reads that pass; "Cancel the restart" (with the session's fresh confirmation from `signed-jobs-setup.sh
confirm`) ends the stand-in, and the same change is no longer refused. The stand-in is ended by its exact PID anyway.

`console-confirmation-browser-test.js` (Playwright, VM): the confirmation of a sensitive operation with a code from
the server console, for an administrator without a passkey on a server that cannot send mail yet. Signed in with a
console code and no passkey, a harmless change in Settings opens the confirmation window; it offers the console way with
the command and the administrator's name; a wrong code is refused and the window stays; the command shown, run on the
server, gives the code that confirms, and the change goes through; the same code again gets 401.

`ReleaseCheckTest` (anywhere, no network) is the new-version notice: which GitHub release is newer than the running
panel (semver order, drafts never, pre-releases only for a 0.x or suffixed panel, the link built from the tag and never
taken from the answer), when the panel asks again (once a day, "Check now" at most once a minute, a date in the future
does not stop it), and what it does with each of GitHub's answers, given by a local HTTP server: a list, an empty list,
404, the rate limit, 500, a page instead of JSON, an answer over 2 MB, nobody answering.

`release-notice-browser-test.js` (Playwright, VM): the same notice in the pages. The *Updates* card with the running
version and the daily check on; "Check now" asking GitHub for real (until the repository is public it answers 404,
and the card says so in words) and not asking again within a minute; the daily check off (the recent confirmation:
cancelled, the switch goes back; confirmed with a console code, it goes off) and on, with a reload and the audit log;
a newer release (the page's API answer replaced in the browser) on the card and on the *Dashboard*, with the link, a
link that is not a GitHub release page left out, and the contrast of the link in both themes; the *Install* button
with the server's answers given by the test, so nothing is installed (no button without a newer release; the
button, the confirmation, Esc sending nothing, a refusal said in words; the steps of an update running, each said in
words too; the panel down while it restarts and back without the session; every outcome with its command, the
program's message as text and never as markup, each readable in both themes; the reasons the button cannot be
pressed); at 375 px the card fits.

`PanelUpdateTest` (VM, root) is the panel's side of the update with one click (`PanelUpdate`), in a folder of its
own: the program carried by the jar, installed at the start as root:wheel 0755 with a rename (whoever has the old one
open still reads it whole), rewritten when it or its rights differ, a link in its place replaced and not followed,
silent the second time; the state the program writes, read key by key (unknown keys, non-ASCII values, a file over
16 KB and a link left out); running or interrupted (its pid alive and really the program, or just started by the
panel less than a minute ago); the button's refusals (a version that is not one, not the newest found, an update
running, the program or daemon(8) missing); the start, detached with daemon(8) in a session of its own, without a
terminal, with exactly `upgrade --version V` and the test server's options only when both are given; the old logs
beyond ten removed.

`PanelUpdateScriptTest` (VM, root, the panel running as a service) is the update program
(`daemoxcp-mail-update`) refusing, before it touches the panel, a release signed with a key made by the test, one
defect at a time: the project's key does not trust it, a description changed after its signature, a signature of
another size or none, another product, a line that is not key=value, a version or a jar name or a fingerprint or a
commit that is not one, an older version, another version than the one asked, a jar that is not the signed one or not
its version or not an archive, a jar of one's own with another fingerprint. Each says its reason and writes "failed"
for the page; at the end the panel has the same process and jar, and no boot environment or upgrade folder was made.
Then `check`, `status` (interrupted when its process is gone), `--check-log`, the order of versions against
ReleaseCheck's for every pair, the lock (a second upgrade or rollback does not start, at once) and the words it
refuses. The real upgrade, which stops and starts the panel, is tried on the VM on its own: from the page, from the
terminal, with the way back by itself after a start that fails and after a signal.

`MailboxAddressMapTest` and `CatchAllTest` (anywhere) are the catch-all's decisions without Postfix: when the start
adds Postfix's mailbox map after the aliases, rewrites a map that says something else, or leaves a hand-written
`virtual_alias_maps` alone; the map's text made from the aliases' map (only the mailboxes that receive); when a
catch-all can be created; that the installer writes the map; what a catch-all source is, and a destination that
would come back to the catch-all itself.

`catch-all-browser-test.js` (Playwright, VM) is the catch-all with real mail, on a domain of its own that it removes
at the end. Before the catch-all, from outside (the machine's own address, not in mynetworks), Postfix refuses an
invented address and a mailbox that does not receive, and accepts a mailbox: the map changes nothing without a
catch-all. The catch-all made from the Aliases page; then, over SMTP and checked with `doveadm search`, an invented
address and the mailbox that does not receive land in the catch-all, the mailbox and an alias keep their mail. The
control: with `virtual_alias_maps` put back to the aliases alone (and restored), the mailbox's mail goes to the
catch-all, and the panel refuses to create one.

`WebmailPasswordPluginTest` (where `php` is, the test machine) runs the config the panel writes into Roundcube's
`config.inc.php` with the real PHP: the `password` plugin added to the list when it is missing, never twice, and no
list created when the list is in another file; the current password asked for; and the SSO plugin the panel writes
sends the webmail's key under the panel's header name and parses.

`webmail-password-browser-test.js` (Playwright, VM; the webmail on 8443) changes a mailbox's password from Roundcube
on a domain of its own: after the sign-in Roundcube's log has no new "did not answer the password copy request" (it
had one after every sign-in from 17/11 to 18/11/2026); Settings has *Password*, with the current password; a password
under 12 characters is refused; a good one is saved, and IMAP takes the new one and refuses the old one.
`MailboxPasswordTest` with `-Droundcube.dir` does not see a broken sign-in hook: its second run also changes the
password, which writes the copy by itself.

`DovecotQuotaTest` (anywhere; the doveconf part where doveconf is) is the mailbox quotas without Dovecot: the quota
userdb right before userdb static in `auth-sql.conf.ext`, once, and a file the panel did not write left alone; what the
start does on 2.3, on 2.4 with and without the quota pieces; the question to quota-status right after
`reject_unauth_destination`; the lines of `doveadm -f tab quota get -A`; and the installer's whole 2.4 configuration,
with the quota pieces, parsed by the real doveconf.

`quota-browser-test.js` (Playwright, VM) is the quotas with real mail, on a domain of its own: Dovecot gives a 1 MB
mailbox its limit; empty, Postfix accepts it from outside; a 2 MB message fills it (Dovecot's grace lets that one
through); then from outside 452 4.2.2, a mailbox without a limit 250; one more message from the machine is refused by
LMTP and the bounce says the quota; IMAP's GETQUOTAROOT gives 1024 KB; the Mailboxes page says "Full" with a bar at
100 %; the limit taken away from the panel, the recipient is accepted again at once.

`SendingLimitsTest` (anywhere) is the panel as Postfix's policy service for the sending limits, without Postfix: which
limit applies (the mailbox's own if active, none at all if it was left without one, else the global one, else none);
a mailbox left without any limit: far past the global limits nothing is refused, everything counted, the administrator
told once it goes over its count and never with a count of 0, and not among those global limits would stop; what is not
counted (another request,
another stage, incoming mail without sasl_username); recipients per message (550), per hour and per day (450), with
the windows moving; the counts saved and read back after a restart; the limits on a request (line length, attribute
names and number); the question first in smtpd_data_restrictions; a mailbox without any limit counted all the same;
each refusal said, with its kind and limit; the administrator told at most once every 6 hours per mailbox; which
mailboxes global limits would stop (over them, without an active limit of their own); the notice's texts in both
languages read by key, with names escaped in the HTML; and a real Unix socket with two requests on one connection, as
Postfix sends them.

`sending-limits-browser-test.js` (Playwright, VM; it stops and starts the panel) is the sending limits with real
submissions on 587, on a domain of its own: Postfix asks the panel at DATA; with a limit of 3 per hour the fourth gets
450 4.7.1 saying why; incoming mail for the sender is not counted; the Sending limits page says "Applied", the sender's
3 / 3 and the senders of the day; raised to 10 the fourth goes at once; the counts are on disk within a minute, root
only; with the panel stopped Postfix lets the mail pass, and started again the counts are back and the limit holds.
With the periodic report turned on for the run (its settings put back byte for byte at the end) the receiver gets the
panel's notice that the sender was stopped, and only one, even after a restart; a mailbox without a limit is counted;
the page lists the stopped mailboxes with when, what it means for a site and the button to their limit; and global
limits the sender went over are said before saving: Cancel saves nothing, confirmed they are saved. Then a mailbox left
without any limit from the page's window: the server's risk said there first and nothing saved until it is confirmed;
past the global limits its messages go and none is refused, the report's recipient is told once that it went over its
count; put back to the global limit from the same window, the next message is refused. The global limit the machine
had (a fresh installation has one) is taken away for the run and put back exactly at the end.

`MailLogStatsTest` (anywhere; the .bz2 part where bzip2 is) is the sent and received counts read from Postfix's log,
without the real log: a message a mailbox sent (received by the local mailbox, sent once per recipient, outside too),
incoming mail, a bounce of incoming and of sent mail, a deferral (nothing), Rspamd's refusals (spam, virus) and
what it puts off with a 4.x.x answer (nothing: until 27/12/2026 it counted as spam), the queue entry dropped at «removed»; the UTC day of syslog dates (00:30 in Rome, a single-digit day, December read in January,
RFC 5424); the sums once per group; complete lines from a position; the rest of a turned-over file from maillog.0
while newsyslog has not compressed it (same inode, even with a half-written .bz2 beside it), from its .bz2 once
maillog.0 is gone, and a wait while neither is there (the real server at 00:00:02 on 21/11/2026), given up after 10
minutes.

`mail-stats-browser-test.js` (Playwright, VM) is the counts with real mail, on a domain of its own: two messages from
A to B on 587, one from outside to B, one from A to an address that does not exist (it bounces, and Postfix's notice
reaches A), GTUBE from outside (Rspamd refuses it); within two minutes today's counts grow by exactly 2 sent,
4 received, 1 bounced, 1 spam, the domain's row the same, and the Statistics page shows them with the note that says
what each number counts. The senders from outside are addresses of the run's domain: example.org has a null MX, and
Postfix refuses it as a sender.

`MenuReinstall` is not a test but the driver of the full reinstallation from the menu
(`ServerInstallation.start`, the same function as the menu entry: it starts it detached with
daemon(8) and follows its log) on a server where the panel has already started: it unlocks the
protected packages, runs the script with the panel's turn, locks them again. It stops the mail,
empties `/var/vmail` and changes the panel's MySQL password: only on a clone of a boot environment,
and from a COPY of the panel folder if that is in `/home` (outside the boot environments). How it
was used on the VM, with the concurrency attempts halfway: finding 154.

    cd <copy of the panel folder> && java -De2e.vm=yes -cp "<compiled tests>:daemoxcp-mail.jar" org.daemoxcp.mail.system.MenuReinstall

The four tests that run real jobs (this one, `InstallScriptDriftTest`, `PackageReplacementE2ETest`,
`PostfixMapsJobsE2ETest`) remove at the end the boot environments their jobs created. A package way back that was
there before them may be gone at the end: every job makes one and the panel keeps the last three, so a test with more
jobs removes the older ones by the panel's own rule (the live test "everything" leaves its own). They check that
with `TestWayBacks`: nothing of theirs left, and nothing missing but a package way back, which they name; the class
alone checks the rule on its cases. `UpdaterRobustnessE2ETest` does the same, and its check of the pruning counts
the way backs that were there before among the three kept.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.TestWayBacks

`HeldUpdatesReportTest` and `AuditReportTest` need the vulnerability database (`pkg audit -F`):
without it, they say which checks they skipped and why.

## The full installation

`MysqlDataFolderTest` (as root on the VM) — MySQL's data folder whole or not there at all, and root never without its
password (security review of 01/12/2026, F59; 28/12/2026: with the server restarted while MySQL prepared its folder,
the installation could never be finished). The installation's own function is run on folders of the test: from nothing,
killed after half a second, one and two and tried again, cut while its files were moved, on a folder that holds something
else (refused, left as it was). A MySQL of the test on each, without network, refuses root without a password from its
first moment and lets it in with it (caching_sha2_password, no anonymous user). The same test in both panels.

`InstallPackagesTest` is the test of finding 52 (the installer put in a Dovecot without MySQL and
declared itself successful). Since finding 215 the script picks Dovecot 2.4 or 2.3 itself
(`install_packages $DOVECOT_PACKAGES`): part 0 reads the two choices from the script, A and B run on
the script as it runs with each, C on the one this machine's catalog would pick. Parts 0, A, B and D
run anywhere: the script's text, its real install
lines run against a fake pkg that drops a requested package and exits with 0 (the script must stop
there), and the updater's labels. Part C asks pkg's REAL solver for the plan of every line as on a
freshly installed machine: a copy of pkg's database with only pkg installed, the packages
downloaded into a temporary folder (~180 MB, because pkg sees file conflicts only after downloading
them), and every requested package must be in the final plan. It installs nothing and does not
touch the real database; it is turned on with `-De2e.vm=yes`, as root, on FreeBSD.

    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallPackagesTest

`PostfixLevelTest` (finding 251), as root on the VM (part 3 needs Postfix): the script that writes main.cf writes
the 3.6 floor and decide every parameter a reviewed level above it changes (smtp_tls_security_level; TLS-RPT is off,
so its change does not apply); the level piece runs once, after main.cf and before Postfix starts; every default that
the real `postconf -d` shows as depending on the level is listed in PostfixLevels at that level, and the level this
Postfix asks for is reviewed; the piece with a fake postfix and postconf raises only to a reviewed, higher level (not
reviewed, no request, lower, the same, a strange answer: unchanged). Falsified with planted copies: 6 FAILED.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PostfixLevelTest

`CloudflareTokensTest` (with the secrets in a temporary folder it sets itself): the Cloudflare API tokens sealed in
the database with DataCrypto (AES-256-GCM, a random nonce each time) and read back the same; a token in clear, written
before the migration, read as it is; a sealed value that does not decrypt gives "", never the sealed text; the boot
migration seals the tokens in clear row by row, only where the row still has the value read (a row changed meanwhile
stays, PARTIAL), and a second start has nothing to do; the database package (CloudflareAccountStore, and MailSchema
for the legacy token) seals on every write and opens on the one read.

`SafeOwnershipTest` (as root on the VM, from the project root): root giving a folder to a user without giving it
other people's files (finding 252). On FreeBSD anyone can hard-link another user's file on the same file system, and
/var/vmail is on the file system of /etc: "chown -R vmail:vmail /var/vmail" gave vmail a root file linked in there.
What is safe to change (a folder, a file with one name; not a file with two names, a link, a FIFO); the script piece
on a real tree with a root file hard-linked and one behind a link (both stay root's, the hard link is said); names
that are not a panel folder refused; the installation scripts, the mail folders' regeneration (created as vmail),
Roundcube's folders use it (acme.sh's folders are no longer walked: root does nothing in them); RoundcubeUser.apply on a tree with a hard link. Falsified with the old
SafeOwnership: 10 FAILED.

`ServiceFolderLinksTest` (as root on the VM with `-De2e.vm=yes`, from the project root): root never goes through a
link that a service's user can put in its own folder. /usr/local/www/roundcube/logs is roundcube's, /var/vmail
vmail's, /var/unbound and its conf.d unbound's, the DKIM keys' folder was rspamd's on the first installer's machines:
the service's user plants a symbolic link, or a hard link, to a root file in place of the name root works on, and the
root file is checked afterwards. ServiceFolderFile (install -S: a new file in place of the name, whatever was there);
the webmail's login log made and given 640 by roundcube; the mail's permissions closed by vmail, at boot and in the
scripts; a folder given away while it is swapped for a link just before chown, the starting folder included and with
nothing for chown to complain about (a file named `-R` among them); the comments' rewrite in a folder of another user;
Unbound's conf.d file in the installation, with conf.d itself swapped for a link; the resolver's files read and
written by a change of DNS; a DKIM key; the Logs page on a log in a service's
folder (read by that service's user). Falsified with the old panel: 19 FAILED; each of 15 faults planted one at a time
(root again where the service's user works, a write by name, no `-h`, `-exec` for `-execdir`, the starting folder
skipped, `--` after the owner, the forwarders taken out...) is red.

`AcmeCloudflareCopyTest` (as root on the VM, from the project root): the clear copy of the Cloudflare token that
acme.sh saved in its account.conf in earlier versions (SAVED_CF_Token, SAVED_CF_Account_ID) removed at boot: only those
lines go, the rest stays byte for byte with owner and permissions; a link or a file with two names is left; a second
run has nothing to do. acme's own file changed as acme, and a link planted there to a file of root's leaves root's file
untouched. acme.sh never gets the token any more: the panel writes the records itself. Falsified with a version that
removes nothing: 4 FAILED.

`DovecotSocketsTest`: the three Dovecot sockets open to anyone that the panel does not use, closed (indexer 0660
root:vmail, imap-urlauth and auth-token 0600; dns-client stays). The decision (only on 2.4; write, restart or nothing),
the file (each listener in its own service: imap-urlauth belongs to imap-urlauth-login, and in imap-urlauth Dovecot does
not start), the installer and the move to 2.4 write it. With -De2e.vm=yes, before the panel applied it: the wrong file
written by the migration, accepted by doveconf and refused at the restart, is taken away and Dovecot brought back with
authentication, LMTP and IMAP answering. Falsified with a decision that always writes: 3 FAILED.

`RcScriptRepairTest`: the start script the panel wrote, with the
old file names and the old Italian messages, repaired at boot (whole lines only, sh -n, same owner and mode, atomic
rename; a script without the panel's signature left alone); the script the panel writes today has today's messages. The
lines that put back the Java from before at the server's start: written in the scripts of before, version 1.0.7's
replaced, those changed by hand left; and run, with a pkg that refuses a protected package as the real one does: java that
does not start, the copy named while the panel had not answered yet on the new one, a copy refused (tried again at the
next start), the update's script at work (nothing is done).

After an installation from scratch (`InstallFromScratch`), `mail-login-probe.sh` does a real login:
it creates a test mailbox in `login-probe.test`, tries `doveadm auth test`, an IMAP LOGIN on 993 and
an AUTH PLAIN on 587, shows the maillog lines and removes mailbox and domain. On 24/10/2026, with
the installer of before, the services were all running and it failed on all three entrances. Since
finding 214 it also tries Sieve: a script of the mailbox's own through ManageSieve on 4190
(PUTSCRIPT, SETACTIVE) and a rule of the panel written as the panel writes it, then a real delivery
through Postfix: the panel's rule must run first and the mailbox's own script after it, `doveadm
sieve list` must open the scripts, and no "dovecot.sieve" may show among the folders. With the Sieve
layout of before it fails there (ManageSieve: "BYE Internal error"). Since finding 216 a second delivery
with a panel's rule that moves, written with no keep at the end as the panel writes it now: the message
only in the panel's folder, not in INBOX, and the mailbox's own script does not run on it (with a `keep;`
put back at the end, measured, the own script runs too and it fails). Since finding 217 the mailbox's
script uses the Sieve "duplicate" test, which writes Dovecot's duplicate database in the home as
autoreplies and forwards do: with the home of before (the mail root) "dovecot", "dovecot.lda-dupes"
and "dovecot.lda-dupes.locks" show among the folders and it fails (measured on the VM). Since finding 239 a real
Roundcube login on the webmail's nginx site, then the mailbox page: it must carry the folder list, which comes from
IMAP, so Roundcube decrypted the IMAP password from its session (des_key, cipher_method). "task mail" and the logout
link are not enough: with IMAP refused Roundcube still draws the mail page, with an error and no folders (measured on
the VM by changing des_key between the login and the page: with the folder list it fails, without it it passed).
Roundcube's row for the probe mailbox is removed at the end. As root, in the panel folder:

    sh tests/mail-login-probe.sh

## With a test MySQL

AddressConversionTest, SoftwareVersionsTest and ResetDatabaseTest have a part that runs on a real
MySQL, and without the `-Dmysql.*` options they skip it, saying so. It needs the official MySQL 8.0,
the one the panel installs (mysql80-server), not MariaDB: on FreeBSD `pkg install mysql80-server`,
on macOS `brew install mysql@8.0`. A throwaway server, in a test folder and only on 127.0.0.1 (as
root add `--user=root` to the two mysqld lines):

    M=$(mktemp -d)
    mysqld --initialize-insecure --datadir=$M/data
    mysqld --datadir=$M/data --socket=$M/m.sock --port=33062 --bind-address=127.0.0.1 \
           --mysqlx=OFF --secure-file-priv= --pid-file=$M/m.pid &
    mysql -uroot -S $M/m.sock -e "CREATE DATABASE daemoxcp_mail_test;
        CREATE USER 'daemoxcp_mail'@'127.0.0.1' IDENTIFIED BY 'test-password';
        GRANT ALL ON daemoxcp_mail_test.* TO 'daemoxcp_mail'@'127.0.0.1';"
    P="-Dmysql.port=33062 -Dmysql.user=daemoxcp_mail -Dmysql.password=test-password -Dmysql.database=daemoxcp_mail_test"
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.AddressConversionTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SoftwareVersionsTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.VersionsApiTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.LanguageRoutesTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.QueueApiTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.RateLimitsApiTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.CsrfFilterTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.RolesTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.LoginRoutesTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.MailboxPasswordTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.LoginSecurityTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.ResetDatabaseTest

The tests default to the database `daemoxcp_mail_test` when `-Dmysql.database` is not given.

**Never on the panel's database**: AddressConversionTest's part drops and creates again all the
tables of the database it is given (VersionsApiTest, LanguageRoutesTest, QueueApiTest,
RateLimitsApiTest, CsrfFilterTest, LoginRoutesTest and MailboxPasswordTest use the tables it
leaves), LoginSecurityTest drops them and creates them again as an old installation with
passwords, and ResetDatabaseTest empties it completely, tables that are not the panel's included.
SoftwareVersionsTest instead only reads (SELECT VERSION()).

**The security log.** The panel writes its security log where the database's `audit_log_file_path` says, and
without it to the server's `/var/log/daemoxcp-mail-auth.log`, the one fail2ban reads. The tests that prepare the
database through `TestSessions` (`prepare`, `open`, `auditLogTo`) write it in a folder of their own, under
`java.io.tmpdir`, and take the entry out of the database when they end; a test that wants it elsewhere says so with
`auditLogTo`. Until 14/12/2026 the entry outlived the test that wrote it, and the next one wrote its lines into a
folder already removed, or with no entry before it into the real log.

### The guided installation (findings 242-250)

**GuidedInstallTest** — no system: the time zone of menu option 1 (an IANA name known to Java and present as a
plain file in zoneinfo, never a path, a link or a made-up name; the current one from /var/db/zoneinfo, UTC when
unknown); the three names before installing from the menu (the factory webmail name stops, a mail name without a dot
stops, mail and web on the same name stop, a panel without a name is only a warning); outbound port 25 with a fake
dialer (open on the first answer, blocked when names resolve and nobody answers, unknown without names).

**PanelCertificateTest** — with openssl (on the VM): the panel certificate checked before menu option 2 saves it (a
certificate signed by a small CA for `*.example.com`: what it covers, the issuer, the expiry, the key; a wildcard
covers one label only; another name, expired, not valid yet, a foreign key refused; five minutes of clock skew
accepted; a panel without a domain name and a self-signed certificate warned; PKCS#1 RSA and PKCS#8 EC keys; paths,
links and files without PEM); then the provider firewall's list (the fingerprint independent of the order; never,
current, changed, unknown; the rules from the ports, POP3 included; a confirmation of a list that changed meanwhile
refused, a good one written 0600; a short list from cloudflare.com not believed).

**SetUpEverythingTest** — as root on the VM, with the service's umask (`sh -c 'umask 077; java ...'`): "Set up
everything" on a server installed from scratch (finding 250). The MTA-STS policy written readable by nginx (folder
0755, file 0644, also over 0700 and 0600), through a file beside it renamed in place, a link planted there removed
and its target untouched, a link in place of the folder refused; the boot repair (DONE, then nothing to do; links in
place of the folder or the policy left as they are); the Cloudflare account checked before touching anything (the
domain's own that sees the zone; the only one of the panel that sees it, assigned; none in the panel, none that sees
it, several, no answer: refused with what to do). Falsified with planted copies of the old behaviour: 13 FAILED.

`real-ip-browser-test.js` (Playwright, VM): whose address the panel believes and which names it answers to (r18),
reaching the panel directly from this computer's address in the VM's private network, the case that used to be trusted
like Cloudflare: another name with Cloudflare's headers gets 421, the panel's own name answers, and a sign-in with a
forged CF-Connecting-IP leaves this computer's real address in the session. Red on the panel before the fix in all three.

`ssl-orders-browser-test.js` (Playwright, VM): the SSL page's certificate orders, with the orders' answers played by
the test, so that nothing reaches Let's Encrypt (the orders themselves, and installing acme.sh with its account, are
proved against Pebble by AcmeManagerPebbleTest). The three choices are buttons, pressed from the keyboard, the one
chosen said to screen readers, the focus seen. A manual DNS order shows one block per record, name and value with their
labels and copy buttons, markup in a value stays text, the request carries the action, the host and the CSRF token, and
Copy puts the text in the clipboard. A refusal shows the message in the page's language and the panel's lines under it,
with a red notice read at once, and the order keeps waiting; issued, it goes back to step 1. A certificate already
waiting is installed with one button; every name still validated is issued at once. The HTTP order refused and then
issued; acme.sh's card refuses a wrong address in the page and sends only the address. No script error, no dialog.
(It replaces acme-install-browser-test.js, which asked the real Let's Encrypt for an account with a test address.)

`contrast-browser-test.js` (Playwright, VM): every text of the panel readable in both themes. The contrast of each text
with what is behind it (its background composed up to the first opaque one; each colour of a gradient) at least 4.5:1,
3:1 for large text (WCAG 1.4.3): the first-start page (from the file the panel writes), the sign-in page and every page
of the sidebar and the account page, in the light and in the dark theme (the admin's choice left as it is), with the
collapsed sections, the tabs, every dialog and the services' users table shown; everything that lights up under the
pointer (buttons, links, list and menu items, the first rows of a table) is measured again there. On the panel before
these colours (readable.css), 57 checks failed out of about 7,500 texts: in the dark theme the texts Bootstrap paints with its
secondary colour (form-text, text-body-secondary) were near black on the dark cards (1.1:1), and Bootstrap's info and
warning as text, its pink for code and the panel's red under white did not reach 4.5:1 in either theme. Under the
pointer it then found the recommended value's green star on Security's preset buttons (1.1:1 on the filled button). It
changes nothing on the panel.

`provider-firewall-browser-test.js` (Playwright, VM): the Firewall page's card "Your provider's firewall" with the
three rules from the server's real ports, Cloudflare's official list ready to paste, "not confirmed yet"; the
confirmation in the panel's window, then "current list", the state file 0600; Diagnostics "Check everything" with the
provider firewall fine and outgoing port 25 closed (the VM's network closes it), naming what to ask the provider.

`firewall-answers-browser-test.js` (Playwright, VM): the Firewall page's answers, signed in, through the page's own
functions. Refused changes (a mode that does not exist, a country code that is not one, a country not selected taken
away, an address not in the whitelist taken away, a preset that does not exist): each a new red notice with
`role="alert"` and the text of `en.json` for that refusal; the automatic sync saved as it is: a green notice with
`role="status"`. The shared dialog that asks before an address is taken away is not covered by the red notices on the
page (its "Yes" could not be pressed before 15/12/2026). At the end the firewall's state file is the same, but the times
of the panel's own automatic-sync check. Until 15/12/2026 most of the page's changes only reloaded it: on the jar
before, the five refusals said nothing.

`firewall-notices-browser-test.js` (Playwright, simulated server): the Firewall page's notices for every answer, what
the live test cannot try on a real firewall. The automatic sync, an address to the whitelist, the sync of every country
and the apply, each refused and accepted, a mode and a preset group refused: each answer said once, a refusal a red
notice (role="alert") in the server's words, a success a green one (role="status") or nothing where the page shows it; a
refused address stays in its field. On the page before it fails (8 checks): the automatic sync said "saved" when
refused, the sync of every country was a neutral notice (empty when refused), the apply's refusal said "✗" without the
error, a mode or a group refused said nothing.

`fail2ban-notices-browser-test.js` (Playwright, simulated server): the Security page's notices for Fail2ban's reload,
restart and start, each failed and done: a failure one red notice (role="alert") with the server's message and the
command's output, a success one green notice (role="status"). On the page before it fails (6 checks): every answer was a
green notice, with "❌" in front of a failure, a mark panelSay does not read. Since 25/12/2026 also
fail2ban stopped and the mail jails installed, each refused, done and without an answer (`panelSayAnswer`,
panel-reboot.js).

`bans-browser-test.js` (Playwright, simulated server, both languages): the banned addresses of the Security page: who, by
whom, until when; a ban by hand for minutes, hours, days or for ever; its time changed; its end; every mistake said
before anything is asked, every refusal with the server's words, a list not read never "nobody"; 320 to 1366 px. The
same on a real server, with fail2ban and pf, is part 5 of `fail2ban-browser-test.js`.

`blacklist-browser-test.js` (Playwright, simulated server): the DNS page's blacklist check says "All clean" only when
every list answered; one that did not is on the page, with why. What the lists answer is `BlacklistRetryTest`, on the VM.

`dkim-rotation-browser-test.js` (Playwright, simulated server): the card of a DKIM key's rotation says who published the
new key's record, and who does the next step. Until 27/12/2026 a Cloudflare account on the domain was enough to read
"already published by the panel", also with the manual way or after a refusal of Cloudflare's: nobody added the record.

`lost-answer-browser-test.js` (Playwright, simulated server): every page of the menu opened with nobody answering, then
with a proxy's page in place of every answer, then with every answer refused: each says it, once, and none shows an empty
list as if there were nothing. Then a domain added with no connection (one red notice, once more after it is closed) and
one whose deletion is refused. On the pages before 25/12/2026 some forty requests said nothing (`unanswered`, head.html).

`named-buttons.js` (node, no browser, no panel; called by check-pages.sh; the same file in DaemoxCP Web): every button
and card that a text sends to, between quotes, is on the pages today with that name, in both languages. A renamed button
leaves behind the sentences that send to it. The names of other programs are in `named-buttons.txt`, one per line.

`notice-kinds.js` (node, no browser, no panel; called by check-pages.sh; the same file in DaemoxCP Web): in the scripts
of every page, no notice of a fixed kind says words that depend on how it went. On the pages before 25/12/2026 it names
six: "Done" in red on Home and for the permanent bans, four answers of the Security page said without looking at them.

`silent-copies.js` (node, no browser, no panel; called by check-pages.sh; the same file in DaemoxCP Web): a copy the
browser does not let the panel make is said, on every page (`panelCopy`). On the pages before 29/12/2026 it names nine.

`refused-answers-browser-test.js` (Playwright, simulated server): a refused answer said as one on the pages that draw
what comes back (`panelRefused`, panel-reboot.js): the DNS check of a domain; "fix everything" of Fail2ban, Unbound and
ClamAV; the mail hostname, the webmail's name and the webmail's certificate, each in its window. A refusal is one red
notice (role="alert") with the server's words, inside the window where there is one, and nothing empty drawn: the
results and reports stay hidden, a window goes back to its form with what was written; an answer with steps draws them
and says nothing more. On the pages before it fails (15 checks): each showed an empty result and said nothing, and the
DNS check stopped on a script error.

`fail2ban-browser-test.js` (Playwright, VM): the Security page's Fail2ban, its API called from the signed-in page (the
page's fetch, with its CSRF token and its recent confirmation, given with a console code), each answer compared with
`fail2ban-client` and pf on the machine. Every active jail's live state; a jail's settings changed and put back, the
jail's file following; its filter set to the one it has; a documentation address never banned, then removed; a ban and
an unban, in pf's table and in the comparison with pf, then an unban from every jail; the filter tried on every jail's
log, the address lookup, a wrong address refused, the health report's watched logs and bans in pf; the mail jails
installed again; the repairs the health page offers (no test reached them before CLASS-SPLIT.md stage 4j moved them to
`Fail2banRepairs`): `fix_all` where all is in place, changing nothing, and with fail2ban and pf off at boot, turning
both on; each repair alone with its answer, a restart making a new fail2ban-server and a reload keeping it, a reload
with fail2ban stopped refused with the command's name; an action that does not exist (not `start_pf`, which flushes pf's
states, nor `install_fail2ban`, which would ask pkg for a newer fail2ban), then fail2ban's and pf's start at boot put
back as they were and fail2ban running, whatever happened; then, from a second browser in Italian, a ban, an unban, an
unban from every jail, a ban in a jail that does not exist, a jail's settings saved, a reload and the health page's
reload, each answering with the text of `it.json` (fixed English sentences until 14/12/2026, the health page's reload
until 15/12/2026: on the jar before, exactly these were red). At the end the settings, the never-banned lists and the
files in `jail.local` and `jail.d`, pf.conf, loader.conf and the start at boot are the same as at the start, and neither
the machine the test runs from nor the test's addresses are banned anywhere (each banned twice at most, and the two
banned are documentation addresses that fail2ban's own log does not name: `recidive` reads that log and bans an address
banned three times in a day, which three runs did, and later two runs whose random pick among fifty was the same). No
live test opened this page before CLASS-SPLIT.md stage 4b moved most of `Fail2banManager` into six parts; each part is
reached here.

`logs-browser-test.js` (Playwright, VM): the Logs page, signed in, every count compared with grep on the machine. Its
list has the logs the machine has, Fail2ban's among them; each of the thirteen ready filters reads its log (Fail2ban's
for two, Rspamd's for spam, the mail log for the others but "errors"), finds the lines it says and no other among real
ones (until 27/12/2026 "Mail delivered" took the bounced too, "Bounced and rejected" left out what Rspamd refuses, and
"Spam and viruses" read a log where neither Rspamd nor ClamAV writes), and shows as many lines as `grep -iE` finds in that log's last
lines; a search shows as many results as `grep -E`; a quote, `$( )` and backticks written in the filter and the search
fields run nothing (a probe folder stays empty), a search for `-v` answers, a negative number of lines gives one and a
huge one at most 5,000; at the end no grep is left running. On the jar before 14/12/2026: the filter's quote ran its
`touch` in the root part, the search for `-v` hung on grep (both processes still there, killed by PID), and the ready
filters with `|` showed nothing where grep found up to 100 lines.

`request-paths-browser-test.js` (Playwright and Node, VM): what a request names is never a file outside the panel's
own. Signed in, it sends requests written by hand, with the path as it is (a browser takes the `..` away). A page is one
of the routes declared as pages: with a folder under the pages' folder whose name starts like a page's (the test makes
`homeprobe` for a moment), `/homeprobe/../../../../var/tmp/<probes>/probe` and its `%2e%2e` form answer 404 and not the
test's `.html` file, `/homeanything` and `/home/../setup` 404, `/home` the home page. Rspamd's quarantine is gone from
`/api/rspamd`: with `/var/mail/quarantine` there (the test makes it), `delete_quarantine` and `release` with a
`message_id` of `../../tmp/<probes>/victim` are unknown actions and the file stays; `?action=quarantine` gives the plain
state, `?action=stats` still answers. On the jar before 14/12/2026: the test's file was shown, `delete_quarantine`
deleted it as root, 7 failed. Planted (no route check): 4 red.

`action-values-browser-test.js` (Playwright and Node, VM): a value given to a page action reaches its function as it
is. The page's own code draws the rows from answers made up in the browser (nothing asked of the server, nothing
changed on it), the function is swapped for one that writes down what it got, and the button is clicked: the
Cloudflare account on /dns, its label O'Brien \' "x" <b>&amp;, and a DKIM record left in the zone, its id and its
selector with apostrophes and backslashes. Since 27/12/2026 also a domain of the MTA-STS table. With the code before: 4 FAILED (the page refused both actions, so neither
function got anything, and the button's name did not have the label as it is).

`page-names-browser-test.js` (Playwright and Node, VM): on every page of the menu, signed in, the names the page's own
scripts call (inline and the panel's files, not the vendor's libraries) and declare nowhere are looked up in the
loaded page; one that is not there fails, and so does a page whose scripts were not read. A page that "loads" says
nothing: Home's call of an escapeHtml it does not define was swallowed by a catch, and its line for the webmail's name
never came. With main before the webmail key change: 2 FAILED (Home and Settings, escapeHtml). Planted (escapeHtml
back on Home): red, on Home only.

`headings-browser-test.js` (Playwright and Node, VM): on every page of the menu, signed in, after its scripts have run,
the outline a screen reader walks: one h1, the page's title, first; no level skipped on the way down, among the headings
shown and the hidden ones; in each dialog the title an h2 and the other headings h3 or below. Also, page by page: the
tab's title is there and different from the others', `<html lang>` is the language shown, and the first thing the
keyboard reaches is a link to the content that exists. It sees the headings the scripts write, which PageHeadingsTest
reads only as written. On the test VM's panel: ALL OK (19 pages, 183 headings, 66 dialogs, Domains chosen on DNS and its
records drawn). With the code before: 56 FAILED. Planted, each red: the DNS zones' summary back to an h5 (it passed
while the test chose no domain: the records are drawn only then), a report card's heading made an h6.

`touch-motion-browser-test.js` (Playwright and Node, VM): Chromium as a phone (390 px, touch, so pointer: coarse, which
it checks first), signed in. Every button, field, menu entry, tab, summary and check box's label shown is at least 44 by
44 px (a label 44 px high: its width is its words; a check box inside its label is measured by the label, a hidden
btn-check by its .btn), on the sign-in page, in the 19 pages of the menu, the menu opened and each page's dialogs, and
every field's text is at least 16 px. A table shown as cards has each row a block and each cell's column name written
before it (a row's header too), and at 320 px no page scrolls sideways. With less motion asked nothing on Home, SSL,
Firewall and Diagnostics has a transition and panelScrollBehavior() says 'auto'; without, the transitions are there and
it says 'smooth'. At least 1,400 controls, 60 dialogs and 150 cells, or the test fails. On the test VM's panel: ALL OK
(19 pages, 1,596 controls, 66 dialogs, 167 cells, 20 pages at 320 px). With the code before: 109 FAILED. Planted, each
red: the 44 px rule for buttons (19 FAILED), the one for a check box's label (2), 16 px for the small groups' fields
(2), the less-motion rule (4), scrolling always smooth (4), the packages' action cell without its column's name (1), the
cards' layout taken away (7), a row's header without its column's name (1). The cards' layout taken away first passed,
when the check read only the attribute: it reads the rows and the name shown now, and so it found the domains' row
header that had stayed a table cell.

`icons-browser-test.js` (Playwright and Node, VM): a free Font Awesome icon on everything that has one (18/12/2026,
the owner's wish), signed in, on the sign-in page and the 19 pages of the menu (the first domain chosen on DNS), after
their scripts have run, hidden parts too: every button, button-looking link, tab, menu entry and dropdown item with
words has an icon beside them; the language's button has the globe; every
heading h1 to h4 has an icon, or says that its icon is the one drawn right above it (data-icon-above) and that one is
there; every notice shows an icon, its own or the one frame.css draws for its kind; every green, red or yellow
badge shows an icon for its colour and every role's badge the role's icon; every icon is decorative (aria-hidden) or an
image with a name (role="img" and aria-label: the home page's DNS ticks). At least 750 controls, 230 headings and 60
badges, or the test fails. On the test VM's panel with a domain, a mailbox and an alias: ALL OK (865 controls, 271
headings, 73 badges, 79 notices). With the code before: 78 FAILED (138 buttons, 39 headings, 30 notices and 68 badges
without an icon, and the language's button without its globe). Planted, each red: a page's button without its icon, the
notices' icons taken away, the superadmin's role without its icon.

`session-idle-browser-test.js` (Playwright and Node, VM): the half hour without activity and its warning, signed in,
with the browser's clock in the test's hands. Every page of the menu left alone for ten minutes: every request it makes
by itself carries X-Panel-Background, so the server does not count it as activity (until 14/12/2026 logs, queue,
security, home and updates re-read themselves for ever without it, and a session left open on one of them never ended
for inactivity); at least five pages are seen doing it (on 14/12/2026 the test found two more: Security's list of banned
addresses, asked after each refresh's answer, and the addresses guide's check on Settings). On Domains nothing at 26
minutes; at 28 a modal dialog named by its title, which says the half hour and the time left, with the focus on "Stay
signed in"; Enter stays (one request to /api/session, answered 200) and the focus goes back where it was, and after it
the half hour starts again; Esc stays too. Two tabs: the one left alone for 31 minutes while the other is used every
five neither warns nor signs out. Nobody answers: at 29 minutes the page signs out by itself, the sign-in page says why,
and /home goes to the sign-in page. On the test VM's panel: ALL OK (19 pages, six of them asking by themselves, every
request marked). With the code before: 8 FAILED. Planted, each red: the mark not set (7 FAILED), the logs back to a
plain setInterval (1, the logs only), the tabs not told (3), closing the dialog not staying (8), no sign-out by itself
(3), the sign-in page silent (1).

`report-browser-test.js` (Playwright and Node, VM): the periodic report's card in Settings on the test VM's panel, whose
sender, delivery and warnings CLASS-SPLIT.md stage 4c moved out of `PeriodicReport`; no live test opened it before. The
card's sender part and schedule as the API's status and identity give them (the same panel's domain in both, the same
mailboxes to choose from on the page); the preview from the card's button, with the sender and the subject the API
gives, the server's name in both subject and text, as many things to do numbered in the text as the answer counts and in
the order of their urgency; "Send a test now" to a mailbox of the VM, through the panel's question and the recent
confirmation, followed to its end: without a sender (the VM has none) the panel's own "choose the sender first" in red,
with one a report handed to Postfix; the schedule's state the same at the end. It prints what it read as "REPORT FACTS":
on 14/12/2026 the same with the jar before stage 4c and after. Planted in the parts, each red at its check: the warnings
sorted the wrong way (`ReportWarnings`), the identity's panel domain changed (`ReportSender`).

`webmail-key-browser-test.js` (Playwright and Node, VM): the webmail's private key stays on the server.
`/api/roundcube-domain`, which Home asks at every visit, has the certificate and the chain and only whether a key is
in place (until 14/12/2026 it had the key's text, by default the mail server's own key). The Settings card's key field
is empty, with a line tied to it that says an empty field keeps the key in place; saving with the key field empty
keeps it (nginx's key for the webmail becomes a copy, byte for byte, root's and 600, and the webmail serves the same
certificate); a key with no certificate is refused by the page; Home's DNS table has the line for the webmail's name
(it never came: Home and the card's steps called a function their pages do not define). At the end nginx's files and
the paths in the panel's settings database are put back exactly and compared, whatever the machine had. On the jar
before 14/12/2026: 8 failed. Planted one at a time (the key sent again, the page asking for the key, the server
wanting it, escapeHtml back on Home, the key written 644): each red.

`webmail-sso-browser-test.js` (Playwright and Node, VM): «Open webmail» signs in once per token. The token travels in
the address, so it stays in the browser's history and in nginx's log: until 14/12/2026 it signed in as many times as it
was opened in its 60 seconds, and any `_sso=`, even made up, signed out whoever was in the webmail before the token was
read. The SSO plugin now keeps a file named after the token's random IV in Roundcube's temp_dir, made with `fopen`'s
"x" (atomic), and refuses the token the second time; it signs out the user in the webmail only for a valid token; files
older than two minutes go. A mailbox of this run: a token opened in a browser signs in and leaves its file (and a file
of ten minutes ago goes); the same token in another browser gets the sign-in form; a made-up or used token where the
webmail is signed in leaves it signed in; one token opened by two browsers at the same moment signs in one of them; a
token after 60 seconds gets the form. On the jar before: 4 failed. Planted one at a time (no single use, "c" in place
of "x", the sign out before the token is read, no removal of old files): each red.

**BlacklistRetryTest** (VM, root, local_unbound as the resolver) — a blacklist that does not answer is asked a second
time, whatever language the panel speaks. The second try was decided by the word "timeout" in the result's message, a
translated text (both of today's languages say it; a language that does not would have lost the second try without a
sign); it is the result's `timedOut` field now. The test gives the machine's own unbound a `deny` zone for one blacklist
(its questions dropped, dig times out), runs the check in Italian, wants the message written after the second try and
the time of both, and takes the zone away. Planted: the old decision with an Italian timeout that does not say
"timeout", and the field not set where dig times out; both red.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BlacklistRetryTest

`ip-family-browser-test.js` (Playwright, VM): IPv4 only, IPv6 only and both, through the real panel. IPv6 only without
an IPv6 default route is refused; IPv4 only and IPv6 only (with a temporary IPv6 default route, removed at the end) are
measured on the listening sockets of 25, 993 and 8443, on pf's rule and from this computer over both families; both
again from the Settings card; then the console command `--ip-family`. In every step the SSH rule has no family and SSH
answers. A virtual passkey gives the recent confirmation, and is removed at the end. IPv6 only keeps IPv4 on the
loopback (since 18/11/2026: the webmail, the antispam milter and the sending limits talk to Postfix and Dovecot on
127.0.0.1, and with `inet_protocols = ipv6` and `listen = ::` they could not): there an IPv6 socket must listen, IPv4
ones may stay, from this computer IPv4 must not answer (pf), and on the server 127.0.0.1:993 and :587 must.

`address-guide-browser-test.js` (Playwright, VM): the Settings card "Server addresses" (ServerAddresses, AddressGuide)
through the real panel. The table with a row per family in words, the three goals, exactly one step "now"; goal IPv6
only starts with the IPv6 address and its form (no provider suggestion on the VM); a documentation address is refused
before anything changes; a benchmarking address (2001:2::/48, global in form, never routed) is added live, the probe
cannot reach the internet over IPv6, and everything goes back: the interface, the routes and /etc/rc.conf exactly as
before, the operation's log on disk saying so. Goals IPv4 only and both, only looking; the console `--addresses show`
and its usage. A virtual passkey gives the recent confirmation, and is removed at the end.

**MetadataRootOnlyTest** — the provider's metadata service (169.254.169.254) only for root, on the VM's live pf after
the panel has started (PfPolicy.METADATA_RULE, `-De2e.vm=yes` as root): the live rules block TCP and UDP to it for every
user but root (`user != 0`, with `return`); as www a connection is refused at once (under 2 s: on a socket of the
machine itself a block with `return` shows up as "Permission denied"); as root pf does not
refuse it (the VM has no metadata service: a timeout); another link-local address stays free. On the real server, on
18/11/2026, the service handed out to any local user the configuration the server was created with, an initial root
password included. On the live pf of the release before the rule it fails (www waits 4 s, no rule).

**ReportScheduleTest** — when the periodic report goes out (PeriodicReport.isTheMoment, 26/11/2026): every day, every
Monday or on the 1st at the hour, once per period, once again after the panel was off; six hours after a failure (also
with the Italian prefix of earlier versions, read from legacy-names.json), the next period after a bounce, an interrupted send as a failure; the
values of earlier versions in local time; the night summer time starts; a clock that went back. Before, weekly went
out every six days.

**VulnerabilityListTest** — pkg's list of the known vulnerabilities (28/12/2026), with the answers pkg 2.9 really gave: a
list that came keeps the site's date, so "did the file change now" is not the question; one that did not come leaves `pkg
audit -F` without a single name, which was read as "nothing vulnerable"; the download asked again up to three times by the
automatic report; the packages judged on the list that is there; no list at all is "not known".

**ReportTextsTest** — the words of the report: the forms of a number in English and Italian ("in 1 day", "from
1 hour ago", "1 package cannot find"), "within a day" for a certificate, "(today)" for the end of support, the end of
support as a date of the report's language, a long to-do title indented under itself, and the addresses accepted as
recipient and sender.

**report-card-browser-test.js** — the report's card in Settings with the simulated server: on a new server the button
to create the suggested `no-reply@`; the schedule in words; *Send a test now* started on the server and followed with
`send_status` to its outcome; an answer that is not the panel's (a 524 page of Cloudflare) said in words, no spinner
forever; Italian; no policy violation. With the script of main it fails.

**CloudflareRangesTest** — Cloudflare's addresses kept up to date by the panel (CloudflareRanges, 26/11/2026), with
Cloudflare as a local HTTP server and the files in a temporary folder; pf's table in the kernel is never touched. The
list a new server starts from (the ranges in the code); lists taken and lists refused: too few, a line that is not a
range, a range far too wide, more than half of a family gone at once; what a check writes (the state, pf's table file,
the web part's copy) and the list surviving a restart; no answer and an error page; only "half gone" keeps the lists
aside, and a person takes them (`acceptPending`), never a broken answer; the web part reading its copy when it cannot
read the state, and again when the copy changes; the "name through Cloudflare" decision, with "not known" when the
name cannot be resolved. Usage: `java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.CloudflareRangesTest`.

**PeriodicTasksTest** — Every periodic task of the panel (`scheduleAtFixedRate`, `scheduleWithFixedDelay`) catches
`Throwable` around its work: what leaves such a task stops all its later runs, without a word. Until 15/12/2026 five
caught only `Exception` or `RuntimeException` (Cloudflare's address lists, the ACME renewals, the sending limits' save,
the release check, the firewall's country lists), so an `Error` stopped them until the next restart. The tasks are found
in the sources (a lambda's body, or the method a method reference names, comments and strings left out), so a new one
is checked too. On main it named exactly those five. Runs anywhere.

**PfPolicyTest**, part 7 — the panel's port only from Cloudflare: the table from the file the panel keeps up to date,
declared before the rule; the port out of the list open to everyone and in a rule of its own from the table, with the
services' family (IPv6 only, then IPv4 only); back to everyone, the file of before; someone else's table leaves the
file alone; `pfctl -sr`'s line with the table seen by `letsIn`; the choice in its root file (missing, everyone,
cloudflare, a word that is not a choice, a file that says something else). With `-De2e.vm=yes` as root, the real
`pfctl -nvf` accepts the file with the table in the three families and prints the panel's rule (syntax only, nothing
loaded; the permanent bans' file is an empty one in the temporary folder, so it runs on a VM without the mail panel).

**PfConfFileTest** — `/etc/pf.conf` is replaced in one way only (PfConfFile), by the countries' firewall, PfPolicy, the
boot's permaban anchor and the Firewall page: a text pfctl refuses leaves the same file, bytes and mode, with no copy and
no temporary file; an accepted one becomes a new file with the old mode, after a copy of the one before; a missing
pf.conf is created 0644; a load pf refuses puts the old text back and loads it again; a disabled pf is not asked. The
panel's anchor (PfFirewallManager.withAnchor) in its place, accepted by the real pfctl. In the sources nobody else
writes pf.conf. As root on the VM: pfctl is a stand-in in the test's folder that checks with the real `pfctl -nf`
(nothing is loaded), and the folder is the one the test runs from, another file system than the temporary one.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PfConfFileTest

**ServerAddressesTest** — the server's addresses (ServerAddresses): ifconfig and netstat read (only global IPv6 counts,
not link-local, local fd00::/8 or tentative), Hetzner's network configuration read for the IPv6 suggestion, the short
form of RFC 5952, the checks of what is typed (an address with other characters never reaches a command). On a
simulated FreeBSD that answers every command as FreeBSD 15 does: adding IPv6 runs `-ifdisabled`, the alias, waits for
DAD, the route with the interface, and writes rc.conf only after the probe, keeping the previous lines (state file
0600, a copy of rc.conf beside it); a failing probe, a duplicated address and a refused route leave nothing behind;
removing puts the previous rc.conf lines back; the IPv4 clean-up refuses while IPv4 still reaches the internet or IPv6
does not. In the sources: never `netif` or `routing` (they remove every address or route of both families), never
pkill, never sh -c, never sshd. On the VM, as root (`-De2e.vm=yes`): the real ifconfig and route with a documentation
address and a forced probe, rc.conf a copy: added, removed, the interface and the routes exactly as before; a failing
probe leaves nothing.

**AddressGuideTest** — the guide's steps (AddressGuide), pure: towards IPv4 and IPv6 from IPv4 only, one step at a time
(the reverse DNS is the administrator's, the rest the panel's); mail moves to IPv6 only with the IPv6 reverse DNS;
towards IPv4 only (web names, mail, the AAAA record, then the address, never while the panel is reached over IPv6);
towards IPv6 only (web names, mail only from IPv6, the A record, the provider only from IPv6 and with SSH on IPv6, the
leftovers); a server born with IPv6 only, and back to both.

**ReverseDnsTest** — the reverse DNS of an IPv4 or IPv6 address confirmed forward (ReverseDns) with a fake dig: the
PTR must give the mail name and the name point back, with A for IPv4 and AAAA for IPv6 (the check before always used
A); another name, none, one that does not point back, dig's own error lines, bad input. The guide's reverse DNS step
is done when the PTR gives the name (the AAAA comes after). FreshDns: the question goes to the zone's own servers (SOA,
NS, no recursion), the second when the first does not answer, the server's resolver only when none does, no odd
server name reaches dig. HostRecords: the names it accepts and the records of the same name and type.

`geo-ipv6-browser-test.js` (Playwright, VM): blocking by country over IPv4 and IPv6. A country is synced (its file must
have both lists), this computer's IPv6 /64 is added to that file, then blacklist and whitelist are applied through the
Firewall API: the pf table must have IPv4 and IPv6 entries, the rule no family, and from this computer 993 must close
over the family the mode blocks and stay open over the other. SSH always answers (the country rules cover only the mail
ports). At the end the firewall state file goes back as it was, the panel restarts on it, the anchor is emptied and the
country folder removed if the run created it.

## In the browser

The pages generated by the panel in Chromium, with Playwright and the simulated server.
PageGenerator writes them complete as the server sends them, with the frame and the texts:
name.html in Italian and name.en.html in English, plus the scripts' dictionaries in i18n/ (to serve
as /i18n/it.js and /i18n/en.js). Since 07/11/2026 (finding 178) the pages have no inline scripts
or styles any more: they are files in assets/ (to serve as /assets/...), and csp.txt is the panel's
Content-Security-Policy. Every test serves them and sends the policy with `tests/browser-csp.js`,
and a violation is a page error.

**What runs where.** PageGenerator and the Java tests run on the FreeBSD test machine
(192.168.1.20), never on the Mac; on the Mac only the browser: the pages generated on the VM are
copied to the Mac, and the browser tests run there (also with the installed Chrome,
`CHROMIUM=".../Google Chrome"`, and only the Playwright package, without its Chromium):

    D=$(mktemp -d)
    javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/content/PageGenerator.java
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageGenerator $D
    NODE_PATH=$(npm root -g) node tests/address-conversion-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/software-versions-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/pkg-branch-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/layout-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/queue-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/limits-statistics-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/english-pages-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/packages-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/way-back-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/csp-browser-test.js $D
    NODE_PATH=$(npm root -g) node tests/home-panel-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/cloudflare-card-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/report-card-browser-test.js $D [screenshot-folder]
    NODE_PATH=$(npm root -g) node tests/update-center-browser-test.js $D [screenshot-folder]

On the Mac the Playwright package is enough, without its Chromium: with `CHROMIUM` the tests use
the installed Chrome (all of them read it since 07/11/2026, finding 177). The package can be kept
outside the project:

    mkdir -p $PW && (cd $PW && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install --ignore-scripts playwright)
    CHROMIUM="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" NODE_PATH=$PW/node_modules \
        node tests/way-back-browser-test.js $D [screenshot-folder]

The passwordless login instead runs on the real server (LoginE2EServer), with the test MySQL, and
Chromium with a virtual authenticator. The server starts from an empty folder with the jar inside:

    D=$(mktemp -d) && cp target/daemoxcp-mail.jar $D/
    MYSQL="$P" NODE_PATH=$(npm root -g) node tests/login-browser-test.js $D [screenshot-folder]

With the server on the test machine and the browser on the Mac (the way it must be done): a folder
on the VM with the jar, the tests compiled on the VM, the test MySQL running there, the clone's
panel service stopped (the test uses its port 2096, the only one the VM's firewall lets through):

    REMOTE=root@192.168.1.20 REMOTE_KEY=~/.ssh/freebsd_test_vm PORT=2096 TESTS_CLASSES=/var/tmp/csp/tc \
    MYSQL="$P" NODE_PATH=... node tests/login-browser-test.js /var/tmp/csp/login [screenshot-folder]

## What they test

**MtaStsTest** — `MtaStsSetup.split()`, that is how the domains end up in the plan's steps, and the
reading of the `_mta-sts` record (`MtaStsDns`). It covers the case of domain-d.test (no record, a
proxied wildcard answers) and the case of a record that is both wrong and proxied. The reading
decides from the status of the DNS answer: with NOERROR the v=STSv1 records are counted (none is
ABSENT, one is PRESENT, more than one is TOO_MANY); NXDOMAIN is ABSENT; an error (SERVFAIL, REFUSED)
or no answer is NOT_ASKED, with the reason the plan writes next to the domain. It is tested in two
ways:
- `MtaStsDns.parseTxt()` with real `dig` outputs, recorded on 2/10/2026 (published record, SERVFAIL
  of dnssec-failed.org, NXDOMAIN, name without TXT, DNS not answering), plus variants built on those
  (split record, next to other TXT records, behind a CNAME, REFUSED, two v=STSv1 records in various
  forms). It holds anywhere, even without a network;
- `MtaStsDns.readTxt()` on the real DNS. If `dig` reaches a DNS from here the real facts are
  required: on domain-d.test the record is there, a nonexistent name does not have it, and if the
  resolver validates DNSSEC the SERVFAIL of dnssec-failed.org is NOT_ASKED. If it does not reach one
  (`dig` missing or network closed) NOT_ASKED is required, never a made-up ABSENT.
Before, the reading used `dig +short`, which for a SERVFAIL prints nothing, as for a name without a
record: the plan read "absent" and proposed publishing a record that might already be there. Against
that version the test fails in five points. And before that the test took the DNS for granted and
failed on every machine that did not have it.
It also tests `MtaStsPlan.testAndTxtSteps()`, where the record's step becomes "done": with two
v=STSv1 records it must not, because for senders two records count as zero (RFC 8461 §3.1). Before,
the reading took the first record: if it was the right one, the step came out done.

**MtaStsCnameReviewTest** — the review of each domain's mta-sts record in its Cloudflare zone
(`MtaStsDns.reviewCname`), what the CNAME step of the plan stands on, with the zone in memory and a
DNS of its own. What cannot be read is BLIND with its reason: no account, a zone Cloudflare says is
not there, Cloudflare refusing (its own error, made printable, not "the zone is not visible"),
records that cannot be read, an empty zone, an error. No record with the name is ABSENT with what
answers instead: a proxied wildcard (absent AND through the proxy), a straight one, an answer from
outside the zone. A record that is there is RIGHT (names compared as DNS names) or TO_FIX: not a
CNAME, pointing elsewhere, behind the proxy, or both, each fact on its own. Until 15/12/2026 no test
reached this logic: it built its own CloudflareManager and read the database.

**MtaStsRecordTest** — the `_mta-sts` record from Cloudflare's side and the DNS page's, without a
network. The common rule (`DnsRules.eMtaSts`: it counts every record that at least one real sender
counts, even written in uppercase). The writing, `AutoDns.alignMtaStsTxt()`, against a fake
Cloudflare with the zone in memory: it creates, leaves alone, updates, and with several records it
leaves only one, the right one, without touching the other TXT records; with Cloudflare refusing a
deletion or an update it says so; if the first reading of the zone comes back empty because of an
error, the final re-reading notices the two records. The DNS page's MTA-STS line, `mtaStsCheck()`:
two records are never green, a SERVFAIL is not "Not active". At the end it puts the writing of
before in front of the two records, one already right: it said "unchanged" and left both, and the
test sees it.

**PackageCatalogTest** — how old the package catalog is (`PkgCatalog`). Home and the report said
"age unknown" because they looked at `/var/db/pkg/repo-FreeBSD.sqlite`: the name used by old pkg
versions and by the "FreeBSD" repository before FreeBSD 15. Today the catalog of every repository is
`$PKG_DBDIR/repos/<name>/db`, and pkg gives it the publication date on the server (pkg's source:
`libpkg/repo/binary/common.c` and `update.c`). The test reads a `pkg -vv` output in the form of
`print_repository()` (also "yes (overridden by pkg)"), builds a pkg folder with dates of its
choosing and checks: only the enabled repositories, the oldest counts, an enabled one without a
catalog is said, without catalogs it says where it looked, all repositories disabled is not "I do
not know", the old name is still recognised, a name with `../` does not end up in a path, a clock
running behind does not give negative ages. Then the real line of the report, from `ReportMail`.

**JavaUpdateScriptTest** — the detached script that upgrades the JVM the panel runs on (finding
195) and the way back it takes by itself (24/12/2026). The script is generated as the panel does and RUN, with fake pkg,
sockstat, curl, ps, pgrep and java in front of the PATH, and sleeping processes as the panel, its web part and the web
part's supervisor; the panel log, the backup folder, the list of unlocked packages and the pidfiles are in a temporary
folder. As text, in English and Italian: `sh -n`, no placeholder left, every variable a report line prints is set by the
script (`{VIA}` and `{backupPath}` were not), dates in UTC. Run:

- everything works: way back, unlock and lock of every package of the plan, web part stopped, panel started once, the port
  checked, the copy named for the server's next start from before the stop until the panel has answered, the list of
  unlocked packages kept until the end;
- the download or the copy fails: cancelled, the panel never stopped;
- the one from before comes back by itself, protected again and with the panel answering on it: pkg fails halfway (what it
  had unpacked goes), it installs a version nobody approved, the new java does not start, the panel does not answer on it,
  its page answers and the root part never starts (the panel says itself when its start is over, `StartedMark`: measured on
  the VM, the page comes eight seconds before), the panel comes back without the separation;
- somebody else puts the Java from before back meanwhile: never called done;
- the way back does not solve it: to check, with the copy still named when it could not be put back;
- the script's steps killed while it downloads, while pkg installs, while the panel starts on the new Java;
- a package that cannot be protected again: its list stays for the panel.

Root's other Java programs and a root process named by the pidfile are never stopped. Then how the last one went, for the
Updates page (state, reason, how long it is told), and the report of a script cut whole, closed by the panel. Plus the
service detection (rc script and pidfile). FreeBSD only (`stat -f`): on the VM.

**RestartLockTest** — the rules behind "no change while a restart is scheduled" (`RestartLock`, finding 200): which
requests change something (`Access.changes`: a GET never; a POST unless its action only reads or its permission only
views; the DKIM reads), what stays possible (cancelling, restarting now, the state, nothing else), the time of the
restart from ps ("+N" minutes and "now"; any other form unknown), the time the panel records and that cancelling
removes it. Pure, on the VM.

**Dovecot24MoveE2ETest** — the move to Dovecot 2.4 going back by itself (finding 213), on the VM with Dovecot 2.3, as
root with `-De2e.vm=yes`: the job runs for real (packages replaced, 2.4 configuration written, tests on 2.4), then a
problem the test adds makes it put 2.3 back. Afterwards the job is in error saying 2.3 is back and passes the tests of
before; the packages, their versions and protections are those of before; the configuration is the one of before file
by file, the refused 2.4 one kept in the copy (0700); Dovecot runs and listens where it did; the tests again on 2.3
all pass; no list of unlocked packages left.

**FreshInstallDovecotTest** — an installation from scratch puts in Dovecot 2.4 where the catalog offers it (finding
215): the installer uses the one choice (`DovecotConfig.packagesShell`) and installs `$DOVECOT_PACKAGES`, never the
2.3 names written out, and still parses with `sh -n`; the choice with a fake pkg: 2.4 offered -> 2.4, not offered ->
2.3, 2.4 already installed -> stays 2.4, always the MySQL flavor and its Pigeonhole. On the VM.

**SieveStorageTest** — users' Sieve scripts in their mail folder, the panel's rules before them (finding 214): what
the panel writes on 2.3 and 2.4 (`sieve_before` / a `before` script from /var/mail/sieve, the users' storage in
`~/sieve`, the active script `~/dovecot.sieve` without a dot, which Maildir++ would take for a mail folder); the
migration of servers installed before (the exact block the panel wrote becomes the new one, the rest untouched; done,
hand-written or twice: nothing); a ManageSieve link made by hand under /var/mail/sieve is seen and left; the mailbox to
try `doveadm sieve list` on. On the VM.

**SieveGeneratorTest** — the panel's Sieve rules with no keep forced at the end (finding 216): until 09/11/2026 every
script ended with an explicit `keep;`, so "move" left the message in INBOX too, a forward without a copy kept one and
"delete" deleted nothing. Rule by rule (move, copy, delete, forward with and without a copy, a filter's forward,
autoresponder, all together): the action as Sieve means it and no top-level keep; a script without rules is just the
require line. With `-De2e.vm=yes` every script also goes through the real sievec. With the forced keep put back in the
jar: 10 checks fail.

**SieveForcedKeepTest** — the boot repair of the scripts written before (finding 216, SieveForcedKeep): a script with
either require line the panel ever wrote loses only the tail and becomes what the generator writes now; already fixed,
hand-written, another require or the tail not at the end: nothing. On a folder like /var/mail/sieve only
domain/user/.dovecot.sieve regular files, owner and mode kept, compiled once, a ManageSieve link and other depths left,
a script the compiler refuses put back, nothing the second time. With `-De2e.vm=yes` the real sievec, the binary newer
than the script.

**SieveActionsE2ETest** — the same rules with real deliveries, on the VM as root with `-De2e.vm=yes` (it creates
`sieve-actions.test` with three mailboxes in the mail database and removes it): each rule written by SieveGenerator and
saveSieveScript, a message through Postfix's sendmail, `doveadm search` for where it landed. Move: only in the folder;
copy: folder and INBOX; forward without a copy: only at the destination, with a copy: both; delete: nowhere;
autoresponder: INBOX and the reply at the sender; reject: not kept, the refusal at the sender; the mailbox's own script
saved through ManageSieve runs when the panel's rules keep the message and does not when they move it; a script written
before is fixed by SieveForcedKeep.repair and then the move moves. Measured on 09/11/2026 on Dovecot 2.3.21: 25 checks
pass; with the forced keep put back in the jar 7 fail (move, forward without a copy, delete and reject keep INBOX, the
own script runs after a move, and in the last part the faulty generator writes the keep again).

**SieveCompilerTest** — Pigeonhole's sievec run as the user `sievec`, never as root (finding 218, SieveCompiler). Without a
system: the binary's name beside the script; the minimal configuration passed with `-c` (empty for Dovecot 2.3, the two
version lines of the panel's own 2.4 dovecot.conf, nothing that is not a version number); sievec's output read as a
refusal only when it names a line of the script (an unreadable or missing script exits 89 like a syntax error, and is
not one); the command through chroot as `sievec` with only its group; an environment with nothing of root's; the user
accepted only as the panel creates it. With `-De2e.vm=yes`, as root: a panel script compiles, its binary is installed
beside it with the script's owner, group and mode, strictly newer, byte for byte what root's sievec makes with Dovecot's
real configuration; a script with an error is refused and the binary of before stays; an unreadable script, a folder
others can write and a link are not compiled and nothing is installed; validate() agrees with root's sievec on three
texts; no working folder is left in /tmp. It tests SieveCompiler itself, so it passes with or without the change in
SieveGenerator.

**SieveCompilerE2ETest** — the same through the panel's own entry points (SieveGenerator.saveSieveScript, compileScript,
validateScript), with real deliveries and the kernel's process accounting on (on the VM as root with `-De2e.vm=yes`; it
creates `sieve-compile.test` with two mailboxes, removes it, and turns accounting on into a file of its own only if it was
off). The binary has the script's owner, group and mode and is newer; a delivery lands where the rule says; with the
script changed and its time put before the binary's the delivery follows the binary, so Dovecot runs the precompiled one;
no Sieve error in the maillog, while a delivery with the binary taken away logs "save: failed to create temporary file
... Permission denied (euid=5000(vmail)" (the check can fail); validateScript refuses at the right line; vmail can touch
neither the script nor the binary nor add a file beside them; `lastcomm` says every sievec ran as `sievec`. Measured on
10/11/2026 on Dovecot 2.3.21: all pass; with SieveGenerator put back as it was (sievec as root) 2 fail: "sievec ran 5
times, as [root]".

**SieveFolderOwnerTest** — the folder of the panel's Sieve rules, `/var/mail/sieve`, stays root's (finding 220). Until
10/11/2026 the Dovecot component's script (`install_dovecot.sh`) gave it to vmail with `chown -R vmail:vmail`: vmail
could then rename a domain's folder of root's and make its own in its place, with rules of its own. That script is
retired (InstallScripts.RETIRED) and its class removed; a folder it left to vmail goes back to root at start
(SieveRulesOwnerTest). With `-De2e.vm=yes`, as root, the real `/var/mail/sieve` with `sieve-owner.test` (created and
removed): a rule saved by the panel moves a message, vmail can rename neither the domain's folder nor the mailbox's nor
the rule or its binary, nor rewrite them or add a folder, and the next delivery still follows the rule. Measured on
10/11/2026 on Dovecot 2.3.21: all pass.

**SieveGroupMailTest** — the panel's Sieve rules out of reach of the group `mail` (finding 221). `/var/mail` is
root:mail 0775: a process with the group `mail` (postfix, clamav, dma which is setgid mail, Dovecot's mail processes
through `mail_privileged_group`) could rename `/var/mail/sieve` and put its own in its place, and `saveSieveScript`
wrote as root following links. Without a system: the sticky mode; the line `mail_privileged_group = mail` taken out of
dovecot.conf only when it is exactly the panel's, the result being what the installer writes now (2.3 and 2.4); mbox,
/etc/group and `procstat -s` read right. With `-De2e.vm=yes`, as root: on bench folders RootOnlyPath refuses links,
folders of others and folders others can write (above the last one only with the sticky bit), and a write over a
planted link leaves the file it points to alone; in a spool made like `/var/mail` a process with the group mail renames
root's rules folder (the probe works) and after MailSpoolSticky it cannot, while it still makes and removes a lock file
of its own. Then the real system with `sieve-group-mail.test` (created and removed): MailSpoolSticky on the real
`/var/mail` (the probe renames a root folder of its own there, never `/var/mail/sieve`); DovecotPrivilegedGroup on the
real dovecot.conf, an imap of the mailbox (`doveadm exec imap -u`) with SVGID 6 before and 5000 after; a rule saved by
the panel moves a real delivery; a link planted at the rule's and at the binary's place: saving again leaves both files
(nobody's, 0600) as they were, the rule is root's again, the next delivery still follows it. At the end dovecot.conf
and the mode of `/var/mail` go back as they were. Measured on 10/11/2026 on Dovecot 2.3.21: all pass; with the three
fixes taken out (saveSieveScript as before, no sticky, the line kept in DovecotConfig and dovecot.conf) 20 fail.
Since this finding root writes rules only under a sticky `/var/mail`, as the panel leaves it at boot: SieveActionsE2ETest,
SieveCompilerE2ETest and SieveFolderOwnerTest give `/var/mail` that state in their setUp (MailSpoolSticky) and put its
mode back at the end.

**SieveRulesNotWrittenTest** — the page is told when the panel's Sieve rules were not written (finding 223).
`saveSieveScript` returns false when it writes nothing (since finding 221 also while a folder from / to
`/var/mail/sieve` can be changed by others, `/var/mail` without the sticky bit for one), and its callers dropped it: the
page said "done" while Dovecot kept the earlier rules. On the real server over HTTPS, with the test MySQL and a
SieveGenerator that refuses or accepts on request: forwarding (create, update, delete), filters (create, update,
delete), auto-reply and alias to mailbox of an address that left filters behind. Refused: success false, saved true,
`server.sieve.notWritten` (English, and Italian once; for the alias `server.convert.oldFiltersKept` after the usual
message), the change still in the database; accepted: success true and nothing else; the generator gets the address and
the rules of the database as it is now. Run it as an unprivileged user (`nobody`), with the jar and the tests in a folder
it cannot write: the conversion runs the panel's mail configuration script, which then cannot even be written; as root
the alias part is skipped, saying so (otherwise folders in `/var/vmail` and Postfix and Dovecot reloaded). As nobody the
test gives the vault a public key of its own in its temporary secrets folder, as root writes it for the web part.
Measured on 10/11/2026 on the VM: 36 OK; with SSLMailServer as before 8 fail, one for each place that saves rules.

**SieveBinariesTest** — the panel's Sieve rules compiled by the Pigeonhole installed now (finding 241). After the move
to Dovecot 2.4 the binaries next to the panel's rules were still 2.3's (header version 02 against 03): Dovecot compiled
the rules again at every message and logged two errors each time («binary ... save: failed to create temporary file»,
«The LDA Sieve plugin does not have permission to save global Sieve script binaries»), and neither the move nor the
panel's start noticed, because the text of the rules had not changed. With a fake compiler: every rule compiled, the
binary replaced only where it differs and kept where it is the same, so the second start writes nothing; a rule that
does not compile counted by its status, never by its path; rules that cannot be listed: nothing compiled. On a folder
made by the test: only domain/name/.dovecot.sieve starting with the panel's require lines, never through a link to a
folder or a file, never a file too big. On the VM the move to Dovecot 2.4 from the page and upgrade-panel.sh do it with
real deliveries: no Sieve error in the maillog after the move, and the binaries compiled again once. Since 26/12/2026
the three rules of the whole server too (spam into Junk runs on every message: until then they waited for the panel's next
start, and `DovecotHomeE2ETest`, `Dovecot24MoveE2ETest` and the move from the page look at them), and after every update
that changes Pigeonhole: the test reads the sources, so that no update that looks at Postfix's maps after pkg forgets it.

**DovecotMasterUserTest** — Dovecot's master user, the one «Open webmail» logs in with, gets a real hash (finding 227).
FullMailServerScript asked `doveadm pw` for the hash before dovecot.conf existed: doveadm exited with 75 and
master-users stayed "admin:" without a hash, so the single sign-on never got in on a fresh installation;
FullMailStackScript wrote the hash in a root:wheel file that Dovecot's auth process (user dovecot) cannot read. The
installer now uses one piece (`DovecotMasterUser.shell`: `doveadm -O pw` with the password on standard input,
the hash checked with `doveadm pw -t` against the key, the file root:dovecot 640), and `DovecotMasterUser.ensureAtBoot`
repairs servers installed before: only the two shapes those scripts left, with the key next to them, checked with a
real `doveadm auth test mailbox*admin` (or `doveadm pw -t` when there is no mailbox), and put back as it was otherwise.
The repair on real files with real owners and a fake Dovecot that reads like the real one, a planted fault for every
step (nothing changes, or the file goes back byte for byte with owner and mode); files that are not the scripts' left
alone (a hand-written {PLAIN}, two users, a comment, a link, another key's hash); the shell piece run with the real
doveadm, also without a configuration, where main's piece of before leaves "admin:" without a hash. As root on the VM.
Since 14/12/2026 the master user logs in only from the machine itself: the line ends with
`::::::allow_nets=127.0.0.1,::1` (`DovecotMasterUser.LOCAL_ONLY`). Until then it got in from anywhere: measured on the
VM, `mailbox*admin` with the key read every mailbox over IMAP and sent as it on 587 from the local network. The piece
writes the limit, the repair adds it to the line of before and keeps it only if Dovecot lets the master user in from
127.0.0.1 and refuses it from 192.0.2.1 (a fake Dovecot that ignores the limit: put back); with `-De2e.vm=yes` the
VM's real Dovecot, through the same `doveadm auth test -x rip=` as the repair: in from 127.0.0.1 and ::1, refused from
192.0.2.1, 2001:db8::1 and 198.51.100.7.

**SieveRulesOwnerTest** — the panel's Sieve rules folder given back to root at start (finding 225). On the real server
`/var/mail/sieve` belonged to vmail (the installation of 11/10/2026): since finding 221 root does not write rules where
somebody else can change the path, so the first start of the new panel stopped (MailSpoolSticky warned, SieveForcedKeep
left the rules as they were) and every save for those mailboxes would have answered "not written". In a test folder
under /var/tmp, as root, with real owners (vmail, nobody): the real server's layout copied (owners, groups, modes):
folders and rule files root's after (0755, 0644), readable by vmail and no longer writable by it, root:vmail files,
Dovecot's log and every content as they were, RootOnlyPath accepting the mailbox folders, a second run with nothing to
do; a link, a hard link to a root-only file of the same disk, a file of nobody, a FIFO, a spool that is not root's:
nothing changed at all and the reason given; a root folder others can write loses only that write; a rule file with
the system immutable flag half way: every entry back as it was. Measured on 10/11/2026 on the VM: 34 OK; with the
checks taken out 9 fail, with the rollback taken out 1. And the upgrade with `upgrade-panel.sh` from main's jar of
before on a clone with the real server's owners: with the jar of main 92931d1 it stops at the first start (the same
three warnings), with this one six migrations and SieveRulesOwner say DONE, the second start is quiet, and
mail-login-probe.sh, SieveActionsE2ETest and sieve-dialogs-browser-test.js on the real panel pass.

**SieveDialogFieldsTest** — the Sieve dialogs of the Mailboxes page and their routes speak the same language
(finding 224). The Filters dialog sent conditions and actions as JSON text, which `/api/sieve` reads with optJSONArray
(null for a text): creating a filter ended in a NullPointerException whose English text reached the page. Editing asked
`GET /api/sieve?id=`, which the route did not know, and sent `id` where it reads `filter_id`; deleting a forward sent
`id` where `/api/forwarding` reads `rule_id`, and no `mailbox_id`. And the routes rewrote the rules of the mailbox named
by the request, not of the row they changed. On the real server over HTTPS, with the test MySQL and a SieveGenerator that
writes nothing and remembers the address it was asked for, the requests as the fixed page sends them: a filter created
(enabled or not, as the dialog says), read back by `?id=` with conditions and actions as arrays, changed by `filter_id`
alone, deleted; a forward deleted by `rule_id` alone; each time the rules written are those of the row's mailbox, also
when the request names another one. Conditions or actions as text, empty, or not objects: refused with
`server.filter.badRules` (English and Italian), nothing changed; a number that is not a row: `server.filter.notFound` /
`server.forward.notFound`; `mailbox_id=abc` gives no exception text. Finding 223 still holds (success false, saved,
`server.sieve.notWritten`). It uses only what MailDatabase had before, so it runs against the jar of before too. Run it
as nobody, as SieveRulesNotWrittenTest. Measured on 10/11/2026 on the VM: 43 OK; with SSLMailServer, MailDatabase and
SqlCatalog as before 25 fail (among them the NullPointerException text and `For input string: "abc"` in the answer).

**VacationTrackingTest** — "reset tracking" of the autoresponder and the boot repair of what it left (finding 219,
VacationTracking). Until 10/11/2026 the reset also deleted the binary beside the panel's rules and restarted Dovecot;
Pigeonhole keeps the senders already answered only in `.dovecot.lda-dupes` in the mailbox's home. Without a system:
the file is vmail/domain/user/home/.dovecot.lda-dupes (Dovecot's home since finding 217), and an address that is not one
(`../../x@...`, `a/b@...`, `al..ice@...`) gives nothing; on a folder like /var/vmail only that file goes, with the one of
before in the mailbox's root (mail, the `.locks` folder and other mailboxes stay,
twice is fine, nothing outside the folder is touched); a binary missing, older, as old as the script or a link is stale;
on a folder like /var/mail/sieve the boot repair compiles only the panel's scripts without a newer binary, once, leaves a
ManageSieve link and other depths, reports a compiler that fails or installs nothing, and finds nothing the second
time. On the VM, as any user. Measured on 10/11/2026: all pass; with the old reset and no boot repair in the jar 11 fail.

**VacationTrackingE2ETest** — the same with real deliveries (on the VM as root with `-De2e.vm=yes`; it creates
`vacation-reset.test` with two mailboxes and removes it): the autoresponder answers a sender once, the reset removes the
memory and nothing else (the binary untouched and newer than the script, Dovecot's master process the same), the sender
gets the reply again and then not again, with no Sieve error in the maillog; with the binary taken away a delivery logs
"save: failed to create temporary file ... Permission denied (euid=5000(vmail)" (the check can fail), ensureAtBoot
compiles it again with the script's owner, group and mode, and the next delivery is quiet. An IMAP session is no proof
of the restart: on Dovecot 2.3.21 one logged in before outlived `service dovecot restart`. Measured on 10/11/2026: all
pass; with the old reset and no boot repair in the jar 9 fail: the binary gone, Dovecot's master process another one,
"Error: sieve: binary ... save: failed" and "The LDA Sieve plugin does not have permission to save global Sieve script
binaries" on the deliveries after the reset, and no repair at boot.

**LmtpSocketTest** — Postfix delivers to Dovecot through a socket in its own queue, `private/dovecot-lmtp`, 0600
postfix's, and no longer through port 24 or the 0666 socket in /var/run/dovecot, from which any process of the machine
could deliver into any mailbox, bypassing Postfix and rspamd (finding 234; Dovecot's "Postfix and Dovecot LMTP" guide,
2.3 and 2.4). Against a fake Postfix and a fake Dovecot that listens where its configuration says: what the panel writes
now (2.3 and 2.4, no TCP listener, last_valid_uid/gid 5000, the installer's transport); the move from the block of
before in three steps (socket opened beside port 24, Postfix moved, port 24 closed), DONE then nothing; a block that is
not the panel's or Postfix delivering elsewhere: left alone; a fault in the first two steps: everything back, mail
flowing on port 24; a fault in the last: the middle state, which works both ways, finished by the next run; killed
after each step: the next run finishes. A reload that takes effect a few seconds late, as Dovecot's does (finding
240): the run waits for port 24 to close and for the probe to answer, and ends DONE instead of INCOMPLETE; listeners
that never come within the wait still put everything back. No system.

**LmtpSocketE2ETest** — the same on the VM's real Dovecot and Postfix (as root, `-De2e.vm=yes`, from the block of
before): `nobody` is greeted on /var/run/dovecot/lmtp before (the fault) and on neither socket after; the socket is
postfix's 0600, port 24 closed, /var/run/dovecot/lmtp root's 0600, last_valid_uid/gid in doveconf; a real delivery
through Postfix arrives through the socket; back to before, then Postfix refusing the transport: ROLLED_BACK, port 24
again and a delivery still arrives; the move again. Measured on 16/11/2026 on Dovecot 2.3.21: all OK, and
mail-login-probe.sh passes afterwards; on 22/11/2026 on Dovecot 2.4.5, from the state of before rebuilt by hand on a
fresh installation: all OK, and the files and Postfix's transport at the end are those of the start. It needs a server installed before finding 234: on one already on the socket
(every fresh installation) it stops with `STOPPED` and exit code 2 before changing anything, since putting Postfix
back on port 24 there would leave mail waiting in the queue.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.LmtpSocketTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.LmtpSocketE2ETest   (VM, as root, real deliveries)

**RedisSocketTest** — redis only on its Unix socket, `/var/run/redis/redis.sock`, 0770 of the group redis, with rspamd
in that group (finding 235). The package's redis.conf listens on 127.0.0.1:6379 and ::1 without a password: any process
of the machine read and wrote rspamd's data (Bayes, greylist, limits, history). Against a fake redis that listens where
its redis.conf says (the last line wins) and a fake rspamd that reaches it only if started in the group and pointed at
the socket: what the installer writes (RedisSocket.FINAL, rspamd in the group before both start); the move from the
package's file in three steps (socket beside the port, rspamd moved, port closed), DONE then nothing; another port, a
socket already there, an include, rspamd pointed elsewhere: left alone; a fault in the first two steps (no socket, the
group not taken, rspamd not on the socket, redis restarted empty): everything back byte for byte; a fault in the last:
the middle state, finished by the next run. And `socketClients` on real `CLIENT LIST` lines: each line has `laddr=` too,
and counting the text `addr=...` made the asker's own connection count twice, so the check passed with rspamd refused
(found by RspamdBackendsE2ETest's fault on the real redis, 16/11/2026). No system.

**ClamdSocketTest** — clamd's socket only for the group clamav, 0660, with rspamd in that group (finding 237; the
package's clamd.conf leaves it 0666, "socket is world accessible"). The installer's lines; the move from the VM's
clamd.conf (LocalSocket twice), DONE then nothing; a group or mode already set, another socket: left alone; rspamd not
really in the group, clamd not coming back, rspamd not scanning after joining: everything back. The EICAR probe is the
real test string with 1 to 40 random trailing blanks: rspamd caches the antivirus result per attachment (measured on the
VM: the same attachment a second time never reaches clamd), so a fixed probe would pass with clamd unreachable. The
class file does not carry the string in clear. No system.

**RspamdControllerTest** — rspamd's controller (11334) only with the panel's password (finding 236). The package's
worker-controller.inc has `password = "q1"` in clear and `secure_ip` 127.0.0.1 and ::1: any local process got in with no
password. The panel writes override.d/worker-controller.inc (the hash of a generated password, kept in root's secrets,
in password and enable_password; `secure_ip = []`). Against a fake controller: DONE then nothing; a file the panel did
not write, the admin's own password or secure_ip in local.d (override.d would silently win), the controller down,
rspamadm giving no hash: nothing written; configtest refusing, the reload not taken, the file not writable: the file
gone and the old secret back. No system.

**RspamdBackendsE2ETest** — the three on the VM's real redis, clamd and rspamd (as root, `-De2e.vm=yes`, from an
installation of before): `nobody` gets PONG from redis and VERSION from clamd, and the controller answers 200 with no
password, before; after, `nobody` is refused by both, port 6379 is closed, the update's data check still reads redis,
root still asks clamd its version, rspamd finds a never-seen EICAR and clamd's log shows the scan, the controller
answers 401 without the password (also with q1) and 200 with it, and the panel's RspamdManager reads the statistics.
Then each fault from the state of before on the real services (rspamd not really in the group, for redis and for clamd;
configtest refusing; rspamd not reloaded): ROLLED_BACK and the service as before; the admin's secure_ip in local.d:
left alone. Measured on 16/11/2026 (redis 8.10.3, ClamAV 1.5.4, rspamd 4.1.0).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RedisSocketTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ClamdSocketTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RspamdControllerTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RspamdBackendsE2ETest   (VM, as root)

**PhpHardeningTest** — php.ini written when it is missing, and `security.limit_extensions = .php` in the panel's
Roundcube pool (finding 238). The real server had no php.ini (installed before the installer wrote one): PHP ran on its
built-in defaults, `expose_php` On and "X-Powered-By: PHP/8.4" in every webmail answer, errors to the output, sessions
in /tmp. The text is PhpHardening.INI, the installer's own, plus `session.upload_progress.enabled = Off`. Against a fake
php-fpm that sends X-Powered-By until it has read a php.ini: DONE (the file, the sessions folder, the log and its
rotation, the pool), then nothing; a php.ini already there or a pool the panel did not write: untouched; no webmail
site or the webmail down: nothing written; php-fpm -t refusing, the webmail down after the reload, php-fpm not reading
the file, a file not writable: everything back. No system.

**RoundcubeCipherTest** — Roundcube encrypts the IMAP password in its session with AES-256-CBC and a 32-character key,
no longer DES-EDE3-CBC ("for backward compatibility", says defaults.inc.php, which calls AES-256-CBC "a better choice")
(finding 239). Only the installer's des_key line is replaced, only if cipher_method is not set; before and after, the
webmail answers, PHP encrypts and decrypts with the file's method and key, and a real login through the panel's SSO
(RoundcubeDbUser.realLogin, which now also wants the folder list) opens the mailbox. No system.

**PhpRoundcubeE2ETest** — the two on the VM's real PHP 8.4, php-fpm, nginx and Roundcube 1.7.5 (as root,
`-De2e.vm=yes`, `-De2e.probe=` the path of mail-login-probe.sh): php.ini taken away as on the real server, X-Powered-By
appears; PhpHardening: DONE, X-Powered-By gone, the pool with the limit and still running as roundcube; php-fpm -t
refusing: ROLLED_BACK and X-Powered-By again. Roundcube: the probe's real webmail login before (DES), RoundcubeCipher
DONE, the real login after (AES-256-CBC, folders from IMAP); PHP refusing the cipher: config.inc.php byte for byte.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PhpHardeningTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeCipherTest
    java -De2e.vm=yes -De2e.probe=tests/mail-login-probe.sh -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PhpRoundcubeE2ETest   (VM, as root)

**DovecotHomeTest** — every mailbox's Dovecot home in its own folder, `home/`, not the mail root (finding 217): with
home = the Maildir root, the files Dovecot keeps in the home showed up as mail folders ("dovecot", "dovecot.lda-dupes",
"dovecot.lda-dupes.locks" after one autoreply, measured on the VM; Dovecot's documentation says the home should not be
the Maildir, and lists "home under mail" among its layouts). What the panel writes on 2.3 and 2.4 (the home in `home/`,
the mail where it was); the migration of the configuration (the home the panel wrote gets `/home`, the rest untouched;
done, hand-written or twice: nothing); the script vmail runs on the files, on a folder like /var/vmail: prepare copies,
undo takes the copies away, finish moves what is left in the root and removes the false folder unless it holds mail,
never chooses between two different user scripts, never goes through a link, a second run does nothing. On the VM;
with the fix taken out it fails.

**ManageSieveLocalTest** — ManageSieve (4190) only on 127.0.0.1, reachable only from the machine (`ManageSieveLocal`):
found installing from the README on a clean VM, Dovecot listened on `*:4190` even after the panel's first start. The
file for 2.3 (`address`) and 2.4 (`listen`), the version read from `dovecot --version`, sockstat read and «only local»
only when every address is 127.0.0.1, and the installer writing the same file (2.4 file list, 2.3 shell fragment).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ManageSieveLocalTest

**UnusedMaildirTest** — the empty `Maildir/` folders the mailbox script used to create, which Dovecot never used,
removed at boot (`UnusedMaildir`, with rmdir as vmail). Nothing when Dovecot keeps the mail in a folder named Maildir;
the script run for real on a throwaway tree: an empty one goes, one with a message or an extra folder stays untouched,
links are not followed, a second run finds nothing; the mailbox script now creates the mail in the mailbox's own folder
and the home.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.UnusedMaildirTest

**SpecialFoldersTest** — the special folders and spam in Junk (`SpecialFolders`): found on the VM installed from the
README, mail that Rspamd marked (`X-Spam: Yes`) stayed in INBOX, and with the vacation reply on, a spam message got its
reply (backscatter towards a forged sender); Dovecot had no namespace, so no special-use folders (RFC 6154). The
conf.d file for 2.4 and 2.3 (Drafts, Sent, Trash and Junk with special_use and auto = subscribe; the spam script first:
precedence 1 on 2.4, sieve_before with the panel's rules moved to sieve_before2 on 2.3), the Sieve script, the pure
helpers, and the installer writing the same files. With `-De2e.vm=yes`, as root on the VM: Dovecot reads the script,
it is precompiled, IMAP shows the four folders with their flags, and over LMTP with a vacation rule of the panel's spam
goes to Junk with no reply while ordinary mail goes to INBOX with its reply; test mail and rule removed afterwards.
Measured 20/11/2026 on Dovecot 2.4.5: all OK; with the conf.d file taken out 11 checks fail. The 2.3 file was checked
with the real 2.3.21 doveconf and sieve-test in a separate root.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SpecialFoldersTest

**SenderLoginMapTest** — a client that signs in sends only from its own addresses (`SenderLoginMap`): found on the VM
installed from the README, Postfix had no `smtpd_sender_login_maps`, so a mailbox could send as another mailbox of the
server (signed with the domain's DKIM key) or as anybody. The decision (the installer's settings are applied, ours
with the file current is nothing, settings written by hand are left alone), the table (a mailbox owns its address even
when it does not receive, an alias belongs to its destination), the map file with the aliases map's connection, the
installer, MailDbUsers keeping the file and running its query, and the order at boot. Since 21/11/2026 the check is on
the submission ports only (`-o smtpd_sender_restrictions` on 587 and 465 in master.cf), not in main.cf: port 25 has no
AUTH, and there Postfix logged «restriction `reject_authenticated_sender_login_mismatch' ignored: no SASL support» for
every incoming message (the real server, after build 816); a server with the check in main.cf gets it moved. With
`-De2e.vm=yes`, as root on the VM: the settings in main.cf and master.cf; postmap answers a mailbox with itself; with
XCLIENT LOGIN on port 587 and on port 465 (allowed from 127.0.0.1 only for the test, then removed) the mailbox's own
address is accepted, another address of the domain and an outside one get `553 5.7.1 … not owned by user`; on port 25
without a login the same sender is accepted, with no «no SASL support» line in the mail log. Nothing is delivered.
Measured 20/11/2026: all OK; with the check taken out of `smtpd_sender_restrictions` the refusals fail.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SenderLoginMapTest

**HeaderFromCheckTest** — a client that signs in writes in the `From:` header only its own sender address
(`HeaderFromCheck`): with `SenderLoginMap` the envelope was checked, but on the VM a mailbox signed in on port 587 with its
own envelope and `From: boss@` of the same domain went through, signed with the domain's DKIM key. The decision (only
on the panel's milter Rspamd; a file of the same name written by hand is left alone), the Lua rule (only signed-in
clients, a prefilter that rejects; one address in one From header, the envelope or the mailbox), the installer writing
the same file, the order at boot and the verdict on the two probe scans. With `-De2e.vm=yes`, as root on the VM: rspamc
as a signed-in user (own From, capitals, an alias as envelope, an empty envelope with the mailbox pass; another
address, an outside one, an empty envelope with another address, two From headers, two addresses in one From are
rejected; mail that does not sign in is not looked at); through Postfix with XCLIENT LOGIN on port 587 the own From is
queued and another address gets `554 5.7.1` with the panel's text; on port 25 without a login the same From is not
refused for it. What gets through is delivered to the test mailbox and expunged. Measured 20/11/2026: all OK; with the
rule removed 7 checks fail, the 554 through Postfix among them.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.HeaderFromCheckTest

**DkimOrphanDeleteTest** — "Delete" on an orphan DKIM record of the DKIM page (`orphans_delete`,
`DkimRecordCleanup.deleteDkimRecordById`), against a fake Cloudflare API and the test MySQL. Until 14/12/2026 the id was
looked for among the DKIM records just read only to refuse the keys in use and the orphans in their grace period: an
id it did not find was deleted all the same (the zone's MX, its SPF, a subdomain's key, any record), and so was any
id when the zone could not be read, the active key's too. Now only a record the scan read as one of this domain's DKIM
keys, unused and past its grace period, in the zone the scan read: the MX, the SPF, a subdomain's key, an unknown id
and a path in place of an id are refused with nothing deleted; the active key and an orphan deactivated today too; an
unreadable zone deletes nothing and says so; the old orphan is deleted, and only it. Needs `-Dmysql.port`. On main 7
failed; planted (the scan's failure ignored, an unknown id let through, the active key or the grace period not
protected): each red.

**DkimRotationRecordsTest** — The DNS records and the key of a DKIM rotation (`DkimRotation.startRotation` and
`cancelRotation`, `DkimManager.generateDkimKeys`), against a fake Cloudflare API and the test MySQL, with the keys and
rspamd's configuration in a folder of the test's own (as root on the VM, `-De2e.vm=yes`): until 15/12/2026 it wrote its
keys into the VM's real `/usr/local/etc/mail/dkim` and left the folder there, and it checks now that the real folder is
neither made nor removed. Until 15/12/2026 a rotation started again on the day one was cancelled took the same selector,
`rYYYYMMDD`: if the cancelled one's record had stayed in DNS (Cloudflare refused the deletion, or it was published by
hand), the automatic rotation added a second record with the new key under the same name, and the signature fails once
two DKIM records answer one selector. A name that already held a record got a second one all the same, and cancelling
without the id of the record the panel made deleted the first TXT record on the name, whatever it held; a cancelled
rotation also left that id behind, for the next rotation to delete. The check that no rotation was in progress was a
read before the UPDATE (the schedule and a click together both passed it); the database was written before the key file,
so a file that could not be written left a rotation or a first key in the database without its file, and the exception's
text reached the page; and the page took 63-character selectors for 50-character columns (MySQL's "Data too long" on the
page). Now a selector the domain's history names is never taken again (`rYYYYMMDD-2`, `-3`...), a name that holds a
record is left alone (the rotation stays to be published by hand), only the record that holds the dropped key is
deleted, the next start forgets that id, the UPDATE takes the rotation only if none is in progress, a key that cannot be
written leaves nothing in the database (and one the database refuses leaves no file), the page reads the panel's text,
and the selector rule stops at 50. On main 15 failed; planted (the history ignored, the taken name ignored, any record
on the name deleted, the id kept at the start, the UPDATE unconditional, its refusal ignored, no rollback of a failed
write, the first key's database row before its file, its file kept, the exception's text on the page twice, 63
characters again; the real keys' folder in place of the test's, for the path or for the folder made): each red.

**DkimDnsCheckTest** — The check that a DKIM key is in DNS (`DkimManager.keyInDns`), which the rotation card uses to
say whether the previous key's record is still there. Until 15/12/2026 (`verifyDkimDns`) any record with `v=DKIM1`,
`k=rsa` and `p=` was taken for good, also one holding another key; dig ran with no time limit; its texts were English
only. The DKIM API also had two actions no page sends: `verify` (that check, on the selector `mail` when none was
given) and `delete` (it removed the key file before the database row and left the pending and previous keys behind).
Now true only for a record that holds the key (one string or several), false for none or another key, null when dig
failed or ran out of time or there is no key; dig runs with `+time`, `+tries` and a time limit; the two actions and
`deleteDkim` are gone; the rotation's information carries the previous key. A real dig for a `.invalid` name answers
false in time. The card's part needs `-Dmysql.port`. Planted (any DKIM record taken, a long time limit, a failure read
as false, dig without `+time`, the previous key not carried, a blank key asked, the `verify` action back): each red.

**DkimPublicDnsTest** — The two rotation checks that ask the public resolvers (1.1.1.1, then 8.8.8.8): the active key in
DNS (`DkimDnsCheck.verifyActiveKeyInDns`, also behind the all-domains summary) and the pending key propagated
(`DkimRotation.checkPropagation`, also run by the schedule), with a fake dig per resolver and the test MySQL. Until
15/12/2026 they ran dig themselves with no time limit; the active check took the first `p=` of the first answer (two
records on the name, the old key first: "does not match"; a resolver with an old cached answer decided even when the
other answered right); the propagation check wanted the key only contained in the answer (a longer key passed); and a
resolver that could not be asked read as "no record", and went in the history. Now one dig (`DkimManager.dig`, with a
limit, `+time` and `+tries`), the key compared exactly, any resolver that answers it is enough, and when neither can be
asked the check says it is not known: nothing in the history, the summary counts the domain as uncertain. Needs
`-Dmysql.port`. On main 14 failed (it ran its own dig, to the real resolvers); planted (the first resolver deciding, the
first key deciding, a prefix taken for the key, not known read as missing in either check, a failed dig read, dig
without `+time`, the mismatch unsaid, not known in the history): each red.

**DkimSchedulerTest** — The DKIM rotation scheduler's hourly tick (`DkimRotationScheduler.tick`) on the test MySQL,
as the service runs it: outside a request, where the process language is Italian. Until 15/12/2026 it printed with
`System.out` the texts the rotation steps gave back, so an automatic activation wrote Italian into the service's log; an
error out of a step stopped every later tick without a word (a `ScheduledExecutorService` drops a task that throws); and
a `key_verified` history entry kept the page's text, in the language of whoever clicked. Now the tick speaks English and
writes with the logger, the thread's language is the process's again after it, an error is logged and the next hour
runs, and the history's texts are English, as every other event's. The log is checked against every piece of the
Italian DKIM texts that the English one does not hold. Needs `-Dmysql.port`. Planted (the tick in the process language,
the language left English, System.out again, the error let out, the page's text in the history): each red.

**DkimRspamdConfigTest** — rspamd's DKIM signing configuration (`DkimManager.updateRspamdConfig`), in a folder of
the test, with a fake reload and the test MySQL. Until 15/12/2026 the file was written in place (rspamd could read half
of it, and a link in its place was followed) and given 0644 afterwards; the reload had no time limit and its outcome
was not looked at, so a rotation said "Key activated" while rspamd went on signing with the old key. Now the file is
written beside it and renamed over it (a link in its place, or a temporary left behind, is replaced, never followed),
with the text `rspamdConfigText()` gives; a reload that fails or runs out of time makes it say false, and the
activation says rspamd still signs with the old key. The 0644 is checked by DkimFallbackTest (this JVM's umask is not
the root part's). Needs `-Dmysql.port`. Planted (written in place, a stale temporary kept, no chmod, the reload's
outcome ignored, the activation unsaid): each red.

**DkimFallbackTest** — Rspamd signs only the domains that have their own DKIM key (`DkimFallback`): `try_fallback = false`
in `local.d/dkim_signing.conf`. On the real server root's nightly reports (the machine's own name, not a mail domain)
made Rspamd log «cannot load dkim key /var/db/rspamd/dkim/…» every night; on the VM installed from the README the file
did not exist and every local or signed-in message of a domain without a key did the same. The decision (only on the
panel's milter Rspamd: a missing file is written, the panel's file gets the line, `try_fallback` already set or a file
written by hand is left alone), the line right after `allow_username_mismatch` with the rest byte for byte, the
configdump reading, DkimManager writing the line, the order at boot. With `-De2e.vm=yes`, as
root on the VM after the repair: configdump says `false`; a signed-in scan of a domain without a key is not signed and
adds no «cannot load dkim key» line to Rspamd's log; a domain given a key for a moment (then the file put back) is still
signed. Measured 21/11/2026: before the repair 2 checks red (configdump `true`, one more error line), after it all OK.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.DkimFallbackTest

**PostfixDaneTest** — DANE for outgoing mail (`PostfixDane`): `smtp_tls_security_level = dane` with
`smtp_dns_support_level = dnssec`; before, Postfix sent with opportunistic TLS and never checked whose certificate it
got. The decision (the installer's old values with a local validating resolver: apply; values set by hand: left
alone; no validating resolver on this machine: left as it is, and said), reading `/etc/resolv.conf` and drill's ad
flag, the installer, the order at boot. With `-De2e.vm=yes`, as root on the VM: Postfix reads dane and dnssec, the
local resolver answers the root's DNSKEY with ad, and posttls-finger with main.cf's level asks for the TLSA records of
the MX of ietf.org and posteo.de and for none of gmail.com (unsigned). Port 25 out is closed on the VM: only the DNS
part is measured. Measured 20/11/2026: all OK; with the old values (may, default) 4 checks fail, the TLSA lookups among
them. posttls-finger on its own uses dane: the test gives it main.cf's level, or it would prove nothing.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PostfixDaneTest

**TemporaryFilesTest**, **RootOnlyPathLeftoversTest** — a panel stopped halfway (a kill, a power cut) leaves no
temporary file for good. Every temporary file and folder is made by `TemporaryFiles`, which first removes the
unfinished ones of the same name: some held MySQL's root password, a private key that never became a certificate, or a
copy of pkg's database of hundreds of megabytes, and FreeBSD never empties /var/tmp. The old ones of its own go, folders
with what is in them and links without following them; younger ones, a copy made with the dates of its original, links,
another user's, names somebody chose, what is mounted inside one and what is deeper than eight levels stay. In the
sources nothing makes one anywhere else, and a shell line only where it is known why. RootOnlyPath's new files
(`name.panel-HEX`) the same way. On the VM, as root.

**SpamLearningTest** — Rspamd learns from the users (`SpamLearning`, `SpamLearner`): a message moved or copied into
Junk is spam, one moved out of it is ham, unless it goes to Trash; before, Rspamd learned only from rspamc run by hand.
The decision (only Dovecot 2.4 with the panel's Junk; a configuration written by hand is left alone), the
configuration, the two Sieve scripts and the program Dovecot pipes to (it only leaves the message in the spool as
vmail, and always exits 0); a round of the root part on a throwaway spool with a fake Rspamd (whole messages learned
and deleted oldest first, the ones still being written wait and go after an hour if their program was stopped, empty, too big and week-old ones dropped unread, a link
removed without reading its target, a 400 dropped, Rspamd not answering or refusing the password keeps them); the
webmail's spam button (markasjunk) once in the panel's block; the order at boot. With `-De2e.vm=yes`, as root on the
VM: the configuration in place and compiled, the program's folders 0755 and the program writing as vmail; real IMAP
moves for the first mailbox: INBOX -> Junk leaves a spam message and Rspamd's «learned» counter grows when the root
part's round hands it over, Junk -> INBOX the same as ham, Junk -> Trash leaves nothing; no Sieve error in the mail
log; the test messages expunged. The VM's Bayes learns the test message (a new one each run). Measured 20/11/2026:
all OK. The first live run found that Java's HTTP client, trying h2c on plain http, reached Rspamd's controller with
no body («got zero length body»): the round now speaks HTTP/1.1.

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.SpamLearningTest

**MailboxCleanupTest** — automatic emptying of Junk and Trash per mailbox, off until asked, and the emergency
emptying from the console. The days (never, 7, 14, 30, 60, 90, the same for the panel and the webmail); MySQL (the two
columns for new installs and as a migration, the panel's update and its web-part procedure in the same order, the
procedures that read mailboxes, the grants of the routines and of Dovecot's user); Dovecot's userdb query
(`namespace/inbox/mailbox/{Junk,Trash}/mailbox_autoexpunge` only above 0, NULL otherwise, the same query MailDbUsers runs
as Dovecot's user, its first line unchanged so DovecotQuota replaces the block of before); the panel's window and what
it sends, the audit log line; the webmail's block, the plugin (the same days, the mailbox before the star of a single
sign-on, the panel's answer read strictly) and its texts; the route in every list; the emergency emptying's words,
count, plan and run. With `-De2e.vm=yes`, as root on the VM: the route as Roundcube calls it (set, get, Dovecot's
userdb, 400 and 404 refusals, back to never), the plugin's PHP read by PHP, the console refusing without a terminal,
and the emergency emptying of a test mailbox's Junk. Measured 20/11/2026: all OK; then by hand through `script(1)`,
a real terminal: a wrong number cancels and deletes nothing, the right one empties and writes `EMERGENCY_EMPTY` in
the audit log. Measured on the VM before writing it: a NULL userdb field reaches Dovecot as nothing, and the value is
applied after each session (a message older than the time goes).

    java [-De2e.vm=yes] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MailboxCleanupTest

**mailbox-cleanup-browser-test.js** — the same in the browser, on the VM through ssh tunnels: a mailbox of this run,
never by default; in the panel's window the two choices with labels and help, Junk 30 and Trash 14 saved, opened again,
Dovecot's userdb 30d and 14d; in the webmail the spam button, Preferences with «Automatic emptying» showing 30 and 14,
Junk 7 and Trash never saved, the panel reading 7 and 0, Dovecot 7d and nothing for Trash; no script errors; everything
removed. Measured 20/11/2026: all OK.

    HOST=<panel name> WEBMAIL=<webmail name> CHROMIUM=<chrome> REMOTE=root@<test machine> REMOTE_KEY=<key> \
      NODE_PATH=<playwright> node tests/mailbox-cleanup-browser-test.js

**WebPartWaitTest** — the root part waits for the web part (`PanelSeparation.waitForWeb`): on the VM, once over many
starts, the root part read daemon(8)'s pidfile right after daemon returned, before the new supervisor had written it,
said «the web part stopped right away» and served everything as root. A pause before every check; the supervisor
missing at the first checks and then answering: up; missing three checks in a row: stopped; missing now and then:
still waited for; never answering: silent at the deadline. Measured 20/11/2026: all OK; then six real restarts on the
VM, each with a new web part as daemoxcp_mail and no NOT_APPLIED.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.WebPartWaitTest

**DovecotHomeE2ETest** — the same with real deliveries and the VM's real configuration (it must start with the home of
before), as root with `-De2e.vm=yes`. Before: an autoreply written by the panel and a script of the mailbox's own
(ManageSieve), one delivery, and the false folders are in IMAP LIST; a second mailbox gets a message moved into its
false folder. A fault planted (Dovecot gives another home than the expected one): the configuration goes back exactly
as it was and the copies are taken away. Then DovecotHome as at boot: the new home in the configuration and from
`doveadm user`, IMAP LIST without false folders, Dovecot's files only in the home (vmail, 0700), the autoreply still
remembers whom it answered (no second reply, "discarded duplicate vacation response" in the maillog), the mailbox's own
script still runs; the false folder with a message stays. A mailbox whose rules the panel writes now has its home
before the first delivery, and no "duplicate db" error. The second run changes nothing. At the end the configuration
goes back, the VM's other mailboxes get their files back in the root, and the test domain is removed. Measured
10/11/2026 on Dovecot 2.3.21: all OK; with the fix taken out 8 checks fail.

**AddressTransformLinksTest** — setting aside the old mail of an address without following vmail's links (finding
222). When an alias becomes a mailbox and the old mail is set aside, `AddressTransform.archive` moved it as root inside
`/var/vmail`, which with everything under it is vmail's: vmail could plant a link at `.panel-archive` or at the
domain's folder, and root's mkdir and rename followed it. Now vmail moves its mail (chroot -u vmail, only the group
vmail) and the panel's rules stay in root's tree (`/var/mail/sieve/.panel-archive`, RootOnlyPath). With `-De2e.vm=yes`,
as root, on bench folders made like `/var/vmail` (vmail:vmail 0770) and `/var/mail/sieve`: the control (set aside and
put back, the mail vmail's, nothing of root's in vmail's tree); `.panel-archive` as vmail's link to a root folder (root
makes nothing there, the mail stays); the domain's folder as vmail's link to a root folder holding `alice` (root's
`alice` stays); after a setting aside, the archive's domain folder as vmail's link (putting back leaves root's folder
alone). Every probe first shows it can plant its link, and that vmail alone cannot do what root did for it. Then the
real system with `address-transform.test` (created and removed, mail written by `doveadm save`): a mailbox with mail
and panel rules set aside and put back, Dovecot reads and writes it again; and a link `/var/vmail/address-transform-link.test`
to a root folder in `/var` (the same file system as `/var/vmail`). `/var/mail` is made sticky for the duration if it
is not, and put back. Measured on 10/11/2026: all pass; with the jar before the fix 11 fail, among them the real
setting aside of a mailbox with rules: `/var/mail` and `/var/vmail` are two ZFS datasets on the VM, and Java does not
move a full folder from one to the other (DirectoryNotEmptyException), so that choice always failed there.

**DovecotMoveTest** — the move to Dovecot 2.4 (finding 213), what can be proven without a Dovecot: the 2.4
configuration with the two lines a real 2.4.5 refused written the way it accepts them; the packages by origin and what
replaces them (MySQL flavor only); the protected dependencies used as they are; a second MySQL client in the plan
named; where Postfix delivers with LMTP; before against after (a failed test, a port lost or new, a Sieve extension
gone, a test not run, the password process back to root); the probes against servers on this machine: IMAP on TLS
only with the pinned certificate, EXAMINE and never SELECT, the password quoted; LMTP never reaching DATA; ManageSieve;
the authentication socket that greets, the silent one and the missing one; and the configuration's way back, with links to
somebody's own file and folder, and with Dovecot's folder itself a link: names, texts, owners and permissions of before, what
is behind the links too. On the VM.

**JobJournalTest** — the jobs' log on disk (`JobJournal`, finding 196): one file per job in
`/var/db/daemoxcp-mail/jobs` (here a temporary folder), that survives a restart of the panel or of the server and is
read from Diagnostics, Operation logs. The start line, every line with its UTC time, the end with status, error and
duration written once only; folder 0700 and files 0600; only the newest KEEP stay; the list newest first, with the
type from the name and the status from the end line (a job that never ended says so); reading only a well formed
name inside the folder (no `..`, no absolute path, no other file); a folder that cannot be written does not stop the
job. On the VM.

**PropagationWaitTest** — waiting for propagation, with a fake clock instead of six real minutes. It
verifies the three properties that must hold: no waiting if the domains already answer, it stops as
soon as they answer, and it leaves anyway at the deadline instead of running forever.

**MtaStsSequenceTest** — the pieces born from merging the two sequences: `filter()`, the filter by
domain (exact comparison, case-insensitive: "in-d.test" must not catch "domain-d.test", and a nonexistent
domain must give an empty list, which is the guard against the false success), and `asEntries()`,
which turns the outcome into the DNS page's rows without losing the red rows.

**AutoconfigTest** — the verdict of the Autoconfig tab. The case that matters is `ready(true, 0, 0)`:
zero domains tried, zero successful, and without the condition `reviewed > 0` the count would say
green exactly when nothing was looked at.

**SrvRecordTest** — the comparison of an SRV record, which made production rewrite two SRV records
that were already right at every run. Cloudflare puts three fields in an SRV's `content` (weight,
port, target) and keeps the priority apart; `analyzeSrv` requires four because it is written for
`dig`'s output, so it returned `null` — "I do not recognise it" — and the record came out wrong. The
test covers all three forms and ends by reproducing the defect on the old logic: if one day that
last check passes, the test no longer verifies anything.

**ReportDeliveryTest** — which sendmail the periodic report leaves from and how the panel
understands how it went. On 25/09/2026 the report left from /usr/sbin/sendmail, that is mailwrapper,
that is dma: it arrived in clear and without a DKIM signature, and the panel wrote "successful". The
test verifies that mailwrapper is never chosen (symbolic link or hard link alike), and reads real
log lines: delivered with TLS, deferred, bounced for DMARC, refused by the milter, RFC 5424 format,
and dma's lines, with which the outcome must NOT become "delivered" because Postfix never saw that
message. TLS is taken only from the line of the smtp process that delivered (same pid) and of the
connection it left on: another process opening an encrypted connection to the same server, an
earlier connection of the same process, a reused one (conn_use) or the fallback in clear after a
failed TLS must not make a report sent in clear say "with TLS".

**LocalMtaTest** — Postfix as the local MTA (LocalMtaScript), on the VM because `postconf` and
`sysrc` are needed. Until 24/10/2026 none of the scripts that installed Postfix wrote
`/usr/local/etc/mail/mailer.conf`, and the mail of cron, of periodic and of PHP's mail() left from
dma. The test verifies that the full installation contains the piece after `pkg install`, has
`postconf` read its `main.cf` (myorigin = localhost, mydestination without the server's name, local delivery on)
and runs the piece in a fake folder, with the system paths replaced and checked: without Postfix it
writes nothing, repeated it rewrites nothing, a different mailer.conf is set aside, a message left
in dma's queue is said. It does not touch the system.

**PackagePlanTest** — the exact plan of an update (PackagePlan) and the answer to "is the patch
there?" (VulnerabilityFixes). It reads outputs of `pkg upgrade -n` and of `pkg audit -Rjson` in the
form pkg's source prints them (sections, totals at the bottom, `(vulnerable!)`, VuXML ranges like
">= a : < b"), and refuses to call complete a plan with a line it does not understand or with totals
that do not add up. Inside is the case that prompted it: nginx 1.30.4,3 with the catalog stuck at
the same version and VuXML "< 1.30.5,3" — the fix exists, the branch does not have it, and the lock
has nothing to do with it. At the end the Packages tab's readings: the "<" lines of
`pkg version -U -vRL=` (with real lines from FreeBSD 15.1: the "?" and ">" are not updates, a
version with strange characters stays out), `pkg query '%n\t%v\t%k'` with version and lock, the kind
of change in the reader's language.

**PackageQueueTest** — one job at a time on the packages, and the list to lock them again really
written before unlocking them. It comes from a review of the web panel, and the defect here
was the same: two jobs started together and overwrote each other's list on disk, and if the list
could not be written the job unlocked anyway. The test has 64 threads ask for the turn at the same
instant (only one takes it), checks that the turn is freed even when the job fails, that the list
of an interrupted job is not overwritten, that a list not written is said, and that with that list
on disk no job that installs or updates starts, while putting the protections back stays possible.

**InstallLocksTest** — the full reinstallation on a server with protected packages
(`InstallLocks`), with a fake pkg for the faults the real pkg does not give: an unlock that says yes
and does not unlock, a reading of the protections that does not answer, a re-lock that fails, pkg
blowing up halfway. For each one: whether the script can start, what stays protected, whether the
list on disk (and the job record next to it) is closed or stays, whether the turn is freed.

**PackageTurnAcrossProcessesTest** — the turn of the packages across processes: a second real process
(`TurnHolder`) holds it, and this one does not take it, does not lock again the other's list at
start, does not apply the locks rule (and says so); with the other killed by kill -9, the list is
locked again with the notice naming the interrupted job. Then `lockf(1)` against the panel, in both
directions, and the turn part of `install_mail_server.sh` (from the real text, up to the check of
the protected packages: it never reaches phase 1) from the menu, by hand, with the variables set by
hand. As root, on the VM: everything in a folder of `/var/tmp`, pkg read-only. Finding 153.

**PendingDbPasswordTest** — the panel's new MySQL password stays pending until MySQL knows it
(`PendingDbPassword`, finding 157), with a fake MySQL: the script that exits before MySQL (the old
one is kept), the one that gets there (the new one is adopted), MySQL silent (nothing is decided,
and the next installation reuses the pending one), the pending password that cannot be written,
Postfix's copy for the servers broken by the previous version (adopted only if MySQL accepts it and
only if it belongs to the same user). It runs anywhere, but it is run on the VM like the others.

**PendingDbPasswordE2ETest** — the same with real MySQL and the real body of the installation
(`ServerInstallation.installOnTurn`): in place of `install_mail_server.sh` a planted script that exits before
MySQL, fails after it, succeeds, or kills the panel with kill -9 before or after changing the
password; then the start (`settleAtStartup`), also with the turn of the packages held by another process
and with MySQL not answering (port 1). After every round: does the panel get into MySQL
(`Main.connectFromConfig`)? Every round has its own folder, SQLite and secrets file, and a MySQL
test user (`e2e_pending`) removed at the end; it reads root's password from the real secrets file.
It is turned on only with `-De2e.vm=yes`, as root, with MySQL running.

**SqliteSharedTest** — the panel's SQLite database used by two processes together, like the
`--web` service and the menu from the same folder (finding 160): one process does the service's
reads and stays up, another writes what the reinstallation writes, all at once and without
`SQLITE_BUSY`; then a write held 6 seconds by one and the other waiting and succeeding (6 and not
3: sqlite-jdbc already waits 3 seconds on its own). It does NOT see the ResultSet that
`startWebServer` kept open for the whole life of the service: only the reinstallation from the menu
with the real service running sees that, on the clone (finding 161).

**FreshConfigTableTest** — the panel's configuration table on a server where it does not exist yet, the first
start of the menu (step 6 of the README). Found in the clean-install rehearsal of 18/11/2026 with the 0.9.0 jar: the
start added the newer columns before creating the table, and option 3 of the menu said "no such column:
roundcube_ssl_chain" until a second start. In child processes, each in its own folder: `dataBaseManager.prepareAtStartup()` on a new
server (the table, every column, saving the webmail settings works), a second start (nothing created again, nothing lost), and a server installed with an
older version (old column names renamed with their values, the missing column added). With a jar in the old order
the first two failed (5 checks), the third passed: installed servers never had the defect.

**MysqlReconnectTest** — the running panel reconnects to MySQL with the password that is in the
secrets file now, not with the one from the start. Real MySQL, test user `e2e_reconnect` removed at
the end; `-De2e.vm=yes`, as root.

**InstallWayBackTest** — the reinstallation's way back without bectl: the step that creates it runs
with the turn and before the unlock, a refusal of it stops everything, and `ServerInstallation.installOnTurn` says
"it changed the system" only if the (planted) script reaches phase 1.

**ReinstallWayBackE2ETest** — the same with real bectl: when the boot environment stays and when it
is removed, and at the end the same boot environments and snapshots as before. It creates and
removes boot environments: only on a clone, and it refuses to start (code 2) if there are already
ways back of package jobs, which the pruning would remove.

**ReinstallJobTest** — the full reinstallation detached from the menu (`ReinstallJob`, finding
163): the menu killed, the menu's terminal closing (SIGHUP to its group), a second menu opened
halfway, the reinstallation itself killed (and a "service" with the watcher that notices by itself,
finding 166). Planted script, the rest real (detached JVM, turn, pkg, bectl): only on a clone,
`-De2e.vm=yes`, as root; it refuses to start if there are already ways back of reinstallations or a
list of unlocked packages.

**InterruptionWatchTest** — the running service's watcher (`UpdateManager.watchOnce`, finding 166):
when it does NOT touch the list of unlocked packages (the list of the JVM's update while its script works, whoever
wrote it still alive, a job of this process, the turn held by another process), the JVM's list closed once its script has
ended (no notice) or was cut (with the notice), and the text of the notice of
an interrupted reinstallation. Without pkg: the case that really locks again is `ReinstallJobTest`
J4.

**InterruptedJobRecoveryTest** — a package job that died halfway completed by the panel (InterruptedJobRecovery,
finding 188), with a fake system: the trace the package turn writes and removes (and the relock does not); what to do
with a service (restart on the old files, start if it fell, only check if it already started after the change, leave
it if it was off); the completion with every fault said in the notice (configuration refused, same pid, not running,
files still broken, mail lookups); the complete reinstallation not touched; when it waits (a live job, the list still
on disk, pkg still working, a restart by design).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InterruptedJobRecoveryTest

**InstallScriptsTest** — the install scripts on disk are always those of the running jar
(`InstallScripts`, finding 169): all-or-nothing writing, the old script rewritten, those nobody
writes any more set aside, the jar's fingerprint after the `#!`; with `-De2e.vm=yes` also a real
start of the panel doing it.

**InstallScriptVersionTest** — `install_mail_server.sh` started by hand stops if it belongs to a
different panel version from the service's, before changing anything. Real script, as root, on the
VM: it always stops before phase 1, and puts rc.conf back.

**ReinstallReturnE2ETest** — going back to the way back of a reinstallation with the mail that
arrived afterwards merged in (`ReinstallReturn`, finding 170), with real bectl and without
rebooting; everything put back in the right order (bectl activate promotes). Only on a clone.

**NoBootEnvironmentTest** — a system without boot environments (a fake bectl first in the PATH that
always fails): the way back is not created and it is said, the space is not measured, the return
refuses every name, the tab says there are none (finding 172).

**WayBackTextsTest** — every text that sends to a boot environment (`bectl activate`, or the panel's button) says, in both
languages, that the mail and the databases go back with it. On FreeBSD's standard ZFS layout they are inside it: until
27/12/2026 nine texts did not say so, and some said the opposite.

**PkgBranchE2ETest** (VM, as root, `-De2e.vm=yes`) — a change of package branch with the real pkg and the package servers out of
reach: the branch, its configuration and its catalog are the ones from before. pkg throws a repository's catalog away
when its address changes, before it has the new one; until 27/12/2026 the server was left without one, while the page said
it was still there.

**PanelPathsTest** (VM, as root) — the Paths page's list on a server with everything installed: every file and folder it
names is there. Until 27/12/2026 two of Roundcube's logs had a name it does not write, and two entries were of a folder
nothing makes. Where acme.sh is not installed yet, the page says its three places are not there. And the filter each mail
jail has now, which the repair's diagnosis looks for.

**WayBackDeletionE2ETest** (VM, as root, `-De2e.vm=yes`) — a boot environment deleted from the page gives its space back,
with its snapshot, and the answer says how much it really was. Until 27/12/2026 the snapshot stayed, and the number was
the one of `bectl list`, near zero right after a creation.

**SieveRulesLeftBehindTest** — the filters and forwardings of a mailbox deleted go with it: until 27/12/2026 its script
stayed on the disk, and a mailbox created again with the same address forwarded its mail as the old one did.

**Fail2banKeepChosenTest** — "Install the mail jails" keeps the attempts, the times, the filter and the addresses never
banned chosen for each jail, when they are values fail2ban takes; the rest is written again. Until 27/12/2026 everything
went back to the panel's values.

**AcmeRenewalThresholdTest** — when a certificate is renewed: the days chosen, never more than two thirds of the
certificate's life (Let's Encrypt's go from 90 to 64 days in February 2027 and to 45 in 2028: sixty days before the end
would mean every night). And a certificate pasted by the administrator is never replaced by one of Let's Encrypt's.

**InterruptionReportTest** — the interrupted reinstallation in the periodic report: the most urgent
thing, with its title and the command to go back; any other job stays as it was. With
`-De2e.vm=yes` also the report's real data (`UpdateManager.reportData`). Finding 172.

**LockMarksTest** — the "locked by the panel" sign on all and only the locked packages. With
`-De2e.vm=yes` also check 5, which unlocks ALL packages (only on a clone) and puts locks and signs
back as it found them: with no locked package `pkg lock -l` exits with 1, and the signs left never
went away (finding 173).

**menu-maintenance.zsh** — the menu's Maintenance page in a real terminal (tmux, 80 x 24), on a server that has the
mail server and the copy made before its last installation: installing again says first what is deleted (finding 177),
No is the answer already chosen, and nothing starts; the way back to the copy (finding 174), asked first too, and
"Later" instead of restarting. With `restart` the server restarts and must come up from the copy. Without it the copy
is the system of the next boot and the mail is stopped: throw the clone away. Run for real on 28/12/2026.

`ReinstallJobTest` wants the shadow class of `FullMailServerScript` (`tests/planted`) in front of
the jar: the reinstallation always rewrites the script from its jar, and without the shadow it
would run the real one (the test checks it and refuses). `MenuGoBack` is the driver of the menu's
way back, like `MenuReinstall`. The three drivers (`MenuReinstall`, `MenuGoBack`, `MakeReinstallWayBack`)
do nothing without `-De2e.vm=yes`: on 17/11/2026 a run of every class with a main on the VM went back to
a reinstallation's way back (the next boot's system, mail stopped) because `MenuGoBack` had no guard.

**AliasMessagesTest** — what the panel says after creating, editing, disabling or deleting an
alias. Postfix reads only the active aliases and applies them before the mailboxes: a mailbox with
an active forward and without an active "itself -> itself" no longer receives anything, and an
address that is not a mailbox exists only while it has an active alias (or the domain an active
catch-all). Since an alias can be disabled, the copy's row can be there and be off: the logic of
before looked at the row and not at its state, and stayed silent exactly there. The test ends by
reproducing that silence on the old logic.

**PasswordGeneratorTest** — the password generator and the rule the panel applies to mailbox
passwords. With "All characters" the generator also put in < > / ~ and the backtick, which the rule
refuses: the password proposed by the panel was rejected by the panel itself, seven times out of
ten. The test generates thousands of passwords for every type and combination and requires them all
to pass, checks that the entropy estimate uses the same sets, that the rule stayed the same as
before character by character, that mailbox passwords want at least 12 (the admin login stays as it
was: raising it would have locked out whoever has a shorter password), and ends by reproducing the
refusal with the old symbols.

**AddressConversionTest** — turning an alias into a mailbox and a mailbox into an alias
(AddressTransform and MailDatabase), only when it can really be done. Without a database: the
refusals (@domain catch-all, an address that is already a mailbox, a domain that is not the
panel's, names that would leave /var/vmail, like "..@domain"), the destinations (valid, existing if
they are on the panel's domains, twenty at most, no loop back to the address), the mail of an
earlier mailbox found on disk (counted, set aside without deleting it, put back if the
transformation fails) and the preview's fingerprint, which changes when the state changes. On
MySQL: the two transactions, looked at with the same queries Postfix uses; if the last step fails
the database goes back to how it was; the UNIQUE constraint refuses a second mailbox with the same
address; with the mailbox go auto-reply, filters, forwards and limits, and the "itself -> itself"
alias; there and back.

**ResetDatabaseTest** — the reset of the panel's database (MailDatabase.dropAllTables, which Main
uses in the reset). First it redoes the old reset, which dropped the tables one at a time: MySQL
refused mailboxes, domains and panel_admin because other tables point at them with a foreign key,
and they stayed with their data (together with admin_passkeys, cloudflare_accounts and
dkim_rotation_history, which the list did not have) while the reset called itself complete. Then
the new one: every table that createSchema and the migrations create is in its list; with a row in
each, and the virtual_* tables of the old versions, none is left and a table of someone else's next
to them is not touched; created again, they are empty; on the database already empty it gives no
errors; if a table of someone else's points at domains MySQL refuses, nothing is dropped (a single
DROP, atomic) and the error says what is left. Without a connection the reset does not start.

**SoftwareVersionsTest** — Home's versions (SoftwareVersions). A fake system answers with the real
outputs of the programs on FreeBSD (postconf, dovecot, rspamd, redis-server, nginx, php-fpm,
openssl, freebsd-version, clamd, mysqld, pkg which, pkg query) and it checks: every version
recognised; the package found from the binary even when it is called postfix-mysql or
dovecot-mysql (by name it was not found); pkg called twice in all; "to restart" when the process
started before the package was installed, or answers with another version (MySQL, ClamAV, the
panel's Java, the kernel), and never when it is not known (no pidfile, process gone, PHP-FPM
reloading in the same process). The crooked cases: clamd not answering, signatures nineteen days
old, MySQL unreachable, programs answering with an error or with HTML, which never passes as a
version. Then clamd's socket, for real: a fake daemon that answers and a silent one, from which the
reading must detach in three seconds. A restart is said only when it is true (18/12/2026): the production server had
package mysql84-server-8.4.13.1, a mysqld that says 8.4.13 and started after the installation, and the Home said
"restart needed" for MySQL; the running server is now compared with the mysqld on the disk, the package only when the
binary does not answer, and "8.4.13" with "8.4.13.1" is the same release. Each program to restart says how: the
service the Home's action restarts (each one accepted by `handleApiService`, read in its source), the Updates page for
the kernel, nothing for the panel's Java.

**VersionsApiTest** — /api/versions and /api/service on the real server (SSLMailServer), over
HTTPS, with a session like the login's: only the HTTP server with its routes is started, not the
handlers that would touch the system. Without a session 401; with the session the versions, MySQL
read from the real server; the reading kept thirty seconds and "fresh" that does not re-read
before three; wrong parameters and methods refused. /api/service without a CSRF token, or with a
wrong token, is 403 and ends up in the audit log; with the right token the request goes through; an
action on a service goes to the log, with the same outcome as the response, and makes the versions
be read again. The action is a real `service redis restart`: where the mail server is installed,
redis really restarts.

That is why, on the VM, **never under `timeout` without `-f`**: FreeBSD's `timeout(1)` acts as the
reaper of the command and its descendants, and also waits for the redis just restarted. Measured on
30/10/2026: the test prints "ALL GREEN" and its JVM exits, but `timeout 60` stays there until the
deadline, exits with 124 and kills redis (`redis is not running`). With `timeout -f 60`: exit 0 in
4 seconds, redis running.

**PkgBranchTest** — the branch of the packages, quarterly or latest (PkgBranch). The fake system does
what pkg does (libpkg/pkg_config.c, read on 03/10/2026): it starts from the /etc/pkg/FreeBSD.conf of
FreeBSD 15.0 RELEASE (quarterly, kernel modules with the minor version, FreeBSD-base off) and reads
the files of /usr/local/etc/pkg/repos in alphabetical order, with every block overwriting the fields
of its repository and pkg's variables expanded. It tests: reading the repositories (official or
not, packages, modules, base system; FreeBSD 14's names and -STABLE's modules without a minor
version), when it cannot be changed (packages from a repository of one's own) and why, the mixed
branches; the preview, which touches nothing and writes the addresses with ${ABI} and
${VERSION_MINOR} instead of today's values, and writes priority and ip_version back unchanged (a
block would reset them); the change quarterly -> latest and back, where the panel's file is removed
if the default branch is enough; the user's FreeBSD.conf never touched; and the ways back: a file
read after the panel's that wins, a catalog that does not download, a folder that cannot be
written, a configuration changed after the preview. At the end the real file on disk: permissions
rw-r--r--, no temporary file left, the .conf files listed as pkg reads them.

**pkg-branch-browser-test.js** — the "Package branch" row of the Updates page (its panel opens in place
under the row, finding 193): it reads by itself,
names and addresses only as text, the preview, the branch name typed by hand to confirm,
fingerprint and CSRF token in the request, the job followed to its outcome, the error of a change
that does not start; dark theme and phone.

**packages-browser-test.js** — the packages on the Updates page, with the simulated server (findings 202, 203, 207): one
row says the state (how many in one plan, how many of the mail server and in how many steps, the fixes, the
vulnerabilities not fixed yet, the held ones with their reason) with no button; "Update everything" at the top has the
one button: first protecting a mail server package that is not locked, then the steps in order (the PHP family one
step). Its checks first; a plan of the other packages that would remove a package is left out with the reason;
cancelling starts nothing and the button stays; confirming sends ONE request with the signature of every step and the changes
shown. Under the row, closed, the list one by one: the summary, the warning about the unlocked ones with the button to
lock them, for every package installed and catalog version, verdict on the vulnerability (text, never HTML), lock,
"held" where the advisory says to wait, the JDK saying it has its own procedure, no update button; Lock with name and
CSRF token.

**packages-row-browser-test.js** — on the real panel of the test VM, only reads (finding 202): the packages are
one row of "Update the server" with at most one button, no separate card and no separate mail server row; the list
under the row is closed, and opened shows the packages with version and lock in words and no update button; at 375 px
no horizontal scrolling with the list open and every visible button 44 px; no request that changes anything.

**apple-profile-browser-test.js** — on the real panel of the test VM, only reads and downloads (22/11/2026): the Apple
Mail profile is in a mailbox's *Client configuration* window, tab iPhone/Mac, first and before the steps by hand, and no
longer in a separate card at the bottom of Mailboxes. Its buttons turn on once the panel has checked the profile can be
made; "Download the profile" gives that mailbox's `.mobileconfig` (its address, IMAP 993 and SMTP 465 with SSL, no
password, accepted by `plutil` on the Mac), and "See what it contains" shows the same profile. Opened for another
mailbox, the window gives that mailbox's profile. At 375 px no horizontal scrolling and the two buttons 44 px. Since 23/11/2026 a line in the window says whether the profile is signed with the mail server's certificate, or why
not, and the downloaded file is signed exactly when it says so (a signed one is opened with `security cms -D` before
the checks). On the VM the mail certificate is the installation's self-signed one, so there the profile is not signed.

**AppleProfileSigningTest** — the Apple profile signed with the mail server's certificate (23/11/2026), with a test
authority made by openssl in a test folder: a self-signed, an expired, an unknown-authority or an unreadable
certificate does not sign, and the reason is the translated one; with the authority trusted the mail name signs (a
wildcard covers one label, not two). The signed file is DER, verifies against the authority and gives back exactly the
profile, carries the certificate chain, and a changed byte makes the verification fail; a key that is not the
certificate's, or that cannot be read, signs nothing. Needs `/usr/bin/openssl` (the expired case OpenSSL 3.4 or later):
on the VM.

**fingerprint-routes-browser-test.js** — on the real panel of the test VM (finding 204): the two features that send the
root part a fingerprint the panel computed itself go through the root's closed list. The package branch to latest and
back to quarterly (16 hex digits, each job followed to the end; the VM put back on quarterly in any case), and "Turn
into mailbox" on a test alias (64 hex digits), with the mailbox deleted after; no forwarded request refused in the
root's log while it ran.

**running-job-browser-test.js** — on the real panel of the test VM (finding 206): "Check for updates" started in one
tab, and in a second tab the Updates page says what is running and since when, with its log, while the buttons of the steps
and "Check for updates" wait; a job asked meanwhile is refused and leaves no log in the jobs folder; when the search ends
the line goes and the buttons come back. The search only downloads the lists.

**address-conversion-browser-test.js** — the "Turn into mailbox" (Aliases page) and "Turn into
alias" (Mailboxes page) windows: the preview, the password proposed by the generator, the mandatory
choice about the earlier mail, the address typed to confirm, the fingerprint and the CSRF token in
the requests, the token also in "Delete mailbox"; dark theme and phone.

**software-versions-browser-test.js** — Home: the Version column of "Mail services" (with the MySQL
and Redis rows), "Other software", the "to restart" notes, a version with HTML inside that stays
text, the names of the buttons for screen readers, the question before stopping a service or restarting
MySQL (cancelled, nothing starts), the CSRF token to /api/service, the re-reading after every
command; dark theme and phone, where the tables become cards. Since 18/12/2026 a restart is an emergency: a red badge
said in words, the note in red, and a red notice first on the page, right under the title, with one line per program
and a red button for each one the panel restarts ("Restart MySQL now": the same question first, then mysql-server
restart), a red link to Updates for the server's reboot; under a finger every red control is 44 by 44; with nothing left
to restart the notice goes away, and comes back.

**FixedTextsTest** — the i18n stays complete: no fixed text a person reads. In the page templates (between two tags), in
the scripts (a sentence outside `t()`), in the attributes read or heard (title, aria-label, placeholder, alt), in the
server's answers (a fixed "message" or "error", `sendJsonError` with a fixed text, a sentence given to a result's
message, error or warning field that a handler sends as it is: Fail2ban's bans and reloads, until 14/12/2026; a sentence
in the texts of the report's warnings and of a check, title, what, where, note, problem and outcome, read since a
sentence planted in a report's warning passed on 14/12/2026), in the console's windows, labels, buttons, titles and menu
items; an error for the page is a ShownException, and no raw `e.getMessage()` goes into a translated text or an answer
(`ErrorText.detail`). The technical texts, the same in every language, are listed, and a list may not keep an entry no
longer used. Every check first finds a fixed text in a sample made wrong on purpose. The pages are read from the classes
of `content/` and every file of `src/main/resources/pages/` (fewer than 100 fails). Logs, journals and the output of
other programs are not checked: they stay in English.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.FixedTextsTest

**CleanInstallFindingsTest** — what the installation from the README on a clean VM found on 20/11/2026, kept fixed:
the installation ends with pf closed and MySQL on 127.0.0.1 (before, they waited for the panel's first start); option 1
sets the time zone with tzsetup, never with cp through the /etc/localtime link; MySQL not installed yet does not read
like a failure; every yes/no window has its own text and Upgrade asks once; the menu stays on the item just used and
Enter confirms a window with one field; the README names the start item as the menu does and mentions freebsd-update's
pager. On the sources before the fixes it fails on exactly those points. The yes/no windows are read in the files of
`src/main/resources/pages/` (fewer than 50 files or 5 windows fails).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.CleanInstallFindingsTest

**RehearsalSourcesTest** — the rehearsal's drivers for this panel (`tools/rehearsal/src/org/daemoxcp`) still compile
against the panel's jar. They are compiled only on the day of a rehearsal, so nothing else saw that CLASS-SPLIT.md
stage 1 had moved what `RehearsalCurrentSetup` called (found by hand in stage 4a). It first compiles a driver that
calls what is gone, which must not compile; the old panel's drivers are left out (they go with the old jar).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.RehearsalSourcesTest

**DatabaseLogsTest** — the database classes (`org.daemoxcp.mail.database`) write what goes wrong with the logger: in
the service's log with the time, the level and the class. Until 14/12/2026 they had 44 bare prints
(`e.printStackTrace()`, `System.err.println`, `System.out.println`), and a failed query said neither when nor where.
The check reads the sources (a sample with each kind of print is found, a logger call is not); the two messages for
the person at the console stay, and the test wants them still there: MySQL does not answer (`connect`), root cannot
sign in to it (`connectAsRoot`). Planted: one `printStackTrace` back, red.

**EnglishLogsTest** — the panel's log lines stay in English, the same for everyone. The texts written in a log call
(a java.util.logging logger, `System.out`, `System.err`) and in the message of an exception created in the code have
no Italian word: one of a short list English does not have (`al`, `della`, `sono`, `gia'`, `senza`...). Comments and translation
keys are not read. The checks first find an Italian line in a sample made wrong on purpose; on the sources before
this test they find «Auto-apply firewall config al boot», seen in the real server's log on 19/11/2026.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.EnglishLogsTest

**EnglishCodeCommentsTest** — every comment in the code is English: the Java of src/main/java, tests and tools, the
pages' scripts, styles and templates, the tests' and tools' shell and Python scripts (730 files). An Italian word is
one of a short list English does not have, an accented vowel, or the apostrophe written for an accent (`piu'`). A
quotation of an Italian text on purpose goes between backticks, in `{@code ...}` or between double quotes, and is not
read; the rename tables of tools/renames are data and are not read either. The checks first try the reader on samples
(a string is not a comment, a URL is not one, a shell comment after quoted text is); on the sources before this test
they find four comments, among them PackagePlan's «utilita'» heading.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.EnglishCodeCommentsTest

**OneHtmlEscaperTest** — one HTML escaping function on each side, and no value inside an action's string. The pages:
escHtml, the one I18n gives every page with t(). On 14/12/2026 there were 27 helpers of the pages' own under 24 names,
most without the quotes (a value in an attribute could close it), and Home and the Settings card called escapeHtml,
which their pages do not define. Read in src/main/resources/pages (every .js and .html, at least 100 files): no function
that escapes by itself (a text node read back as innerHTML, "&amp;" put by hand), none of the old names called, no value
put inside a string of an action's text (data-on-click="f('...')", built with + or as '${...}' in a template: the
attribute is read back before the action, so HTML escaping gives the apostrophe back and a backslash undoes an escape by
hand; a data- attribute and this.dataset instead); and escHtml's text: the five characters, the ampersand first, null
and undefined as no text. The Java: I18n.escapeHtml only (SSLMailServer and SecurityUtils had their own; the XML of the
Apple profile and of autoconfig stays), run on the five characters and on null. Falsified with the code before: 5 FAILED
(the mailboxes' five '${...}' among them); seven faults planted one at a time (a page's own helper, an old name called,
"&amp;" by hand in a page, a value in an action's string, the same as '${...}' in the mailboxes' rows, escHtml without
the quote, a Java escape by hand): each red.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.i18n.OneHtmlEscaperTest

**PageAccessibilityTest** — what a screen reader needs from the pages' HTML, read in their sources. Every Font Awesome
icon is aria-hidden="true", its meaning written next to it, or a picture with its own name (role="img" and aria-label):
a bare icon is read as a private character or nothing, and with a title and a hidden text beside it, both. Every icon a
script makes (createElement('i'), xxEl('i', ...)) gets aria-hidden within the next three lines. Every button that is
only icons has an aria-label. Every field (input, select, textarea) has a label tied to it, or an aria-label or
aria-labelledby; the shared password field is labelled by the page that puts it, so each id PanelContent.passwordField
gives needs a label for. Every table header has a scope (col, or row for the first cell of a body row). Every table has
a caption right after its tag (visually hidden where a heading already shows it), or an aria-label; layout tables
(role="presentation") and the emails are left out. A table a script makes gets its aria-label within three lines. The
name that opens a row of a table of names and values is the row's header, not a plain cell in bold. An action is a
button: no link to "#" and no link with an action. A field's help text (class form-text) has an id that the field names
in aria-describedby, or a screen reader that reaches the field never reads it (at least 9 found). Read in
src/main/resources/pages (at least 100 files, 1,000 icons, 80 icon buttons, 150 fields, 100 headers, 80 tables) and in
the HTML the Java builds. On 14/12/2026 nineteen icons were bare, twenty-one icon buttons had no name (fifteen not even
a title), eight fields no label, 44 headers no scope, 83 tables no caption, 97 rows a bold plain cell for their name,
ten actions were links (the sign-in's steps, the logout, the mailboxes' menu), and five help texts were tied to no field
(the jail's three times and its filter, the certificate to paste). Falsified with the code before: 4 FAILED, then 3 more
for the captions and the row headers, then 1 more for the ten links, then 1 more for the five help texts; planted (a
copy button's name, a label's for, the shared field's label taken away, a bare icon, a made icon without aria-hidden, a
caption taken away in a page, in the DNS explanation and in the roles table, a row header turned back into a bold cell,
a made table without its name, a menu entry back to a link, a field's aria-describedby taken away, a help text's id
taken away, an aria-describedby naming an id that is not there): each red.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageAccessibilityTest

**OutlineButtonsTest** — every outlined button the pages use has its colours for the dark theme in readable.css (one was dark
on dark, on a notice seen only after a power cut, where the browser's contrast test had never passed). Only reads the
sources, anywhere.

**PageHeadingsTest** — the outline of every page as the panel builds it (each PanelContent.get...Html(), its parts put
in): what a screen reader lists and walks with its heading keys. One h1, the page's title, first; no level skipped on
the way down; in a dialog the title is an h2 (class modal-title) and the other headings h3 or below, without skipping.
Hidden sections count (a collapsed guide, a dialog, a warning shown only when it applies): they are read once shown.
Also, in every page file and in the Java: every modal-title is an h2, the panel's own dialogs (Layout) included. At
least 20 pages, 200 headings, 25 dialogs and 25 dialog titles, or the test fails. On 14/12/2026 no page had an h1,
cards' titles were bold text or an h5 and h6 straight under the h2, and every dialog's title was an h5. Falsified with
the code before: 3 FAILED (20 pages of 22, all 28 dialog titles, and 127 headings: the cards' titles were none); planted
(a page's title back to h2, a second h1, a card's title an h5, a heading inside a card one level too deep, the same in a
collapsed guide, a dialog's title an h5, a dialog's heading an h2, Layout's confirmation title an h5): each red.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageHeadingsTest

**PageShapeTest** — one look and one way of speaking for this panel and DaemoxCP Web (23/12/2026): who knows one finds everything
in the same place in the other. The same test is in both repositories. It wants the six stylesheets every page has (panel.css, page-shape.css, readable.css, frame.css, look.css and
touch-and-motion.css) to be, byte for byte, the files the two share (their SHA-256 are written in both tests: a change
made in one panel only turns the other red), and every page to have them in that order; every
page of the menu to have the menu's own name and icon as its title, once, and one sentence under it saying what the
page is for; and one meaning for each colour, in every page and script: a restart is yellow, "Refresh" is grey, no light
blue button, no card header or card edge of a colour of its own, every table's head with the same look. Each rule is
then tried on a line that breaks it.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageShapeTest

**TouchAndMotionTest** — the panel under a finger and for who asked the system for less motion, read in the pages as
PanelContent builds them and in their sources. touch-and-motion.css exists and has its rules: under pointer: coarse
every button 44 by 44 px and a field's text 16 px, under prefers-reduced-motion: reduce no transition and no smooth
scrolling. Every page (each PanelContent.get...Html(), at least 20) carries those rules whole: the signed-in pages,
the sign-in and the first-run page too. No touch-target is left (its 44 px is
everybody's now), and every scroll a script makes with a behavior asks panelScrollBehavior(), the one place that knows
whether the system asked for less motion (at least 6). It reads the rules, not the screen: touch-motion-browser-test.js
measures them. On 14/12/2026 only the 50 buttons given touch-target by hand had 44 px, nothing but the SSL page's cards
listened to less motion, and six scrolls were smooth for everyone. Falsified with the code before: 5 FAILED.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.TouchAndMotionTest

**IconsKeptTest** — the panel's icons as the sources keep them: what a page does later, when a script writes a
button's or a heading's words, and the rules shared by all pages (icons-browser-test.js measures the pages as they
open). No script sets textContent or innerText of a button, a button-looking link or a heading that has an icon in its
page, or is empty there for a script to fill (by its id, written out or kept in a variable): it calls
panelIconText(element, icon, words) (panel-reboot.js), which puts a decorative icon before the words as text. Every
icon written in a page, the frame or a script is decorative (aria-hidden="true"), or an image with a name. frame.css
gives every notice the icon of its kind (danger, warning, success, info) with an empty alternative text, every green,
red and yellow badge the icon of its colour, every role's badge the role's icon, and a notice or badge with its own icon
keeps only that one; it is in every page (the signed-in ones, the sign-in and the first-run page). The language's
button has the globe. Planted, each red: a dialog's
title rewritten with textContent by its id, the shared dialog's button through a variable, an empty title filled with
textContent, an icon read aloud, the warning notices without their icon, the language's button without its globe, the
first-run page without frame.css, the viewer's role without its icon.

    java -cp tests org.daemoxcp.mail.content.IconsKeptTest

**I18nTest** — the interface's languages (I18n) and the pages' frame (Layout). The panel's languages
are the files in lang/, each named with its ISO 639-1 code. Italian and English are complete, with
the same keys. Every language, partial ones too, has only keys Italian has, no empty text, the same
{values}, only the plural forms CLDR gives it, a written plural rule, and no right-to-left language
yet. Each of these rules is also run on a bad file made in the test, to see it fail for the right
reason. Then any number of languages: the files found, the fallback chain (the language, English,
Italian), the plural forms of ten languages, the names of the languages in their own language, the
menu behind the globe with two languages and with three, no list of languages in the database (a new
one is its file alone). Every {{t:key}} and every t('key') of the scripts exists in Italian and
English; no script hides the t function behind a variable with the same name; a completed page has
no placeholders left. Then the language of a request (Accept-Language with the weights, the cookie)
and the frame: the four sections, every page served by the panel in the menu, the page you are on
marked.

**LanguageRoutesTest** — the languages on the real server (SSLMailServer), over HTTPS, with the
test MySQL: the dictionary /i18n/(language).js, the language of the sign-in page (cookie before the
browser, English for a browser that asks for neither), /api/language before signing in (only with
the sign-in page's token) and after (with the session's token: it is saved in the account), the
saved choice that wins over the browser and the cookie realigned, the frame around the pages.

**LoginSecurityTest** — the passwordless login, with the test MySQL. The migration of an old
installation: away with the columns password_hash, totp_secret, totp_enabled and backup_codes, the
DATETIME dates converted to UTC, the oldest administrator made superadmin if there was none, the
earlier passkeys tied to their user handle and still good for signing in; the keys in a 600 file
outside the database. The AES-256-GCM encryption (random nonce, one character changed and it does
not decrypt, another key does not decrypt) and the blind index. Passkeys signed by a software
authenticator (SoftAuthenticator): valid registration and login, and refused with another session,
another origin, another rpId, without user verification, with the counter going backwards, with the
signature spoiled, with the challenge reused or expired, with a key of nobody or of a disabled
administrator; the confirmation of an operation only with one's own passkey and one's own session.
The one-time codes: only the HMAC in the database, once only, five attempts, ten minutes, the limits
per address, IP and subnet, the console code, the confirmation one, the email change that holds only
when the code comes back, and never a code or an address in the log. The sessions: only the token's
fingerprint, IP and browser encrypted, the same browser, 30 minutes without requests and 12 hours at
most, a page's own refresh (X-Panel-Background) that finds the session without moving its last
activity, the revocation (one, the others, at sign-out, by the administrator), the derived CSRF
token.

**LogReadingTest** — the Logs page's reading and search (`LogManager.readLog`, `searchLogs`): the filter and the
pattern a request gives are something to look for, never shell, and one starting with a dash is not an option of
grep. On a log written in the test's folder: a filter with a quote, a dollar, backticks or a newline finds its lines
and runs nothing (the commands written in it would leave their files behind); the filter is an extended expression,
like the page's ready filters; the number of lines asked is kept between 1 and 5,000. Only readLog and searchLogs are
used, so it runs on the sources before the fix too: there the quote's `touch` ran, and the search for `-v` waited for
ever on grep's standard input (killed by the timeout).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.monitoring.LogReadingTest

**LoginRoutesTest** — the sign-in routes on the real server, over HTTPS: the sign-in page creates
nothing on the server and ties its token to a cookie; every request before the login wants token and
cookie; asking for a code for nobody's address answers as for a real one (status, text, time), and
so does a wrong code; right code, console code and passkey open a session in the database with the
__Host- cookie; /api/account wants the session's token; administrators have an email and no
password; the vault wants a recent confirmation; signing out closes the session in the database; the
old routes with password and TOTP no longer answer; the sign-in page, the home and the shared page
files send X-XSS-Protection 0 (the browsers' auditor is gone, and its block mode could be used to read
a page); the shared files come with their type, nosniff and a year of cache. Every route answers only at its own
path: HttpServer hands a route every path that begins with it, and until 14/12/2026 `/api/accountx` and
`/api/account/x` answered as `/api/account`, `/index/x` as `/index`, and "/" sent any other path, an API's too, to the
home page. Now 404, in JSON under /api/ ("There is nothing at this address.") and a page elsewhere, signed in or not;
only the folders of files (/fa, /vendor, /i18n/, /assets/) and the two routes that read the rest of the path
themselves (/autoconfig, /mta-sts) take longer paths. SeparatedPanelTest: such a path never reaches the root part,
and the root part refuses a path that is not exactly its route (it accepted the longest-prefix match).

**MailboxPasswordTest** — mailbox passwords can always be seen again, with the test MySQL and the
real server. Every password is saved twice, bcrypt hash and encrypted copy; if the vault does not
encrypt nothing is saved. "Reveal" shows the copy only if it is still the password (comparison with
the hash): missing, old or unreadable copies each have their own message. The rows left in clear
(the webmail's old sql driver) are recognised and at start become hash + copy.
/api/internal/mailbox-password (the change from the webmail): only from loopback, without a
proxy's headers, with the webmail's key; current password checked, hash and copy together, limited
attempts, no password in the log. /api/internal/mailbox-vault fills a missing copy after a webmail
login. Roundcube's configuration: away with the sql driver's lines (with the panel's MySQL
password), the panel's block only once, file not readable by other users.
With `-Droundcube.dir=<roundcubemail-1.6.x-complete unpacked>` and `php` it also runs Roundcube's
real code (webmail-roundcube-test.php): the httpapi driver with its Guzzle and the daemoxcp_mail_sso
plugin's login hook, against the panel.

**RcValueTest** (anywhere; on FreeBSD against the server's own `/etc/rc.subr`) — a switch of rc.conf read as FreeBSD reads it:
`true`, `on` and `1` are on, like `YES`. No source of the panel compares with `YES` alone.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.RcValueTest

**ProcessStopTest** (anywhere) — a program the panel started is stopped also after the clock was stepped. On FreeBSD a
process's start time moves with each step of the clock (ntpd's, or a virtual machine's that slept), and Java, which looks
at it before it signals, from then on stops nothing and says nothing: a command past its limit stayed there for good
(measured on 23/12/2026; two seconds are enough). The clock is not touched: Java's note of the start is moved in a second
Java that may write there, and first it is checked that Java alone then stops nothing. Also with what it started: the
process first, because a shell whose command is stopped goes on with the next one. In the sources nobody stops a program
in another way.

**CommandTimeLimitTest** — The commands a page runs have a time limit, and a DNS that does not answer is not read as
an answer. Until 15/12/2026 about twenty places waited for dig, openssl or fail2ban-client without a limit, and read
dig's own lines when no server answered (";; no servers could be reached", exit 9) as the record's value: the DNS page
said "Record found", MTA-STS and autoconfig "the name resolves". It reads dig's output in every case measured, asks
192.0.2.1 for real (nobody answers there), times a fail2ban command out after 1 second, and lists every `waitFor()`
left without a limit in the sources with its reason. It also finds every command whose output is read to its end before
its timed wait (a command that hangs keeps the output open, so the limit never fires; about thirty places did it until
15/12/2026), stops a hanging command at its limit through each page's helper, and checks the timeout message and the
antivirus page's "Rspamd did not reload". Every process still built by hand, outside Shell, has its reason in a
list, and a new one fails until it goes through Shell or gets one; the scan tells a read made inline from one made by a
thread or a future, on samples of both. Runs on the VM (part 3 needs dig).

**ConfigBackupsTest** — the backup copies the panel makes of a configuration file before changing it: the latest ten
of each file are kept. Found walking every function of the 0.9.0 panel (18/11/2026): no copy was ever removed, and the
real server had 221 of /etc/pf.conf and 267 of the firewall anchor. Only the two names the panel writes count
(`file.bak.<13-digit milliseconds>` beside the file, `file.bak.<yyyyMMdd-HHmmss>` in the fail2ban folder); names
written by hand, links and folders with the name of a copy, and BanActionRepair's one-off copies are left. The fail2ban
folder is pruned before the new copy; the first start removes the copies of the earlier versions once, and the second
finds nothing. In the sources, every copy goes through ConfigBackups. On the sources of 0.9.0 it fails (the 13 places
that built a copy name), and with a ConfigBackups that removes nothing too.

**ConfigSecretsTest** — the MySQL password and the TLS private key leave the SQLite database even
on a server already started: at the first start they move to the secrets file (600, folder 700) and
the columns are emptied; what the panel saves afterwards goes into the file; a value written by an
old version wins at the next start; the PEM key comes back identical; with the file not writable
the value stays in SQLite and is read all the same; database/ 700 and daemoxcp-mail.db 600.

**csp-browser-test.js** — every generated page in Chromium with the panel's
Content-Security-Policy (without 'unsafe-inline', finding 178): no violation, no on...= handler or
inline style in the DOM, every data-on-* in panel-actions.js's language and only with the panel's
functions, every data-style applied, and the functions called from the HTML the scripts build later
exist.

**SessionRunTest** — sessions last for one start of the jar, with Strict cookies (finding 184), with
the test MySQL: the cookies (Strict, the session one without expiry), the fingerprint in the
database that is not the token's SHA-256, a second process on the same database (the restarted
jar) that does not recognise the token and computes another CSRF token for it, `beginRun` removing
the rows of before, and on the real server the 302 to `/index?session=ended`, the 401 with
`X-Panel-Session: ended`, the wrong confirmation code without that signal, signing out with
`Clear-Site-Data`.

**session-restart-browser-test.js** — the same with the real Chrome and the real server
(HomePanelE2EServer on the VM), which the test restarts with the command in `START`: the cookies as
the server sets them, a link from another site arriving without the session, the open page that
after the restart goes to the sign-in page and says why, the old cookie going away, the new start's
session getting in.

**update-center-browser-test.js** — updating from the panel (findings 185-187), with a simulated
server: the restart banner on every page (and the Italian text taken from it.json), the "Update the
server" card with its rows in words (a dedicated procedure only when it applies; every row acts in place,
finding 193; one button at most per row, finding 197; one row for all the packages and no separate Packages card,
finding 202), the package update confirmed in the panel's window with the exact plan and its signature and its outcome
under the row, after which the same row's step is the mail server package by name, the FreeBSD patches with their outcome
and the restart left (finding 196), a new FreeBSD release in four steps with only the current one's button,
the checks that stop a preparation, a dedicated procedure guided (Roundcube: one line on the checks, what to
know before, the plan, one button, the panel's window, the outcome that stays in the row; and when the checks
stop it), the restart window (what stops, the chosen delay, the time, cancelling, Escape), reads that queue
up instead of failing, 44 px touch buttons at 375 px, and no browser dialog at all. Diagnostics, "Check everything"
(finding 199): one button, every check run, what needs a look first with one button each (the failed job's log, the
patches on Updates), what is fine closed below with how many, and the compatibility verdict saying what and whose,
component by component, with the card's own rules. A restart scheduled (finding 200): the strip with the time and
"only reads", a button of the page that does nothing and says why (once), a refused change (409) that makes the strip
read again, cancelling that unlocks the page; with a job running, the restart window says which and has no button.
A job in progress started elsewhere (finding 206): the card says what and since when with its log, the buttons of the steps
wait saying why, and when it ends the card reads itself again. How the last update of the panel's Java went, at the top of
the page, in both languages: done, not done, gone back by itself, to look at, cut in the middle, each with its reason and
its log; in Diagnostics too.

**panel-dialogs-browser-test.js** — on the real panel of the test VM (finding 198): every page of the menu loads with
no page error and no browser dialog; on Domains and Mailboxes "Delete" opens the panel's window with the red button,
and cancelling it changes nothing. Read only.

**check-pages.sh** — the pages generated by PageGenerator (the folder as argument, or built here): every page and
every script file it loads (`/assets`, `/i18n`) parses, every element is closed, and no script calls the browser's
dialogs, `alert`, `confirm` or `prompt` (finding 198: confirmations are the panel's window, messages its notices). A
folder given as argument is left as it is. Usage: `sh tests/check-pages.sh <folder>`.

**check_api.py, check_response.py, check_lang.py, check_dom.py** — the names that cross two parts, read from the sources
on the Mac (no Java, nothing on the system): the parameters the pages send and the routes read (check_api), the fields
of a response the routes put and the pages read, and the fields the tests' fakes send (check_response), the language
files' keys and placeholders against the code that uses them (check_lang), the ids the pages and the tests look for
against those the panel makes, Roundcube's own and its plugin's included (check_dom). Each prints its counts and
exits 1 with the faults it finds; ALL OK on main since 13/12/2026, when the false alarms of before were taken out
(a Map built in a variable, `I18n.t("en", ...)`, a response two methods down or copied from a field, a test's table
read from the language files, Roundcube's ids). check_api and check_response read the routes in SSLMailServer and in
the classes of its handlers (each says "Split out of {@link SSLMailServer}", CLASS-SPLIT.md stage 2), a route handled
through one of the server's fields for them being the server's own; check_api fails if one of those classes was not
read. The pages' side is `PanelContent` and every file of `src/main/resources/pages/` (since CLASS-SPLIT.md stage 3 a
page's HTML and inline script are in pages/x.html): check_api and check_response print how many files they read and
fail when a file `PanelContent` names was not read. Usage, from the project root: `python3 tests/check_api.py` and the
same for the others; check_response takes about a minute and a half.

**OsPatchTest** — the decisions behind installing FreeBSD patches (OsPatch): the target version from
freebsd-update's tag file, its outputs (nothing to fetch, nothing to install, reboot then install
again), whether a restart is needed or advised, and the install configuration with CreateBootEnv no.

**home-panel-browser-test.js** — the panel card at the top of the dashboard (finding 183), with the
simulated server two hours ahead of the browser: how long it has been running (counted with the
server's time) and since when, with the time zone; the eye closed at first and the details asked
for only when it is opened, with the mouse and with the keyboard; the ten rows of details and the
fingerprint copied to the clipboard; whoever cannot see them has no eye, a 403 says so, a jar
without a recorded build or with changes outside the commit says so; in English, at 375 px without
horizontal scrolling and with 44 px touch buttons. With `REMOTE` it runs on the real server
(**HomePanelE2EServer**, on the VM) and compares the card with the machine's data: the jar's
fingerprint, commit, FreeBSD, port.

**cloudflare-card-browser-test.js** — *Diagnostics* › *Who the panel recognizes as Cloudflare* and the Home button
(CloudflareRanges, PfPolicy, 26/11/2026), with the simulated server: the list in use when the page opens, read without
the network; *Check now* that updated (what was added and removed), that could not read (the reason in words), that
refused a range far too wide (nothing to take), and that refused because more than half of a family would go (what
it changes, *Take the new lists*, a confirmation in the panel's window, the list taken); the panel's port switch off,
on, and an error that puts it back; a name that does not go through Cloudflare, and one that cannot be resolved now;
Home's button; Italian, 375 px without horizontal scrolling, no policy violation. With the script of main it fails.

**sieve-rules-browser-test.js** — the page when the mail server did not get the rules (finding 223), only against the
real server: **SieveRulesE2EServer** on the VM (as root, the test MySQL, the REAL SieveGenerator; it seeds
`sieve-rules-shown.test` with alice, the alias bob and bob's filters left on the disk, and starts only with a plain file
`install_scripts` next to the jar, so the alias conversion cannot run the mail configuration script). The port through
an SSH tunnel (`ssh -N -L PORT:127.0.0.1:PORT`), `REMOTE=https://panel.localhost:PORT MAP=127.0.0.1 SESSION=...`.
`PHASE=refused`, with `/var/mail` at FreeBSD's 0775: a forward of alice and her auto-reply, each with the red notice of
it.json inside the dialog and on top, still there after 10 s; the forward in the list and the field empty; the
auto-reply dialog open; bob turned into a mailbox, the dialog closed and the alias page saying in red that his old
filters still apply. `PHASE=written`, with `/var/mail` at 1775: a second forward with no notice, and alice's rules file
then holds both forwards and the auto-reply saved while refused. At the end `rm -r
/var/mail/sieve/sieve-rules-shown.test` and `/var/mail` back as it was. Measured on 10/11/2026: all OK; with
SSLMailServer as before 8 fail, with the page as before 5 (the forward missing from the list, the dialog of bob still
open).

**sieve-dialogs-browser-test.js** — the Filters and Forwarding dialogs of the Mailboxes page work from the browser
(finding 224), only against the real server: **SieveDialogsE2EServer** on the VM (as root, the test MySQL, the REAL
SieveGenerator; it seeds `sieve-dialog-fields.test` with alice, no filters and one forward put straight in the database,
`seeded@elsewhere.example`). Each phase on a freshly started server. The port through an SSH tunnel,
`REMOTE=https://panel.localhost:PORT MAP=127.0.0.1 SESSION=...`, and `RULES` the command that prints alice's rules file
(`ssh ... root@192.168.1.20 cat /var/mail/sieve/sieve-dialog-fields.test/alice/.dovecot.sieve`). `PHASE=written` (the
default), with `/var/mail` at 1775: a filter created in the dialog (no notice, in the list as a button, in the rules
file with the seeded forward); opened again from the keyboard (Tab, Enter) with its name, condition and action back in
the dialog, changed, and the rules file follows; deleted with «Elimina filtro», confirmed, gone from list and file; the
seeded forward deleted, gone from list and file. Each part starts from the page loaded again, and a step that times out
is a failed check, not the end of the test. `PHASE=refused`, with `/var/mail` at 0775: a filter created, the filter
deleted and the forward deleted each show `server.sieve.notWritten` inside the dialog, the list shows the panel as it
is, the rules file does not change. At the end `rm -r /var/mail/sieve/sieve-dialog-fields.test` and `/var/mail` back as
it was. Measured on 10/11/2026: both phases all OK; with the page as before 10 fail (the filter refused as text, the
forward "not found"), with the server as before 8 (the filter does not open, the forward's deletion rewrites no mailbox
and says so). It also runs on the REAL panel of the VM (separated, with RootGate between its parts), signing in with a
console code: `REMOTE=https://127.0.0.1:2096 VM_LOGIN="ssh ... root@192.168.1.20" DOMAIN=rehearsal.test
FORWARD=bob@rehearsal.test` and `RULES` on alice's file there; alice must have no filters and that one forward. All OK
on 10/11/2026, after the upgrade of the whole Sieve chain (findings 212-224) with `tools/upgrade/upgrade-panel.sh`.

SieveDialogsE2EServer, SieveRulesE2EServer and HomePanelE2EServer keep the panel's secrets and the vault's old key in
their working folder unless `-Ddaemoxcp.mail.secrets.dir` / `-Ddaemoxcp.mail.vault.key` say otherwise. Before 10/11/2026 they
wrote their test MySQL password and TLS key into `/usr/local/etc/daemoxcp-mail`, the RUNNING panel's: the VM's panel went
on until its next start, then could not reach MySQL and stopped separating.

**PanelInfoTest** — what the card reads (PanelInfo): the entries Maven writes into the jar and those
it did not replace, the machine's boot from `kern.boottime`, the JVM's start, the process details,
and the jar's fingerprint computed again on its own. On the VM, after `tools/build-jar.sh`, with
`-Dbuild.script=yes` it also requires the build number and the commit.

**PageAssetsTest** — scripts and styles as files (PageAssets), who can have them, writing and
cleanup, the policy, the generated pages and the sources without inline code. The part on the
sources must be run from the project root (on the VM, from a copy).

**login-browser-test.js** — signing in in Chromium with a virtual authenticator, on the real server:
the first sign-in with the console code (java ... Main --access-code), the passkey created on the
Account page, the sign-in email confirmed with its code, the open sessions, the vault key (in
Settings) asking for confirmation with the passkey, signing out and in with the passkey alone, a new
administrator with the email, signing in with a code by email (and a wrong one refused); then the
roles: the new administrator (Reader) signs in with a code and finds a reduced menu, "Read only"
and the refusals (mailbox passwords, queued messages), promoted to Operator can change the mailboxes
at the next page, deleted is out at once. At the end the sign-in page on a phone in Italian.

**dialog-focus-browser-test.js** — the focus when a panel window closes (r9), on the generated pages with a
simulated server. Found walking every function of the 0.9.0 panel on a clean server (18/11/2026): a window opened
over another ("Go ahead?" before revealing a password, the fresh confirmation) did not even get the focus (the
focus trap of Bootstrap 5.3.0 focuses the new window before turning off the old one's), and when it closed the
focus fell on the body: the window below no longer heard Escape. The client configuration of a mailbox: the focus
inside, Escape, back on the button that opened it; "Reveal", "Go ahead?" with the focus, cancelled, the focus back
on "Reveal", Tab kept inside, Escape; "Yes, go ahead", the password, the focus still inside, Escape. With the
pages of 0.9.0 it fails (3 checks); the fix is in the shared panel-reboot.js.

**dialog-notices-browser-test.js** — the panel's notices and its windows, on the generated pages with a simulated
server. Until 15/12/2026 every notice went to the top of the page, above any window: three refusals on the Firewall
page, and the "Yes" of the question after them could not be pressed; for a screen reader, an open window (aria-modal)
hides the rest of the page, so a notice outside it was not read. Mailboxes: three red notices on the page ("Edit" while
the server fails); the edit window over them, the notices under it and its buttons free; "Reveal", "Go ahead?" with its
"Yes" free, the server's refusal a red notice inside the edit window before its buttons, on top, reached with Tab;
Escape, the notice at the top of the page with the others, on top again; a notice said just before the window closes
ends on the page; with "Go ahead?" over the edit window a notice goes to the one on top, then to the one below, then to
the page; the database strip inside the window while a request waits; a notice closed from the keyboard inside the
window leaves the focus there, and Escape still closes it; on a 375 px screen the window's buttons free, and a notice
said with the window at its top brought into sight. With the pages before it fails (3 checks); the fix is in the shared
panel-reboot.js (panelNoticeBox) and frame.css.

**component-colours.js** (for layout-browser-test.js, the same file in the two panels) — every component of Bootstrap,
in every state that has a colour, in the page and in the sign-in page, light and dark: no blue of Bootstrap's own, text at
4.5 to 1, a field's edge, a select's arrow and a switch's knob at 3 to 1, the chosen one of a list not like the others.

**layout-browser-test.js** — the frame in Chromium: the sidebar with four sections (with the Queue,
Sending limits, Statistics and Administrators pages, which no link reached before), the entry of the
page you are on, "Section › Page" in the top bar, "Skip to content" at the first Tab, the language
change (the request with the CSRF token, the page coming back in English, the scripts' English
dictionary, and back), the globe with the language in use and its list (opened and closed with the
keyboard, each language in its own language, the one in use ticked, the code alone on a phone and
the list inside the page), the same on the sign-in and installation pages, the sidebar on the phone
(it opens, takes the focus, closes with Esc and with the X), no sideways scrolling, the dark theme.
Whatever languages the panel has, these pages get the menu of Italian and English that PageGenerator
writes (language-menu.xx.html). With three languages (language-menu-three.html): one more line in
the list, the choice sent with the token, a refused language shown in an alert. The plural forms:
for every language in I18n.PLURAL_RULES and 136 numbers, the form Java gives
(plural-categories.json) is the one Chromium's Intl.PluralRules gives; tn() falls back to .other for
a form the file does not have.

**MailQueueTest** — Postfix's queue (MailQueueManager) with a fake executor that records the
commands instead of running them. The queue ID never reaches a shell: every command is a list of
arguments, and an ID that is not alphanumeric is refused before running anything (before it ended
up in "sh -c postcat -q <id>", and /api/queue?action=message&id=X;command ran the command). The list
read from postqueue -j, with the deferral reason for every recipient (postqueue -p put it on a line
the old reader took for the recipient: the Error column stayed empty and "Delete failed" never found
anything); permanent only a message with a 5xx for EVERY recipient; only the confirmed messages
that still have a permanent error are deleted; the messages in the request's language, the
exceptions in English.

**QueueApiTest** — /api/queue on the real server, over HTTPS, with the test MySQL and the fake
executor: without a session 401; the list with the deferral reason and the arrival in UTC; an ID
with shell characters refused without running anything; every POST without a CSRF token or with a
wrong token 403, without running anything and written to the audit log; with the token the deletion
runs postsuper with the ID as the only argument and ends up in the log; the deletion of the failed
ones wants the IDs seen and their number, and touches only those.

**queue-browser-test.js** — the Queue page in Chromium, in Italian and in English: the four counters
from the fields the server really sends (before it read inflight/tempfail/permfail, which the
server never sent), sender, subject, deferral reason and text with HTML inside shown as text and
never run, the CSRF token in every POST, deleting a message after the confirmation, deleting the
failed ones only by typing their number, the dates in the page's language, no sideways scrolling
on the phone.

**RateLimitsApiTest** — /api/ratelimits on the real server, with the test MySQL: without a session
401; every POST without a CSRF token 403; zero and a daily limit below the hourly one refused with
the reason; saving the global limits again UPDATES the single global row (with target_id NULL
MySQL's UNIQUE index let a row be added at every save) and removes the NULL rows left, with the
recipients per message from 1 to 10,000; a mailbox's three choices: its own limit (refused with the
reason, created, updated in place), no limit at all (refused without the confirmation, the risk
said by the server in the page's language with the address and nothing saved; confirmed, saved
with the count for the notice), the global one (its row removed); a limit switched off before the
three choices read as "off"; the no_limit column added by the start to a table of before, once;
deleted with the names the page sends; everything in the audit log.

**limits-statistics-browser-test.js** — Sending limits and Statistics in Chromium, in Italian and
in English. Limits: the warning that the hourly and daily limits are saved but not applied, the
global limits saved with the recipients and the CSRF token, the warning when they are not saved;
the column that says in words which limit applies; a mailbox's three choices in one group with its
legend: its own limit created (save_mailbox) and edited without changing mailbox, no limit at all
with its warning (the server's risk shown in the same window, a changed count asks again, saved
only when confirmed), the global one; deleted after the confirmation; an address with HTML inside
that stays text.
Statistics: the warning that the sending and receiving counts are not collected, the cards from
"totals" and the table from "domains", Rspamd's numbers read where the server puts them (before it
looked for them under "stats": always "-"), the period sent as days, numbers and dates in the page's
language; no sideways scrolling on the phone.

**counts-browser-test.js** — the counts of the home page (domains, mailboxes, aliases, from `/api/status`) and
of the logs page (spam found, active mailboxes, from `/api/stats`) in Chromium, on the generated pages with a
simulated server: a count the server read is shown as it is, 0 included; one it did not read (null, or missing when
MySQL is down) is shown as "-", never as 0 (until 16/12/2026 the pages wrote 0 for both); the logs page asks
`/api/stats` with GET, its only method; the labels say what is counted, read from both language files by key.

**StatisticsRowsTest** — the counts of the Statistics page in the test MySQL: one row a day for each mailbox, domain and
the whole server however often they are counted, the many rows a day of before 29/12/2026 summed right, a deleted domain
under "Deleted domains" with the server's totals unchanged, and the two foreign keys an older panel made taken away.

    java -Dmysql.port=33062 -Dmysql.password=... -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.StatisticsRowsTest

**MailTrafficStatsTest** — `/api/stats`' answer (`MailTrafficHandlers.statsJson`): the spam Rspamd found and the
active mailboxes, null where Rspamd's controller or the database was silent, a real 0 kept, and nothing else (until
16/12/2026 it carried IMAP logins, failed sign-ins and viruses found nobody counted, always 0). And `MailDatabase`'s
counts with credentials MySQL refuses, and on an SQL error with the connection there (the test MySQL's `domains`
table moved aside for a moment and put back): null, no exception (until then 0 on an SQL error, and a
NullPointerException with no connection at all). On the VM (it asks the VM's MySQL and the test MySQL).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.MailTrafficStatsTest

**RolesTest** — roles and named permissions on the real server, over HTTPS, with the test MySQL.
Before, only administrators and the vault belonged to the superadmin, and a Reader could change
everything else. It checks every role's permissions, the routes table (each one declares its
access, the public ones are only those of the sign-in, autoconfig, MTA-STS and the webmail, every
menu entry asks for the same permission as its route) and the check in front of every route for
every role: 302 and 401 without a session, 403 for a mailbox's password, a queued message, a
mailbox's webmail, a service, the reboot, the vault, the firewall; the body put back in place for
the handler; the changed role holding at once; the removed administrator out; the refusals in the
log.

**RootChannelTest** — the channel between the two parts of the separated panel, without a database: a request goes and comes back the same; the
headers outside the short list (Cookie, X-CSRF-Token, Authorization, Host, the proxies' ones) never
pass; a field out of shape refuses the whole request (".." or an encoded dot, an unknown method, a
client address that is not an IP, no administrator or session, a body over the limit); the socket is
0660 and a connection from another user gets nothing; the in-memory exchange enforces the declared
length, HEAD has no body, and a handler that answers nothing or throws gives a 500.

**ServiceStateTest** — whether a service runs, as the pages show it: `ServiceState.running`, used by the dashboard
(`/api/status`), ClamAV's page, the resolver's and fail2ban's, with a fake service(8) that answers as rc.subr does.
Until 14/12/2026 four copies: the dashboard and fail2ban's page showed a stopped service as running (rc.subr says
"redis is not running." with exit 1, and they took any output with the word "running"); all four read the output to
its end before their 5 seconds began, so a status that hung held the request as long as it hung; and the dashboard
wrote a line in the panel's log for every service at every refresh (1,631 on the VM). Now `service NAME status` must
exit 0 within 5 seconds (measured on the VM: the dashboard's eight services and fail2ban exit 0 when they run). The
fake: running, stopped, an unknown name; a name of another shape (`../../tmp/x`, an option, empty) is not even asked;
nothing written for these; a status that hangs 30 seconds is not running after the timeout, with one warning naming
it. No line of the panel's code decides from the word any more (the check finds a sample). Then the machine's real
service(8), read only: postfix, dovecot, nginx and fail2ban running when their process is there. As root on the VM.

**SeparatedPanelTest** — the two parts together, in one JVM with the test MySQL: a WEB_PART server on
a port, a ROOT_PART server without one, the socket between them. The sessions of the previous start are
closed once, before the web part starts: who signs in while the root part is still starting stays in. A signed-in API reaches the root
part with who asked and never the cookie, the token or the CSRF token; what the web part refuses (no
session, no CSRF token, no permission) never reaches the root; the account API stays in the web part.
Then requests forged on the socket, as a broken-into web part would send them: a viewer's session
asking to create an administrator gets 403 and creates nothing, someone else's administrator id or a
revoked session 401, a public route, a page or the account API 404; the role is the database's. A
Set-Cookie from the root never reaches the browser, and with the root gone the web answers 503. The
routes the web part serves by itself (domains, mailboxes...) never reach the root, and the root refuses
them on its socket; its one operation, mail-folders, is refused to a viewer, with GET, with a body,
without a live session, and an operation that is not in the list.

    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.RootChannelTest
    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.SeparatedPanelTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelSeparationTest
    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.SecretsSplitTest

**SqlCatalogTest** — the panel runs only the SQL of its catalog (SqlCatalog):
every statement is a fixed text; the guard (CatalogGuard) refuses any other text by every way one reaches
the driver; from the project folder, no SQL outside the catalog and every JDBC call gets a catalog
constant; the web part's list, and its procedures: one for every MySQL statement of the list, with the
session first and then the same parameters, bound to the session save the public ones, the idle time of
WebSessions, no DKIM private key and no password hash or copy out of the database save Show password's two.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.SqlCatalogTest

With the test MySQL and `-Dmysql.root=yes` its part 5 ends by dropping `'daemoxcp_mail'@'127.0.0.1'`, the user the
other MySQL tests sign in with: in a series, run it last (on 18/11/2026 the tests after it all said "connected to
MySQL as the panel user: FAILED").

**UtcSessionTest** — the panel's MySQL sessions in UTC (CatalogGuard.utcSession, UtcSession, 12/12/2026). Found on
the upgrade VM: every URL said `serverTimezone=UTC` while the session stayed in MySQL's zone (`SYSTEM`, Europe/Rome),
so the dates MySQL writes read an hour late in the pages and the dates the panel writes went in an hour early. Pure
part: every MySQL URL gets `connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true` and loses its other time
zone options, SQLite's stay as they are; a zone is UTC all year only when winter and summer both give midnight; in the
sources the panel calls DriverManager in one place, the guard's, with the UTC session (the web part's openRoutines
too). With
`-De2e.vm=yes`, on the suite's test MySQL as its root (`-Dmysql.port`; without it, the server's MySQL as root), in a
database of its own (`e2e_utc_session`, dropped at the end): a
connection of before writes winter and summer dates as the panel did, the bug shown as it was, the guard's connections
at `+00:00` (with its URL also after a killed connection comes back), a session not in UTC refused, UtcSession moving the six dates
of before through the catalog and leaving the one written after the start, the mark saved, a second run that moves
nothing.

    java $P -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.UtcSessionTest

**WebRoutinesTest** — the web part's own MySQL user, on the test MySQL as
its root. The migration (WebDbAccess): the locked owner of the procedures, the 40 procedures, the web
user with EXECUTE on its 39 and nothing else, the role permissions, its password in the web's secrets
file and the panel user's moved to root's; a second run changes nothing; a dropped procedure, a table
privilege given by hand, a changed password, an unlocked owner are put back. The web user by itself: no
table, no helper, no DDL; the public procedures answer; the others need a live session (not expired,
not idle, administrator active) whose role allows it; only the settings the web reads. The web part's
connection used like the handlers use it: the same answers as the panel user's, new ids, rows touched,
a transaction of four procedures, no DKIM private key, a viewer and an operator stopped where their role
stops, the session check of every request. Planting a procedure that ignores the role makes it fail.

    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.WebRoutinesTest

**VaultKeysTest** — the asymmetric vault of the mailbox password copies, as root
in a test folder: the key pair generated once, the private key only in root's secrets file and the public one in
the web part's, a lost or wrong public key written again from the private one; a copy is "v2:", different every
time, opens back, and does not open with one byte changed or with another pair; as the web part it encrypts but
decrypts nothing and exports no key; a copy of before (master.key) still opens; with the test MySQL, in a database of
its own, the copies of before encrypted again at start (the second time nothing) and a rotation that keeps the
previous private key. A vault that decrypts outside root, or a private key not kept to root's file, makes it fail.

    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.VaultKeysTest

**MailDbUsersTest** — Postfix and Dovecot with their own MySQL users, without MySQL.
The connection read from the files exactly as the installer and both Dovecot versions write them, rewritten
changing only user and password; files the panel did not write (another host, database or user, a setting twice, a
continuation line, quotes) not read as the panel's. The switch with fake services in a temporary folder: the new
user in every file, the mode kept, a second run touching nothing; postmap failing after the change, a Postfix
reload failing, Dovecot's lookup failing, MySQL not seeing Dovecot's new user, doveconf refusing, a Dovecot reload
failing each put that service's files back byte for byte; a map that already fails, Dovecot not running, a file of
someone else and a symbolic link are left alone.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MailDbUsersTest

**MailDbUsersMysqlTest** — the same users on the test MySQL, as its root: both host names, only their columns and
no table, database or global privilege; a second run changes nothing. Each user over its own connection: the lookups
of its files give the right rows; the password hashes, the vault copies, the DKIM keys, the administrators and every
write refused. An extra table or global privilege taken away, a column given again (and really readable: MySQL 8.4
needs the privileges reloaded), a changed password set again. The whole migration with fake services: the user and
password written in the files really enter MySQL; with MySQL root refused the files stay as they were.

    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MailDbUsersMysqlTest

**UpdateManagerSqlTest** — the update manager's questions to MySQL through JDBC, on
the test MySQL: every statement it uses answers as the mysql client did (one row per line, the columns separated by a
tab, "" when MySQL refuses), as the panel's user and as root; an address with a quote is a value and finds nothing;
the panel's user cannot read MySQL's accounts; a text outside the catalog and a wrong password give "".

    java $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.UpdateManagerSqlTest

**MysqlRootTest** — MySQL's root password (MysqlRoot), as root on the VM with `-De2e.vm=yes`: a throwaway MySQL of
its own (root without a password, as on the servers installed before) and a secrets folder of its own, set before
anything else. The mysql client gets only statements of the catalog; the repair sets the password through JDBC (host
and password as parameters), then root does not get in without it from the socket or from TCP; the second time it
does nothing; a password set by hand is never replaced; two root accounts are fixed; with a secrets file that cannot
be written MySQL is not touched.

    java -De2e.vm=yes -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.database.MysqlRootTest

**RoundcubeDbUserMysqlTest** — the webmail moved to its own MySQL user (RoundcubeDbUser) against the test MySQL as its
root: the catalog statements run by MySQL, the privileges read back with SHOW GRANTS,
a small fake webmail that writes its session into the real session table. It succeeds (roundcube with everything on
its database and nothing else, the panel's user without it from both hosts); php-fpm with the old configuration and
something still entering as the panel after the revoke go back (the panel gets its database again, roundcube
dropped); the scripts of before get their old password back on a fault; a roundcube account with more, or a panel
with only part of the database, are left alone. A way back that forgets the panel's privileges makes it fail.

    java -Dmysql.port=33062 -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeDbUserMysqlTest

**PanelDbPasswordTest** — the password of the panel's MySQL user changed once (finding 232): on old servers it sat for
years in Roundcube's config.inc.php. Against a fake MySQL with a primary and a secondary password per account (RETAIN
CURRENT PASSWORD, DISCARD OLD PASSWORD, 127.0.0.1 landing on localhost) and the real PendingDbPassword.settle: the
change (both local accounts, the old password refused, another host's account untouched, the copies rewritten, the
state "done" without any password in it, nothing the second time); what does not start and changes nothing (done
already, no password, an installation's password waiting, MySQL not answering, the password still in a service's file,
a second password not ours, a short new password); RETAIN refused or MySQL not taking both: back to the old password
alone, then done; DISCARD refused: finished at the next run; killed before any RETAIN, after the first, before the
panel adopts: the next start always ends with one password, the panel's, not the old one; putting MySQL back failing;
the file helpers (a service file blocks, a backup name, a link and the copies do not; a copy gets the new password with
its mode minus others); MySQL errors reduced to their code. Any user, no system.

**PanelDbPasswordMysqlTest** — the same against the test MySQL as its root, with the real catalog statements and logins:
a test user `pdptest` with two local accounts; the change (the new password gets in, the old one gets 1045, no second
password in mysql.user, nothing the second time), RETAIN refused on localhost (back as it was), and killed before the
panel adopts (settle adopts the new one, the run finishes it). It refuses port 3306 and drops `pdptest` at the end.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelDbPasswordTest
    java -Ddaemoxcp.mail.mysql.port=33062 -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelDbPasswordMysqlTest

**RootDistrustsDataTest** — the root part does not trust the names it reads from MySQL, which the
web part can write. Names planted straight into MySQL, as a
broken-into web part would: SafeNames' shapes; DKIM key paths with ".." or a quote refused; Sieve with
a mailbox ".." refused and nothing written (as root); the mail configuration script leaving out a
domain with a command in its name and a mailbox "..", the good ones between quotes and sh -n happy
(test MySQL); the certificate's DNS challenge check not running a command planted in the saved
record name (test MySQL, as root). With the jar before the fix both planted commands reached root.

    java -De2e.vm=yes $P -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.RootDistrustsDataTest

**RootGateTest** — the root part's closed list (RootGate), before any handler: routes and methods, the
shape of every value (control characters, field names, lengths, nesting), the strict shapes of the
fields that end up in commands and configurations (a host name starting with a dash, an IP with a
command after it, jails, ports, packages, services, countries, logs, PEM blocks with something else
inside); from the project folder, every call the pages make to a root route (in the pages' `.js` and `.html`) uses a
method in the list.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.RootGateTest

**WebPartShellTest** — in the web part Shell runs no system command except dig, sendmail, postconf -h
and hostname: the root part's commands are refused through Shell.run, Shell.runShell and applyPath, the
web part's own pass.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.WebPartShellTest

**HeadRequestTest** — HEAD on the real server, without MySQL. Before, every handler sent the body's
length and then wrote the body: Java's HTTP server logged a warning for the length and refused the
write, and the sign-in page logged it as SEVERE (seen on the real server with one `curl -I`). Now a
HEAD is a GET without a body for every filter and handler (HeadExchange): the sign-in page, a script
of it, a Font Awesome file, a protected page (sends to the sign-in like the GET), an API without a
session, a wrong Host; each with the GET's status, no body, the GET's length in Content-Length, and
nothing logged. With the jar before the fix it fails.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.HeadRequestTest

**PanelSeparationTest** — the root part's preparation: a user daemoxcp_mail that is not the panel's
(another comment, home or shell, a password, uid 0, another group, other members in the group) is
refused with its reason; the daemon(8) line; as root on the VM, a folder opened to the web part is
0750 root:daemoxcp_mail with its data files 0640, every other file only root's and back in root's group,
and a symbolic link where a data file should be is refused.

**separation-service-test.sh** — the separated panel as the real service on the VM, as root, with
the jar to test installed in the panel folder and the compiled tests in a folder of root's that daemoxcp_mail can
read, with nothing in it writable by anyone else (root runs them too; the test refuses another folder):

    T=$(mktemp -d /var/tmp/sep-tests.XXXXXX); cp -R <compiled tests>/. "$T"; chown -R root:wheel "$T"; chmod -R go-w,a+rX "$T"
    HOST=<the panel's name> sh tests/separation-service-test.sh /home/panel "$T"

Who runs what and who listens (the web part as daemoxcp_mail on 2096, the root part on no port), every
shared file's permissions, what daemoxcp_mail can and cannot read or write, a sign-in with a console code
and the API through the web part, the routes the web part serves by itself (a test domain and mailbox
added and removed, their mail folders made by the root part as vmail, the password read back from the
vault by the web part), requests forged on the real socket, a second start with no DONE and no WARNING; then the planted faults, each put back: the user daemoxcp_mail someone else's, the jar
unreadable by daemoxcp_mail, the web part killed every time it starts (three times the panel does not start, says why in
its log and leaves nothing running), MySQL stopped (the panel starts, its page says so, and it starts again by itself when
MySQL is back), no administrator (`/setup` says how to make one, and one made meanwhile signs in without a restart), the
root part killed with -9 (the next start stops the web part left behind). In all of it root is never on port 2096.

**CsrfFilterTest** — the CSRF token checked once for all the routes (the filter of
SSLMailServer.context), on the real server. Twenty-five authenticated routes accepted POST without
asking for it; the probe is one of them, /api/postfix-aliases-health, with an action the handler
does not have, refused without touching anything: without a token 403, with the X-CSRF-Token header or with the csrf_token
field it reaches the handler, which reads the same body; a wrong header wins over a right token in
the body; without a session the handler answers (401); GET and the routes used before signing in
are not touched; every refusal in the audit log. A POST to /api/timezone-diag, with the token, is
refused by the handler (405): since 12/12/2026 it only reads the clocks.

**english-pages-browser-test.js** — the translated pages in Chromium, IN ENGLISH, with a simulated
server that answers every API plausibly (and in English). For every page: the scripts run without
errors, <html lang="en">, and the visible text after the scripts have filled the page, plus title,
aria-label and placeholder, has no Italian words left. For the DNS page a domain is chosen, the
check, the time diagnostics and the autodns, autoconfig and MTA-STS tabs. Every API the page calls
must have a simulated reply: an unknown call still gets `{ success: true }`, but the page fails. A
bare reply hides the fields the page reads, and the error that follows looks like the page's fault
(Settings and `GET /api/ssh-keys`, red from #116 until it was added; finding 194). On the Security page the Fail2ban
checks answer a second time with a jail that could not be read (finding 200): the reason and what to do, no "if you
do not fix it", no fix and no "fix all", "Not everything could be checked" on top, and "not checked" in words.

**pkg-simulation-test.sh** — the simulation on a COPY of pkg's database, against a fake pkg that
keeps the "locks" as files in `$FAKE_DB/locked`. It shows that the unlock happens in the copy and
not in the real database, that the protected dependencies named by pkg are added only if they can
be unlocked, and that the copy disappears at the end (the `simulation` mode of PackagePlanTest);
then the family twin, protected mysql84-client and postfix-mysql to upgrade, in its two cases
(`family-new-catalog`, `family-real-conflict`).

**MtaStsOldLogicTest** — the classification logic as it was before the fix, put in front of the
same two cases. It serves to show that MtaStsTest's checks are not decorative: here they must fail.
If one day this one passes too, it means the test is no longer verifying anything.

**RoundcubeUserTest** — Roundcube from php-fpm's `www` pool (nginx's user) to the `roundcube` pool
(RoundcubeUser.migrate), in a folder of `/var/tmp` with real files, owners and permissions and with
fake php-fpm, nginx and webmail; the fake php-fpm, reloaded, runs the pools it finds in the files.
For every step that can go wrong a planted fault (php-fpm -t, nginx -t, the two reloads, the www
pool that stays, the webmail not answering, a file with `chflags schg`), and the migration must put
EVERY file back as it was, compared with a picture of content, owner, group and permissions. Then
the refusals, the link put in `logs` (not followed), the second time, the drifts (Roundcube updated
putting `logs` back to `www`, php84 copying `www.conf.default` again) and the install
script. It touches real owners and creates the `roundcube` user: **as root, on the VM**.

**RoundcubeShellValuesTest** (VM: curl, keytool) — what the webmail gives the root part's commands. The stylesheet
check of the Updates page (`RoundcubeDiagnostics.testCssAsset`) reads the webmail's page, written by Roundcube's PHP,
and asks for its first stylesheet: a small HTTPS server of the test plays the webmail, with a certificate keytool makes
for it. A stylesheet it serves gives "200 text/css"; a link to another address (or without https) is not asked for, and
the answer names it: root does not fetch whatever address the page names; a link holding `';touch`, `$( )` or backticks
is asked for as it is and runs nothing (on the sources before 14/12/2026 the three commands ran as root). Then the webmail's database user,
database and host, which go into mysqldump's command text: plain names pass, a semicolon, `$( )`, a space or nothing
do not (`RoundcubeUpdate.dsnRefusal`, asked by the real copy and now by the preflight's test copy too).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeShellValuesTest

**PythonReferenceNamesTest** (VM, root) — the Updates page's Python leftovers (`PythonTransition.interpreterReferences`)
look with grep for the files that still run an old interpreter, in folders that others than root write (`/home`,
Roundcube's temp folder). Four files of the test under `/home` run a made-up Python 3.99, named with a semicolon,
`$( )`, backticks and a new line: no name's command runs, and each file is reported by its exact name, runnable or not.
On the sources before 14/12/2026 the three commands ran as root and the new line made two names of one.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PythonReferenceNamesTest

**AcmeUserTest** — acme.sh of earlier versions away from `/root/.acme.sh` (AcmeUser.migrate) in temporary
folders, with fake pkg and cron and a fault for every step (the package that does not install, the cron that cannot be
read, written, or is written and ignored, `/root/.acme.sh` that does not move): its line out of root's cron, the folder
renamed byte for byte and never copied into acme's home, everything put back on a fault. And the HTTP challenge's door:
port 80 answering `TOKEN.THUMBPRINT` for a base64url token and nothing else (paths, methods, a busy port), with no file
read. **As root, on the VM.**

**AcmeShTest** — acme.sh run as `acme` (AcmeSh) with a fake acme.sh: the command (chroot to acme, `env -i`, its folders
and the server), the user, groups, home and the two variables it gets, exit 3 passed back; an output past a megabyte and
a run past its time stopped with every process they started; the chain and acme.sh's saved file read as acme with
`head -c` (a link planted in acme's folder, a file over a megabyte: nothing read); acme's own old key removed as acme,
the target of a link untouched; nothing runs while acme.sh is still in `/root`; the real `acme.sh --version`. Wants the
`security/acme.sh` package. **As root, on the VM.**

**AcmeKeysTest** — the certificate's key made by root at every order (AcmeKeys): EC P-256, in root's folder (700, the
key 600), its request in the folder acme reads (root:acme 750, 640) with every name; acme reads the request and not
the key; the key read only when it is a file of root's alone (a link, a second name, another owner, too big: not read);
the folders put right, a link in their place refused. **As root, on the VM.**

**AcmeOrderTest** — acme.sh's output read for the TXT records of a DNS order (AcmeOrder): only names of the order with
the prefix, only values of a challenge's shape, duplicates and case folded; anything else refuses the whole output. Pure.

**AcmeDnsTest** — the challenge's records written by the panel at Cloudflare (AcmeDns), against a Cloudflare in memory:
each name's zone at whichever account has it; each record remembered before it is written, so the next start removes
what a stopped run left, even a record whose answer was lost; removed only when Cloudflare shows the order's name and
value; entries planted in the settings dropped, never acted on; every name server polled for the value. Pure.

**MailCertificateTest** — the mail certificate checked and installed (MailCertificate) with certificates made by
openssl: names, dates, the key (EC and RSA), a root the system trusts; the install in a folder of the test's with modes
and owner, the previous files kept and put back byte for byte when the services refuse the new ones; a file there that
is not root's own (a link, a second name, another owner), a folder that cannot be written (`chflags schg`), a folder
that is a link: nothing written. **As root, on the VM.**

**AcmeManagerPebbleTest** — the orders end to end with the real acme.sh as `acme` against Pebble (Let's Encrypt's
test server) and pebble-challtestsrv, built in `/root/acme-bench`: installing acme.sh from the page (a wrong address
refused before anything runs; the account registered, the address kept, acme.sh's log rotation written); port 80
answered by the panel; the port in use; a
root the system does not trust; the services refusing the new certificate (the previous one back, the new one offered
and installed after the fix); Cloudflare's records written, seen, removed, the token never given to acme.sh; a record
that never shows; the renewal's choice; records by hand in two steps; one order at a time; a certificate pasted by hand;
records left by a stopped run; the ACME log; the automatic renewal. It touches no file of the services, and puts
acme's home back as it was (its entries, account.conf byte for byte, acme.sh's log cut back to its length). Never
together with another bench user. **As root, on the VM.**

**AcmeLogTest** — acme.sh's own log rotated (AcmeLog), in a folder of the test's: the package's newsyslog file as
installed rotates nothing; with acme.sh installed the panel's file is written, root's 644, and newsyslog reads it
(acme.sh's log, 14 kept, bzip2, no error); the second time nothing; the package's line turned on by the owner removes
the panel's file; a comment or another log's line rotates nothing; a link, a second name or a file changed by hand in
its place is replaced, what a link named untouched; acme.sh not installed removes the file (newsyslog stops at an
unknown owner); the daily round writes it again, not while a restart is scheduled or unknown. **As root, on the VM.**

**ServiceUsersTest** — the check of who runs every service (ServiceUsers.examine) on the VM's `ps`
output before and after, with a planted fault for every warning and the cases that must NOT warn
(Postfix's `local`, Dovecot's `auth`). Dovecot's `anvil` as root warns on 2.3 and not on 2.4, which needs it to reach
every session's process (measured on the VM, finding 213); `auth-worker` as root warns on both. And what every user of
a service does (finding 228, the owner asked for it on 15/11/2026): the processes of each user by a short name (Dovecot:
root master/log/config/lmtp, dovecot anvil/auth/auth-worker, dovenull imap-login, vmail imap; Postfix: root master and
local, postfix the rest; the panel's root part and web part; mysqld and mysqld_safe, not sh), root first on the page,
sievec listed although it runs only when rules are saved, and a sentence in both languages for every user the panel
installs (none for a user it does not know). It calls nothing.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.RoundcubeUserTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeUserTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeShTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeKeysTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeOrderTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeDnsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.MailCertificateTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeManagerPebbleTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AcmeLogTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ServiceUsersTest

**ErrorTextTest** — what an exception says to the page (ErrorText, finding 231). The routes used to put
`e.getMessage()` of any exception in the answer: a MySQL duplicate showed the table and the key, a missing file its
path. Now only an error already translated for the page passes: ShownException (and ShownException.Argument, an
IllegalArgumentException, both TranslatedError) and PasskeyException's key. Any other exception, also an
IllegalArgumentException or IllegalStateException with an English text written in the code or wrapping another one,
an IOException with a path, an SQLException naming a table, a NullPointerException or no message give the generic
text, with one WARNING line in the log carrying the route's method and the exception; a MySQL duplicate (1062, also wrapped) says "it
already exists" without the key. Then in the sources: no route answer of SSLMailServer or of the classes of its
handlers (CLASS-SPLIT.md stage 2; it fails if it finds fewer than 15 files), and no "success" answer of a class of
`system` (UpdateManager and the classes split out of it, stage 1), puts `getMessage()` by itself. It calls nothing; run
from the project root (it reads `src/`).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.ErrorTextTest

## The panel's emails

`PanelMailTest` tests the envelope (sender, subject in RFC 2047, quoted-printable, headers) and the
content of the report and of the codes in both languages, without touching the system; on the VM
it also checks that the server's name comes from Postfix and not from hostname(1). With
`-Dpanelmail.dump=<folder>` it writes the composed messages as `.eml`, to open in a mail program.

`PanelMailE2ETest` sends real mail: the report and the three code emails, through Postfix's
sendmail, to a mailbox of the server; then it finds them again in the Maildir and checks the
message as it arrived. The report goes out only from a chosen sender: the test saves the test mailbox as the
sender in a database of its own (`panel_mail_e2e`) on the suite's test MySQL, never the panel's, and checks that the
report came from it; without the test MySQL, or without `-Dpanelmail.to` and `-Dpanelmail.maildir`, it says what it
needs and exits with 2. Only on a test machine, with `-De2e.vm=yes`:

    java -De2e.vm=yes -Dpanelmail.to=alice@rehearsal.test -Dmysql.port=33062 -Dmysql.user=... -Dmysql.password=... \
         -Dpanelmail.maildir=/var/vmail/rehearsal.test/alice \
         -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelMailE2ETest

The copies of the messages go to `-Dpanelmail.copies=<folder>`, or without it to a folder made for the run, which the
test names.

**PfListTablesTest** — the allow and block lists of the Firewall page in pf. Found walking every function of the
0.9.0 panel (18/11/2026): the last address taken off a list stayed in pf until a restart, because an empty list was
written as `table <x> persist` with no braces and pf keeps a table's contents when the anchor is loaded again with
such a line. The line of an empty list is `{ }`; on the VM, as root (`-De2e.vm=yes`), the real pfctl in an anchor no
rule uses: loaded again as an empty list the table is empty, with the line of 0.9.0 it keeps the address. Since
27/12/2026 also the country lists just downloaded (`loadNewLists`): which files an anchor reads; in the test's own anchor
a list written again on the disk is in pf after it, one pf cannot read is said and the addresses of before stay.


**TestWorkTest** (VM, as root) — `TestWork`, the folders of the tests that run as root: `newOwnDir` makes a folder
of root's, 0700, and takes away a link left at its name without touching what it points to; `ownDir` refuses a folder
open to others, one of another user, a link, a file; `rootsOwnFile`, for a file root runs, takes only a regular file
of root's that neither its group nor the others can write. Elsewhere it says so and exits with 2.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.TestWorkTest

**SsoPluginFilesTest** (VM, as root) — the webmail's sign-in plugin as `RoundcubeSsoManager.writePluginFiles` writes
it, in a plugins folder of the test's own: the folder root's, 0755, the code 0644, the configuration (the tokens' key
and the vault's) root's and of the webmail's group, 0640, each with its owner and permissions from the start; a link
at the configuration's name is replaced and the file it pointed to stays as it was; the plugin's name a link, a plugins
folder others can write, a plugin's folder of another user: refused, nothing written. Until 14/12/2026 the files were
written with the process's umask and closed afterwards by chmod and chown, which followed a link.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.integration.SsoPluginFilesTest

**RspamdControllerCallsTest** — what the panel asks Rspamd's controller: the statistics read from `/stat` with the
controller's password (none sent while there is none yet), a refusal or an answer that is not JSON give none rather
than zeros, a controller that accepts and says nothing is given up after the read limit (until 15/12/2026 there was no
limit, and the statistics page and the home page's report waited for ever), and the ping the same. In the sources: no
training, scan or fuzzy call left in RspamdManager (the training counted only a 200, while the controller answers 204
when it has learned: it always said "failed", and no page used it), `/api/rspamd` reads only, in the route and in the
root part's list, and every `openConnection()` of the panel sets both limits and every `HttpRequest` its timeout. The
statistics page's "Marked as spam" and "Marked as ham" count what SpamLearner teaches from the users' own moves:
SpamLearningTest counts them by kind, ResetDatabaseTest checks the start's migration that lets `trained_by` be empty.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.integration.RspamdControllerCallsTest

**PanelLogRotationTest** — the panel's two logs, `panel.log` and `panel-web.log`, set aside past 10 MB while it runs
(PanelLogRotation), not only at the next start: on its own files, a link and a FIFO refused without being opened, the
copy whole, root's and 0600, in place of the earlier one, the log emptied, no temporary file left; a real daemon(8)
printing 400,000 numbered lines while the log is set aside about 20 times: every line whole and in order, no zero byte,
none missing inside a copy, a median of at most 30 lines lost at a truncation; started by RootPartStart, not by the
SSLMailServer the tests build. As root on the VM (part 3 needs daemon(8)).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PanelLogRotationTest

**DocCommentsAttachedTest** — every doc comment of src/main/java, tests and tools stands above the member it describes:
on 15/12/2026 63 in the panel, two in the tests and one in tools stood above another doc comment, left behind when
their member was moved elsewhere, often to another class, and javadoc attached them to nothing. An orphan is a doc
comment followed, past blank lines and line comments, by another doc comment, the class's closing brace or the end of
the file; text blocks are not read. The check fails on samples first. Anywhere (it only reads files).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.DocCommentsAttachedTest

**DnsRecordsCheckTest** — the DNS page's verification (DnsRecordsCheck.verifyAllRecords) against a stand-in dig that
answers from a table, with the server's addresses, the address family and the MTA-STS reading chosen by the test: until
15/12/2026 nothing ran it. The rules alone (the SPF mechanisms that pass, in order and up to the first "all"; ip6
prefixes; the addresses in a dig output, never looked up), then the rows: A and AAAA past a CNAME or as a second
address, another address named without the CNAME's target, the server's address unknown; a null MX alone and next to
the server's; the SPF by family, an ip4-only record red when mail leaves over IPv6 too, a refused ip4 and an mx after
-all red; IPv6 only with the IPv4 reverse DNS shown but the page green and the AAAA in the score in place of the A.
Planted (the first line compared as text, the null MX not recognised, the IPv6 left out of the SPF, the qualifiers or
the "all" ignored, the IPv4 reverse DNS counted with IPv6 only, the A in the score, short IPv4 forms, dig asked
directly, ip6 prefixes compared on half the bits, an mx not covering every address, no address read as "not
authorized"): each red. Part 1 anywhere; the rest needs `-Dmysql.port`.

    java -cp "tests:target/daemoxcp-mail.jar" -Dmysql.port=33062 org.daemoxcp.mail.security.DnsRecordsCheckTest

**ErrorCallerNamesTest** — every name an error line carries (`ErrorText.detail("...", e)`, `ErrorText.forPage`) is
found in the file that writes it: a class, record, enum or interface declared there, a method declared there, or
`Type.method`, always as a literal. The name is there to find the line's code from the log; on 15/12/2026 59 of them in
30 files named the class the class split had moved their code out of (UpdateManager, DkimManager, PeriodicReport,
Fail2banManager, DnsRecordsGenerator, PackagePlan). The check fails on samples first; on main before the fix it found
the 59, and one old name put back is red with its file and line. Anywhere (it only reads files).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.ErrorCallerNamesTest

**UnusedImportsTest** — no source imports a name it never uses, in `src/main/java`, `tests` and `tools`. An import is
used when its simple name appears as a word anywhere else in the file, comments included (a Javadoc link needs its
import): generous, so it misses some and never reports one wrongly; imports with "*" are not checked. On 15/12/2026 it
found 65: 42 in the panel's sources, 29 of them in SSLMailServer, left there by the class split when its handlers went
to their own classes, and 23 in the tests and tools. The check fails on samples first; one unused import put back is
red with its file and line. Anywhere (it only reads files).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.UnusedImportsTest

**AddressBansTest** — the bans by hand of the Fail2ban page (AddressBans, Fail2banBans.ban and unban), each for as long as it
was asked: the file, pf's table, the panel and the webmail together; the end by the clock; the file of before
28/12/2026, whose bans go on for ever, and one changed by hand: only the line that changes is written again; pf or the
web part that does not follow is put back at the next look; sixty bans at once while the look runs; fail2ban's list with
its times; who must not be banned. As root on FreeBSD also a real pf table: one line pfctl cannot read and it refuses the
list and with it all of pf.conf. Files, a clock and a table of its own.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AddressBansTest   (VM, as root)

**BanListTest** — the list itself, text in and text out: the addresses and networks it takes, in the one form it keeps, what
it says of the others, the notes, the ends, the lines of a hand. Anywhere.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BanListTest

**TerminalPrintsTest** — the panel speaks through its logger, never by printing: `System.out`, `System.err` and
`printStackTrace()` only in the classes that talk to the person at the terminal (Main, ConsoleCommands,
ServerInstallation, RootPartStart, WebPartMain and the console's `gui` folder). The service's output goes to panel.log,
so a print reached the log, but without the time and the level of every other line. On 16/12/2026 there were 60 in 14
classes of the service: "Error updating MySQL password" with no date, an "[EXEC] Exit code" for every service command,
two yellow lines with their escape codes, stack traces. The texts stayed the same, so whatever reads them in the log
still finds them. Two prints stay on purpose, checked still there: MailDatabase tells the person at the console that
MySQL does not answer (DatabaseLogsTest). The terminal's colors (Main.ANSI_*) are on only at a terminal: started as a
service, every start wrote four colored lines into panel.log. The check fails on samples first. Anywhere (it only
reads files).

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.TerminalPrintsTest

**ServerPartsTest** — what the parts split out of SSLMailServer (CLASS-SPLIT.md, stage 4l) guard by themselves,
behind the routes' filters, which no test of a whole request reaches: the audit line (a line break, a tab or a quote
in any field never writes a second line, which Fail2ban would read as an event of its own: a forged LOGIN_FAILURE
bans the address it names); a page without a session sent to /index, and with one a path that is no page route
answered 404; the files of /fa and /vendor only from their closed list (a folder of the jar, "..", another folder:
404); the panel's TLS from PEM presenting every certificate of the chain, made by openssl (a CA and a certificate it
signs) and read from a handshake. The handlers are called with the root channel's exchange, as the root part calls
them. Six faults planted in the parts, which every other test let through, are red here. Root on the VM.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.ServerPartsTest   (VM, as root)

**Fail2banBackendTest** — fail2ban reads every line of its logs: every jail on the polling backend. On FreeBSD 15
fail2ban's "auto" backend means pyinotify, which stops reading a log for good when lines keep coming while it reads:
3,000 lines written one by one over a few seconds were read up to line 272 and nothing after them (the same lines
in one write, or without a pause, it reads whole: it is the stream). On the production server the public jail went
blind that way on 18/11/2026 and missed some 115,000 failed requests in four weeks. The test checks the panel's
backend file and the change of its jail in jail.local (texts, then files in a folder of its own: written, not
again, an older one rewritten, one without the panel's first line left alone, permissions kept); the configuration
fail2ban would load and the running jails (the backend fail2ban-client stats gives for each), every one on
polling;
and a stream of 3,000 lines on a jail of its own, added to the running fail2ban with the backend the configuration
gives the panel's jail, watching a file of its own, then one line, then three: all counted. Against the
configuration before the change it is red (272 of 3,000); six faults planted in the setup, each deployed from the
configuration before, are red. Root on the VM, fail2ban running, the panel started with this jar.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banBackendTest   (VM, as root)

**Fail2banRecentBansTest** — the security page's latest bans (`Fail2banBans.recentBansIn`), read from a fail2ban
log the test writes: every jail, those with a hyphen in their name too (until 16/12/2026 the name was read with
`\w+`, and on the production server nearly every ban was in postfix-auth or the panel's jails); bans from the whole
log, not its last 500 lines (where a line for each failure found pushes them out: 6 of 1,161 on the production
server); newest first, as many as asked; "Restore Ban", "already banned" and an address followed by anything else
left out; after newsyslog rotated the log, its copies too when the log holds fewer than asked: `.0` as it is, then the
older ones compressed (bzip2, gzip, xz, zstd) in turn, until there are enough or a copy is missing or a link (until
16/12/2026 only `.0`: 12 bans of 20 on the VM's page after a rotation), all through zgrep. On FreeBSD, on
the VM with the others.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banRecentBansTest

**Fail2banClientTest** — fail2ban-client's refused connections tried again (`Fail2banClient`), and no answer never
shown as a value. fail2ban listens with a queue of one connection: the fail2ban page asks six things of every jail at
once, and 22 answers of 480 were fail2ban-client's "Connection refused", shown where a number goes. The source: no
fail2ban-client run outside `Fail2banClient`. The texts measured on the VM told apart: the refused connection, the
other socket errors, fail2ban's own errors (a jail that does not exist is an answer). A socket of the test's own that
refuses every connection: tried again with growing waits, then an exception with the page's text (from the manager's
client too); no socket: the exception at once; a link that refuses and then points at fail2ban's socket: "pong";
while fail2ban does not answer the pf check calls it a pause of fail2ban's, the status shows the fault, a jail's live
state is not a success and names it in the request's language. Then every jail's live state at once, 30 rounds: no
value is an error.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banClientTest   (VM, as root)

**Fail2banOpenConnectionsTest** — a banned address's open connections closed, to its jail's ports
(`Fail2banOpenConnections`). pf reads a rule when a connection starts: a ban stopped only the new ones, and an IMAP or
SMTP session already open went on trying passwords. The two files, in a folder of the test's own: the program (root's,
755) and `action.d/pf.local` (644) written, not again when the same; someone else's left. fail2ban reads that pf.local
on a copy of the VM's configuration: every pf jail bans with fail2ban's own command, then the program with the
address, its ports and protocol in quotes. The program with a pfctl and a sockstat of the test's own: only the
address's connections that came in, to the jail's ports, with the ban's protocol; never one to port 22, to a port of
sshd's configuration or to one sshd listens on; an address that is not one, nothing run; always exit 0. On the server
after the panel's start: both files there, every running pf ban runs the program, the jail's status and the pf check
read the ban as before. For real: a second network stack (a vnet jail with an epair, an address of 198.51.100.0/24)
holds an IMAP and an SSH connection open; dovecot's jail, then recidive, ban it: the IMAP connection is gone and gets
no answer, the SSH one is still there and answers. All undone after.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banOpenConnectionsTest   (VM, as root)

**Fail2banWebFiltersTest** — what each jail's filter counts, measured with fail2ban-regex on lines as Roundcube, Rspamd,
Postfix and Dovecot write them. Until 27/12/2026 a wrong password tried on the webmail or on Rspamd's page was never
counted, and two of the levels the page offered for Postfix ("Medium", `postfix[mode=more]`, and "DDoS") left the wrong
passwords out. The webmail: every form counted against the client's own address, whatever the user name says; the earlier
filter counted none. Every level the page offers (read from `jail-configuration.js`) counts a wrong password, and what the
page says beside it. At the start: the webmail's filter written as `roundcube-auth.local`, beside the package's file and
never over it, the panel's earlier Rspamd filter replaced, `mode=more` turned into `mode=extra` in the postfix-auth section
only, with a copy; all once; an administrator's own left. Root on the VM, from the folder that has `src/`.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banWebFiltersTest   (VM, as root)

**BannedVisitorsTest** — a banned address refused by the panel and the webmail themselves (`BannedVisitors`), because behind
Cloudflare's proxy pf sees only Cloudflare's addresses. The program fail2ban's action runs, with a folder of the test's own:
a ban, a second one on the same address and the unban of each, two addresses of one /64, a flush, a list set whole, which ban
counts where, texts that are not addresses, 24 at once; who may read the folder. The name of an address's file: the program
and the panel say the same. On the server: a ban asked of fail2ban is in the folder and in pf at once and gone with the
unban, for each jail that counts, and so a ban by hand, of an address and of a network.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BannedVisitorsTest   (VM, as root)

**BannedVisitorE2ETest** — the same for real: one of Cloudflare's addresses on `lo0`, and from it requests with
`CF-Connecting-IP`, as they come through the proxy. Wrong passwords on the webmail are in Roundcube's log with the visitor's
address, not Cloudflare's nor the one written in `X-Forwarded-For`; a user name with new lines in it writes a whole false
line in that log, naming somebody else, and it does not count; after the jail's attempts the visitor gets 403 and everyone else, through the same Cloudflare address, the webmail; the
header from an address that is not Cloudflare's counts for nothing; a ban for the panel's sign-in is a 403 from the panel, in
the browser's language, and from the webmail; fail2ban stopped lifts it and started puts it back.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.BannedVisitorE2ETest   (VM, as root)

**Fail2banIgnoredTest** — an address always allowed, as it is written in a jail's section (`Fail2banJailSettings.withIgnored`),
on texts alone. Until 27/12/2026 10.0.0.1 was taken as already there because 10.0.0.10 was, and the page said it was saved.
Added, removed, the same address written another way, networks, IPv6, several lines of `ignoreip`, a jail with no line of its
own (the addresses in force stay), the other sections never touched.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banIgnoredTest

**Fail2banChangesE2ETest** — the changes of the *Fail2ban* page on the server's real fail2ban: the addresses always allowed
still there after it read its files again; a filter that is not there refused, the jail working with the one it had and its file
as it was; the values given to every jail leaving recidive's; an unban, a stop and a start said as they went. fail2ban's files
put back at the end.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banChangesE2ETest   (VM, as root)

**PublicLimitTest** — port 443's limit of requests with the server's real nginx, on a port and in a folder of the test's own: a
flood is answered 429, and fail2ban's jail for it counts those lines (fail2ban-regex with the jail's own filter). Until
27/12/2026 nginx answered 503, its default, which the jail does not count: nobody was ever banned.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PublicLimitTest   (VM, as root)

**PublicFolderTest** — where the block for port 443 is written: only a folder nginx reads the panel's file from. The
panel's own nginx.conf is taken whole, with the line that includes one name only (daemoxcp-mail-realip*.conf): on
27/12/2026 its folder was taken for the one of the blocks and nginx read nothing of what was written.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PublicFolderTest

**NginxRealIpTest** — the visitor's own address behind Cloudflare for the webmail (`NginxRealIp`): the file's text, the name
nginx's map gives to an address in every form it writes one, the same as the ban's file; on the server the file with the
ranges in use, taken by nginx.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NginxRealIpTest

**Fail2banLogTest** — fail2ban's own log rotated (`Fail2banLog`): on FreeBSD nothing rotated `/var/log/fail2ban.log`
(15.7 MB and 125,000 lines on the production server, never rotated since May). In a folder of the test's own: with
fail2ban installed the panel's newsyslog file is written, root's 644, newsyslog reads it (7 kept, bzip2, no error)
and forced would signal fail2ban's pid file with SIGUSR1; the second time nothing; the pid file is the one fail2ban's
configuration names, in fail2ban's order (fail2ban.conf, fail2ban.d/*.conf, fail2ban.local, fail2ban.d/*.local), only
from `[Definition]`, a value that is no plain absolute path not taken; another newsyslog file rotating the log (the
system's, or a `.conf` of a folder it includes, not a `.sample`, a hidden file or a comment) removes the panel's;
fail2ban not installed removes it. On the server: the panel's file there, and newsyslog reads the whole system's
configuration with one line for the log; the sign-in log's line has N and B. Then a rotation for real, forced with
the panel's file alone: fail2ban writes in the new log ("rollover performed"), root's 600; the newest copy is the old
log, not compressed, and gets no more lines; fail2ban answers; the page's latest bans are the same as before. Root on
the VM, fail2ban running, the panel started with this jar.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banLogTest   (VM, as root)

**AddressCheckTest** — the panel's one check of an address written as numbers (`InputValidator.isValidIp`, `isIpv4`,
`isIpv6`). Until 16/12/2026 an IPv6 was any string of hex digits and colons: `:::::`, `abc:def`, `cafe` passed, and a
word without a colon, made an address with `InetAddress.getByName`, became a DNS query; Fail2banManager's own check let
`999.999.999.999` into the list of the bans by hand. Four parts: addresses of both families accepted (each one an address for the JDK too);
strings that are none refused; the places that had a check of their own answer the same (the FreeBSD patches' CIDRs
too); after the panel's start, the server's own list of the bans by hand and pf.conf, as root on the FreeBSD VM.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.AddressCheckTest   (VM, as root)

**ProjectLinksTest** — the project's and its author's links (the project's website, since 28/12/2026; the panel's repository,
the DaemoxCP organisation, the Telegram channel and group, the author's website, "Buy me a coffee", PayPal and Patreon, the same three ways to donate as in the READMEs, the FreeBSD website, the trademark
notices) on every page,
the sign-in page included: one part (`footer-links.html`, with its style in `frame.css`) used by the footer of the
pages after the sign-in and by the sign-in page's own footer; exactly those nine, https, each in a new tab with
`rel="noopener noreferrer"` (the panel's address stays private), the new tab said to a screen reader, the icon
decorative, inside a named navigation landmark; their texts in every language file; no other file writes one of the
links. The line after the copyright sign names its holder first, in every language: until 18/12/2026 it read
"© 2026 FreeBSD 15 · ...", as if the copyright were FreeBSD's; now "for the FreeBSD® 15 operating system", the form
the FreeBSD Foundation's trademark terms ask for. The notices the trademark owners ask for (FreeBSD, Cloudflare,
Redis, and that DaemoxCP is not affiliated with any of them) word for word, in English, under the links on every page.
Reads the sources; anywhere.

**FontAwesomeCopyTest** — the panel's copy of Font Awesome Free 7.3.1 (src/main/resources/fa), guarded: the fonts are
the stock ones byte for byte (SIL OFL 1.1: a changed font could not keep the Reserved Font Name "Font Awesome"), with
Font Awesome's LICENSE.txt beside them; all.min.css keeps Font Awesome's own header (the attribution its licence asks
for) and has no rule for U+E861, the brand icon of an AI product, so no class draws it; each of the six files is the
one checked by its SHA-256; every Font Awesome class the panel names has its rule in the copy, so a misspelled icon is
found; nothing asks for U+E861 by its code. The only brand icon in the pages is GitHub's, on the link to the panel's
own repository: no other company's logo (FreeBSD, Apple, Microsoft, Android, Java) without its owner's permission.
Planted: the stock CSS, a changed font, a page asking for the removed icon, a misspelled icon, a brand icon, each
caught.

**font-awesome-copy-browser-test.js** — the same copy in Chromium: the style sheet's rules read one by one, no class
gives U+E861, GitHub's class gives U+F09B and the brands font draws it (unlike a code without an icon). With the stock
style sheet it fails.

**ThirdPartyNoticesTest** — THIRD-PARTY-NOTICES.md against what the jar really holds (18/12/2026): every library
inside, with the version the jar has, and no row for one it lacks; no alpha, beta, release candidate or snapshot (the
WebAuthn library's version ranges had brought in cbor 5.0.0-alpha2 and httpclient5 5.7-beta1; pom.xml pins the stable
ones); every class outside the panel belongs to a listed library, so a new dependency cannot come in without its
notice; every licence text linked is in licenses/, the jar carries licenses/ byte for byte under META-INF/licenses,
META-INF/LICENSE is the panel's AGPL-3.0, and no library's LICENSE, NOTICE or COPYING lies elsewhere in the jar; the
pages' files (Bootstrap, Chart.js, Font Awesome) listed, their headers intact. Reads the sources and the jar; anywhere.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.ThirdPartyNoticesTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.ProjectLinksTest

**No permission claimed** (20/12/2026). The FreeBSD notice in the READMEs, TRADEMARKS.md and the panel's footer
said that The FreeBSD Foundation had given its permission for the mark: the sentence the Foundation gives only to
those it has given permission, and DaemoxCP has none, from any owner. It now reads "FreeBSD is a
registered trademark of The FreeBSD Foundation", with DaemoxCP not affiliated with, sponsored or endorsed by it.
**ProjectLinksTest** now fails when any text the project ships (the READMEs, TRADEMARKS.md, THIRD-PARTY-NOTICES.md,
the panel's resources) claims a permission or a licence from a trademark owner.

### An installation that forgives mistakes (23/12/2026)

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.GuidedSetupTest       # openssl, a database/ folder of its own
    java [-Dmysql.port=... -Dmysql.user=... -Dmysql.password=... -Dmysql.database=...] -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.TerminalMenuTest   # openssl, a database/ folder of its own
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.MenuPartsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.ZoneListTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallCheckTest   # as root on FreeBSD the real reading too
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.OutsideCheckTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.ZoneDnsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.webserver.PanelDoorTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.WelcomeTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.gui.ConsoleFormsTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.PemTlsTest        # openssl
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.OwnCertificateTest         # as root, openssl, a database/ folder of its own
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.PortsTest           # as root with nginx, nginx's own answer too
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.NginxReloadTest     # with nginx, on one of its own too
    NODE_PATH=$(npm root -g) node tests/panel-door-browser-test.js <folder of the pages> [<folder for screenshots>]
    NODE_PATH=$(npm root -g) node tests/server-time-browser-test.js <folder of the pages> [<folder for screenshots>]
    zsh tests/menu-mistakes.zsh mail <ssh key> <host> <panel folder> <jar's name> <server's address>

**GuidedSetupTest** — the panel's name, the webmail's and the administrator one question at a time (menu option 2), and
option 3's question about the mail's name, on a terminal of 80 x 24 that is not there, key by
key, in both languages: every window whole on the screen, every mistake of a first installation refused with its own
words, then what is saved read back from the database. **TerminalMenuTest** — the menu in that same terminal, in both
languages: the language asked the first time and changed at any time, the first page in every state a server can be in,
every page with its text whole, an installation followed, failed and cut, the way out; with a MySQL given, the emergency
code with its administrator, its line in the activity log and its email. **MenuPartsTest** — the choices kept, the time
zone without the clock and the DNS, the panel started as a service and why when it does not start, FreeBSD's newest
patches believed only with the key this server knows. **ZoneListTest** — the time zone from the list of them all: none lost, the server's own
kept by two Enters, a letter that goes to a city, Esc back to the areas, a name written wrong and asked again.
**InstallCheckTest** — "Check the installation" and `--check`: a good installation says
everything is in order, and each mistake is found by itself with what to do; what stops an installation before it starts.
**OwnCertificateTest** — the panel and the webmail without a certificate: the one made here has their own name, a start
without one makes it and goes on, and the webmail takes the panel's only when it covers its name too. **PortsTest** — the
panel and the webmail on other ports: one that a program of the server has is refused with its name, nginx asks the panel
on its real port, the webmail and the public addresses together on 443, and no port written in anywhere else.
**NginxReloadTest** — nginx's reload is over when the new configuration answers: on a real nginx of the test's own, asked
right after it twenty times; a port another program has is a reload that failed, with nginx's reason; and no other code of
the panel reloads nginx by itself.
**OutsideCheckTest** — what a stranger gets from the panel's name, each answer told apart. **ZoneDnsTest** — the name asked
of its own zone's name servers, with a DNS made by the test: who has just added a record and presses "Try again" hears the
new answer, not the one the server's resolver remembers. **PanelDoorTest** — when "Who can open this panel"
proposes the rule for the panel's name only. **WelcomeTest**, **ConsoleFormsTest**, **PemTlsTest** — the console's message
window, the fields read as they were typed, the certificates read as the TLS server reads them. **MenuLogTest** — while
the menu is open the log's lines go to `menu.log`, only the warnings also to the terminal; with the panel started in the
terminal they are on it again; a link in the file's place is never followed and no line is lost. **PanelFolderTest** — the
program opened from another folder, or by a user who is not root, says so with the line to write and leaves nothing there.

**panel-door-browser-test.js** — in Chromium, with the server simulated: "Who can open this panel" on the Settings page
step by step (this computer's address, the rule to copy, the look from outside with each answer) and "Check the
installation", on a wide screen and on a phone 320 px wide.

**server-time-browser-test.js** — "The server's time" on the Diagnostics page, in both languages, on a computer and on a
phone: what the clock says, the area and the city of now already chosen, the cities that follow the area, the change
asked with the zone's own name and nothing else, what it says afterwards, a refusal in the server's words, the keyboard
alone.

**menu-mistakes.zsh** — the real menu in a real terminal on a server just installed (tmux, 80 x 24), with every mistake
made on purpose: an address with https://, a name not in the DNS, a name without the proxy that is put right while the
window waits, the key in the certificate's place and the other way round, a file that is not there, a certificate for
another name, one that has ended, another certificate's key; the panel's name given to the webmail and to the mail. Nothing is saved before the last answer; then "Check the
installation" changes nothing on the server. It writes the panel's configuration: a test server only.

**ReinstallHalfwayTest** — an installation of the mail server stopped halfway: when the panel knows it (no outcome, outcome
1, a later attempt that did not start, a system one has gone back from, a server put right by hand) and which copy of the
server is the one to go back to: attempts that fail never take the place of the one with the mail. Needs no root:

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.ReinstallHalfwayTest

**InstallQuestionTest** — what the terminal menu asks before it installs the mail server, in both languages, on a mail folder of its own: on
a new server what it installs; on one with a mail server the domains whose mail would be deleted, four by name and the
others counted (not a hidden folder, a link, a file or a domain without mailboxes), and whether the copy made first
holds everything: if it cannot, it says that what is deleted is lost. TerminalMenuTest shows each of these questions whole, with
its buttons, on a terminal of 80 x 24.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.system.InstallQuestionTest

**WholeFileTest** — how the panel writes a service's configuration file: whole, in one move, with the owner, the group and
the permissions it had; a link stays a link. As root on FreeBSD also with another owner, and with a disk that is really
full (a memory disk of 4 MB): said, and the file of before is whole.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.util.WholeFileTest

**GuideDatesTest** — every guide (the READMEs and the two of tools/upgrade, in both languages) says when it was written
and when it last changed: the dates are the kept ones, in the guide's own language, and a guide changed without its date
fails. After changing a guide: `sh tools/guide-dates.sh`. Runs anywhere.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.GuideDatesTest

**NginxLogsTest** — nginx's logs rotated every night: the panel's newsyslog file, left to the owner's when they have one;
then a rotation for real with an nginx of the test's own, and the visit after it is in the new log. And the folders of
pkg's repositories as pkg makes them, also where the panel had left them closed. As root on the VM, with nginx.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.NginxLogsTest

**Fail2banConversationTest** (31/12/2026) — the questions the Fail2ban page asks, all to one `fail2ban-client -i` instead of a
program each (`Fail2banConversation`): 91 questions answered as 91 programs do, one by one, and in a fifth of the time at most; a
jail that is not there, words that are not plain, a question past its limit; fail2ban stopped under it, said at once and not at
the end of the limit, and started again (with `-De2e.vm=yes` the real one too, for some seconds); many asked at
once; the program ends when idle, when old, and when the panel is killed; nothing of it in fail2ban's log. As root on the VM,
with fail2ban on. **Fail2banPageLoadTest** says how many programs one opening of the page starts.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.Fail2banConversationTest

**DovecotRefusedTest** (31/12/2026) — a new configuration of Dovecot that is not good: refused by Dovecot, a disk that is full, a
command that fails, a file or the whole conf.d that is a link to somebody's own. Each time the configuration of before is back
whole, with and without `set -e` around the piece, and a file that never changed was not written again; one that cannot be given
back is said, with where its copy is; with no copy possible nothing is changed. **SetETest**: in the scripts with `set -e`, no
`X=$(a command that can say no)` that would end the script in silence.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.DovecotRefusedTest
    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.scripts.SetETest

**ServerActionsTest** (31/12/2026) — what is changed from the terminal menu is in the activity log: the line says what changed, with no
address, certificate or password in it, and every window of the menu that saves writes one (looked for in the sources).
TerminalMenuTest reads one back from the test's MySQL, and from the log's file.

    java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.security.ServerActionsTest
