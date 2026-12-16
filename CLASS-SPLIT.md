# Splitting the giant classes

13 December 2026. **Status: chosen by the owner on 13/12 ("Mail classes first", before DaemoxCP Web's first release);
stage 1 done (section 4): `UpdateManager` by what each part does; stage 2 done (section 5): `SSLMailServer`'s handlers
by area; stage 3 done (section 6): the pages out of `PanelContent`; stage 4 under way (section 7): 4a `Main` by part, 4b
`Fail2banManager`, 4c `PeriodicReport`, 4d `MailDatabase`, 4e `DkimManager`, 4f `DnsRecordsGenerator`, 4g `PackagePlan`,
4h `MtaStsSetup`, each by what each part does; 4i `SSLMailServer`'s boot sequence; 4j `Fail2banHealthHandlers`' repairs;
4k `AcmeManager` by what each part does; 4l `SSLMailServer`'s TLS, forwarding, pages and audit file; 4m
`Fail2banManager`'s bans and permanent ban; 4n `MailboxHandlers`' aliases; 4o `SystemHandlers`' mail traffic; 4p
`MailDatabase`'s mailbox rules; 4q the installation script by phase; 4r `SSLMailServer`'s filters, services, session
routes and static helpers.**
Internal work:
nothing changes in what the panel does, on the pages or on the server. DaemoxCP Web did the same between 27/11 and 30/11
(its CLASS-SPLIT.md); its tools come with it.

## In short

Three classes are a third of the panel's code: `PanelContent` (14,776 lines), `UpdateManager` (13,454) and
`SSLMailServer` (13,427), 41,657 of 119,402. The next one has 2,960. The plan:

1. **`UpdateManager`** by what each part does: about thirty classes of `system`, each with one kind of work (the locks,
   the signed plans, each move of a version, the FreeBSD release, the reboot...). It holds only static members, so the
   web's tool splits it as it is.
2. **`SSLMailServer`**: the handlers of its 81 routes into classes by area, as `AuthHandlers` and
   `WebmailPasswordHandler` already are. What stays is the server itself: the routes and their filters, the
   forwarding between the parts, TLS, the start and the stop.
3. **`PanelContent`**: each page's HTML, JavaScript and CSS into files of `src/main/resources/pages/`, as the 45 there
   already are, out of the Java text blocks.
4. **The other classes above 1,000 lines**, only where they have a natural seam.

## 1. What is there today

### `UpdateManager` (system/, 13,454 lines)
- The work of the Updates page and of the jobs it starts: about 300 static methods, 61 static fields, 7 nested types
  (`Job`, `RecoveryMachine`, five records). A private constructor: nothing of it is an instance.
- One static initializer: it gives `PackageQueue` the snapshot every job takes at its start (`jobSnapshot`).
- Three static synchronized methods (`rememberUnlock`, `writeLockNote`, `startInterruptionWatch`).
- 22 files of the program and 41 tests use it; four tests read its source (`JarVerdictTest`, `ErrorTextTest`,
  `RcScriptRepairTest`, and `JavaUpdateScriptTest` its script).

### `SSLMailServer` (webserver/, 13,427 lines)
- The HTTPS server and every handler: 226 methods, almost all instance methods. The handlers are methods
  (`handleApiMailboxes`), not nested classes as in DaemoxCP Web, and they use the server's state: the managers it
  makes at the start (`dkimManager`, `fail2banManager`...), its routes, its audit log.
- The biggest: `handleApiFail2ban` 538 lines, `handleApiUpdates` 510, `buildFail2banHealthReport` 500, `handleApiDkim`
  431, `handleApiRoundcubeDomain` 385, `handleApiMailboxes` 356, `handleApiSsl` 305, `handleApiHostname` 304,
  `initializeManagers` 291.
- Two handlers already live in classes of their own, made with the server: `AuthHandlers` (the sign-in and the
  account) and `WebmailPasswordHandler`.
- 22 files of the program and 38 tests use it; 15 tests read its source.

### `PanelContent` (content/, 14,776 lines)
- Every page's HTML, JavaScript and CSS in Java text blocks (242 `"""`), 72 methods; the biggest: the SSL page 1,013
  lines, the mailboxes 995, the firewall's script 679, the updates' scripts 600 + 517 + 461.
- The Content-Security-Policy is already strict (finding 178): `PageAssets` moves each `<script>` and `<style>` block
  into a file named after its content when the pages are generated, and the actions are `data-on-*` attributes. So
  this stage is only about where the text is written, not about the policy.
- 45 cards and scripts are already files of `src/main/resources/pages/`, with `{{t:key}}` for the texts.

### The others above 1,000 lines
`MailDatabase` 2,960, `Fail2banManager` 2,696, `SqlCatalog` 2,664 (a catalog: one statement after the other, it stays
as it is), `Main` 2,198, `FullMailServerScript` 1,416, `DkimManager` 1,410, `PeriodicReport` 1,388,
`DnsRecordsGenerator` 1,283, `AcmeManager` 1,263, `PackagePlan` 1,105, `MtaStsSetup` 1,074.

## 2. The plan

### Stage 1: `UpdateManager` by what each part does
With `tools/JavaSplit.java` in its members mode, as DaemoxCP Web's stage 4: javac reads every source; each group of
the spec names the members it takes, the private helpers only they use go with them, what more than one group uses
stays in `UpdateManager`; the code that stays and the other files name a moved member with its new class. The static
synchronized methods first get their lock in their body (`JavaSplit lock`), so that moved they still exclude each other
on `UpdateManager`'s monitor. The static initializer stays, and what it uses stays with it.

### Stage 2: `SSLMailServer`'s handlers by area
The handlers into classes like `AuthHandlers`: each made with the server, the server's state reached as `server.x`.
By area: the mail (domains, mailboxes, aliases, the autoresponder, the filters, forwarding, limits, the webmail), DNS
and certificates (DNS, DKIM, Cloudflare, AutoDNS, autoconfig, the Apple profile, SSL), security (fail2ban and its
health, ClamAV, Unbound, the firewall, Rspamd, the blacklists), the system (updates, logs, paths, services, the queue,
the statistics), the settings (the names, POP3, the address family, the server's addresses, SSH keys, the report, the
administrators). The server keeps the routes, `accessAllowed`, the CSRF check, the forwarding between the parts, TLS,
the start, the stop and the managers.

The web's tool moved nested types (`JavaMove`) and static members (`JavaSplit`); here instance methods move. So
`JavaSplit` learns a mode for it, with the same check: every moved text the same apart from `server.` in front of
what the server keeps, every name pointing to the same declaration as before.

### Stage 3: the pages out of `PanelContent`
Page by page into `src/main/resources/pages/`, the dynamic parts (a text block joined with a value) by the same
`{{...}}` the cards use. The proof: the pages `PageGenerator` writes, before and after, the same byte for byte, in both
languages.

### Stage 4: the others above 1,000 lines
Only where a natural seam is there, decided class by class after stage 3.

### How each stage is checked
- The tool's own check (stages 1, 2, 4; stage 3 has one too, `tools/JavaTexts.java`), and for stage 3 the pages byte
  for byte.
- On a VM put back to the clean copy, the panel installed from the README with the new jar: the whole suite, the pages
  checked (`check-pages.sh`), the simulated browser tests and the live ones.
- The tests that read the sources follow the moved code, each proven red with a fault planted in the new files.
- A fault planted in the split's result: the tool's check must stop it.

## 3. Decisions for the owner

None open: the order is his (13/12), and the class names are chosen by what each part does, in English (r26).

## 4. Stage 1 in detail (13/12): `UpdateManager` by what each part does

Spec `tools/splits/2026-12-13-update-manager.txt`, run with `tools/JavaSplit.java` on the VM. `UpdateManager` goes from
13,454 lines to about 900 and keeps what the parts share: the jobs (`Job`, `runLogged`, the package turn), the commands
run through the shell, the MySQL queries, the services' state and the checks of the mail more than one move runs. Out
of it, in `system`, 32 classes:
- the packages: `PackageLocks` (the locks, their note and pkg's marks), `PackageOverview` (what the Updates page shows,
  the audit), `PackageFamilies`, `PkgMessages` (what pkg asks the administrator), `ServiceChecks`, `PackageRemoval`;
- the jobs on packages: `SignedPlans` (the plan signed on the page, checked before and after), `GuidedUpdate` (one
  package), `EverythingUpdate`, `PackageMaintenance`, `LockRecovery` (the locks put back after a job that stopped),
  `Relinking`, `ForeignClientCleanup`, `RspamdCacheCleanup`, `BranchChange`;
- the moves of a version: `CompatibilityChecks`, `Mysql84Move`, `Dovecot24Move`, `RoundcubeUpdate`,
  `RoundcubeDiagnostics`, `JavaUpdate`, `PythonTransition`, `ConfigJobs`;
- FreeBSD and the server: `FreebsdPatches`, `FreebsdRelease`, `VersionJump`, `BootEnvironments`, `ServerReboot`,
  `PanelBootStart`, `SystemChecks`;
- the report: `UpdatesReport`, `PanelUsage`.

The largest is 854 lines (`PackageMaintenance`).

First, its three static synchronized methods got their lock in their body (`JavaSplit lock`): moved, they still exclude
each other on `UpdateManager.class`. The lock's check: 3 of 3 methods with the same body, the rest of the file and the
other 465 files the same.

The split's check: 387 of 387 members where the spec says, with the same text and every name pointing to the same
declaration; 37 files that use a moved member the same apart from its class's name; the other 428 files the same. A
changed command planted in a moved member (`"pkg lock"` to `"pkx lock"` in `Relinking`) stops it: 386 of 387.

What the tool learned, two things:
- a moved method that takes a moved type (`SignedPlans.checkPlanOutcome` takes `PlanWatch`, which moved with it) has
  its new class in front and the type's new name among its parameters; its check expected only the class;
- a member looked for by its name in a string, through reflection on the handler's class, escapes the compiler and so
  the check of the names: `InstallPackagesTest` looked for `directServices` in `UpdateManager`, which had gone to
  `PackageFamilies`, and only the suite saw it. The check now fails on a `getDeclaredMethod`, `getMethod`,
  `getDeclaredField` or `getField` on the handler's class with the name of a moved member: on the split's result it
  names `InstallPackagesTest: directServices`, and once the test looks in `PackageFamilies` it passes.

**Found on the way.**
- **The snapshot of a job.** `UpdateManager`'s static initializer gave `PackageQueue` the snapshot each job records when
  it takes the package turn (packages and services as they were, what `InterruptedJobRecovery` completes a job from). It
  ran when `UpdateManager` was first used, which every job was. After the split five jobs (FreeBSD's patches, the
  search for updates, Python's leftovers, Java's update, a package's removal) take the turn first thing from a class of
  their own: the first of them after a start would have recorded nothing. The snapshot is `PackageQueue`'s from the
  start now, and the initializer is gone. `JobSnapshotTest` takes the turn in a JVM where nothing has used
  `UpdateManager`; with the default of before it fails.
- **A broken Javadoc link.** `InstallSideEffects` linked `owners(String)`, which does not exist: `owners(String,
  List)`. The tool reads the documentation with the compiler and stopped on it.
- **A stale line of tests/README.md.** `RcScriptRepairTest` has not read `UpdateManager.java` since b57d79b9.
- **Two badges hard to read.** The live contrast test found, on Updates, two light-blue badges with dark text on the
  panel's darker blue (2.8:1, 4.5 needed): not from the split (the pages are the same byte for byte), they show only
  with packages whose update is the panel's own procedure. Fixed apart, for the sixteen places that write them.

The tests that read the sources follow the code: `JarVerdictTest` reads `panelUsage` in `PanelUsage.java`;
`ErrorTextTest` looks for an exception's bare text in every class of `system`, not only in `UpdateManager.java`.

**Tests**, on a VM put back to the clean copy, the panel installed from the README (steps 5-7, start at boot, a real
restart) with the split's jar:
- the suite: 211 passed, the same 15 not started as 1.0.2's (`JobSnapshotTest` the one more); the secrets the same
  before and after. Its first run had seven more red: five because the VM had no bench mailbox yet (made, then green),
  `PanelMailE2ETest` green the second time, `InstallPackagesTest` the reflection above;
- faults planted, each removed after: `PackageQueue`'s snapshot back to an empty one (`JobSnapshotTest` red), a verdict
  renamed in `PanelUsage` (`JarVerdictTest` red), an exception's bare text in `Relinking` (`ErrorTextTest` red, naming
  `Relinking:125`);
- the pages: the 45 pages and their scripts the same byte for byte as e285bb3d's, `check-pages.sh` green, the 15
  simulated browser tests green;
- the live browser tests on the VM's panel: 22 of 25 green at the first run, the three others for reasons of their
  own, then run again: `running-job` green (its search had 2,148 FreeBSD patches to fetch, more than its three minutes,
  the first time); `everything` updated everything, the panel's Java included, and its last three checks were red only
  because the VM lacked their helper script (checked by hand: the service, the web part, the Java protected again), then
  with FreeBSD's patches the only step it showed that two of its checks expected a packages step (the test is fixed
  apart); `contrast` found two light-blue badges with dark text (above), green again once no update was waiting;
- the four checks of the names that cross two parts (`tests/check_*.py`): the same findings as on e285bb3d, all false
  alarms of the checks, taken out apart.

## 5. Stage 2 in detail (13/12): `SSLMailServer`'s handlers by area

Spec `tools/splits/2026-12-13-mail-server.txt`, run with `tools/JavaSplit.java`'s new mode owner on the VM.
`SSLMailServer` goes from 13,453 lines to 2,936 and keeps the routes, `accessAllowed`, the CSRF check, the forwarding
between the parts, TLS, the start and the stop, the managers and what more than one area uses (the audit log, the
answers, reading a request). Out of it, in `webserver`, 14 classes made with the server, as `AuthHandlers` is:
- the mail: `MailboxHandlers` (domains, mailboxes, their passwords and quotas, aliases, Postfix's aliases),
  `MailRuleHandlers` (the autoresponder, Sieve's filters, forwarding, the sending limits), `WebmailHandlers` (Roundcube,
  its domain, opening it signed in);
- DNS and certificates: `DnsHandlers` (DNS, DKIM, Cloudflare, the automatic DNS), `CertificateHandlers` (the
  certificates, autoconfig, the Apple profile, MTA-STS);
- security: `Fail2banHandlers`, `Fail2banHealthHandlers`, `UnboundHandlers`, `ClamavHandlers`, `FilterHandlers` (the
  firewall, Rspamd, the blacklists);
- the system: `UpdateHandlers`, `SystemHandlers` (the services, the versions, the logs, the queue, the statistics, the
  paths);
- the settings: `SettingsHandlers` (the name, POP3, the address family, the server's addresses, SSH keys),
  `AdminHandlers` (the administrators, the report, the theme).

The largest is 1,373 lines (`Fail2banHealthHandlers`, whose report alone is 500); then `MailboxHandlers` 1,163,
`SystemHandlers` 1,132, `UnboundHandlers` 1,018.

**The mode owner.** Stage 1 moved static members; here the handlers are instance methods that use the server's state
(its managers, its fields, `this` handed to others). A group is made with the server and holds it in `server`; the
server holds each group in a field (`final MailboxHandlers mailboxHandlers = new MailboxHandlers(this);`, before its
first instance field, so that an initializer there could already call it). In a moved method the server's own members
are reached as `server.x`, its `this` is `server`, another group's method `server.dnsHandlers.m`; in the server and in
the other files a moved method is reached through its group's field (`systemHandlers::handleApiStatus` in the routes).
The tool refuses what would change meaning: `super`, `SSLMailServer.this`, a member the server inherits reached
without a name in front (`wait()`, `getClass()`), a local variable that would hide `server` or a group's field, a
moved `synchronized` method (it would lock the group instead of the server; there is none, and the one `synchronized
(VERSIONS_LOCK)` block moved with its lock). The check compares the texts without those names in front, every name to
the same declaration as before.

The mode was tried first on small handlers, one case each: `super.b()`, `H.this.n` and `H.super.b()` from an anonymous
class, an inherited `b()` and an inherited field reached without a name, a local `int server`, a `synchronized` method
are each refused with their reason and write nothing; a method with `this`, `this::keep`, `synchronized (this)`, a
lambda and an anonymous class splits and passes its check (`this` becomes `server`, the lock stays the handler's). The
good case found a fault of the mode itself: an anonymous class's constructor calls `super()` unseen, and the tool
refused it as the handler's `super`. A `super` inside a class nested in the method is that class's now; `H.super`
written from inside is refused, like `H.this`.

Before the split, the server's fields declared several to a line (`HOME = "home.view", ACCOUNT = "account.self"`, the
permissions' names, two counters) got one declaration each: the tool moves a member with its whole line.

The split's check: 312 of 312 members where the spec says, with the same text and names; nothing else in the server
and its groups; the other 498 files the same; no moved member looked for by its name through reflection. Run again
with the tool after that fix, the same. A changed text planted in a moved member (`"server.rl.dailyBelowHourly"` in
`MailRuleHandlers.rateLimitProblem`) stops it: 311 of 312, naming the member and the line.

**The tests that read the sources follow the code.** Without it, some would have kept passing while looking at less:
- `tests/check_api.py` skipped every route whose handler is not `this::...` as "served by another class": on the
  split's code it checked 1 of the page's 185 calls. It now reads the server and the classes of its handlers (each says
  "Split out of {@link SSLMailServer}"), takes the fields the split wrote as the server's own, reads the methods
  without a modifier, and fails if a group's class was not read. On the split's code: the same 180 calls checked, the
  same findings as before; the old check on the old code and the new one on the new code print the same.
- `tests/check_response.py` found no `case` of the Updates page's actions and called each "not verifiable". It reads
  the same files, each `case` ending at the end of its file: the same output as before.
- `ErrorTextTest` looked for an exception's bare text only in `SSLMailServer.java`: it reads the server and the classes
  of its handlers, and fails if it finds fewer than 15.
- `MailboxCleanupTest` and `CleanInstallFindingsTest` read the class of their route (`MailboxHandlers`,
  `WebmailHandlers`), where the audit line now reads `server.logAudit(..., server.getClientIp(exchange), ...)`.

**Tests**, on a VM put back to the clean copy, the panel installed from the README with main's jar (steps 5-7, start
at boot, a real restart), then the split's jar on the service:
- the suite: 210 passed and the same 15 not started as 1.0.2's; the one more red, `MailboxCleanupTest`, was the first
  follow-up of the tests, which read the routes' exemptions in `MailboxHandlers` too: they stayed in the server, and it
  reads each in its file now (green). The secrets the same before and after; the state files changed as in stage 1,
  and `firewall.json`'s time of its automatic check, written by the panel when the new jar started;
- faults planted in the classes that came out, each removed after: the daily limit below the hourly accepted in
  `MailRuleHandlers` (`RateLimitsApiTest` red, "daily below hourly refused"), an exception's bare text in
  `AdminHandlers` (`ErrorTextTest` red, naming `AdminHandlers:321`), the audit event renamed in `MailboxHandlers`
  (`MailboxCleanupTest` red), `/api/versions` routed to `systemHandlers::handleApiStatus` (`VersionsApiTest` red, no
  "services" in the answer);
- the pages: the 45 pages and their scripts the same byte for byte as main's, `check-pages.sh` green, the 15 simulated
  browser tests green;
- the live browser tests on the VM's panel: 25 of 25 green at the first run, `everything` among them (31
  packages in one plan, then the panel's Java, the panel back by itself);
- the four checks: check_api and check_response print on the split's code what they printed on the code before;
  check_lang the same; check_dom the same apart from the 14 files more it reads. Faults planted: a body key renamed in
  both places of `MailboxHandlers` (check_api red, as the same fault in the server was before), "changed" renamed where
  `cf_check`'s answer is built (check_response red, through the `case` in `UpdateHandlers`).

## 6. Stage 3 in detail (13/12): the pages out of `PanelContent`

Spec `tools/splits/2026-12-13-panel-content-texts.txt`, run on the VM with a new tool, `tools/JavaTexts.java`.
`PanelContent` goes from 14,800 lines to 760 and keeps how each page is put together (which parts, in which order, the
values Java computes for them) and `generateAllContent`. Its 149 text blocks are 74 files of
`src/main/resources/pages/`, next to the 45 that were there: 119.

**The tool.** JavaTexts reads the class with the compiler.
- A chain, a string joined with `+` that holds a text block, becomes one file: its text blocks and plain strings in
  order, and `{{part:name}}` where a part stays in Java (a call, a variable, a field). In the class it becomes
  `fill("pages/x.html", "name", value, ...)`, the values in the chain's order; a part that is not a String goes in as
  `String.valueOf(...)`, which is what `+` does with it.
- A text block alone (returned, given to a method, the receiver of `formatted` or `replace`) becomes a file and
  `resource("pages/x.html")`.
- `fill`, written by hand in `PanelContent` before the tool ran, puts each value in its place, in the file's order and
  each once, and stops on a part it was not given or a value left over. A value goes in as it is and is never read
  again for parts, as `+` joined it before.
- The names come from the member and the variable that hold the text, without "html" and "js": the extension says it.
  The extension is `.css` or `.js` when the parameter, the variable or the member is named for styles or scripts and
  the text is not a page's markup; `.html` otherwise.

The tool's check is made apart from how the tool writes:
- it compiles;
- the class is the text before with each chain and text block replaced by its call, and nothing else;
- for each of the 79 calls, the file split at its parts gives exactly the chain's strings, the names are the call's,
  and each value is the chain's part character for character;
- the other 512 source files and the 45 files of `pages/` are the same;
- there is no file that no call names, and no text block is left.

Five faults planted in its result are each stopped, naming the place: a letter in `ssl.html`, a value changed in a
call, two parts swapped with their names, a file that no call names, and a page's name changed elsewhere in the class.

**By hand, after the tool** (a commit of its own):
- The pieces cut only because a Java constant stopped at 65535 bytes are joined. The security page is one file (it
  was three). The updates' script is one file, `updates.js`: its parts 1, 1b, 1bb and 2 were chained through a part at
  the end of each.
- The DNS page's two scripts are named by what they do: `dkim-check.js` and `dkim-rotation.js` (they were
  `getDnsJsPart3` and `getDnsJsPart2`).
- Each page's own styles are `<page>.css`.
- The comments about the limit go. Three doc comments that sat on the wrong method (the bulk password change, the
  username card, the vault card) go back to theirs, and the dangling ones of the report tab and of the Install page go.

Both steps are proven:
- Every static method of `PanelContent` and `Layout` that returns a String is called with the same arguments in the
  jar before and in the jar after, each jar in a class loader of its own (kit `SameTexts.java`). 67 give the same text
  character for character. The 6 removed by hand are absent on purpose, and their callers (the DNS, security, updates
  and diagnostics pages) give the same text.
- A letter changed in `ssl.html` in a copy of the jar makes it red, at that place.
- The 45 pages `PageGenerator` writes, with their scripts and the language files, are the same byte for byte as
  main's (95 files).

**The tests that read the sources follow the files.** Without that, some would have kept passing while looking at
less:
- `check_api.py` saw 107 of the pages' 185 fetch calls, and `check_lang.py` 454 of the 540 `t()` calls with
  placeholders; both still said ALL OK.
  - Both, and `check_response.py`, now read every file of `pages/`.
  - `check_api.py` and `check_response.py` print how many files they read, and fail when a file `PanelContent` names
    was not read (proven by hiding `updates.css`).
  - The new checks on the new code print what the old ones printed on the old code; `check_dom.py` reads 59 files
    more.
- `CleanInstallFindingsTest` looked for yes/no windows without their own text, and for `updApply`, in
  `PanelContent.java`. It now reads the page files and cuts a JavaScript function at its closing brace. It fails when
  it reads fewer than 50 files or 5 yes/no windows.
- `RootGateTest` read only the pages' `.js`; it reads the `.html` too (127 calls before and after).
- `FixedTextsTest` read the pages' HTML only in `content/*.java`. It reads every file of `pages/` the same way, and
  fails below 100 files.
  - Reading the cards too, it found 12 more texts, all of them names or code (FreeBSD, OpenSSL, MTA-STS,
    `0 && deltaMs`...). They join its technical texts.
  - Two entries lose Java's escapes (`Let\'s Encrypt`).
- `LegacyNamesTest` and `RenameDamageTest` read the `.html` and the `.css` too.

Faults planted in the page files, each where only the wider reading sees it. Each one is red, naming its place:
- a yes/no window without its own text in `updates.js` (`CleanInstallFindingsTest`);
- the queue's POST sent as PUT in `queue.html` (`RootGateTest`);
- a column title and a screen reader's label written in the page (`FixedTextsTest`);
- an inline `onclick` (`PageAssetsTest`);
- a body key the route does not read, in `aliases.html` (`check_api`);
- a placeholder the text does not ask for, in `queue.html` (`check_lang`).

**Tests** on the VM of stage 2 (installed from the README with main's jar), with this jar on the service:
- the suite: 211 passed, and the same 14 not started as in stage 2 (`InstallScriptVersionTest`, not started then,
  passed). The secrets were the same before and after. One was red, `InstallScriptDriftTest`, and not because of the
  split: the bench was not as the test assumed (see below);
- the pages: `check-pages.sh` green (75 pages and script files), and the 15 simulated browser tests green;
- the live browser tests on the VM's panel: 25 of 25 green at the first run, `contrast` (every page measured in both
  themes) and `everything` among them.

**The bench, found on the way.** Every package job makes a way back (a boot environment) first, and the panel keeps
the last three. `InstallScriptDriftTest` runs six jobs, so on a VM where an earlier job had left its way back (stage
2's live test `everything`, as the panel does), the panel removed that one by its own rule, and the test, which wanted
the same boot environments at the end as at the start, was red. `PackageReplacementE2ETest` and
`PostfixMapsJobsE2ETest` make the same comparison; `UpdaterRobustnessE2ETest`'s check of the pruning wanted two of its
own kept, which an earlier way back pushes out. It was green in the suite only because `InstallScriptDriftTest` ran
first and had removed it. Now `tests/.../TestWayBacks` holds the rule: nothing the test made is left, and nothing is
missing but a package way back, which the test names. `UpdaterRobustnessE2ETest` counts the way backs from before
among the three kept. Measured with a way back from an earlier job made by hand, with the name the panel gives its
own:
- the tests as they were: `UpdaterRobustnessE2ETest` and `InstallScriptDriftTest` red;
- the tests as they are: all green, `InstallScriptDriftTest` naming the way back the panel removed, and at the end no
  boot environment of theirs left.

## 7. Stage 4 in detail: the others above 1,000 lines

One class at a time, each only where a seam is already there, each in a PR of its own, as DaemoxCP Web did (its
CLASS-SPLIT.md, stage 4).

### 4a (14/12): `Main` by part

**First, what nothing calls.** Six private methods of `Main` had no caller in the code, the tests or the tools:
`setupMySQLDatabase`, `resetMySQLDatabase`, `resetDatabase`, `fullReset`, `executeCommand`, `getJarDirectory`, 153
lines. `fullReset` emptied the configuration of Postfix, Dovecot and Rspamd with `rm -rf`: code that dangerous should
not wait for someone to wire it again. They go, in a commit of their own.

**The split.** Spec `tools/splits/2026-12-14-main.txt`, JavaSplit's mode members, run on the VM. `Main` goes from
2,045 lines to 796 and keeps what every part shares: the databases, the sessions, MySQL's and the setup's flags, the
console's language, the scripts the menu runs and their dialogs, `main()` with its menu, the connection from the
configuration, and its static initializer (the launch mechanism of every command, set before anything else). Out of
it, in `org.daemoxcp.mail`:
- `ServerInstallation` (535): the installation from the menu and from a full reinstallation (`ReinstallJob`), what
  the menu says when the last one did not finish, and the way back to the server as it was before it;
- `RootPartStart` (267): the start as the service, in the root part;
- `WebPartMain` (110): the web part's process (`--web-part`);
- `ConsoleCommands` (411): what the terminal does without the web (the first administrator, the one-time access code,
  the emergency emptying, the address family, the panel's port, the server's addresses).

The tool's check: it compiles; 54 of 54 members where the spec says, with the same text and names; nothing else in
`Main` and its groups; `ReinstallJob` and `LoginSecurityTest` the same apart from the class's name; the other 511
files the same. One check was red, as it should be: two tests looked for `installOnTurn` on `Main` by its name,
through reflection (`InstallWayBackTest`, `PendingDbPasswordE2ETest`); they follow it by hand.

The static initializer stays in `Main` and runs when `Main` is first used. Every process of the panel starts in
`Main.main`, so the moved code always runs after it. A test that called a moved member without touching `Main` would
launch its commands with the JDK's default mechanism, which matters only if the JDK is updated while it runs.

**The tests that read `Main` follow the parts:**
- `CleanInstallFindingsTest` took the text before "installed successfully" in `Main.java`; with the text gone it would
  have read nothing. It reads `ServerInstallation`, and fails if it does not find the end of the installation.
- `MailboxCleanupTest` reads the emergency emptying in `ConsoleCommands`.
- `FixedTextsTest` reads the console's texts in `Main` and the four classes, which keep `Main`'s leave to show the
  administrator a raw detail, and fails if one of them is not there.

**Found on the way: the rehearsal's driver.** `tools/rehearsal/src/org/daemoxcp/mail/RehearsalCurrentSetup.java` is
compiled only on the day of a rehearsal. Stage 1 had moved what it called (`UpdateManager.panelRcScript`, now
`PanelBootStart`), and stage 4a moved `Main.createFirstAdmin`; JavaSplit's check compiles `src` and `tests`, not
`tools`, and saw neither. Both calls follow, and `RehearsalSourcesTest` compiles the drivers of this panel against
the jar; it first makes sure a driver calling what is gone does not compile.

**Faults planted**, each where only a test that follows the split sees it, each red naming its place:
- the emergency emptying takes the wrong number typed back, in `ConsoleCommands` (`MailboxCleanupTest`);
- pf closed before MySQL is moved to 127.0.0.1, in `ServerInstallation` (`CleanInstallFindingsTest`);
- a window's title written in the code, in `ConsoleCommands` and in `ServerInstallation` (`FixedTextsTest`, both
  named);
- the rehearsal's driver calling `UpdateManager.panelRcScript` again (`RehearsalSourcesTest`);
- `InstallWayBackTest` looking for `installOnTurn` on `Main`, as it did: `NoSuchMethodException`, 4 checks red.

**Tests** (14/12), on a VM put back to the clean copy, the panel installed from the README with the 4a jar:
- the menu, step by step (time zone, the panel's and Roundcube's settings, the installation, the first administrator,
  the start): all OK, no error line in the installation's log; start at boot from Diagnostics, then a real restart:
  the panel came back on its own, its two parts with their users, every service up within a minute;
- the whole suite: 213 passed, none red; the 15 not started are the same as stage 2's on a fresh VM; the secret files
  the same by hash before and after, the way backs those of the installation;
- the pages byte for byte the same as stage 3's (95 files); `check-pages.sh` "ALL 75 PAGES AND SCRIPT FILES HAVE VALID
  JAVASCRIPT", the 15 simulated browser tests green, the 25 live ones green;
- the terminal's commands, the jar before the split and the one after on the VM with the same 18 arguments (usage,
  wrong values, `--addresses show`, a second first administrator, an emptying without a terminal, an access code): the
  same output and exit code for all 18;
- `check_api`, `check_lang` and `check_response` the same as before; `check_dom` the same apart from the number of
  files it reads (379, the four new ones).

### 4b (14/12): `Fail2banManager` by what each part does

Spec `tools/splits/2026-12-14-fail2ban.txt`, JavaSplit's mode owner, run on the VM. `Fail2banManager` is made once by
the server and has no fields but its constants. It goes from 2,696 lines to 1,113 and keeps the status, the bans,
start and stop, the permanent ban (its methods are synchronized: they never move) and what more than one part uses.
Out of it, in `org.daemoxcp.mail.security`, each made with it, holding it in `manager` and held in a field of it:
- `Fail2banJailSetup` (`setup`, 384): the mail jails written on the server and Roundcube's login log they read;
- `Fail2banJailSettings` (`settings`, 555): a jail's settings from the panel and the addresses never banned;
- `Fail2banIpLookup` (`ipLookup`, 140): what the panel knows about one address;
- `Fail2banLogChecks` (`logChecks`, 229): a filter tried on its log, the watched logs looked for where they are written;
- `Fail2banPfCheck` (`pfCheck`, 242): the bans compared with pf's tables;
- `Fail2banLiveState` (`liveState`, 166): a jail's state as the running fail2ban reports it.
The handlers of `webserver` and `Fail2banAutoSetup` reach them through the field
(`server.fail2banManager.settings.addIgnoreIp(...)`).

**The tool, three times.** Stage 2's owner mode had split a class with fields, used only from its own package, and
reached its groups as `g.m` or through the owner:
- with no instance field, the groups' fields had nowhere to go: they go before the first instance member that stays
  (no initializer can run before them: an instance initializer block is refused already);
- the handlers of `webserver` are in another package: a group's field is public where code there reaches a moved
  method through it, as the group's class is;
- the check read `server.fail2banManager.settings.addIgnoreIp` (the first "srv.g.m") from a path the inner scan had
  just cleared, and in the wrong order: it stopped. The member's name now comes first, as everywhere else.

**The check, stricter.** A fault planted in the result, `new Fail2banLiveState(null)` in `Fail2banManager`, passed:
the check let the owner mode's own parts through by name and type. Every call through that field would have failed
at its first use. Now the handler's field must be `[public] final G g = new G(this);`, the group's owner field
`private final H owner;`, its constructor `G(H owner) { this.owner = owner; }` (javac's implicit `super();` aside),
nothing else. Stage 2's fourteen fields and constructors pass it too.

The check's own faults, each red naming its place: a group's other method through the same "srv.g.m", the same method
through another object, a moved constant's value, a group's field made with `null`, a moved method's text through the
owner field, a group's constructor that does not keep its owner, a group's owner field not final. The result: all OK
(it compiles; 112 of 112 members where the spec says, with the same text and names; nothing else; the 4 files that use
a moved member the same apart from the field in front; the other 514 the same; no moved member looked for by its name).

**The tests.** No test reads the moved methods; `ConfigBackupsTest` read `Fail2banManager.backupCopy` as `private
Path backupCopy(`, and the split made it package-private (two parts use it): it looks for it by its signature. Faults
planted in the new classes, each red naming its file and line: an Italian word in a log line of `Fail2banJailSettings`
(`EnglishLogsTest`), a backup copy's name built there (`ConfigBackupsTest`), a key in no language file in
`Fail2banPfCheck` (`check_lang`).

**The Security page, live.** None of the 25 live browser tests opened it, and the moved parts are reached only from
there and from the boot. `tests/fail2ban-browser-test.js` calls the panel's API from the signed-in page and compares
each answer with `fail2ban-client` and pf on the VM: every jail's live state, a jail's settings changed and put back,
its filter set to the one it has, a never-banned address added and removed, a ban and an unban (fail2ban, pf's table,
the comparison with pf), an unban from every jail, the filter tried on every jail's log, the address lookup, the health
report, the mail jails installed again; at the end the settings, the never-banned lists and the jails' files are the
same as at the start, and nothing it banned is left. Its first runs found its own fault: it banned the same address
each time, and at the third `recidive` banned it for a day; the address now changes at every run. Three faults
planted in the parts, each red naming its check: a jail's never-banned list without its last address
(`Fail2banJailSettings`), pf's addresses dropped from the comparison (`Fail2banPfCheck`), a jail's ban time given as its
max retry (`Fail2banLiveState`). A first plant escaped, and stays explained rather than fixed: without the runtime
`fail2ban-client set <jail> maxretry`, the new value still arrives, because `updateJailConfig` then writes the jail's
file and reloads fail2ban; the runtime line counts when the file cannot be written, which this machine never reaches.

**Tests** (14/12), the 4b jar on the VM of 4a (installed from the README with the 4a jar):
- the whole suite: 213 passed, none red, the same 15 not started; every class the same exit code and the same last
  line as with 4a; the secret files the same by hash before and after (the panel's lock, its logs and the firewall's
  hourly check time changed: the jar was deployed a second after the hashes were taken);
- the pages byte for byte the same as 4a's; `check-pages.sh` "ALL 75 PAGES AND SCRIPT FILES HAVE VALID JAVASCRIPT",
  the 15 simulated browser tests green, the 25 live ones green, `fail2ban-browser-test.js` green (37 checks);
- the boot's mail jails (`Fail2banAutoSetup`, through `setup`): `jail.d/mail.local` taken away and the panel restarted:
  written again at the start, byte for byte the same, logged, fail2ban with the same six jails;
- `check_api`, `check_lang` and `check_response` the same as before; `check_dom` the same apart from the number of
  files it reads (385, the six new ones).

### 4c (14/12): `PeriodicReport` by what each part does

Spec `tools/splits/2026-12-14-periodic-report.txt`, JavaSplit's mode members, run on the VM. `PeriodicReport` holds
only static members but its timer. It goes from 1,388 lines to 588 and keeps the schedule (the timer, the slot, the
moment), the settings, the state the page reads, the preview and the send with its manual twin, and what more than one
part uses. Out of it, in `org.daemoxcp.mail.system`:
- `ReportSender` (223): who the report comes from, its sender address and the mailbox behind it, created from the
  panel, and what the page warns about it (no DKIM, a sender the server does not own);
- `ReportDelivery` (416): a report, or a panel's message, handed to Postfix and followed in its log: the sendmail it
  uses, the message's id, the lines that say where it went and the verdict shown on the page;
- `ReportWarnings` (218): what the report warns about, the watched services, OpenSSL, the certificates, a new release,
  Cloudflare's list, in the order of their urgency.

The logger goes with the one part that writes in the log (`ReportSender`, the sender saved at boot), under
`PeriodicReport`'s name: the log's lines are the same. Four members that stay and that the parts use were private and
are now of the package: `setting`, `storeSetting`, `panelDomain` and the certificates' `acme`.

The tool's check: it compiles; 78 of 78 members where the spec says, with the same text and names; nothing else in
`PeriodicReport` and its parts; the 3 files that use a moved member (`AdminHandlers`, `SSLMailServer`,
`ReportDeliveryTest`) the same apart from the class's name; the other 532 the same; no moved member looked for by its
name. Its own faults, each red naming its place: a moved constant's value (`SECONDS_IN_LOG`), a method that was not
there before (in `ReportWarnings`), a call of `AdminHandlers` changed beyond the class's name.

**The tests.** Faults planted in the new classes, each red naming its file: a delivered report shown as a warning in
`ReportDelivery` (`ReportDeliveryTest`), an Italian word in `ReportSender`'s log line (`EnglishLogsTest`), a key in no
language file in `ReportWarnings` (`check_lang` and `I18nTest`). A fourth escaped: a fixed English sentence given to a
report warning's "where" passed `FixedTextsTest`, which read only the answers' "message", "error" and "warning". It
now reads the texts of the report's warnings and of a check too (title, what, where, note, problem, outcome; a name of
two words there, "CNAME mta-sts", is listed, and the list may not keep a name no longer there): the same sentence is
red, and so is a name listed that the code no longer has. Nothing in the code was such a sentence.

**Found on the way: `check_response` red since 4b.** It read the `LANG` constant of `fail2ban-browser-test.js`, the
language files loaded with `require()`, as a fake answer sending "en" and "it". A constant read from the repository's
files was already left out when read with `readFileSync`; `require()` is now too, and a made-up constant beside it is
still caught. Its line "fields read and never put" counted every fault, the fakes' too: it counts only those fields.

**The report's card, live.** None of the live browser tests opened it. `tests/report-browser-test.js` signs in on the
VM's panel and, on Settings, compares the card with the API: the status and the sender's identity (the same panel's
domain, the same mailboxes to choose from), the preview from the card's button (the sender and the subject, the
server's name in subject and text, as many things to do numbered in the text as the answer counts and in the order of
their urgency), and "Send a test now" to a mailbox of the VM, through the panel's question and the recent
confirmation, followed to its end (the VM has no sender: the panel's own "choose the sender first"); the schedule's
state the same at the end. Its line of facts is the same with the jar before the split and after. Two faults planted
in the parts, each red at its check: the warnings sorted the wrong way (`ReportWarnings`), the identity's panel domain
changed (`ReportSender`). The delivery itself is followed end to end by `PanelMailE2ETest` in the suite, with the VM's
Postfix.

**Tests** (14/12), the 4c jar on the VM of 4a:
- the whole suite: 238 classes, 224 passed, none red, 14 not started, as on main (the ACME tests without their Pebble,
  the end-to-end tests that need a machine of their own, `ServerAddressesTest`'s section 7); `InstallScriptVersionTest`,
  not started on idle's run, passed; SNAPSHOT SAME; `PanelMailE2ETest` 33 checks, the panel's messages arriving in the
  VM's mailbox through `ReportDelivery`; the 15 simulated browser tests green, `login-browser-test.js` green with the
  secret files the same by hash before and after;
- `check_api`, `check_lang` and `check_response` the same as before (`check_response` both times with the two faults
  above, then without them); `check_dom` the same apart from the number of files it reads (390, the three new ones);
  the pages untouched;
- the 35 live browser tests on the VM's panel with the 4c jar, the new `report-browser-test.js` among them: 34 green;
  `everything-browser-test.js` stops where it does on main, waiting for the "update everything" button of a bench that
  has no updates.

### 4d (14/12): `MailDatabase` by what each part keeps

**First, what nothing calls** (#292, merged before): twenty methods of `MailDatabase` with no caller, their eighteen
statements of the catalog and `AuditLogEntry`, then the webmail's sign-in token route that nothing read. One comment
of what stayed, `incrementEmailStatOn`'s, still pointed to a method gone with them (`{@link #incrementEmailStat}`):
the tool stopped on it, and it now says what the method does, in a commit of its own.

**The split.** Spec `tools/splits/2026-12-14-mail-database.txt`, JavaSplit's mode owner, run on the VM.
`MailDatabase` holds the connection, and its fields are its state: it goes from 2,527 lines to 1,053 and keeps the
connection and its credentials, the database and the panel's user made at install and the reset that empties it, the
administrators' theme and language, the settings, the components, the counts, the audit log, the model classes, what
more than one part uses (`mapDomain`, `insertMailbox`, `vaultCopy`, `bcryptPart`, `cleanupDaysAllowed`, `hasColumn`)
and the mailbox's rules: `SieveGenerator` reads them through a `MailDatabase` it is given, and two tests
(`SieveGeneratorTest`, `DovecotHomeE2ETest`) give it one of their own that overrides those reads. Out of it, in
`org.daemoxcp.mail.database`, each made with it, holding it in `db` and held in a public final field of it:
- `MailSchema` (`schema`, 377): the panel's tables, made at install, and the columns and tables a database of before
  lacks, added at every start;
- `DomainStore` (`domainStore`, 99): the mail domains, added, described, removed and read;
- `DkimStore` (`dkimStore`, 267): the domains' DKIM keys, the active one, the pending one of a rotation with its DNS
  record, the rotation's schedule and state, and its history;
- `MailboxStore` (`mailboxStore`, 334): the mailboxes, their password's hash and its copy in the vault, the automatic
  emptying of their folders;
- `AliasStore` (`aliasStore`, 225): the aliases, and an address turned from alias into mailbox and back;
- `CloudflareAccountStore` (`cloudflareStore`, 136): the Cloudflare accounts, their tokens sealed in the database, and
  the account of each domain;
- `TrafficStore` (`trafficStore`, 188): the sending limits, the daily counts and Rspamd's training.
Everything else reaches them through the field (`Main.mailDatabase.domainStore.getDomains()`).

The groups' fields have the class's name in them: a field named `domains` or `aliases` would be hidden by the local
variables of the same name in the moved methods, and the tool refuses that before writing anything.

The tool's check: it compiles; 174 of 174 members where the spec says, with the same text and names; nothing else in
`MailDatabase` and its parts; the 56 files that use a moved member the same apart from the field in front; the other
484 the same; no moved member looked for by its name. Two faults planted in its result, each red naming its place: a
moved method's text (`getDomainByName` without the lowercase) and a group's field made with `null`
(`MailDatabase.schema`, "not from before").

**By hand, after the tool** (a commit of its own): 147 of the catalog's 181 comments `/** MailDatabase.<method> */`
name the class that now holds the method, and three other comments do (`UtcSession`, `AuthStore`, the catalog's
cleanup columns); `CloudflareTokensTest` read `MailDatabase.java` for the token's seal and open, now in
`CloudflareAccountStore` and, for the legacy token's migration, in `MailSchema`: it reads the whole package.

**The rehearsal's driver.** `tools/rehearsal/src/org/daemoxcp/mail/RehearsalCurrentSetup.java` calls the schema's,
the domains' and the mailboxes' methods: the tool rewrites `src` and `tests` only, and `RehearsalSourcesTest`, which
compiles the drivers against the jar, was red in the suite (`cannot find symbol`). It reaches them through the new
fields, in a commit of its own; the driver of the panel of before (`org/mail_panel`) is compiled against that panel's
jar and stays as it is.

**The tests.** Faults planted in the new classes, each red naming its check: a mailbox made from an alias with the
quota fixed at 1024 (`AliasStore`, `AddressConversionTest`), a new Cloudflare token saved without being sealed
(`CloudflareAccountStore`, `CloudflareTokensTest`), an Italian log line (`TrafficStore`, `EnglishLogsTest`), a new
password hashed from another text (`MailboxStore`, `WebRoutinesTest`), the table of the confirmation codes no longer
made (`MailSchema`, `ResetDatabaseTest` and `LoginSecurityTest`: the table does not exist).

**Tests** (14/12), the 4d jar on the VM of 4a:
- the whole suite: 239 classes, 223 passed, 15 not started as on main (the ACME tests without their Pebble, the
  end-to-end tests that need a machine of their own, `ServerAddressesTest`'s section 7, `InstallScriptVersionTest`'s
  case A), `RehearsalSourcesTest` red as above and then green; SNAPSHOT SAME;
- `check_api`, `check_lang` and `check_response` ALL OK; the pages untouched; the 15 simulated browser tests green;
  `login-browser-test.js` green with the secret files the same by hash before and after;
- the 35 live browser tests on the VM's panel with the 4d jar: 34 green; `everything-browser-test.js` stops where it
  does on main, waiting for the "update everything" button of a bench that has no updates.

### 4e (15/12): `DkimManager` by what each part does

**First, the test that stood in the way** (a commit of its own): `DkimSchedulerTest`'s case "an error out of a step"
made a `DkimManager` that overrode `activatePending`, which moves; the tool stopped on it (the override no longer
compiled). It now breaks the step inside the activation, in rspamd's configuration (`updateRspamdConfig`, which stays
and which `activatePending` calls), so the case holds wherever the rotation's code lives; its keys and rspamd's file go
to the test's folder.

**The split.** Spec `tools/splits/2026-12-15-dkim.txt`, JavaSplit's mode owner, run on the VM. `DkimManager` goes from
1,389 lines to 612 and keeps the database and the Cloudflare manager it is given, the keys (made, published, written
for rspamd), rspamd's configuration, the events' log, `getDkimInfo`, the public resolvers' reads shared by two parts
and the answers' classes. Out of it, in `org.daemoxcp.mail.security`, each made with it, holding it in `dkim` and held
in a public final field of it:
- `DkimRotation` (`rotation`, 506): a domain's key rotation, started, its record's propagation checked, the new key
  made active, the old one retired or the rotation cancelled, and the rotation's schedule;
- `DkimRecordCleanup` (`recordCleanup`, 154): the DKIM records in Cloudflare no key uses any more, found and removed
  one by one, never a key in use nor an orphan within its grace period;
- `DkimDnsCheck` (`dnsCheck`, 183): whether the public DNS has each domain's active key, and the summary of every
  domain's keys.
Everything else reaches them through the field (`server.dkimManager.rotation.startRotation(...)`).

The tool's check: it compiles; 71 of 71 members where the spec says, with the same text and names; nothing else in
`DkimManager` and its parts; the 8 files that use a moved member the same apart from the field in front; the other
557 the same; no moved member looked for by its name.

**By hand, after the tool** (a commit of its own): a comment of `DkimStore`, the note in the rotation page's script
and two tests' comments name the class that now holds the method, and so do three entries of the tests' README.

**The tests.**
- `DkimSchedulerTest` changed, alone on the VM before the split: ALL OK, the error coming out of `activatePending`
  and caught by the tick;
- the whole suite on the VM with the split jar, 254 classes: 240 passed, the 14 not are the usual ones (13 guarded,
  `ServerAddressesTest` section 7 not tried); SNAPSHOT SAME, the real DKIM files unchanged;
- 6 faults planted in the split (the history's selectors ignored in `DkimRotation`, an unknown record id let through
  in `DkimRecordCleanup`, only the first DNS answer read in `DkimDnsCheck`, the `rotation` field null, the scheduler
  catching only `Exception`, `DkimDnsCheck` made without its `DkimManager`): each red in the Dkim tests, and with
  none of them all 7 green;
- the tool's check run again on the split with one changed line in `startRotation`: red on that member, with the
  line;
- the VM's panel read through the DKIM API (`domains_summary`, `rotate_status`, `schedule_get`, `orphans_scan`,
  `verify_active_dns`, `rotate_history`, an unknown domain) with the jar before and the split jar: the same answers,
  apart from the server's clock;
- the live browser tests that open the DNS page, on the VM's panel with the split jar (`action-values`, `headings`,
  `page-names`, `separated-panel`): green; the 15 simulated browser tests on the split jar's pages: green.

### 4f (15/12): `DnsRecordsGenerator`'s verification out

**The split.** Spec `tools/splits/2026-12-15-dns-records.txt`, JavaSplit's mode owner, run on the VM, one group.
`DnsRecordsGenerator` goes from 1,291 lines to 709. It keeps the database it is given, the records it makes for a
domain (MX, A, DKIM, DMARC, the clients' discovery, PTR, MTA-STS) with their explanations, the server's addresses
and the SPF value. `DnsRecordsCheck` (605 lines, in `org.daemoxcp.mail.security`) takes what the public DNS answers
for a domain's records, each compared with what the panel would publish: `verifyAllRecords`, `checkPtrAndFcrdns`,
`checkSrv`, `verifyRecord`, `mtaStsCheck`, `dig` and `digTrouble`. It is made with the generator, holds it in
`generator`, and is held in its public final field `verification`
(`server.dnsGenerator.verification.verifyAllRecords(domain)`).

The tool's check: it compiles; 44 of 44 members where the spec says, with the same text and names; nothing else in
`DnsRecordsGenerator` and its part; the 2 files that use a moved member the same apart from the class or field in
front; the other 566 the same. Its reflection check was red, as it should be: `CommandTimeLimitTest` looks for `dig`
and `digTrouble` by name on `DnsRecordsGenerator`.

**By hand, after the tool** (a commit of its own): `CommandTimeLimitTest` looks for them on `DnsRecordsCheck`, and its
list of the classes that build no process of their own names `DnsRecordsCheck` too (dig now runs there);
`DnsRecordsGenerator`'s class comment, a comment of `ReverseDns` and PRIVILEGE-SEPARATION.md's table name the new
class.

**The tests.**
- the whole suite on the VM with the split jar, 254 classes: 240 passed, the 14 not are the usual ones (13 guarded,
  `ServerAddressesTest` section 7 not tried); SNAPSHOT SAME;
- the VM's panel read through `/api/dns` (the records made and the records verified, for the bench's domain and for
  example.com) with the jar before and the split jar: the same answers, byte for byte;
- 5 faults planted: three in the suite (`mtaStsCheck` never green, `dig` leaving the row green when dig could not ask,
  `digTrouble` not saying "out of time"), each red in `MtaStsRecordTest` or `CommandTimeLimitTest`; two through
  `/api/dns`, since nothing in the suite runs `verifyAllRecords` (the `verification` field made without its generator,
  the score divided by one more): each changed the answers;
- the live browser tests that open the DNS page (`action-values`, `headings`, `page-names`, `separated-panel`) and the
  15 simulated browser tests: green.

**Found on the way, for the next PR:** the verification of the A record reads only dig's first line (a CNAME's name
when the mail server's name is one) and compares it as text; a null MX (RFC 7505, "0 .") is read as an MX pointing
elsewhere ("they point to ."); the SPF check never looks at IPv6, although the panel sends over IPv6 when the address
family says so; and nothing in the suite runs `verifyAllRecords`.

### 4g (15/12): `PackagePlan` by the question each part answers

**The split.** Spec `tools/splits/2026-12-15-package-plan.txt`, JavaSplit's mode members (every member is static),
run on the VM, two groups. `PackagePlan` goes from 1,105 lines to 748. It keeps the first question of its class
comment, "if I upgrade X, what changes?": pkg's plan read and asked for on a copy of its database, and the inventory
of the installed packages; what more than one part uses stays with it (`validVersion`, `isValidName`, `sh`).
`VulnerabilityFixes` (264 lines) answers the second, whether a vulnerability pkg audit reports has a fixed version:
`VersionComparator`, `pkgComparison`, `Bound`, `bounds`, `inside`, `insideAny`, `readAudit`, `assessFix`, `emptyIf`,
`fixes`. `UpgradeOutcome` (137 lines) compares what the real upgrade did with the signed plan: `versionsOnly`,
`divergences`, `divergenceEntry`, `divergenceInLine`, `verifyOutcome`. The first name chosen, `PlanOutcome`, was
already a record inside `SignedPlans`: the tool's first run did not compile, and nothing of it was kept.

The tool's check: it compiles; 60 of 60 members where the spec says, with the same text and names; nothing else in
`PackagePlan` and its parts; the 11 files that use a moved member the same apart from the class in front; the other
559 the same; no moved member looked for by name on `PackagePlan`.

**By hand, after the tool** (a commit of its own): `PackagePlan`'s class comment says where the second question and
the outcome went; a comment of `PackageOverview`, one of `AuditReportTest`, PRIVILEGE-SEPARATION.md's table and the
tests README name the new classes; the "is the fix there?" heading (now the whole of `VulnerabilityFixes`) and an
empty "helpers" heading left in `PackagePlan` are gone; a line the class name made longer is wrapped.

**The tests.**
- the whole suite on the VM with the split jar, 255 classes: 241 passed, the 14 not are the usual ones (13 guarded,
  `ServerAddressesTest` section 7 not tried); SNAPSHOT SAME; the two classes given a check afterwards green again;
- 6 faults planted in the moved code (a "<=" bound read as "<", a fix by upgrade called not enough, the ranges split
  on the wrong mark, any removal taken as planned, the lock state read as the version, each problem's CVE names
  dropped): four red in `PackagePlanTest` or `PlanDivergenceTest`; two went unseen (the removal, the CVE names), so
  the two checks they showed missing were added (a commit of its own: the CVE names and the link reach the verdict
  the Packages tab shows; a package the plan upgrades, removed instead, is a divergence), and then both were red;
- the VM's panel read through `/api/updates` (the packages' state, the overview with the vulnerability verdicts, among
  them `fix-outside-branch` and `no-fix`, the Dovecot 2.4 and MySQL 8.4 preflights) with the jar before and the
  split jar: the same answers, byte for byte;
- the live browser tests `packages-row`, `action-values`, `headings`, `page-names`, `separated-panel` and the 15
  simulated browser tests: green.

**Found on the way, for the next PR:** every class split out so far still names its old class in its error lines
(`ErrorText.detail("UpdateManager", e)` in `ConfigJobs`, `"DkimManager"` in `DkimRotation`, `"PackagePlan"` in
`VulnerabilityFixes`, and more): the name is there to find the line's code from the log, and it points to the wrong
file.

### 4h (15/12): `MtaStsSetup` by what each part does

**The split.** Spec `tools/splits/2026-12-15-mta-sts.txt`, JavaSplit's mode members, run on the VM, two groups.
`MtaStsSetup` goes from 1,049 lines to 586. It keeps the sequence the button runs (`run`, its steps' outcomes, the
wait for a new record to be seen) and what both the sequence and the page's plan read: the domains, the names the
certificate must cover, whether it covers them, the jail, and `split`, which spreads the reviewed names over the steps.
`MtaStsDns` (276 lines) is what the public DNS says about a domain's MTA-STS names: `NameState`, `NameReview`,
`reviewCname`, `resolves`, `TxtOutcome`, `TxtReading`, `found`, `unknown`, `readTxt`, `fromDig`, `parseTxt`.
`MtaStsPlan` (233 lines) is where the setup stands, as the page shows it before the button is pressed: `Step`, `step`,
`plan`, `TxtReview`, `testAndTxtSteps`, `expectedTxt`.

**The tool, fixed on the way** (two commits of its own, before the split):
- the type javac writes for a `var` is a tree with no end in the text: `var keepRecord = DnsRecordsCheck.stsRecord;`
  in `DnsRecordsCheckTest` holds a `Function<String, MtaStsSetup.TxtReading>` nobody wrote. The tool tried to rename
  it, made an edit that ends at -1 and stopped; with that skipped, its check still compared the names in it. Such
  trees are now left out of both;
- the reflection check knew only `Handler.class.getDeclaredMethod("x")`. `CommandTimeLimitTest` keeps
  `Class.forName("...MtaStsSetup")` in a variable and looks for `fromDig`, which goes to `MtaStsDns`: the check said
  OK, and only the suite would have failed. It now also sees `Class.forName` with the handler's name and a variable
  holding either; run again on the same spec it named `CommandTimeLimitTest: fromDig`.

The tool's check: it compiles; 42 of 42 members where the spec says, with the same text and names; nothing else in
`MtaStsSetup` and its parts; the 7 files that use a moved member the same apart from the class in front; the other 566
the same; no moved member looked for by name on `MtaStsSetup` once the test names `MtaStsDns`.

**By hand, after the tool** (a commit of its own): `MtaStsDns`'s error line named `MtaStsSetup`, the rule
`ErrorCallerNamesTest` keeps; `CommandTimeLimitTest` looks for `fromDig` on `MtaStsDns`, reads `MtaStsDns.resolves(` in
`Autoconfig`, and counts the two new classes among those that build no process of their own; `MtaStsSetup`'s class
comment, a comment of `DnsRecordsCheck` and the tests README name the new classes; a double blank line is gone.

**The tests.**
- the whole suite on the VM with the split jar, 256 classes: 242 passed, the 14 not are the usual ones (13 guarded,
  `ServerAddressesTest` section 7 not tried); SNAPSHOT SAME;
- 9 faults planted in the moved code (two records read as one, dig out of time read as an answer, a name that does
  not exist read as "not asked", only the first TXT line read, an empty answer taken as a name that resolves, a record
  with an old id taken as up to date, two records on a domain whose policy does not answer not reported, a step's
  detail and reason swapped, the record step "todo" when the DNS was not asked): seven red in `MtaStsTest`,
  `MtaStsRecordTest` or `CommandTimeLimitTest`; two went unseen (the empty answer, the old id), so the checks they
  showed missing were added (a commit of its own: on the real DNS `resolves()` gets a name with an address, one that
  does not exist and one that exists without an address; the record step gets one record with an old id), and then
  both were red;
- the VM's panel read with main's jar and the split jar: the MTA-STS plan (`mtasts_plan`, all eight steps, among them
  the CNAME step "uncertain" and the test and record steps) and the DNS page's records and verification: the same
  answers, byte for byte;
- the live browser tests `ssl-orders`, `page-names`, `headings`, `action-values`, `separated-panel` and the 15
  simulated browser tests: green.

**Found on the way, for the next PR:** no test reaches `reviewCname`, the review of each domain's mta-sts record in
the Cloudflare zone (a wildcard behind the proxy, a record that is not a CNAME, a CNAME pointing elsewhere, a proxied
one): it builds its own `CloudflareManager` and reads the database. And when Cloudflare refuses or does not answer
about the zone, the reason it shows is "the zone is not visible with this Cloudflare token", which is not what
happened.
Both done on 15/12, after 4h: `MtaStsCnameReviewTest` reviews the records against a zone in memory, and the reason
says what Cloudflare answered.

### 4i (15/12): `SSLMailServer`'s boot sequence

**The split.** Spec `tools/splits/2026-12-15-boot-sequence.txt`, JavaSplit's mode owner, run on the VM, one group.
`SSLMailServer` goes from 2,954 lines to 2,594. `BootSequence` (394 lines) is what the panel does once it serves, in the
root part or alone: `initializeManagers` (the managers made, then more than fifty repairs of servers installed earlier
and the panel's timers, each after what it needs), and the three methods only it calls: `ensureSchemaUpgrades`,
`autoInstallSsoPlugin`, `repairPlaintextMailboxPasswords`. The server makes it with itself and holds it in
`bootSequence`; `start()` calls `bootSequence.initializeManagers()` where it called `initializeManagers()`. The managers
stay the server's fields, its state: the three that were private (`dkimRotationScheduler`, `sieveGenerator`,
`periodicReport`) are package-private now, as `BootSequence` sets them. Its log lines still go to the server's logger.

Why this seam: the order of the boot steps is the point, every step has a comment that says why it comes where it is,
and ten tests check that a step is there or comes after what it needs (`HeaderFromCheck` after `RspamdController`,
`SpamLearning` after `SpecialFolders`, `SenderLoginMap` after `MailDbUsers` and `MailboxAddressMap`...). They now read
one file of 394 lines that holds only that, not the server's 2,954.

The tool's check: it compiles; 180 of 180 members where the spec says, with the same text and names; nothing else in
the server and its group; the other 567 files the same. It named `MailboxPasswordTest`, which looked for
`repairPlaintextMailboxPasswords` by name on `SSLMailServer`.

**By hand, after the tool** (a commit of its own): the ten tests that read the boot order in `SSLMailServer.java` read
`BootSequence.java`; `CloudflareTokensTest` looks for `void initializeManagers()`, no longer private; `EnglishLogsTest`
reads `autoInstallSsoPlugin` there; `PanelLogRotationTest` checks that neither the server nor its boot sequence starts
the rotation (`RootPartStart` does); `MailboxPasswordTest` calls the repair on the server's `bootSequence`.

**The tests.**
- the whole suite on the VM with the split jar, 256 classes: 242 passed, the 14 not are the usual ones (13 guarded,
  `ServerAddressesTest` section 7 not tried); SNAPSHOT SAME;
- 6 faults planted in `BootSequence` (`HeaderFromCheck` before `RspamdController`, `ConfigBackups` left out, the
  Cloudflare tokens' migration moved out of `initializeManagers`, the log rotation started from it, the SSO plugin's
  log no longer in English, the clear-text passwords' repair doing nothing): all six red, in `HeaderFromCheckTest`,
  `ConfigBackupsTest`, `CloudflareTokensTest`, `PanelLogRotationTest`, `EnglishLogsTest` and `MailboxPasswordTest`;
- the VM's panel started with the split jar: its log shows the same boot as with main's jar, line for line, but for the
  class that writes the two Roundcube SSO lines (`BootSequence`); the DNS page's records and the MTA-STS plan answer the
  same as before; the live browser tests `ssl-orders`, `page-names`, `headings`, `action-values` and `separated-panel`:
  green.

**Found on the way, for the next PR:** 29 imports of `SSLMailServer` were used by none of its code since stage 2 (the
update classes, `SqlCatalog`, `JSONArray`): its handlers took the code and left the imports. 65 in all in the sources,
tests and tools.

### 4j (15/12): `Fail2banHealthHandlers`' repairs out

**The split.** Spec `tools/splits/2026-12-15-fail2ban-health.txt`, JavaSplit's mode owner, run on the VM, one group.
`Fail2banHealthHandlers` goes from 1,266 lines to 779. It keeps the endpoint `/api/fail2ban_health` (GET the report,
POST a repair by its action), the report of what works and what does not, and the readings both use (on at boot,
running, pf's module, pf on, inside a jail, `run`). `Fail2banRepairs` (515 lines) is what the health page's buttons
do: fail2ban installed, on at boot, started, restarted, reloaded; pf's module loaded, a minimal pf.conf, the f2b anchor,
pf on at boot and started; and `fix_all`, all of them in order, each only where the report says it is needed. It is
made with the handler, holds it in `health`, and is held in `repairs`; the handler's switch calls
`repairs.runFixAll()` and the others.

Why this seam: the report reads and the repairs write. The repairs change the machine (pkg, sysrc, service, kldload,
pf.conf through `PfConfFile`), the report only asks; a reader of either no longer has to step over the other.

The tool's check: it compiles; 29 of 29 members where the spec says, with the same text and names; nothing else in the
handler and its group; the other 569 files the same. Its reflection check was red, as it should be:
`CommandTimeLimitTest` looks for `exitText` by name on `Fail2banHealthHandlers`.

**By hand, after the tool** (a commit of its own): `CommandTimeLimitTest` looks for `exitText` on `Fail2banRepairs`;
`PfConfFileTest`, which checks that every class writing pf.conf goes through `PfConfFile.replace`, names
`Fail2banRepairs` (the minimal pf.conf and the anchor are written there now); the handler's class comment names the
class that makes its repairs; a double blank line of the handler, older than the split, removed (the classes compiled
without debugging information are the same, byte for byte).

**A test that was missing.** No test reached the repairs: not the suite, not a live test. `fail2ban-browser-test.js`
has a part 8 now, through the page's own fetch on the VM's panel: `fix_all` where all is in place (every step skipped
but the panel's own jail, which is made again each time, and nothing changed), `fix_all` with fail2ban and pf off at
boot (both on again), each repair alone with its answer (on at boot twice, started after a stop, restarted with a new
fail2ban-server, reloaded with the same one, the anchor and the minimal pf.conf and the module already there), and an
action that does not exist. At the end pf.conf, loader.conf and the start at boot are the same as at the start. Not
`start_pf`, which runs `service pf start` and flushes pf's states, nor `install_fail2ban`, which would ask pkg for a
newer fail2ban. Run on the VM with the jar before the split first: green, so the test checks what the panel did before.
`fail2ban-client status` fails while fail2ban is stopped: the test reads it without failing, and whatever happens in
part 8 it puts fail2ban's and pf's start at boot back as they were and starts fail2ban again, before part 9.

**The tests.**
- the whole suite on the VM with the split jar, 257 classes: 242 passed; of the 15 not, 14 are the usual ones (13
  guarded, `ServerAddressesTest` section 7 not tried) and `InstallScriptVersionTest` was not tried, since the VM's
  panel ran this very jar; SNAPSHOT SAME;
- 6 faults planted in `Fail2banRepairs`, five through the live test on the VM's panel (fail2ban turned off at boot
  instead of on, pf's start at boot turned on only where it already is, a restart that reloads, the answers of start,
  restart and reload inverted, the module loaded again when it is already there) and one in the suite (the exit text
  without "out of time"): all six red, in `fail2ban-browser-test.js` or `CommandTimeLimitTest`;
- the live browser test `fail2ban` with the split jar: green, the same checks as with the jar before.

**Found on the way, for the next PR:** the answers of start, restart and reload on the health page are fixed English
("Fail2ban reload OK", "TIMEOUT: Reload", "service start exit=1"), not the panel's language: the fourth fault above
inverted reload's answer too and no check saw it, since there is no text to compare it with.

### 4k (16/12): `AcmeManager` by what each part does

**The split.** Spec `tools/splits/2026-12-16-acme-manager.txt`, JavaSplit's mode owner, run on the VM, four groups.
`AcmeManager` goes from 1,264 lines to 686. It keeps the orders themselves: acme.sh's package and account, the order
with its three challenges (port 80, Cloudflare, records by hand), the install with the previous certificate put back
on a refusal, the pasted certificate, one order at a time, the ACME log, and the start (the boot steps, the schedule).
Made with it and held by it:
- `AcmeInstalled` (284 lines, in `inPlace`): the certificate in place, what it says (names, dates, issuer,
  self-signed or not), what the panel saves about it after an order, and the services that present it: checked,
  reloaded and looked at live (`reloadAndVerify`, the serial each one serves);
- `AcmeRenewal` (181, in `renewal`): the automatic renewal, its settings and its last check; the check at start and
  every day (due within the threshold, not while a restart is scheduled or whether one is is not known, not again
  within 20 hours of a failure) and what it says;
- `AcmeCloudflare` (112, in `cloudflare`): the Cloudflare accounts an order uses (the one of a domain, the one chosen
  for the mail server's name, all of them in order) and the records an order stopped half-way left in their zones;
- `AcmeManualOrder` (122, in `manual`): the order whose records the administrator writes, in two steps: the records
  asked for and kept, then every name server asked before Let's Encrypt is, and the certificate.

Why these seams: an order uses each of them, but a reader of one need not read the others. The renewal decides when,
the order how; the certificate in place is read by the pages, the reports and MTA-STS, without any order; Cloudflare's
accounts are a question of the database; the manual order is the one that waits for a person between its two steps.

Before the tool: the three settings of the manual order were declared in one statement, which JavaSplit cannot give
to a group line by line: declared one by one. The group's field was to be `installed`, the name of a local variable in
two of the manager's methods: `inPlace`. And JavaSplit itself: two edits at the same place, an empty one (the
modifiers of a method that has none, where its return type starts) and a longer one (`AcmeManager.` taken away from
`AcmeManager.CertificateResult daily()`), were refused as an overlap when the empty one came first; at the same start
the longer one now goes first.

The tool's check: it compiles; 102 of 102 members where the spec says, with the same text and names; nothing else in
the manager and its groups; 11 of 11 files that use a moved member the same apart from its class's name; the other
560 files the same; no moved member looked for by its name on `AcmeManager`.

**By hand, after the tool** (a commit of its own): `AcmeCloudflareCopyTest` looked for `CF_Token` in
`AcmeManager.java` alone, and the orders through Cloudflare are in its parts now: it reads the manager and the four
parts; the manager's class comment names its parts and the fields that hold them; the renewal's error is logged under
`AcmeRenewal`; a comment of `AcmeServedCertificateTest` names the class `reloadAndVerify` moved to; a double blank line
the tool left removed.

**The bench.** The ACME tests need acme.sh's package and Pebble: the bench of the kit (`acme-bench-binaries.tgz`,
Pebble and pebble-challtestsrv built for FreeBSD arm64) went back to /root/acme-bench on the VM, and acme.sh's package
was installed. With the jar before the split first: `AcmeKeysTest`, `AcmeLogTest`, `AcmeShTest` and
`AcmeManagerPebbleTest` all green, so they check what the panel did before.

**The tests.**
- the whole suite on the VM with the split jar, 258 classes: 246 passed; of the 12 not, 9 are end-to-end tests that
  need a machine of their own (guarded), `ServerAddressesTest` section 7 was not tried, `InstallScriptVersionTest` was
  not tried since the VM's panel ran this very jar, and `UnusedImportsTest` was red: `LinkedHashMap`, imported by the
  manager, was used only in a moved method. The import removed, it is green, with `AcmeManagerPebbleTest` and
  `AcmeCloudflareCopyTest` run again; SNAPSHOT SAME. The four ACME tests guarded until now ran, the bench being there;
- 10 faults planted in the four parts, each red: leftover records not removed at the start, the manual order's check
  passing records that do not show, the manual records kept after the certificate, a restart not known that does not
  stop the renewal, no wait after a failure, a failure whose time is not kept, how it was validated kept for manual
  orders only (`AcmeManagerPebbleTest`); acme.sh's log rotation written while a restart is scheduled (`AcmeLogTest`);
  a served serial read in lower case (`AcmeServedCertificateTest`); `CF_Token` in `AcmeCloudflare`
  (`AcmeCloudflareCopyTest`). Two of them (the restart not known, the failure's time) first stopped
  `AcmeManagerPebbleTest` with an exception, parsing an empty time, before its last checks: the waits are measured
  from now when no time was kept, and both are red through their checks (4 and 3);
- the live browser tests with the split jar on the VM's panel: `ssl-orders`, `page-names`, `headings`,
  `action-values` green; `everything` not run, nothing waiting to update on the VM.

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays), `SSLMailServer` 2,565, `FullMailServerScript`
1,393, `MailboxHandlers` 1,142, `Fail2banManager` 1,088, `SystemHandlers` 1,054, `MailDatabase` 1,053.

### 4l (16/12): `SSLMailServer`'s TLS, forwarding, pages and audit file out

**The split.** Spec `tools/splits/2026-12-16-server-parts.txt`, JavaSplit's mode owner, run on the VM, four groups.
`SSLMailServer` goes from 2,565 lines to 1,546. It keeps its fields (the managers are its state), the routes and
their filters (the permission, CSRF, the host, the typed confirmation, the restart lock), the start and the stop, and
the helpers its handlers share. Made with it and held by it:
- `PanelTls` (175 lines, in `tls`): the panel's own TLS, the context made from the PEM certificate and key it was
  given or from its keystore, and the self-signed certificate made by keytool at the first start;
- `PartsRelay` (462, in `partsRelay`): the forwarding between the two parts: the web part sends what needs root
  (an API call, the sign-in, the webmail's password) over the root channel; the root part serves it with the session
  the web part checked, refuses what is not an API route of its own, and runs its operations by name;
- `PageServing` (366, in `pages`): the sign-in and first-setup pages, each page behind its permission with the
  viewer's language and theme written in, the assets and translations the pages load, the 404 page;
- `AuditFile` (122, in `audit`): each action written to the database and as one UTC line of the auth log that
  Fail2ban reads.

Why these seams: a reader of the routes and their filters no longer steps over keystores, the root channel's protocol,
the pages' files or the audit's file; and each of the four is read alone when it changes.

Before the tool: `handleStatic` read its files through `getClass()`, which JavaSplit refuses in a moved method (the
group's class would be another): `SSLMailServer.class`, the same class loader and files (the path always starts with
a slash, and no class extends the server). And JavaSplit itself: it knew seven modifier words, so a field left with
only `volatile` once its `private` went (`mode`, used by two parts) had no modifiers to leave out of the comparison,
and the check saw a change: it knows every modifier word of the language now (javac's own ranges measured on the VM
first: they were right).

The tool's check: it compiles; 177 of 177 members where the spec says, with the same text and names; nothing else in
the server and its groups; 21 of 21 files that use a moved member the same apart from its class's name; the other 554
files the same; no moved member looked for by its name on `SSLMailServer`.

**By hand, after the tool**: `CommandTimeLimitTest` finds keytool's process and its wait in `PanelTls`;
`PanelLogRotationTest` checked that the server does not start the log rotation reading `SSLMailServer.java` alone: it
reads the server and its four parts; `MailboxCleanupTest` looks for `server.audit.logAudit(` in the mailbox handlers
(a call it reads as text, which the tool's check cannot see); `UnusedImportsTest` found `Layout` used only by a moved
method: removed; the server's class comment (from before the panel had parts: "HTTPS Server... Uses MySQL only")
says what it holds and names its parts; three double blank lines removed, two the tool left and one older. The Python
checks of the routes (`check_api.py`, `check_response.py`) follow the parts by their "Split out of" comment: green,
19 classes beside the server where there were 15.

**The tests.**
- the whole suite on the VM with the split jar, 258 classes: 247 passed; the 11 not are the usual ones (9 end-to-end
  tests that need a machine of their own, `ServerAddressesTest` section 7, and `InstallScriptVersionTest`, not tried
  since the VM's panel ran this very jar); SNAPSHOT SAME; and the new `ServerPartsTest` green;
- 8 faults planted in the four parts. Three were red at once: the audit line's "user=" written otherwise
  (`Fail2banFilterTest`), the root part serving a forwarded request whose path is not its route, and the relay
  sending no session (`SeparatedPanelTest`; the last one makes it wait to the suite's limit before it fails). Five
  escaped every test, since the routes' filters stop them before the handler or nothing looked: a details with a line
  break writing a second audit line, a page served without a session, a page served for a path that is no page
  route, /fa serving any name, the PEM chain cut to its first certificate. `ServerPartsTest` is new for them: it calls
  the handlers with the root channel's exchange, as the root part does, and reads a TLS handshake; the five are red
  there, with the format of the audit line too;
- the live browser tests with the split jar on the VM's panel: `page-names`, `headings`, `action-values`,
  `webmail-sso`, `webmail-key`, `ssl-orders`, `fail2ban`, `session-idle`, all green; the sign-in test
  (`login-browser-test.js`, its own server and MySQL): green, the secrets' files the same.

**Found on the way, for the next PR:** `PanelTls.createSSLContextFromPEM` writes a block of debug lines with
`System.out` at every start (the lengths of the certificate and the key, the certificate's first 50 characters,
"Using TLSv1.3") and `printStackTrace` on a bad certificate: nothing secret, but not through the panel's logger.

### 4m (16/12): `Fail2banManager`'s bans and permanent ban out

**The split.** Spec `tools/splits/2026-12-16-fail2ban-bans.txt`, JavaSplit's mode owner, run on the VM, two groups.
`Fail2banManager` goes from 1,171 lines (1,150 on main, and the lock below) to 788. It keeps the status, start and
stop, the commands (`command`, `client`), the checks of a value and the result types the pages read. Made with it and
held by it:
- `Fail2banBans` (228 lines, in `bans`): the addresses each jail holds now, the latest bans and unbans read from
  fail2ban's log, an address banned or unbanned by hand in one jail or in all of them;
- `Fail2banPermanentBans` (212, in `permanent`): the permanent ban's list, which pf.conf loads into its table: changed
  from the page, written beside and renamed, its lines that are not addresses made comments.

Why these seams: the two are what the security page changes, and each is read alone when it changes; the manager is
left with what every part shares.

Before the tool: JavaSplit refuses to move a `synchronized` method, which would lock the new class instead of the
manager, and its mode lock handles static methods only. The three were instance methods, and looking at them showed a
real fault: the reload from the page and the repair of the file's lines took no lock at all, so a repair that
rewrote the file while the page added an address wrote back the list without it. One explicit lock,
`PERMANENT_BAN_LOCK` (static: the file is one, and the repair at the start is static too), is taken by every
operation on the file; `PermanentBanLockTest` holds it and sees each one wait. That PR-sized fix came first, in its
own commit; the move after it changes nothing that is locked.

The tool's check: it compiles; 73 of 73 members where the spec says, with the same text and names; nothing else in the
manager and its groups; 5 of 5 files that use a moved member the same apart from its class's name; the other 580
files the same; no moved member looked for by its name on `Fail2banManager`.

**By hand, after the tool**: the lock and the prefix of a line made a comment went into `Fail2banPermanentBans`, which
alone uses them; each new class has its own logger (the manager's was left without a use, and went); making the file
takes the lock too, so the reload's outer lock went (its two steps lock each, and a reload no longer fails when an add
made the file in between); the reload takes the lock once, around the repair and pf's load (the repair's work in
`repairLines`, for who holds it): it repaired through `permanentBanFileRepair`, which locks itself, so a test that
held the lock saw the reload wait even without the reload's own lock, and that lock went untested (a planted fault
escaped); the bans' error texts named `Fail2banManager` (`ErrorCallerNamesTest`); the manager's class comment names
its new parts. No test reads the moved methods as text; `UnusedImportsTest` and the Python checks of the routes are
green.

**The tests.**
- 10 faults planted: the lock taken away from each of the six operations on the file, the latest bans read oldest
  first, each part made without its manager, and the repair skipping every list. Nine red at once
  (`PermanentBanLockTest`, `Fail2banRecentBansTest`, `AddressCheckTest`); the reload's lock escaped, as said above,
  and is red since the reload takes the lock once;
- the whole suite on the VM with the split jar, 264 classes: 252 passed; the 12 not are the usual 11 (9 end-to-end
  tests that need a machine of their own, `ServerAddressesTest` section 7, `InstallScriptVersionTest`) and
  `Fail2banBackendTest` section 3b, which reads the running jails' backends from the "uses" lines of fail2ban's log:
  the test bench's log had just been emptied (below); green again once fail2ban had started and written them. The
  first run had `ErrorCallerNamesTest` red (the error texts above); SNAPSHOT SAME;
- the live browser tests with the split jar on the VM's panel: `page-names`, `headings`, `action-values`,
  `fail2ban`, and the sign-in test (`login-browser-test.js`): green, the secrets' files the same. `fail2ban` was red
  once on a fault that main's jar has too (below).

**Found on the way.**
- `Fail2banBackendTest` wrote its stream over 750 of the 762 documentation addresses, and the live `fail2ban` test
  bans only addresses fail2ban's log never named: nothing was left. It takes turns among 30 now, and is still red on
  pyinotify (271 of 3,000, measured). The VM's fail2ban log was kept compressed in /root and emptied.
- fail2ban's log is rotated by nothing on FreeBSD: 15.7 MB and 125,000 lines on the production server since May.
  The next PR rotates it; `Fail2banBackendTest` section 3b must then find the "uses" lines in the copies too.
- fail2ban's socket listens with a queue of one (`listen(1)`, fail2ban 1.1.1), and the page asks every jail's live
  state at once, six `fail2ban-client` calls a jail: on FreeBSD a connection beyond the queue is refused, and the
  panel showed fail2ban-client's error text as the value ("max retry ... Unable to contact server"). Measured with
  the panel's own calls, 20 rounds over 6 jails: 6 values of 480 with this jar, 22 with main's. A PR of its own.

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays), `SSLMailServer` 1,546, `FullMailServerScript`
1,393, `MailboxHandlers` 1,142, `SystemHandlers` 1,054, `MailDatabase` 1,053.

### 4n (16/12): `MailboxHandlers`' aliases out

**The split.** Spec `tools/splits/2026-12-16-aliases.txt`, JavaSplit's mode owner, run on the VM, one group.
`MailboxHandlers` goes from 1,142 lines to 714. It keeps the domains, the mailboxes with their passwords and quotas
(a mailbox made an alias included: the mailboxes' page asks for it), and the mail configuration. `AliasHandlers` (456
lines) takes the mail's aliases (the catch-all included, an alias made a mailbox), checked against the mailboxes and
the other aliases, and Postfix's own aliases: `/api/aliases` and `/api/postfix-aliases-health`.

The tool's check: it compiles; 17 of 17 members where the spec says, with the same text and names; nothing else in
the handlers and the group; 1 of 1 files that use a moved member (`SSLMailServer`'s routes) the same apart from the
class's name; the other 592 files the same; no moved member looked for by its name on `MailboxHandlers`.

**Before the tool**, it refused three times, each for a reason:
- two doc comments of `Fail2banPermanentBans` still linked the lock and the comment prefix on `Fail2banManager`,
  where 4m had moved them away by hand. The build did not look, although JavaSplit's comment says it compiles "as the
  build has it": pom.xml had no doclint. The links were fixed, and the build now compiles with
  `-Xdoclint:reference/private`: a broken link stops it (tried with one link put back). A commit of its own;
- a variable of `handleApiAliases` is named `aliases`, so the field is `aliasHandlers`;
- two doc comments of `SSLMailServer` linked moving members: written as code for the tool, links again after it.

**By hand, after the tool**: the moved code used only the handlers' server (45 calls through `mailboxes.server`),
never the mailboxes. So `AliasHandlers` is a handler group of the server like the others: `SSLMailServer` makes it
with itself beside `mailboxHandlers` and routes to `aliasHandlers::...`, and it holds the server in `server`.
`MailboxHandlers`' server is private again, and its class comment names its new neighbour.

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays), `SSLMailServer` 1,547, `FullMailServerScript`
1,393, `SystemHandlers` 1,054, `MailDatabase` 1,053.

### 4o (16/12): `SystemHandlers`' mail traffic out

**The split.** Spec `tools/splits/2026-12-16-mail-traffic.txt`, JavaSplit's mode owner, run on the VM, one group, at
the first try. `SystemHandlers` goes from 1,054 lines to 736. It keeps the services' state and their commands, the
versions, the logs, the paths, the panel's own details and the time zone's diagnostics. `MailTrafficHandlers` (350
lines) takes the mail queue (its messages, their details, sent again, held, released, deleted), the statistics per
day and per domain, and the counts the logs page shows: `/api/queue`, `/api/statistics` and `/api/stats`, with the
latter's cache.

The tool's check: it compiles; 30 of 30 members where the spec says, with the same text and names; nothing else in
the handlers and the group; 1 of 1 files that use a moved member (`SSLMailServer`'s routes) the same apart from the
class's name; the other 593 files the same; no moved member looked for by its name on `SystemHandlers`.

**By hand, after the tool**, as in 4n: the moved code used only the handlers' server (41 calls through
`system.server`). So `MailTrafficHandlers` is a handler group of the server like the others: `SSLMailServer` makes it
with itself beside `systemHandlers` and routes to `mailTrafficHandlers::...`, and it holds the server in `server`.
`SystemHandlers`' server is private again, its class comment names its new neighbour, and the three imports only the
moved code used went with it.

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays), `SSLMailServer` 1,548, `FullMailServerScript`
1,393, `MailDatabase` 1,053.

### 4p (16/12): `MailDatabase`'s mailbox rules out

**The split.** Spec `tools/splits/2026-12-16-mail-rules.txt`, JavaSplit's mode owner as in 4d, run on the VM, one
group. `MailDatabase` goes from 1,062 lines to 851. `MailRuleStore` (235 lines) takes a mailbox's rules: its automatic
reply, its Sieve filters and its forwarding, read, written and removed. `MailDatabase` makes it beside the stores of
4d and holds it in `mailRuleStore`; the model classes (`AutoResponder`, `SieveFilter`, `ForwardingRule`) stay where
they are, with the others.

The tool's first run stopped: the two tests that gave `SieveGenerator` rules of their own did it with a
`MailDatabase` that overrode the three reads, and once the reads moved those overrides overrode nothing. Their
`@Override` was left out for the tool's run and put back after.

The tool's check: it compiles; 91 of 91 members where the spec says, with the same text and names; nothing else in
the class and the group; 8 of 8 files that use a moved member the same apart from the call's owner; the other 588
files the same; no moved member looked for by its name on `MailDatabase`.

**By hand, after the tool.** `SieveGenerator` was given the whole `MailDatabase` to read three things. Now it is
given `MailRules`, an interface with those three reads: `MailRuleStore` implements it, the server and the refresh of
every mailbox's rules pass `mailRuleStore`, and the two tests' fakes implement `MailRules` instead of extending
`MailDatabase` (which opened nothing, but was a whole database to fake three reads).

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays), `SSLMailServer` 1,548, `FullMailServerScript`
1,393.

### 4q (16/12): the installation script, one class per phase

**By hand, not with the tool.** `FullMailServerScript` was 1,393 lines, nearly all of them the text of one shell
script: the tool moves members, and there was one member, the script. So a short script of its own
(`tools/splits/2026-12-16-install-script.py`) cut it by line ranges of the original, at the script's own phases.
Every part's text is the original's lines, untouched; only the joints are new, an opening `return """` and a closing
`""";` at column 0, so that no text block's incidental indentation changes. The script checked, before writing
anything, that every cut was where the plan expected it.

`FullMailServerScript` goes from 1,393 lines to 53: its class comment, and the script as the parts in the order they
run. The parts, in the same package: `MailInstallOpening` (the arguments, the colours, root, the package turn, the
parameters' checks, the locked packages), `MailInstallPackages` (phases 1 and 2), `MailInstallFirewall` (pf),
`MailInstallDatabase` (phase 3), `MailInstallFolders` (phases 4 and 5), `MailInstallPostfix` (6),
`MailInstallDovecot` (7), `MailInstallSpamFilter` (8), `MailInstallWebmail` (9) and `MailInstallServices` (10). The
largest is `MailInstallDatabase`, 313 lines. The middle of the script was a method of its own (`middle()`) only
because one expression for the whole script reached the 64 KB of an invokedynamic "recipe" (20/11); every part is now
an expression of its own.

**The check.** The jar of `main` and this one print `getScriptContent()` on the VM: 107,864 bytes both, the same
SHA-256, and `cmp` finds no difference. To be sure the comparison can fail, a jar with two parts swapped: the same
length, and `cmp` finds the difference.

What is left above 1,000 lines: `SqlCatalog` (a catalog, it stays) and `SSLMailServer` 1,548.

### 4r (16/12): `SSLMailServer`'s filters, services, session routes and static helpers out

**The split.** Spec `tools/splits/2026-12-16-server-filters.txt`, JavaSplit's mode owner as in 4l, run on the VM, six
groups. `SSLMailServer` goes from 1,548 lines to 953. It keeps its fields (the managers are its state), the routes and
how each is made (`createContext`, which calls the filters in their order), the start and the stop, and the helpers
its handlers share (answers, cookies, the request's body, the session of the request). Out of it:

- `RequestFilters` (274 lines, in `filters`): the permission with the action read from the request, CSRF, the host,
  the recent confirmation and the restart lock, with their headers;
- `ServiceControl` (176, in `services`): the services' switches in rc.conf, their commands with a time limit, the
  steps of a repair's report, the mail configuration written again, a package installation on the package turn;
- `SessionHandlers` (110, in `sessionHandlers`): `/api/language`, `/api/session` and `/api/logout`;
- `AliasRules` (59), `DnsAnswers` (41) and `QueryParameters` (67): static methods only.

The tool's check: it compiles; 141 of 141 members where the spec says, with the same text and names; 17 of 17 files
that use a moved member the same apart from the class's name; the other 591 files the same. One check failed, and
was right: `CommandTimeLimitTest` looked for `dig`, `shown` and `answersName` on `SSLMailServer` by reflection. It
looks on `DnsAnswers` now, and its list of waits without a limit names `ServiceControl.java` for the mail
configuration's script, which moved there. The tool does not see that list, which names files and lines; the suite
does. The suite found one more thing the tool's check does not look at: two imports of `SSLMailServer` that only the
moved code used (`ErrorText`, `URLDecoder`), found by `UnusedImportsTest` and removed.

**By hand, before the tool.** `extractIdFromQuery` and `extractParamFromQuery` used nothing of the server's, but were
instance methods called as `server.extract...`. They became static, called as `SSLMailServer.extract...` (26 calls in
9 files): the tool refuses a static method reached through an instance.

**By hand, after it.** The tool gives every group a field and the server. `AliasRules`, `DnsAnswers` and
`QueryParameters` have static methods only, so they have a private constructor instead, and the server holds no field
for them.

What is left above 1,000 lines: only `SqlCatalog`, a catalog of the panel's SQL, which stays as it is. Stage 4 is
complete.
