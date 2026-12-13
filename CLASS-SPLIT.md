# Splitting the giant classes

13 December 2026. **Status: chosen by the owner on 13/12 ("Mail classes first", before DaemoxCP Web's first release);
stage 1 under way (section 4).** Internal work: nothing changes in what the panel does, on the pages or on the server.
DaemoxCP Web did the same between 27/11 and 30/11 (its CLASS-SPLIT.md); its tools come with it.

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
- The tool's own check (stages 1, 2, 4), or the pages byte for byte (stage 3).
- On a VM put back to the clean copy, the panel installed from the README with the new jar: the whole suite, the pages
  checked (`check-pages.sh`), the simulated browser tests and the live ones.
- The tests that read the sources follow the moved code, each proven red with a fault planted in the new files.
- A fault planted in the split's result: the tool's check must stop it.

## 3. Decisions for the owner

None open: the order is his (13/12), and the class names are chosen by what each part does, in English (r26).

## 4. Stage 1 in detail (13/12)

Spec `tools/splits/2026-12-13-update-manager.txt`. Under way.
