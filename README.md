<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/daemoxcp-mail-logo-dark.svg">
    <img src="docs/images/daemoxcp-mail-logo-light.svg" alt="DaemoxCP Mail" width="360">
  </picture>
</h1>

**A complete, native mail server and its control panel — for the [FreeBSD](https://www.freebsd.org)® operating system.**

Postfix · Dovecot · Rspamd · ClamAV · Redis® · MySQL · Roundcube · nginx · fail2ban · pf

<sub>FreeBSD is a registered trademark of The FreeBSD Foundation. DaemoxCP is not affiliated with, sponsored or endorsed by The FreeBSD Foundation. Other names belong to their owners: [TRADEMARKS.md](TRADEMARKS.md).</sub>

`FreeBSD 15.1+ only` · `amd64 or arm64, tested on arm64 only` · `Java 25` · `AGPL-3.0` · `no Docker, no Linux layer` · `passwordless sign-in`

<a href="https://buymeacoffee.com/pietrogdamico"><img alt="Buy me a coffee" src="https://img.shields.io/badge/Buy%20me%20a%20coffee-FFDD00" /></a>
<a href="https://www.paypal.com/paypalme/pietrogdamico28"><img alt="Donate with PayPal" src="https://img.shields.io/badge/PayPal-donate-00457C" /></a>
<a href="https://www.patreon.com/cw/pietrogdamico"><img alt="Donate with Patreon" src="https://img.shields.io/badge/Patreon-donate-000000" /></a>

[News on Telegram](https://t.me/DaemoxCP) · [Chat on Telegram](https://t.me/DaemoxCPchat)

**English** · [Italiano](README.it.md)

Written: 17 November 2026 · Last changed: 30 December 2026

<img src="docs/screenshots/en/home.png" alt="The Home page of DaemoxCP Mail: the DNS records the mail server needs, with their current and expected values" width="900">

</div>

> [!IMPORTANT]
> **DaemoxCP Mail runs on FreeBSD, and only on FreeBSD 15.1 or later.** It is built around the FreeBSD base
> system: `pkg`, `rc.d`, `pf`, `bectl` and ZFS boot environments, `freebsd-update`, `newsyslog`, `local-unbound`.
> It does not run on Linux, macOS, other BSDs or FreeBSD 14 and earlier, and there is no plan to make it.

---

## Contents

- [What it is](#what-it-is)
- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [The mail stack](#the-mail-stack)
- [Security model: who runs as root, and why](#security-model-who-runs-as-root-and-why)
- [What it changes on your server, and how to remove it](#what-it-changes-on-your-server-and-how-to-remove-it)
- [Installation](#installation)
- [Daily use](#daily-use)
- [Mail programs](#mail-programs)
- [Backups](#backups)
- [Keeping it up to date](#keeping-it-up-to-date)
- [Reference](#reference)
- [Troubleshooting](#troubleshooting)
- [Support the project](#support-the-project)
- [Credits and license](#credits-and-license)

---

## What it is

DaemoxCP Mail turns a fresh FreeBSD server into a complete mail server, and then runs it from a web panel. It
installs and configures everything a mail server needs, from the MTA to the webmail, with FreeBSD packages and
FreeBSD's own tools. Then it keeps it in order: DNS records on Cloudflare, certificates, updates that cannot
break the mail, firewall, bans, diagnostics.

It is **native**: no containers, no Linux compatibility layer, no hidden copies of software. Every service is
the FreeBSD package, running under FreeBSD's `rc.d`, with its configuration where FreeBSD expects it
(`/usr/local/etc`). What an administrator who knows FreeBSD finds different from a server made by hand is written down, with the
reason: [what it changes](#what-it-changes-on-your-server-and-how-to-remove-it).

It is **careful**. The panel never changes anything it cannot check, and it says why when it refuses:

- the configurations of the services are tested before they are used (`postfix check`, `doveconf`, `nginx -t`,
  `pfctl -nf`, `fail2ban-client -t`);
- an update of the mail packages is rehearsed before it runs;
- every risky operation keeps a way back, as a ZFS boot environment or a copy of the file.

---

## What it does

**Mail**
- Domains, mailboxes, aliases and forwarding, address transforms.
- `postmaster@` and `abuse@`, which the rules of the mail (RFC 5321, RFC 2142) want answered in every domain: the
  *Domains* page says where they are missing and makes them, as aliases to a mailbox you choose.
- Catch-all addresses, from the *Aliases* page. A domain's catch-all takes the mail of every address that is not an
  alias or a mailbox that receives, so mailboxes and aliases keep theirs. Spam sent to invented addresses
  arrives there too, and so does the mail of a mailbox that is turned off or does not receive.
- Mailbox passwords as BLF-CRYPT hashes, from which nobody can get them back. A copy the administrator can reveal
  is a choice, off in a new installation: [why, and how to change it](#sign-in-and-data).
- Users change their password from the webmail (*Settings* → *Password*), with the current one. The change goes
  through the panel, which checks it and writes the new hash. The panel turns
  Roundcube's `password` plugin on by itself.

- Mailbox quotas, applied by Dovecot 2.4. Before accepting a message Postfix asks Dovecot: a full mailbox answers
  `452 4.2.2`, so the sender keeps it and retries for a few days, and nothing is lost if space is freed meanwhile. The
  *Mailboxes* page shows how much each mailbox uses. With Dovecot 2.3 they are not applied, and the page says so: the
  *Updates* page moves the server to 2.4.
- Sieve filters, forwarding and vacation replies. The mail server checks each one before it is saved: one it refuses is not
  saved, and the window says why.
- Spam goes to Junk. Mail that Rspamd marks as spam (`X-Spam: Yes`) is filed into the mailbox's *Junk* folder
  before any other rule, so vacation replies, forwarding and the mailbox's own filters never act on it. Every
  mailbox gets *Drafts*, *Sent*, *Trash* and *Junk*, marked as special-use folders (RFC 6154), so mail programs use
  them instead of creating their own.
- Rspamd learns from the users (Dovecot 2.4). A message moved or copied into *Junk*, from a mail program or with the
  webmail's *Spam* button, is learned as spam; one moved out of *Junk* (not into *Trash*) as ham. Dovecot leaves the
  message in a spool as the mail user, and the panel's root part hands it to Rspamd's controller every minute and
  deletes it: the controller's password never leaves the root secrets. Rspamd's Bayes filter starts deciding after
  200 messages of each kind.
- Automatic emptying of *Junk* and *Trash*, per mailbox, off until asked: never (the default) or after 7, 14, 30, 60 or
  90 days, chosen by the administrator in the mailbox's window or by the user in the webmail's settings (*Automatic
  emptying*). Dovecot deletes the messages that have been in the folder longer than that. For emergencies only, from
  the server's console, as root, from `/home/panel`: `java -jar daemoxcp-mail.jar --empty-folders junk|trash|both all|<mailbox>...` shows
  how many messages it deletes and asks you to type that number before emptying; the audit log has it.
- A mail queue you can inspect and act on; the maximum message size.
- A mailbox that signs in sends only from its own addresses: its own and those of the aliases that point to it (a
  catch-all gives its mailbox the other addresses of the domain). Any other sender, of the same domain or not, gets
  `553 5.7.1 … not owned by user`. The `From:` header too: one address, the envelope's or the mailbox's own, otherwise
  Rspamd answers `554 5.7.1` before any other check. Mail from other servers on port 25 is not affected.
- Outgoing mail checks DANE (RFC 7672): where the destination publishes DNSSEC-signed TLSA records, Postfix requires
  TLS and a matching certificate; elsewhere TLS stays opportunistic. The local resolver (local_unbound) validates
  DNSSEC.
- Sending limits per mailbox: messages per hour, per day and recipients per message. A new installation starts with
  global limits (50 per hour, 500 per day). Each mailbox has the global limit, a limit of its own, or no limit at all,
  which the panel saves only after saying the risk; you can be told by email when such a mailbox sends more than a
  count you choose. Before each message a mailbox sends after signing in, Postfix asks the panel. Each recipient
  counts as one message. Over the limit of the hour or of the day the sender gets a temporary refusal (`450 4.7.1`),
  with too many recipients in a message a final one (`550 5.5.3`); both say why. Incoming mail is not counted, and
  with the panel stopped mail passes.
- Statistics: mail sent and received per day and per domain, spam and viruses Rspamd refused, bounces. The panel
  counts them from Postfix's log every minute (days in UTC, only its own mailboxes, kept 400 days); spam training
  and Rspamd's own figures too.
- Optional POP3 (off by default).

**DNS and certificates**
- With your domains on Cloudflare, one button, **Set up everything**, writes the records each domain needs:
  - DKIM, SPF and DMARC;
  - MTA-STS (policy, TXT record and certificate);
  - Thunderbird autoconfig and the SRV records.

  An SPF, DKIM or DMARC record that is already there is never overwritten; those of autoconfig, MTA-STS and SRV that
  say something else are corrected. The MX record and the mail name's address are yours to write.
- With the DNS elsewhere, the *DNS* page shows every record to write, ready to copy, and checks it once it is there.
- DKIM keys rotated through the Cloudflare API, with a dedicated, least-privilege token per account.
- Let's Encrypt certificates through `acme.sh` (the FreeBSD package, running as its own `acme` user), with the
  DNS challenge on Cloudflare, or over port 80 without it. Both renew by themselves.
- Apple Mail configuration profiles (Mac, iPhone, iPad) and Thunderbird autoconfig: clients set themselves up.
  Tested with Apple Mail on macOS on a production server: the profile sets up the account, and mail is sent and
  received. An iPhone set up by hand with the settings in [Mail programs](#mail-programs) receives and sends too.
  On a real iPhone the signed profile shows as verified, with the mail name as the signer. Thunderbird has not been
  tried with a real client yet.
  The profile is signed with the mail server's certificate once that is the Let's Encrypt one, so Apple devices show
  it as verified; before, it is not signed, shows as not verified and installs all the same. The window says which.

**Security**
- Sign-in without passwords: **passkeys** (WebAuthn), one-time codes by email, or a code from the server
  console.
- Sensitive operations (settings, keys, the mailboxes' passwords) ask for a fresh confirmation, valid 5 minutes: the passkey, a
  code by email, or a code from the server console (`--access-code`), so an administrator without a passkey on a
  server that cannot send mail yet is never stuck.
- Administrators with roles and an audit log of every action.
- **fail2ban** jails for Postfix, Dovecot, Roundcube, Rspamd and the panel itself, and one for who comes
  back; **bans by hand for as long as you choose**. A banned address is refused by the panel and the webmail themselves
  too, so a ban works behind Cloudflare's proxy ([what it does, what it does not](#who-is-kept-out-fail2ban-and-the-bans-by-hand)).
- **pf** firewall:
  - a default-deny policy;
  - blocking by country, over IPv4 and IPv6;
  - the panel's port only from Cloudflare's addresses, when its name goes through it, a list the panel keeps up to date by itself;
  - a card with the rules for your provider's firewall, computed from the server's real ports and names.
- **IPv4, IPv6 or both**: one choice in *Settings* that Postfix, Dovecot, the webmail, the public site on 443 and pf
  follow; SSH never changes. Before anything changes the panel checks that the server has an address and a
  default route in the family that stays, and says what would stop working: DNS records, Cloudflare, mail with
  servers that have only IPv4, your own connection to the panel. Until you choose, nothing is touched.
- **The server's addresses, with a guide both ways** (*Settings*, *Server addresses*): what the server has (address,
  route, whether it really reaches the internet, the mail name's A/AAAA records, the reverse DNS of each family) and
  the steps to get to IPv4 and IPv6, IPv4 only or IPv6 only, and back. IPv6 is added only if the provider gave one
  (on Hetzner the panel reads it by itself), live and without touching IPv4, and kept only if a real check shows the
  server reaching the internet over it; otherwise everything goes back as it was. Mail moves to IPv6 only with the
  IPv6 reverse DNS in place (Gmail and Microsoft require it). The panel never removes a working IPv4: your provider
  does (on Hetzner with the server off), then the panel cleans up what is left. A family you are using to reach the
  panel is never removed, and SSH's configuration never changes.
  With IPv4 and IPv6, a switch says whether mail also comes in over IPv6. Off (recommended): mail goes out over IPv6
  but comes in only over IPv4, where spam and attacks are filtered better. One name for everything, the mail name,
  with its AAAA and its IPv6 reverse DNS: whoever tries to deliver over IPv6 gets an immediate refusal from the
  server's firewall and delivers over IPv4, with no delay. The services' configurations are written once and work for
  every choice (they listen over IPv4 and IPv6); the firewall decides, the panel's own rules too (allowed and blocked
  addresses, countries): the closed family is refused before them. Changing the switch touches neither the DNS nor
  the services.
- Privilege separation: the part that answers on the network runs as an unprivileged user (see
  [Security model](#security-model-who-runs-as-root-and-why)).

**System**
- **Updates** for FreeBSD (`freebsd-update`) and the packages (`pkg`):
  - the mail packages are locked, so that `pkg upgrade` cannot break them;
  - the panel updates them one at a time, with checks, and only on a branch you choose
    (`quarterly` or `latest`).
- **Diagnostics**: *Check everything* reads the whole server and lists what needs a look first, each with its
  next step. Among the checks:
  - outgoing port 25;
  - the reverse DNS;
  - every service and every certificate;
  - Cloudflare's address list.
- Logs, system paths, service users, scheduled restarts, periodic reports by email.
- **The periodic report** (*Settings*): what there is to do first, sorted by urgency, then the state of the server.
  It goes out every day, every Monday or on the 1st of the month, at the hour you choose in the server's time, from
  a real mailbox of the panel's domain (one button creates `no-reply@`), through Postfix, so it is signed with DKIM
  like any other mail. If the panel was off at that moment, it goes out once when it is back. A failure is retried
  six hours later, a bounce at the next date. *Send a test now* runs on the server and the page follows it, without
  moving the schedule. A vulnerability check that could not run, or a certificate that could not be read, is a line
  of the report, never "All good".
- Interface in **English and Italian** (another language is one more file: see [Languages](#languages)), light and
  dark theme, usable from a phone.

**What it does not do**
- **It is not a groupware**: no calendars, no shared address books, no ActiveSync. The webmail has each person's own contacts.
- **It does not rewrite the sender of a forwarded message** (SRS), nor add ARC. A message forwarded to another provider leaves
  with its first sender's address: SPF fails there, and only its DKIM signature, if it has one and it is whole, tells that it is
  genuine. Some of the forwarded mail may land in *Spam* or be refused. A mailbox with a copy is surer than a forward.
- **It does not speak TLS older than 1.2**, on any port. A server that has only 1.0 delivers without encryption, on port 25,
  as the mail has always allowed; a mail program that has only 1.0 does not get in.
- **It does not start Rspamd again by itself when it stops.** What the mail does meanwhile is
  [your choice](#if-the-spam-filter-stops): it waits, or it passes unchecked. The *Diagnostics* page and the report say that
  Rspamd is down.
- **It manages one server**: no clusters, no resellers, no customers' accounts.
- **It is not in FreeBSD's ports tree yet**: it comes from this repository's releases, signed. `pkg` does not know it, and there is
  no man page.
- **It does not back the server up**: [Backups](#backups) says what to save and how to put it back.

---

## Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/en/login.png" alt="Sign-in page: passkey, a code by email, or a code from the server console"><br><sub>Sign-in: a passkey, a code by email, or a code from the server console. No passwords.</sub></td>
<td width="50%"><img src="docs/screenshots/en/mailboxes.png" alt="Mailboxes page with a mailbox's client configuration window on the iPhone/Mac tab, the Apple Mail profile first"><br><sub>Mailboxes: a mailbox's client configuration, with the Apple Mail profile first.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/en/dns.png" alt="DNS page: Set up everything and the MTA-STS sequence"><br><sub>DNS: one button writes the records on Cloudflare; MTA-STS in the right order.</sub></td>
<td><img src="docs/screenshots/en/security.png" alt="Fail2ban page: the addresses banned now, a ban by hand, what a ban closes, and the state of fail2ban"><br><sub>Fail2ban: who is banned and until when, a ban by hand, and what a ban closes.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/en/updates.png" alt="Updates page: FreeBSD, packages, restart, package branch"><br><sub>Updates: FreeBSD, packages and restart, in order, with protection.</sub></td>
<td><img src="docs/screenshots/en/domains.png" alt="Mail domains page"><br><sub>Domains, with their mailboxes, aliases and DKIM state.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/en/home-dark.png" alt="The Home page in the dark theme"><br><sub>Dark theme.</sub></td>
<td align="center"><img src="docs/screenshots/en/mobile-home.png" alt="The Home page on a phone" width="260"><br><sub>On a phone.</sub></td>
</tr>
</table>

<sub>Screenshots from a test server with test domains (`*.test`). The addresses are the ones reserved for
documentation (`203.0.113.0/24`, `2001:db8::/32`).</sub>

---

## Requirements

| What | Needed |
|---|---|
| Operating system | **FreeBSD 15.1-RELEASE or later**. Nothing else. FreeBSD 15.0 reached its end of life on 30 September 2026 and no longer gets security fixes. In FreeBSD's installer choose **Distribution Sets**: on a base system installed as *Packages* (pkgbase) the panel works, but FreeBSD's own updates are yours to install. |
| Processor | **amd64** or **arm64**. Tested only on arm64, on Hetzner Cloud and on a test machine. |
| File system | **ZFS**, for boot environments: the installation, updates and the panel's own upgrades keep a way back with `bectl`. |
| Memory | **4 GB of RAM**. Measured on a running server: ClamAV 1–1.3 GB, the panel's two Java processes about 0.5 GB, MySQL 0.1–0.5 GB; 2.5–3 GB in all. |
| Disk | at least 20 GB, plus the mail. |
| Network | a public IPv4 address, a public IPv6 one, or both (with IPv6 only, mail to and from the many servers that still have only IPv4 does not get through), with a reverse DNS you can set, and outgoing port 25 open (many providers close it on new accounts). |
| Access | root over SSH with a key. **The panel never changes SSH's configuration.** |
| DNS | your mail domains, wherever you keep their DNS. **Cloudflare is recommended, not required** (the free plan is enough): there, with an API token limited to those zones, the panel writes the records by itself. [Without Cloudflare](#without-cloudflare) says what changes. |
| Java | OpenJDK 25 (`pkg install openjdk25`). |
| Names | three host names: one for mail, one for the webmail, one for the panel ([details](#what-you-need-before-you-start)). |
| Browser | any current browser. For passkeys, one that supports them: Safari, Chrome, Edge or Firefox. |

DaemoxCP is tested on virtual machines in [UTM](https://mac.getutm.app) (open source); its author runs it on servers at
Hetzner, behind Cloudflare. You need none of the three: any server or virtual machine with what the table says is fine.

---

## The mail stack

All from FreeBSD packages, configured by the panel, started by `rc.d`.

| Component | Role | Listens on |
|---|---|---|
| **Postfix** | SMTP: receives mail (25), takes it from your clients (465 TLS, 587 STARTTLS), sends it out | 25, 465, 587 |
| **Dovecot 2.4** | IMAP (143, 993), optional POP3 (110, 995), LMTP delivery, Sieve and ManageSieve | 143, 993, 4190 (local only) |
| **Rspamd** | spam filtering, DKIM signing, greylisting, as a Postfix milter | 127.0.0.1:11332–11334 |
| **ClamAV** | antivirus, through Rspamd | Unix socket |
| **Redis** | Rspamd's cache and statistics | Unix socket |
| **MySQL 8.4** | domains, mailboxes, aliases, the panel's data | 127.0.0.1:3306 |
| **nginx + PHP-FPM** | Roundcube webmail on 8443, MTA-STS policy on 443 | 8443, 443, 80 |
| **Roundcube** | webmail, with single sign-on from the panel | (behind nginx) |
| **local-unbound** | the server's own DNS resolver: it checks DNSSEC, and the lists against spam (DNSBL) answer it. By itself, or in front of the DNS you choose | 127.0.0.1:53 |
| **fail2ban** | bans from the mail and panel logs, into pf | — |
| **pf** | the firewall | — |
| **DaemoxCP Mail** | the panel | 2096 |

---

## Security model: who runs as root, and why

Nothing runs as root unless it has to, and where root stays the panel says why, on the *Diagnostics* page,
in the *Service users* card: for each service, read live from the running processes, which processes run as root,
why, and links to the official documentation that says so (the projects' own manuals, FreeBSD's man pages, the
PHP security advisory). It warns if a process runs as root without needing it.

### The processes

Measured on a running server (`ps -ax -o user,command`):

| Service | Process | User | Why |
|---|---|---|---|
| **DaemoxCP Mail** | root part (`--web`) and the rc script's `daemon(8)`, which runs it and writes its log | `root` | It manages the machine: packages, services, firewall, configurations, boot environments. **It opens no port**, except 80 while it asks Let's Encrypt for a certificate without Cloudflare: it answers the web part, and Postfix for the sending limits, on local sockets. |
| | web part (`--web-part`) and its `daemon(8)` supervisor | `daemoxcp_mail` | Everything that answers on the network (port 2096). It forwards what needs root to the root part on `/var/run/daemoxcp-mail/root.sock`. |
| **Postfix** | `master` | `root` | Opens the mail ports and delivers system mail. |
| | `smtpd`, `qmgr`, `pickup`, … | `postfix` | Everything that talks to the Internet. |
| **Dovecot** | main process, `config`, `log`, `anvil` | `root` | Opens the IMAP/POP3 ports, starts each login and each mailbox with the right user; with Dovecot 2.4 `anvil` must reach every session's process to count and close connections. |
| | `auth` | `dovecot` | Looks up passwords. |
| | logins | `dovenull` | Unauthenticated network side. |
| | delivery (`lmtp`), IMAP, POP3, mailboxes | `vmail` | The mail itself. |
| **nginx** | master | `root` | Opens the web ports and reads the TLS keys. |
| | workers | `www` | Serve the requests. |
| **PHP-FPM** | master | `roundcube` | Runs no pages: reads the configuration and starts the pool. Root is needed only to start pools as different users, and the only pool is Roundcube's. A pool of your own with another user needs the master as root again: `sysrc -x php_fpm_user`, then `service php_fpm restart`. |
| | `roundcube` pool | `roundcube` | Roundcube's pages. |
| **fail2ban** | server | `root` | Controls pf (`/dev/pf` is root only) and reads the mail logs. |
| **Rspamd** | all processes | `rspamd` | |
| **ClamAV** | `clamd`, `freshclam` | `clamav` | |
| **Redis** | `redis-server` | `redis` | |
| **MySQL** | `mysqld` | `mysql` | |
| **local-unbound** | resolver | `unbound` | |
| **Sieve compiler** | `sievec`, on demand | `sievec` | Compiles users' filters without root. |
| **acme.sh** | renewals | `acme` | Certificates, without root. |

### Files and permissions

| Path | Mode | Owner | What |
|---|---|---|---|
| `/usr/local/etc/daemoxcp-mail/` | `0750` | `root:daemoxcp_mail` | the panel's secrets |
| `…/root-secrets.properties` | `0600` | `root:wheel` | root part's secrets: MySQL administrative access, the private key that opens the copies of the mailboxes' passwords, where they are kept |
| `…/panel-secrets.properties` | `0640` | `root:daemoxcp_mail` | web part's secrets, **read-only** for it: encryption keys, its MySQL password, the public key of the copies, where they are kept |
| `…/mailbox-password-copies` | `0640` | `root:daemoxcp_mail` | whether a readable copy of the mailboxes' passwords is kept: `on` or `off` |
| `…/firewall.json` | `0600` | `root:wheel` | the firewall state |
| `/home/panel/` | `0755` | `root:wheel` | the panel's folder |
| `/home/panel/daemoxcp-mail.jar` | `0644` | `root:wheel` | the program: the web part can read it, nobody but root can change it |
| `/home/panel/database/` | `0750` | `root:daemoxcp_mail` | the panel's configuration (SQLite) |
| `/var/run/daemoxcp-mail/root.sock` | `0660` | `root:daemoxcp_mail` | the channel between the two parts |
| `/var/run/daemoxcp-mail/web/` | `0750` | `daemoxcp_mail:daemoxcp_mail` | the web part's pidfiles, written by its supervisor |
| `/var/db/daemoxcp-mail/` | `0755` | `root:wheel` | the panel's state, logs, public MTA-STS files |
| `/var/db/daemoxcp-mail/by-hand.json`, `by-hand/` | `0600`, `0700` | `root:wheel` | the fingerprints of what the panel left in each file, and the copies made before it writes over yours: [what you change by hand stays](#what-you-change-by-hand-stays) |
| `/var/db/daemoxcp-mail/banned/` | `0711` | `root:wheel` | one file for each banned address: the web part and nginx look whether it is there, only root lists them |
| `/var/log/daemoxcp-mail-auth.log` | `0640` | `daemoxcp_mail:wheel` | sign-ins, read by fail2ban |
| `/var/vmail/` | `0770` | `vmail:vmail` | the mailboxes (Maildir) |
| `/usr/local/etc/postfix/mysql-*.cf` | `0640` | `root:postfix` | Postfix's MySQL lookups |
| `/usr/local/etc/dovecot/conf.d/auth-sql.conf.ext` | `0600` | `root:dovecot` | Dovecot's MySQL lookup |
| `/usr/local/www/roundcube/config/config.inc.php` | `0640` | `root:roundcube` | Roundcube's configuration |
| `/usr/local/etc/php-fpm.d/roundcube.conf` | `0640` | `root:roundcube` | the webmail's pool: PHP-FPM's master reads it as `roundcube`, only root changes it |
| `/var/run/php-fpm/` | `0750` | `roundcube:roundcube_fpm` | PHP-FPM's socket and pidfile (`/var/run/php-fpm.pid` is a link to it, for the rc script) |
| `/var/run/php-fpm/roundcube.sock` | `0660` | `roundcube:roundcube_fpm` | only nginx and Roundcube can use it: in the group `roundcube_fpm` the panel puts just `roundcube` and `www` |
| `/var/run/redis/redis.sock` | `0770` | `redis:redis` | Redis, for Rspamd only |
| `/usr/local/etc/ssl/mail/privkey.pem` | `0600` | `root:wheel` | the mail certificate's key |

### MySQL users

Each user can do exactly its job, and no more.

| User | Can |
|---|---|
| `daemoxcp_mail` | the root part of the panel: the `daemoxcp_mail` database. |
| `daemoxcp_mail_web` | the web part: **only `EXECUTE`** on a fixed set of stored procedures. It cannot read or write a table directly. |
| `daemoxcp_mail_routines` | owner of those procedures; **locked** (`ACCOUNT LOCK`), with a password written nowhere. |
| `daemoxcp_mail_postfix` | Postfix: `SELECT` on the few columns its maps read (domains, mailboxes, aliases). |
| `daemoxcp_mail_dovecot` | Dovecot: `SELECT` on the mailbox columns its password query reads. |
| `roundcube` | Roundcube: its own `roundcubemail` database only. |

### Sign-in and data

- **No passwords for administrators.** They sign in with a **passkey** (WebAuthn, user verification
  required), with a **6-digit code** sent by email (valid 10 minutes, 5 attempts, only its HMAC is stored),
  or with a **12-digit code** from the server console.
- **No account enumeration.** Asking for a code gives the same answer whether the address exists or not.
- **Sessions** are kept in MySQL as an HMAC-SHA256 of their token, with a key that exists only in the panel's
  memory. The cookie is `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Strict`. A session expires after 30
  minutes idle and 12 hours at most, and can be revoked. A restart of the panel ends every session, because the
  key changes: everyone signs in again. Every request that changes state
  carries a CSRF token.
- **Administrators' emails** are encrypted with AES-256-GCM and searched through a blind index (HMAC-SHA256).
  The keys are kept outside the database.
- **Mailbox passwords** are stored as BLF-CRYPT hashes, the form Dovecot reads. Nobody can get a password back from its
  hash, root included.

  **A readable copy is your choice**, in *Settings*. A new installation keeps none. A server updated from a version before
  the choice existed goes on keeping them, until you decide.

  | | Without copies | With copies |
  |---|---|---|
  | A new password | is shown once, when it is set | can be seen again, with *Reveal* on the *Mailboxes* page |
  | A lost password | is replaced with a new one | is read again |
  | Who can read the passwords | nobody | an administrator who may manage the mailboxes, and whoever takes root on the server |
  | What the webmail hands the panel at a sign-in | nothing | the password, only when the copy is missing or old, inside the server |

  The mail, the webmail and opening a mailbox from the panel work the same way with and without.

  - **How a copy is kept**: encrypted for each password with a fresh AES-256-GCM key, itself wrapped with RSA-OAEP 3072 in the
    root part's public key. Whoever took over the web part could not read the copies; they would see the passwords typed on the
    panel's pages from then on, and that is true without copies too.
  - **What turning it off does**: it deletes every copy from MySQL and the keys from the server. It cannot be undone. It does
    not touch the snapshots, boot environments and backups made before: a copy can still be read from one that holds both the
    database and `/usr/local/etc/daemoxcp-mail/`, or with a key you exported.
  - **Where it is written**: one word, `on` or `off`, in `/usr/local/etc/daemoxcp-mail/mailbox-password-copies`. Without that
    file the copies are kept.
  - **From the terminal, without the panel**, as root:

  ```sh
  cat /usr/local/etc/daemoxcp-mail/mailbox-password-copies             # the choice
  grep -c '^vault_' /usr/local/etc/daemoxcp-mail/root-secrets.properties   # 0: no key that opens a copy
  echo off > /usr/local/etc/daemoxcp-mail/mailbox-password-copies      # change it, then restart the panel
  service daemoxcp_mail restart
  ```
- **An administrator can open a mailbox** from the panel, without its password (*Open the webmail*), if their role allows it.
  It is written in the audit log, `MAILBOX_OPENED_BY_ADMINISTRATOR`, with who and when; so is a password shown.
- **The panel's answers** carry a strict Content-Security-Policy (no inline scripts, every asset served by the
  panel itself, no CDN), HSTS, `nosniff`, `frame-ancestors 'none'`.
- The panel answers **only to its own name**: reached by IP address or another name, it answers
  `421 Misdirected Request`.

### Network

- **pf**: default deny on inbound traffic. Open: SSH, on the ports sshd uses, the mail ports and the web ports. SSH's
  own configuration is never changed. One thing to know: an address banned for guessing (three bans in a day, or five
  wrong sign-ins to the panel) is closed out of every port until the ban ends; whether SSH's is among them is
  [your choice](#who-is-kept-out-fail2ban-and-the-bans-by-hand).
- **Cloudflare (recommended)**: the panel (2096) and the webmail (8443) reached through Cloudflare's proxy, and your
  provider's firewall letting only Cloudflare's addresses reach them. The *Firewall* page has the list ready to paste.
- **Only your addresses (recommended)**: a custom rule at Cloudflare blocks every address but yours on the panel's
  name (step 2 of the installation), so nobody else even sees its sign-in page.
- **Cloudflare's addresses, kept up to date.** The panel uses Cloudflare's addresses twice: to believe the visitor's
  real address (`CF-Connecting-IP`) only when the connection comes from Cloudflare, and in pf. Once a day, ten minutes
  after it starts and then every day, it downloads <https://www.cloudflare.com/ips-v4> and
  <https://www.cloudflare.com/ips-v6>, compares them with the list in use, adds the new ranges and removes the ones
  that are gone. *Diagnostics* › *Who the panel recognizes as Cloudflare* shows the list, the last check and what it
  changed, and *Check now* does it at once. A list of whom to trust must not change on any answer, so a new list is
  taken only if both downloads answered properly, every line is a valid range no wider than a `/10` (IPv4) or a `/16`
  (IPv6), and no family loses more than half of its ranges at once. Otherwise the list stays as it is, and the page
  and the periodic report say why. When the only reason is that more than half of a family would go (Cloudflare may
  really do it one day), the card shows what the new lists add and remove, and *Take the new lists* takes them after
  you confirm who you are. The rule in your provider's firewall is yours and stays by hand (step 1 of the
  installation).
- **The panel's port only from Cloudflare.** When the panel's name goes through Cloudflare's proxy (it resolves only
  to Cloudflare's addresses), pf lets 2096 in only from Cloudflare's addresses, a table the update above refreshes at
  once without reloading the rest of pf. Then whoever knows the server's address cannot reach the panel straight,
  even if the rule at your provider were missing. The rule follows the IPv4/IPv6 choice like the other services, and
  the addresses in the allow list of the *Firewall* page still get in. Where the name does not go through Cloudflare
  nothing changes, so no panel is shut out of reach; if the name cannot be resolved for a moment (right after a
  reboot), pf keeps what it has. To let every address in again (a name that changed, Cloudflare's proxy turned off),
  from the server's terminal, as root:

  ```bash
  cd /home/panel && java -jar daemoxcp-mail.jar --panel-port everyone
  ```

  It writes pf again at once, with the panel running or not. Get into the panel, set things right, then turn it on
  again, from the terminal or from the switch in *Diagnostics* › *Who the panel recognizes as Cloudflare*:

  ```bash
  cd /home/panel && java -jar daemoxcp-mail.jar --panel-port cloudflare
  ```
- **fail2ban** reads the panel's own sign-in log, `/var/log/daemoxcp-mail-auth.log`, along with the mail logs and the
  webmail's.
- **Behind Cloudflare's proxy** pf sees only Cloudflare's addresses, so it cannot stop a banned visitor. The panel and the
  webmail do it: they take the visitor's own address from the header `CF-Connecting-IP`, believed only when the
  connection comes from Cloudflare's published ranges, and answer 403 to a banned one. For the webmail the ranges are in
  `/usr/local/etc/nginx/daemoxcp-mail-realip.conf`, which the panel writes.

### Who is kept out: fail2ban and the bans by hand

The *Fail2ban* page says who is banned, by whom and until when, and lets you choose.

What it does:

- **Bans by itself**, through fail2ban, who gets a password or a sign-in wrong too many times. Each jail has its own log
  and its own ports: Postfix's and Dovecot's close the mail ports, Roundcube's the webmail, the ones of the panel's
  sign-in and of the repeated bans every TCP port, with SSH's in or out as you choose. How many tries, within how long and banned for how long
  are yours to change, jail by jail, and so are the addresses a jail never bans.
- **Bans an address you choose, for as long as you choose**: from a minute to 365 days, or for ever; an IPv4 or IPv6
  address, or a network. It counts at once, closes every service, with the same choice for SSH, ends the connections the address has open,
  and ends by itself, within half a minute of its time. The time can be changed, and a ban ended, whenever you want. A
  ban by hand works with fail2ban stopped too.
- Has the panel and the webmail refuse a banned address **by themselves too**: behind Cloudflare's proxy `pf` sees only
  Cloudflare's addresses. Of an IPv6 address they refuse the whole `/64` network, which is what a single line has.
- **Leaves SSH to your choice**, in *What a ban closes*. In a new installation the bans leave it out: a password got wrong
  a few times never shuts you out of your own server, and SSH has its keys to protect it. Closing it too keeps a banned
  address away from there as well, but if that address is yours you come in only from another one, or from your
  provider's console. A server that comes from the versions until 1.0.9 keeps what it had: SSH closed too, until you
  choose. The panel changes nothing of SSH itself.
- Refuses to ban what would lock you or everyone out: the address you are on, this server's own, Cloudflare's, the
  addresses the jails never ban, the ones that are no visitor's (`127.0.0.0/8`, the local link, multicast), and
  networks wider than `/16` (IPv4) or `/32` (IPv6).
- Writes every ban by hand, and its end, in the audit log, with who made it.

What it does not do:

- It does not stop the mail someone sends you **through another server**: that mail comes from the other server's
  address. For the mail that arrives there are Rspamd and the filters.
- It does not keep anyone out of the **public addresses on 443** (autoconfig, MTA-STS) when they are behind Cloudflare's
  proxy: they hold only what a mail program or server needs to know.
- It does not stop who changes address at every try. What protects a mailbox is its password, and the panel that there
  are no passwords to guess: passkeys, and codes with a limit of tries of their own.
- With the panel stopped, a ban by hand does not end until the panel starts again.

How it is made: the bans by hand are lines of `/var/db/daemoxcp-mail/permaban.list`, which `/etc/pf.conf` loads into its
table `<permaban>`; the bans "for ever" of the versions until 1.0.9 are in the same file and go on. The file is yours to
edit too: the page writes again only the line it changes, and a line that is not a ban the panel can make bans nobody:
it becomes a comment. The choice about SSH is in the `action` line of `[daemoxcp-mail-auth]` in
`/usr/local/etc/fail2ban/jail.local`: `port="0:65535"` is every port, `port="1:21,23:65535"` every one but 22. The jail of
the repeated bans, `recidive` in `jail.d/mail.local`, and the rules of `<permaban>` in `/etc/pf.conf` follow it. A line you wrote
yourself in another way is left as it is, and the page says so.

The same from the server's terminal, as root (`198.51.100.7` is an example):

```bash
fail2ban-client status                                    # the jails
fail2ban-client get postfix-auth banip --with-time        # who one of them has banned, until when
fail2ban-client unban 198.51.100.7                        # ends fail2ban's bans of an address
cat /var/db/daemoxcp-mail/permaban.list                   # the bans by hand
sed -i '' -E '/^198\.51\.100\.7( |$)/d' /var/db/daemoxcp-mail/permaban.list   # ends one, within half a minute
pfctl -t permaban -T show                                 # what pf blocks of them now
grep '^action' /usr/local/etc/fail2ban/jail.local         # the ports the panel's jail closes: SSH in or out
grep permaban /etc/pf.conf                                # the same, for the bans by hand
```

### Reporting a vulnerability

Privately, never in a public issue: how, in [SECURITY.md](SECURITY.md).

---

## What it changes on your server, and how to remove it

### What it changes

The panel uses FreeBSD's own packages and writes their configuration. This is everything it touches, and when. It wants a
server of its own: on one that already does something else, read this before installing.

On such a server the installation looks first, and until it has looked it changes nothing. It stops when another program
holds a port it needs (25, 143, 443, 465, 587, 993, 3306 or the webmail's), when FreeBSD would have to remove packages that
are there (another PHP, or MariaDB), or when there is a MySQL it cannot get into. It names the configuration somebody
else wrote and the domains with mail, and asks before it deletes them.

| When | What changes |
|---|---|
| **The terminal menu is opened** | nothing of the server: only the panel's own folders, `/var/db/daemoxcp-mail/`, `/usr/local/etc/daemoxcp-mail/` (the passwords and the keys) and `/var/log/daemoxcp-mail/`, besides its files next to the jar |
| **The panel starts**, the first time | two users without a password or a shell, `daemoxcp_mail` for the pages and `sievec` for the mail filters; the update program `/usr/local/sbin/daemoxcp-mail-update` |
| **Menu, 1** | the time zone, `ntpd` in `/etc/rc.conf`, the DNS: each only if you change it. For the DNS, `local_unbound_enable`, `local_unbound_forwarders` and `local_unbound_tls` in `/etc/rc.conf`, and the files in the table below |
| **Menu, 2** | only the panel's own settings: its name and its certificate, the webmail's, and who the first administrator is |
| **Menu, 3** | the mail server. **What was there is deleted**, after asking: the configuration of Postfix, Dovecot and Rspamd, the mail server's certificate, the mail in `/var/vmail/`, and the panel's tables in MySQL (domains, mailboxes, aliases, filters, administrators, settings, the log of the actions); nginx's, PHP's and Roundcube's configuration is written again. The configuration of before is copied first into `/var/db/daemoxcp-mail/config-before-install-<date>.tar.gz`, which only root reads (it holds passwords and keys). Of a file that is a link to one of yours, only the link is replaced. Before, on ZFS, a copy of the whole system is made, and the menu's maintenance goes back to it. The packages postfix-mysql, dovecot, rspamd, redis, clamav, mysql84-server, nginx, PHP, roundcube, fail2ban and bind-tools, with their configuration and their users; `vmail` (number 5000: when another user has it, the installation stops before touching anything), the owner of the mail, and `roundcube`, for the webmail, also without a password or a shell. FreeBSD's own sendmail is turned off, and the system's messages go through Postfix. The server gets a DNS resolver of its own, `local_unbound`. The firewall `pf`, only when the server has no `/etc/pf.conf`: SSH stays open as it was, then mail, 80, 443, the webmail and the panel; before installing, the menu says which programs already listening would be closed out. A `pf.conf` of yours is left as it is, `pf` is not turned on, and the check names the lines the panel would need in it |
| **Menu, 4** | the service `/usr/local/etc/rc.d/daemoxcp_mail`, and `daemoxcp_mail_enable="YES"` in `/etc/rc.conf` |
| ***SSL certificates***, the first request to Let's Encrypt | the package acme.sh, with its user `acme` |
| ***Diagnostics***, "Start at boot" | the same service, for a panel installed before the menu did it |
| **Each mailbox** | its folder in `/var/vmail/`; no user of the system |

**The same, place by place.** A program that installs a server should say where it puts its hands. A test of the project
reads the code and fails when it names a place of the system that is neither in this table nor in the test's own list of
those the panel only reads, or that a package makes.

| Where | What the panel writes there |
|---|---|
| `/etc/rc.conf` | one line for each service it starts: `postfix_enable`, `dovecot_enable`, `rspamd_enable`, `redis_enable`, `clamav_clamd_enable`, `clamav_freshclam_enable`, `mysql_enable`, `nginx_enable`, `php_fpm_enable`, `fail2ban_enable`, `pf_enable`, `local_unbound_enable` (with `local_unbound_forwarders` and `local_unbound_tls` when you choose a DNS), `daemoxcp_mail_enable`; the users of Rspamd and PHP; sendmail's four lines at `NO`; `syslogd_flags="-ss"`, so that the system's log takes nothing from the network; for the clock `ntpd_enable` and `ntpd_sync_on_start`; the server's addresses, only if you change them in *Settings*. A setting you keep in `/etc/rc.conf.local` is changed there: `sysrc` does it |
| `/etc/pf.conf`, `/etc/pf.anchors/panel-fw.conf` | the whole file, when there is none; then it keeps up to date the one it wrote. When the panel turns `pf` on, or puts rules that close where none did, the connections open at that moment are closed, as `tcpdrop` does, and programs open them again; the SSH sessions towards this server go on. It never turns on by itself rules that are yours. Change a rule in it and the file is yours: the panel no longer touches it, and says so. The last ten it replaced stay beside it, `pf.conf.bak.<number>`; while the installation writes a new one it is `/etc/pf.conf.daemoxcp-new`, until `pf` has accepted it. The second file holds the rules of the *Firewall* page (countries, allowed and blocked addresses). For rules of your own there is `/etc/pf.conf.local`: see [below](#your-own-firewall-rules) |
| `/etc/sysctl.conf` | `net.pf.request_maxcount`, only when the lists of a country need more than there is. A line of yours stays, as a comment, above the new one |
| `/boot/loader.conf` | `pf_load="YES"`, only when you have the *Fail2ban* page turn `pf` on and its kernel module was not loaded |
| `/etc/periodic.conf` | the daily checks that belong to sendmail, turned off |
| `/etc/aliases`, `/etc/mail/aliases` | made when there is none; its line `root:` changes only when you choose on the panel where root's mail goes. Then the compiled form, `/etc/aliases.db` |
| `/usr/local/etc/mail/mailer.conf` | the programs that send mail on the server use Postfix; the file that was there is kept beside it |
| `/etc/passwd` and `/etc/group`, with `pw` | `daemoxcp_mail`, `sievec`, `vmail` (number 5000), `roundcube`, `acme` with Let's Encrypt; the group `roundcube_fpm`; `rspamd` enters the groups of Redis and ClamAV. None of the new users has a password or a shell |
| `/etc/localtime`, `/etc/resolvconf.conf`, `/etc/resolv.conf` | the time zone, only when you change it; the DNS, when you change it (menu, option 1, or the *Diagnostics* page) and at the installation (option 3), which sets up the server's own resolver if you chose none. When you change it, the files of before stay beside them, named `.before-daemoxcp` |
| `/etc/dhclient.conf` | only a line that the menu of an earlier version wrote there, and that kept the network's own DNS servers out: it is taken away when you choose a DNS |
| `/var/db/pkg/.daemoxcp-catalogs` | the lists of packages of before, put aside while those of another branch are downloaded; it goes at the end |
| `/var/cache/pkg/` | what pkg downloaded. pkg keeps it for good; once a day the panel has pkg remove the versions another one has replaced (`pkg clean`) |
| `/var/unbound/` | the configuration of `local_unbound`, FreeBSD's own resolver |
| `/usr/local/etc/unbound/` | nothing is written: only the copies of `unbound.conf` an earlier version of the panel left there are removed, all but the last ten |
| `/usr/local/etc/postfix/` | `main.cf` and `master.cf`, written from the start; the `mysql-…` files, with which it finds domains and mailboxes. In `/var/spool/postfix/private/`, the sockets through which Postfix asks Dovecot and the panel |
| `/usr/local/etc/dovecot/` | the whole configuration, written from the start |
| `/usr/local/etc/rspamd/` | `local.d/`, `override.d/` and `lua.local.d/`: what FreeBSD's package leaves for one's own settings |
| `/usr/local/etc/redis.conf`, `/usr/local/etc/clamd.conf` | a few lines at the end: they answer only on a local socket |
| `/usr/local/etc/mysql/`, `/var/db/mysql/` | `my.cnf`; the data of MySQL, with the databases `daemoxcp_mail` (the panel's) and `roundcubemail` (the webmail's), and one user for each program that reads them |
| `/usr/local/etc/nginx/` | `nginx.conf`, `sites-enabled/`, `conf.d/` and the files called `daemoxcp-mail…` |
| `/usr/local/etc/php.ini`, `/usr/local/etc/php-fpm.conf`, `/usr/local/etc/php-fpm.d/` | the webmail's PHP; the package's own pool, `www.conf`, is set aside, because it would answer for nobody |
| `/usr/local/www/roundcube/` | the webmail's configuration and the panel's plugin in it |
| `/usr/local/etc/fail2ban/` | `jail.local`, `jail.d/`, `filter.d/`, `action.d/`: the jails of the mail, of the webmail and of the panel |
| `/usr/local/etc/ssl/` | `mail/` and `roundcube/`: the certificates and their keys. `/usr/local/etc/mail/dkim/` holds the DKIM keys of servers installed long ago, and `/usr/local/etc/mail/mysql_password` was theirs too: it follows the password, nothing reads it |
| `/usr/local/etc/newsyslog.conf.d/` | the files called `daemoxcp-mail-…`: the rotation of the logs of nginx, fail2ban, acme.sh and the panel's sign-ins; `roundcube.conf` and `php-errors.conf`, the webmail's and its PHP's |
| `/usr/local/etc/pkg/repos/zz-panel-branch.conf` | only if you change the packages' branch (`quarterly` or `latest`) on the *Updates* page |
| `/usr/local/etc/rc.d/`, `/usr/local/sbin/`, `/usr/local/libexec/daemoxcp-mail/` | the service `daemoxcp_mail`; the program `daemoxcp-mail-update`; the small programs that fail2ban, nginx and Dovecot call |
| `/usr/local/etc/daemoxcp-mail/` | the passwords and the keys of the panel: root's, and only what it needs for the part that answers on the network |
| `/home/panel/` | the panel: [Where things are](#where-things-are) |
| `/var/vmail/`, `/var/mail/` | the mail; and `sieve/`, the filters the panel writes. `/var/mail/` gets the sticky bit, so that nobody can take that folder's place |
| `/var/db/daemoxcp-mail/` | the panel's state and its own logs, `panel.log` and `panel-web.log`, which it sets aside itself past 10 MB. `/var/db/acme/` is acme.sh's, `/var/db/rspamd/` holds the DKIM keys; `/var/db/daemoxcp-mail-maintenance-locks` lasts as long as a job on the packages |
| `/var/spool/daemoxcp-learn/` | the messages people moved into *Junk* or out of it, for a minute, until Rspamd has learned from them |
| `/var/log/` | `daemoxcp-mail/` (the installations), `daemoxcp-mail-auth.log` (the sign-ins, right and wrong), `php_errors.log` (the webmail's PHP). `/var/log/nginx/` becomes root's, `/var/log/rspamd/` Rspamd's. ClamAV, Redis, fail2ban and PHP-FPM write their own there |
| `/root/.ssh/` | only if you add or remove a key of root's yourself, in *Settings* |
| The packages | those of the mail are locked (`pkg lock`), so that a `pkg upgrade` typed by hand cannot break it: the *Updates* page unlocks them, updates them one at a time and locks them again. `/var/db/daemoxcp-mail/locked-packages.txt` lists them, and says how to unlock them |
| Boot environments | one before the installation, and before each update of the server or of the panel: `bectl list` shows them. The mail and MySQL are inside them: [how to go back](#the-terminal-menu) without losing mail |

**It never changes** SSH's configuration (its port, how one signs in), the other users and their folders, the rules
of a `pf.conf` that is not its own (the *Fail2ban* page puts above its rules the lines the bans need, only if you ask it to), and the packages and services that are not in this table. Root's SSH keys change only
when you add or remove one yourself, in *Settings*, *Root's SSH keys*.

### What you change by hand stays

FreeBSD is the server, the panel is only its front end: **what you write in the server's files yourself, the panel sees, shows and
leaves as it is.** It writes its own over it only when you ask for it.

The panel looks after the settings in the table below. At every start it reads each of them, and writes one only when nobody has
touched it since the panel last left it: a setting that is still missing, or one that a new version of the panel writes otherwise.
The files named here go below `/usr/local/etc`.

| Service | What it looks after |
|---|---|
| Postfix, `main.cf` | `disable_vrfy_command = yes` (nobody can ask which mailboxes exist); `smtpd_sasl_auth_enable = no`, when `master.cf` turns it on for ports 465 and 587: nobody signs in on port 25; `smtp_tls_security_level` from `may` to `dane`, where the server's resolver checks DNSSEC; the check of the sending limits and of the quotas; the maps of the addresses and of who may send as whom, with the restrictions on who sends (on ports 465 and 587 in `master.cf` too). Once you have chosen IPv4 or IPv6 on the panel: `inet_protocols` and `smtp_address_preference` |
| Postfix, two of its `mysql-…` files | the text of `mysql-sender-login-maps.cf` and `mysql-virtual-mailbox-addresses.cf`: who may send as whom, and catch-alls that do not swallow a mailbox's mail |
| Dovecot, `conf.d/` | the whole of `10-sockets.conf`, `10-managesieve-local.conf`, `15-special-folders.conf`, `16-learn-from-users.conf` and `90-quota.conf`; in `10-auth-worker.conf`, only that it is not root. In `dovecot.conf`: POP3, `listen` once you have chosen IPv4 or IPv6, and that the group `mail` is not given where nothing needs it |
| The mail filters | each mailbox's script, from what is saved on its page; and `dovecot/sieve/spam-to-junk.sieve` |
| Rspamd, Redis, ClamAV | `lua.local.d/daemoxcp-header-from.lua` (nobody writes in the `From:` line an address that is not theirs); `local.d/dkim_signing.conf`, with which key each domain signs; `local.d/antivirus.conf`, only from the antivirus page; the password of Rspamd's controller; Redis on a socket only Rspamd opens; the group of ClamAV's socket |
| nginx | `daemoxcp-mail-realip.conf`; the panel's port in the lines that lead to it; in `nginx.conf` no version shown, no answer to unknown names, the browser's safety headers, 403 to banned visitors; on the public site of port 443, 429 to whoever goes over its limits, and the file of MTA-STS |
| PHP | the webmail's pool, `php-fpm.d/roundcube.conf`, except the lines `pm…`, which are always yours; that PHP's master is not root; a `php.ini`, when there is none. With a pool of yours beside it, the panel leaves all of PHP-FPM alone |
| Roundcube | in `config.inc.php`: the panel's plugin in the list, its block for the change of the password, `cipher_method`, the webmail's name and first language |
| fail2ban | its files with "DaemoxCP Mail" in their first line, in `filter.d/`, `action.d/` and `jail.d/`; the panel's jail in `jail.local`; that the mail's five jails are in `jail.d/mail.local`, and the webmail's port in its jail |
| MySQL | in `my.cnf`, `bind-address = 127.0.0.1` and `mysqlx = OFF` |
| The firewall | the rules of the *Firewall* page, `/etc/pf.anchors/panel-fw.conf`. For `/etc/pf.conf`: [your own rules](#your-own-firewall-rules) |
| The system | `mail/mailer.conf`: the server's own messages go through Postfix; `syslogd_flags` and `rspamd_user` in `/etc/rc.conf`; the files `daemoxcp-mail-…` in `newsyslog.conf.d/` |

**When you have changed one of them, or taken it away**, the page *Diagnostics*, *Changed by hand*, has your lines beside the
panel's, and what they are for. The Home says how many there are, in one line. There are two buttons:

- **Use the panel's** writes the panel's lines. Your files are copied first in `/var/db/daemoxcp-mail/by-hand/`, and if the service
  does not work with the panel's lines they go back as they were;
- **Leave mine** takes it off the Home, until it changes again. Pressing neither is the same for the server: nothing is written.

**A link stays a link.** If `main.cf` or another of these files is a link to a file you keep elsewhere, your configuration in git
for example, the panel reads yours, and *Changed by hand* says where the link leads. At its starts it writes nothing in it. A change you ask for on a page
goes into your file, and the link stays; *Use the panel's* puts a file of the panel's where the link was, and leaves yours as it is.
When it is the folder that is a link, that button writes in your file, after a copy of it. The folders on
the way to your file must be root's, and nobody else able to write in them: otherwise the panel changes nothing and says which folder
it is.

A choice that has a place of its own on a page follows the file: turn POP3 on in `dovecot.conf`, and *Settings* shows it on. What you
do on a page goes into your file without touching the rest of it: a new DKIM key changes only its own domain's lines, another name for
the webmail only `server_name` and the certificate. When the panel cannot tell where to write, it writes nothing and says so.

**How it knows.** In `/var/db/daemoxcp-mail/by-hand.json` it notes a fingerprint of what it left in each place, not the text. If the
notes cannot be read, it writes over nothing. From the terminal: `grep HandEdits /var/db/daemoxcp-mail/panel.log`.

**What this does not cover.** The versions up to 1.0.9 wrote these settings again at every start. After 1.0.9, the panel's first start
takes as yours whatever differs from what that version wrote, your comments too; only a file you had taken away whole comes back, once.
After an older one, which wrote some of them otherwise, it writes its own,
with a copy of what was there in `/var/db/daemoxcp-mail/by-hand/`. If you go back to one of those versions, it writes over your changes
again at every start. If you then update again, the panel looks at everything as after the first update. The button
that installs the mail's jails writes the port, the log, the action and whether each jail is on; the numbers you gave them and what you
added stay. The installation and the reinstallation (menu 3, and 7) write all these files from the start, after asking, with a copy of the ones of before in
`/var/db/daemoxcp-mail/config-before-install-<date>.tar.gz`; a file of yours that a link led to stays as it is.

**Still put right at every start**, because without them the panel or the mail does not work:

| What | Why |
|---|---|
| The panel's own programs: its service, the program of its updates, its two plugins in Roundcube | they are part of it, not configuration |
| The user and password with which Postfix, Dovecot and Roundcube read MySQL, and what each of them may read there; a password for MySQL's root, if it has none | the panel makes them, and they must be the same on both sides |
| Owners and permissions | nobody but `vmail` opens the mail in `/var/vmail`; `/var/mail` has the sticky bit and `/var/mail/sieve` is root's; Roundcube's configuration and folders are its own; nginx can read the public file of MTA-STS |
| The packages, only after an update cut halfway, by a power cut for example | the panel finishes what was left halfway. The packages of the mail are locked again, the missing or damaged ones installed again, the services that were running started again. If the panel's Java does not start any more, its service first puts back the copy of the Java from before |

What earlier versions of the panel wrote in a form no longer used (the comments, the delivery from Postfix to Dovecot, the folder of
each mailbox and of the filters) is brought to today's form once, only where it is still as they wrote it. In the file of the aliases
only the missing names are added.

**Never touched at a start:** everything else. Postfix's other lines, Dovecot's other files, Rspamd's scores and actions, the numbers in
`my.cnf` and `php.ini`, the times and tries of each jail. For the rotation of a log you can also write a newsyslog file of your own: the
panel then takes its own away.

### If the spam filter stops

Rspamd checks every message for spam and viruses, and signs the ones that leave. While it does not answer, for a fault, an update
or a restart, Postfix does one of two things. You choose in *Settings*, *If the spam filter stops*:

| | The mail waits (recommended) | The mail passes without the check |
|---|---|---|
| A message from another server | is told to come back later: the other server tries again by itself, usually for some days | comes in, spam and viruses included |
| A message from a mail program or the webmail | is refused at once, saying to try again later | leaves without a DKIM signature, and nobody checks its `From:` address |
| What the server writes itself, such as the sign-in codes | leaves, without a signature | leaves, without a signature |
| In `/usr/local/etc/postfix/main.cf` | `milter_default_action = tempfail` | `milter_default_action = accept` |

A new installation waits. A server updated from a version before this choice keeps what it has, `accept`, until you choose.
The panel never writes this value by itself: the page shows what is in the file, also a value of your own, and changes it only
when you press the button. Without the panel, as root:

```sh
postconf milter_default_action              # what it is now
postconf -e milter_default_action=accept    # change it
postfix reload
```

### Your own firewall rules

`/etc/pf.conf.local` is yours: the panel reads it in at the end of its `pf.conf` and never writes it. For example, to let in a
service of yours and keep a network out (`198.51.100.0/24` is an example):

```
pass in proto tcp to port 8089 keep state
block in quick proto tcp from 198.51.100.0/24
```

The file must be root's, and only root may write it. After a change: `service daemoxcp_mail restart` (the mail does not stop). pf
takes its rules whole or not at all, and FreeBSD starts pf with none when it finds a mistake. So the panel asks pf first, and
`pf.conf` reads in a copy of your file as pf accepted it, `/var/db/daemoxcp-mail/pf.conf.local.accepted`. A file with a mistake,
or that others may write, is not taken: the rules pf had accepted before stay, and the log and the installation's check say why.
A mistake made later cannot leave the server without a firewall at the next start.

The comments you write in the panel's own `/etc/pf.conf` stay above the rules they are about. If you take the file away, the panel does
not put it back: the *Fail2ban* page writes it again when you ask for it.

You can also keep a `pf.conf` of your own. The panel then does not touch it, and **these protections are yours to write**:

- the bans in pf, fail2ban's anchor and the table of the bans by hand: the *Fail2ban* page puts their lines in, above your rules, only if you ask it to;
- the panel's port only from Cloudflare's addresses;
- the provider's metadata service (`169.254.169.254` and `fd00:ec2::254`) only for root;
- the rules of the *Firewall* page: countries, allowed and blocked addresses;
- what is not let in, dropped.

Your rules may also be in another file, named by `pf_rules` in `rc.conf`. That file is yours in the same way: the panel writes no
`/etc/pf.conf` beside it and does not turn `pf` on, and the *Fail2ban* page says what the bans need in it; you put those lines there.

`java -jar daemoxcp-mail.jar --pf-rules`, from `/home/panel`, prints the rules the panel would write, and changes nothing.
If the server's firewall is `ipfw`, the panel leaves it alone and does not turn `pf` on beside it: then fail2ban's bans need a
rule of yours in `ipfw`.

### What it connects to

The panel sends nothing about you or your server to its author: there are no statistics and no licence check. These are the
connections it opens by itself, and what each is for:

| Where | When | What for |
|---|---|---|
| `api.github.com` | once a day | is there a new release. It can be turned off on the *Updates* page |
| `github.com` | when you install an update of the panel | the release's files, checked against the signature |
| `www.freebsd.org` | once a day | until when your FreeBSD release gets fixes |
| the DNS you chose: by itself the server asks whoever publishes each name; with Cloudflare, Google, Quad9 or your own addresses it asks them, and the lists against spam are still asked of their own servers | whenever a name is needed | the names your server looks for. With Cloudflare, Google and Quad9 the questions travel encrypted (port 853); if your network does not let that port out, the panel says so, and they travel in clear |
| `update.freebsd.org`, `pkg.freebsd.org` and its mirrors | when you open *Updates* or press *Check for updates*; before the report by email; at each installation or update | FreeBSD's patches and packages, signed by FreeBSD |
| `vuxml.freebsd.org` | every night, by FreeBSD's own check of the packages; at the panel's start, if the server has none yet; when you press *Check for updates* or look at what an update changes; before the report by email | the list of the known vulnerabilities. It is downloaded whole: which packages you have stays on the server |
| `www.cloudflare.com` | once a day | Cloudflare's addresses |
| `api.cloudflare.com` | only with a Cloudflare token of yours in the panel | the DNS records |
| `acme-v02.api.letsencrypt.org` | only with Let's Encrypt certificates | to ask for them and renew them |
| `api.ipify.org`, `icanhazip.com`, `ifconfig.me` | when a page (*DNS*, *Settings*, the webmail's, the block lists) needs the server's public address and the server's own network cards have none | the address other servers see |
| `169.254.169.254` | when you look at the server's addresses | Hetzner's own service, inside its network, for the IPv6 address and gateway |
| `www.ipdeny.com` | only with a rule for a country on the *Firewall* page | the networks of that country |
| `ipapi.co`, and the `whois` servers | only when you ask who an address is, on the *Fail2ban* page | the country and the owner. The service sees the address you ask about |
| `www.rfc-editor.org` | when the standards the panel follows are checked, on *Diagnostics* and in the report | is one of them replaced |
| the mail servers of Google, Apple and Microsoft, port 25 | when *Diagnostics* checks whether mail can leave the server | many providers close port 25. It reads the greeting and closes: no message, no address |
| the public block lists, by DNS | when you look whether your address is on one | mail from an address on a list is refused |
| `1.1.1.1` and `8.8.8.8`, by DNS | after a DKIM record is written | is it visible from outside |
| `autoconfig.<domain>`, `mta-sts.<domain>` of your domains | when their page looks at them, and after they are set up | do they answer as a mail program or another server would find them |
| the time servers of FreeBSD's `ntpd` | all the time, when the clock is kept right | the time |
| the name servers of a domain | after a DNS record is written for a certificate | is it there already |
| `pkg.freebsd.org`, `www.cloudflare.com` | when you change the server's addresses | does the server still reach the network with the new ones |
| the panel's own name, the mail's and the webmail's | when you look at the installation's check | what a stranger sees from outside |

The mail programs have connections of their own: **Postfix** delivers the mail and asks the DNS; **Rspamd** asks the public
block lists and its authors' service whether a message is known spam (it sends fingerprints of the message, not the message);
**ClamAV** downloads its virus signatures. They are the packages' own settings, and you change them in their files.

### Removing the panel, keeping the mail

The mail does not go through the panel: Postfix, Dovecot, Rspamd and the webmail go on without it, also after a restart.
**What stops** is what the panel did for them:

- **nobody renews the Let's Encrypt certificates**: before they expire, renew them another way;
- nobody updates the packages one at a time, with a way back: from now on `pkg upgrade` updates the mail's too, and after it you
  look whether everything has started;
- the limits on what each mailbox sends, the spam filter learning from what people move into *Junk*, the filters' page, the
  automatic emptying of *Junk*, the change of password from the webmail and *Open the webmail*;
- the automatic configuration of mail programs, the reports by email;
- the rules of the *Firewall* page (countries, allowed and blocked addresses), from the next restart of the server.

As root:

```bash
service daemoxcp_mail stop
sysrc -x daemoxcp_mail_enable
rm -f /usr/local/etc/rc.d/daemoxcp_mail /usr/local/sbin/daemoxcp-mail-update
postconf -e "smtpd_data_restrictions = $(postconf -h smtpd_data_restrictions | sed 's/check_policy_service { unix:private.daemoxcp-sending-limits[^}]*}[, ]*//')"
rm -f /usr/local/etc/dovecot/conf.d/16-learn-from-users.conf   # nobody would empty the folder it fills
rm -f /var/db/daemoxcp-mail/dovecot_master.key                 # with it the panel opened a mailbox
: > /usr/local/etc/dovecot/master-users
service postfix reload && service dovecot reload
rm -rf /var/spool/daemoxcp-learn
sed -i '' -e '/^\/\/ BEGIN daemoxcp-mail/,/^\/\/ END daemoxcp-mail/d' -e "s/'daemoxcp_mail_sso', *//" /usr/local/www/roundcube/config/config.inc.php
rm -rf /usr/local/www/roundcube/plugins/daemoxcp_mail_sso /usr/local/www/roundcube/plugins/daemoxcp_mail_cleanup
sed -i '' '/^\[daemoxcp-mail-auth\]/,/^$/d' /usr/local/etc/fail2ban/jail.local
fail2ban-client reload
rm -f /usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf /usr/local/etc/newsyslog.conf.d/daemoxcp-mail-auth.conf /var/log/daemoxcp-mail-auth.log*
cd /home/panel && rm -rf daemoxcp-mail.jar database install_scripts admin run.sh
ls -d /home/panel-upgrade-* 2>/dev/null | xargs rm -r
pw userdel daemoxcp_mail
pw userdel sievec
rm -f /var/mail/daemoxcp_mail /var/mail/sievec
chown -R root:wheel /usr/local/etc/daemoxcp-mail && chmod -R go-rwx /usr/local/etc/daemoxcp-mail
grep -v '^#' /var/db/daemoxcp-mail/locked-packages.txt | xargs pkg unlock -y
```

- `/usr/local/etc/daemoxcp-mail/` stays, for root alone: MySQL's passwords are in it (`root-secrets.properties`).
- `/var/db/daemoxcp-mail/` and `/usr/local/libexec/daemoxcp-mail/` stay: `pf`, fail2ban, nginx, PHP and the webmail read their
  lists there. MySQL's databases stay too: the domains, the mailboxes and the aliases are in them.
- `/etc/pf.conf` stays, and goes on protecting the server: it is yours from now on. Your own rules are in the copy it reads in,
  not in `/etc/pf.conf.local`. The panel's port (`2096`) can come out of its last lines; then `service pf reload`.
- The bans by hand stay, the ones with an end too: nothing ends them any more. Take the line out of
  `/var/db/daemoxcp-mail/permaban.list`, then `pfctl -t permaban -T replace -f /var/db/daemoxcp-mail/permaban.list`.
- Cloudflare's addresses are no longer refreshed. They change rarely, but if the webmail is behind Cloudflare compare
  `/usr/local/etc/nginx/daemoxcp-mail-realip.conf` with <https://www.cloudflare.com/ips/> now and then.
- If you had turned on MTA-STS, delete the `_mta-sts` record of each domain from the DNS: nobody renews the certificate of
  the name that publishes the policy, and once it has expired the policy no longer answers.
- The folders `/home/panel-upgrade-…` hold the panel's data as it was before each update, secrets included: that is why they go.
  The boot environments (`before-panel-upgrade-…`, `reinstall-before-…`) stay: `bectl list` shows them, `bectl destroy` takes one
  away.
- The users `vmail` (the mail is its), `roundcube` and, with Let's Encrypt, `acme` stay, as do the services, their packages and the
  logs of the installations, in `/var/log/daemoxcp-mail/`.

To take everything away, the mail included, save what you need and start again from a new server: it is quicker and surer
than undoing one thing at a time.

---

## Installation

The whole installation, from a FreeBSD server that has just been created to a mail server whose panel comes
back by itself after a reboot. Do the steps in this order: each relies on the ones before. The examples use
`example.com`, `203.0.113.10` and `2001:db8::10`: put your own names and addresses in their place.

On the server it takes about half an hour; the installation of the mail server itself, step 6, takes a few
minutes. Opening outgoing port 25 (step 1) depends on your provider and can take longer: start with it.

### What you need before you start

- **A server** with FreeBSD 15.1 or later (amd64 or arm64, tested on arm64 only) on **ZFS**, a public IPv4 address, a public
  IPv6 one or both, **4 GB of RAM** and at least 20 GB of disk.
- **Root access over SSH with a key.**
- **Your domains, with their DNS on Cloudflare** (the free plan is enough): it is the way we recommend, and the one this
  guide follows. If you keep the DNS elsewhere, read [Without Cloudflare](#without-cloudflare) first.
- **Three host names**, each with a precise role:

  | Name (example) | What it is | In Cloudflare |
  |---|---|---|
  | `mail.example.com` | the mail server: MX, SMTP, IMAP, the server's reverse DNS | **DNS only** (grey cloud) |
  | `webmail.example.com` | the webmail (Roundcube), on port **8443** | **Proxied** (orange cloud) |
  | `mail1.example.net` | this panel, on port **2096**, in a domain kept only for your panels | **Proxied** (orange cloud) |

  The webmail and the panel are two names because each has its own certificate and its
  own port. The mail name must be different from both: mail (25, 465, 587, 993) does not go through
  Cloudflare's proxy, the two web names do. Cloudflare proxies HTTPS on 443, 2053, 2083, 2087, **2096** and
  **8443**: that is why the panel and the webmail use those two ports. The menu lets you write others (*Everything on one
  page*): behind Cloudflare the panel can have 2053, 2083, 2087 or 8443 if the webmail is not there, and the webmail those
  or 443. The same port then goes in your provider's firewall.

The three names live in two domains, both on Cloudflare:

| Domain (example) | What it is for | Who can open it |
|---|---|---|
| `example.net` | **only the panels**: `mail1.example.net` for this server, and `web1.example.net` if you also run [DaemoxCP Web](https://github.com/DaemoxCP/DaemoxCP-web) on another one | **only your addresses** |
| `example.com`, and your other mail domains | the mail: `mail.example.com`, `webmail.example.com`, the mailboxes | everyone |

**Why a domain only for the panels.** One rule at Cloudflare then closes the whole domain to everyone but you, with no
exception to get right: a site or a webmail added later can never be closed by mistake, and a panel can never be left
open by mistake. The domain needs nothing else: no site, no mail. One is enough for all your servers.

```
you, from an address in your list ──► Cloudflare ──► your provider's firewall ──► the panel (2096)
anyone else, by the panel's name  ──► Cloudflare: blocked, not even the sign-in page
anyone, by the server's address   ──► your provider's firewall: no answer
```

Each server has its own name in the panels' domain. If you have no domain to keep for the panels, use at least a name
that only the panel uses, for example `panel.example.com`: step 2 says how the rule changes.

### Step 1 — At your provider (example: Hetzner Cloud)

1. **Reverse DNS.** Set the reverse DNS (PTR) of the server's IPv4 address, and of the IPv6 one if you use it,
   to the mail name (`mail.example.com`). On Hetzner Cloud: the server, *Networking*, the edit button next to
   the address. Big mail providers refuse or mark as spam mail from an address whose reverse DNS does not
   match.
2. **Outgoing ports 25 and 465.** Many providers keep them closed. Hetzner Cloud closes both, and
   opens them on request after a month as a customer, with the first invoice paid: say in the request that the
   server is a mail server. Incoming mail works without this; outgoing mail stays in the queue. The panel checks it for
   you: *Diagnostics*, *Check everything*, "Outgoing mail (port 25)".
3. **The provider's firewall**, if it has one. Hetzner Cloud does (*Firewalls*), other providers do not. It stops the
   requests before they reach the server. Create a firewall with these **inbound** rules and attach it to the server.
   Leave outbound traffic as it is.

   | Rule | Protocol | Ports | Sources |
   |---|---|---|---|
   | SSH | TCP | 22 (or the port your sshd uses) | **only your own IP address**: your IPv4 as `/32` and, if you have one, your IPv6 as `/128` |
   | Mail | TCP | 25, 80, 143, 443, 465, 587, 993 | any IPv4, any IPv6 |
   | POP3, only if you turn it on later in *Settings* | TCP | 110, 995 | any IPv4, any IPv6 |
   | Panel and webmail | TCP | 2096, 8443 | **only Cloudflare's addresses** |

   Cloudflare's addresses are published at <https://www.cloudflare.com/ips-v4> and
   <https://www.cloudflare.com/ips-v6>. Once the panel runs, its *Firewall* page has the card "Your provider's
   firewall" with the list ready to paste and the same rules computed from the server's real ports.

   No other inbound rule is needed: in particular **none for 53 (DNS) and none for 123 (NTP)**. The Hetzner
   Cloud firewall is stateful, so the answers to the server's own queries come back on their own, and an open
   123 would only expose the clock service.

   **Cloudflare's list changes from time to time, and in your provider's firewall you update it by hand** (on the
   server itself the panel keeps pf's list up to date: see [Network](#network)). Hetzner Cloud tokens are "Read"
   or "Read & Write" on the whole project: a token that can change the firewall can also delete the server,
   and it does not belong on a mail server. When you have put the list in the firewall, press "I have put this
   list in my provider's firewall": when Cloudflare changes its list, the card and *Diagnostics* tell you.

   Other providers: the same rules in their firewall. Hetzner's dedicated servers (Robot) have a firewall that
   is **not** stateful: there you also need the rule that lets in the answers to the server's own connections
   (TCP, ports 32768–65535, with the ACK flag).

   **No firewall at your provider?** Go on: pf, FreeBSD's own firewall, does the work on the server, where the requests
   arrive and are dropped, and the panel keeps its rules in order. With the panel's name behind Cloudflare, 2096 still
   opens only to Cloudflare's addresses. Without Cloudflare it stays open to everyone: anyone can see the sign-in page,
   and nobody gets in without your passkey or a code. The webmail, 8443, is open to everyone, for the owners of the
   mailboxes. Everyone also sees port 22: let SSH take only keys, no passwords. Say it to the panel once it runs:
   *Firewall* › *Your provider's firewall* › *My provider has no firewall*.

### Step 2 — At Cloudflare

1. **DNS records**:

   | Domain | Type | Name | Content | Proxy status |
   |---|---|---|---|---|
   | `example.com` | A | `mail` | `203.0.113.10` (the server's IPv4) | **DNS only** |
   | `example.com` | AAAA | `mail` | `2001:db8::10`, if the server has IPv6 | **DNS only** |
   | `example.com` | MX | `@` | `mail.example.com`, priority 10 | — |
   | `example.com` | A | `webmail` | `203.0.113.10` | **Proxied** |
   | `example.net` | A | `mail1` | `203.0.113.10` | **Proxied** |

   With IPv6 only, `mail`, `webmail` and `mail1` are AAAA records with the server's IPv6, and there is no A record.

   Repeat the MX record in every domain whose mail this server receives. SPF, DKIM, DMARC, MTA-STS, autoconfig
   and the SRV records are written later by the panel itself (step 7): you do not type them.
2. **SSL/TLS encryption mode: Full (strict)**, in both domains. Cloudflare then talks to the server over HTTPS and
   checks its certificate.
3. **Two origin certificates**, one for each of the two names, each made in its own domain.
   *SSL/TLS*, *Origin Server*, *Create Certificate*: key type RSA (2048), validity up to 15 years. Cloudflare shows the
   private key only here, never again: save certificate and key at once, each in its file.

   | In the domain | Host name | Save it as |
   |---|---|---|
   | `example.net` | `mail1.example.net` | `panel-origin.pem` and `panel-origin.key` |
   | `example.com` | `webmail.example.com` | `webmail-origin.pem` and `webmail-origin.key` |

   With the panel and the webmail in the same domain, one certificate with both names is enough: save a second copy of
   it with the webmail's file names, because step 6 asks for both pairs.
4. **An API token for the panel.** *My Profile*, *API Tokens*, *Create Token*, template *Edit zone DNS*. It
   already has **Zone › DNS › Edit**: add **Zone › Zone › Read**, and in *Zone Resources* › *Include* › *Specific
   zone* choose each mail domain. Never the Global API Key. You enter it in the panel in step 7.
5. **Only your addresses reach the panel (recommended).** Nobody signs in without a passkey or a code, but nobody
   else needs to see even its sign-in page. A custom rule at Cloudflare blocks every request to the panel that does
   not come from your addresses, before it reaches the server. The Free plan allows it: 5 custom rules and one list.

   Once the panel runs, *Settings* › *Who can open this panel* writes this rule for you: it knows the address you are
   at, you add the others, you copy the rule and paste it at Cloudflare. "Check from outside" in the same box says what
   everyone else gets. By hand, or before the panel is installed:

   1. **The list of your addresses.** In the account, *Configurations* › *Lists* › *Create new list* (the *Manage
      lists* link next to a rule's value leads there too): content type **IP**, a name such as `panel_admins` (only
      lowercase letters, digits and `_`), and your addresses: your IPv4 and, if you have one, your IPv6 network as a
      `/64`, because a home IPv6 address usually changes inside its `/64`.

      The Free plan gives one list for the whole account. If Cloudflare says that you reached the limit of your lists
      and the one you have is not a list of your own addresses, you need no list: write the addresses in the rule
      itself, separated by a space (the rule of point 2, with *Edit expression*):

      ```
      (not ip.src in {198.51.100.7 2001:db8:1:2::/64})
      ```

   2. **The rule.** In the panel's zone, *Security rules* › *Create rule* › *Custom rules*: field **IP Source
      Address**, operator **is not in list**, value `panel_admins`, action **Block**. The expression it makes:

      ```
      (not ip.src in $panel_admins)
      ```

      That blocks the whole zone, which is right for a domain kept for the panels. In a domain that also serves
      the webmail, the mail names or sites, limit it to the panel's name (*Edit expression*):

      ```
      (http.host in {"panel.example.com" "panel.example.com:2096"} and not ip.src in $panel_admins)
      ```

      Do not put the webmail's name in it unless only you use the webmail: the owners of the mailboxes sign in to
      it from anywhere.
   3. **Check it, once the panel runs.** From your address the panel opens; from another one, a phone on mobile data
      for example, Cloudflare shows its block page. By the server's address nobody gets an answer, you included:

      ```bash
      curl -sk -m 8 -o /dev/null https://203.0.113.10:2096/ && echo "OPEN: look at your provider's firewall" || echo "closed, as it should be"
      ```

   If something is not as it should be:

   | What you see | Why, and what to do |
   |---|---|
   | Cloudflare's block page, from your own address | The page shows the address you come from: it is not in the list. Often it is the IPv6 one, because a browser uses IPv6 when it can: add its `/64` |
   | It worked, and now you are blocked | Your address changed: add the new one to the list from Cloudflare's dashboard, which you reach from anywhere |
   | The panel opens from the phone too | The rule is in another domain, or not deployed, or the panel's record is **DNS only**: make it **Proxied** |
   | Error 521 or 522 | Cloudflare does not reach the server: the panel is not running, or your provider's firewall does not let Cloudflare's addresses in on 2096 |
   | Error 525 or 526 | The certificate you gave the panel (step 6, option 2) is not for the panel's name, or has ended: make an origin certificate for `mail1.example.net` |
   | "Misdirected request: this server does not answer to this name" | The panel answers only to its own name. Give it the name you opened in option 2 of the menu, or correct the DNS record: it leads to another server |
   | The panel answers by the server's address | Port 2096 is open to everyone. Your provider's firewall must let in only Cloudflare's addresses; on the server, turn on *Only from Cloudflare* in *Diagnostics* › *Who the panel recognizes as Cloudflare* |
   | You do not know which of these it is | *Settings* › *Who can open this panel* › *Check from outside* says it, and what to do |

   The rule holds only because 2096 accepts only Cloudflare's addresses, at the provider's firewall of step 1 and, by
   the panel's own work, in the server's pf: otherwise whoever knows the server's address could reach 2096 directly,
   skipping Cloudflare and the list.

### Without Cloudflare

The mail server, the webmail and the panel work without it. What changes, step by step:

| Step | With Cloudflare | Without |
|---|---|---|
| 1, the provider's firewall | panel and webmail (2096, 8443) only from Cloudflare's addresses | the panel, 2096, **only from your addresses**, like SSH (with no firewall at the provider, everyone can see its sign-in page); the webmail, 8443, from everyone, so that the owners of the mailboxes can open it |
| 2, the records | the same table | the same records, where you keep the DNS. There is no proxy: the three names lead straight to the server |
| 2, the certificates of the panel and the webmail | Cloudflare's *origin certificates*, valid for up to 15 years | a certificate for each of the two names from any authority browsers trust, with its chain. You paste them into step 6, and the new ones before they expire |
| 2, the API token | the panel writes the records with it | not needed |
| 6, the names | the menu says that a name leads through Cloudflare | for the panel it says that the name leads straight to the server: that is right, choose *Go on anyway* |
| 7, the domains | **Set up everything** writes DKIM, SPF, DMARC, autoconfig, SRV and MTA-STS | the *DNS* page shows MX, SPF, DKIM, DMARC, autoconfig and SRV with the value to write: you copy each one where you keep the DNS, and the page says when it is right. DKIM keys are not rotated by themselves: you write the new record when you change the key. MTA-STS, which is optional, is set up by the panel only on Cloudflare |
| 7, the mail name's certificate | Let's Encrypt through Cloudflare's DNS, renewed by itself | Let's Encrypt over port 80 (*SSL certificates*), renewed by itself: port 80 must stay open at your provider |

### Step 3 — The base system

Log in as root and bring the system and the package catalog up to date:

```bash
freebsd-update fetch install
```

```bash
pkg update && pkg upgrade
```

The first time `pkg` runs it offers to install itself: answer yes. `freebsd-update fetch` shows the list of the
files it is going to change in a pager: press `q` to go on. `freebsd-update` keeps the system as it was
in a boot environment (`bectl list` shows it) and may restart `sshd`: the SSH session you are in stays open.
If it installed a new kernel, reboot (`shutdown -r now`) before going on.

If `freebsd-update` answers that it does not work with a packaged base, FreeBSD was installed as *Packages*. On a new
server, install it again and choose **Distribution Sets**: the panel brings FreeBSD's updates with this same command.

### Step 4 — Java

The panel is a Java 25 program:

```bash
pkg install openjdk25
```

OpenJDK on FreeBSD wants `procfs` mounted on `/proc`. Add it to `/etc/fstab`, so that it is there after every
reboot too, and mount it now if it is not mounted yet (some FreeBSD images already have it):

```bash
grep -q '^proc' /etc/fstab || echo 'proc /proc procfs rw 0 0' >> /etc/fstab
```

```bash
mount | grep -q ' on /proc ' || mount /proc; java -version
```

`java -version` must say `25`.

### Step 5 — The panel and the certificates on the server

1. **Get the update program.** On the server, as root, download `daemoxcp-mail-update.sh` from the latest
   [release](https://github.com/DaemoxCP/DaemoxCP-mail/releases):

   ```bash
   fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
   ```

   Check that its SHA-256 is the one in the release notes:

   ```bash
   sha256 daemoxcp-mail-update.sh
   ```

   **Or check everything yourself before you run anything**, with FreeBSD's own `openssl`. Download the whole release:

   ```bash
   install -d -m 700 /root/panel-release && cd /root/panel-release && fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail.jar https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-release.txt https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-release.txt.sig https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
   ```

   This is the project's public key (Ed25519). It is the same in this page, in [SECURITY.md](SECURITY.md), on
   [the site](https://daemoxcp.github.io/) and in every copy of the panel: write it down the first time, and compare it the next.

   ```bash
   printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MCowBQYDK2VwAyEAqyVRBNQWvAPJCBsgKh47187HhHlOu/x0nLzqeFv0WDA=' '-----END PUBLIC KEY-----' > key.pem
   ```

   ```bash
   openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in daemoxcp-mail-release.txt -sigfile daemoxcp-mail-release.txt.sig
   ```

   It must answer `Signature Verified Successfully`. The signed description holds the jar's SHA-256, and this compares the two;
   it writes `OK` when they are the same:

   ```bash
   [ "$(sha256 -q daemoxcp-mail.jar)" = "$(sed -n 's/^sha256=//p' daemoxcp-mail-release.txt)" ] && echo OK
   ```

   The update program is a shell script: read it, if you want to know what it does as root. Then, in the next point, add
   `--source /root/panel-release` to the command: it takes the files you have checked, and makes the same checks again.
2. **Install the panel's jar with it.** It downloads the newest release into `/home/panel` and installs it only if
   its Ed25519 signature is the project's (the public key is written inside the program) and the jar's SHA-256 is
   the signed one. It also puts itself in `/usr/local/sbin`, as `daemoxcp-mail-update`, for the updates:

   ```bash
   sh daemoxcp-mail-update.sh install
   ```

   The panel lives in `/home/panel`, not in `/root`: its web part runs as its own user, `daemoxcp_mail`, which must
   be able to read the jar, and `/root` is closed to other users.

   Or build the jar yourself, on any computer with Java 25 and Maven, from this repository:

   ```bash
   tools/build-jar.sh
   ```

   It writes `target/daemoxcp-mail.jar` with the build number and the commit inside, and prints the jar's
   SHA-256. Then create the folder on the server (`install -d -m 755 /home/panel`) and copy it there from your
   computer:

   ```bash
   scp target/daemoxcp-mail.jar root@203.0.113.10:/home/panel/
   ```
3. **The origin certificates.** In step 6 you paste them in the menu, straight from Cloudflare's page: there is nothing
   to copy. If you prefer files, put them in a folder that only root opens; the panel makes its own copy and does not
   need them any more afterwards. From your computer:

   ```bash
   ssh root@203.0.113.10 'install -d -m 700 /root/certs'
   ```

   ```bash
   scp panel-origin.pem panel-origin.key webmail-origin.pem webmail-origin.key root@203.0.113.10:/root/certs/
   ```

### Step 6 — The terminal menu

Open the menu from the panel's folder (from your computer: `ssh -t root@203.0.113.10`). An ordinary window of 80 × 24
characters is enough.

```bash
cd /home/panel && java -jar daemoxcp-mail.jar
```

The first time it asks which language it should speak: your terminal's is already selected. It keeps your answer, and
**L** changes it whenever you like. It is only the terminal's language: in the browser every administrator picks their
own.

<img src="docs/screenshots/en/terminal-menu.png" width="640" alt="The terminal menu: the four steps of the installation in order, each with its state, then what is needed later: the emergency code, the check, maintenance, the language">

**The next step is already selected: press Enter**, step after step, until the panel is on.

| | What it does | What it leaves alone, and why |
|---|---|---|
| **1** Time zone, clock and DNS | Shows the time zone, the clock and the DNS the server has now, and changes only what you choose. **Time zone**: from a list, the area, then the city. **Clock**: kept right by `ntpd`, a part of FreeBSD, because with a wrong clock certificates and access codes are refused. **DNS**: the server itself, with FreeBSD's own resolver (recommended), Cloudflare, Google, Quad9, the ones of your provider, or addresses of yours. After a change the panel checks that names are found, that their signatures (DNSSEC) are verified and that the questions travel encrypted; if names are not found, it puts back the DNS of before by itself; if the network lets no encrypted question out, it keeps the one you chose, asks it in clear, and says so. All of it can be changed later in the browser too, on the *Diagnostics* page | What you do not change. If you choose no DNS here, step 3 gives the server a resolver of its own, because the lists against spam refuse to answer the shared ones; the one you choose stays |
| **2** Names of panel and webmail, certificates, administrator | Asks one thing at a time and checks each answer before the next: the panel's name (`mail1.example.net`) with its certificate, the webmail's (`webmail.example.com`) with its own, your user name and your email. *Everything on one page* has the ports too | The DNS and Cloudflare: it says which record to make, and tries again when you are ready |
| **3** Install the mail server | Asks the mail name (`mail.example.com`), which must lead to this server, *DNS only*. Then it installs and configures MySQL, Postfix, Dovecot, Rspamd, ClamAV, Redis, nginx, PHP, Roundcube, fail2ban and the firewall, one after the other. Every package is downloaded first, and on ZFS a copy of the server as it was is made: until then nothing is stopped or deleted | SSH, and a `pf.conf` of yours. **A mail server that is already there is deleted**, with its mail: if you made it yourself, the menu names the files and asks; if it is the panel's, the installation is in *Maintenance*, and asks too. A MySQL whose root password the panel does not know stops the installation before anything is touched |
| **4** Turn on the panel | First it says what its start changes on the server, and why. Then it starts it as a FreeBSD service, now and every time the server starts, and asks for it by its name, as a browser would. Then it shows the address and a code for the first sign-in | The mail and the webmail: they work with the panel off too |
| **5** Emergency access code | A 12-digit code that signs in the administrator you choose, once, within 15 minutes. It is written in the panel's audit log, and an email tells that administrator | Their passkeys and their email stay as they are |
| **6** Check the installation | Looks at everything from the beginning, and says what to do about what is not right | It changes nothing |
| **7** Maintenance | Installs the mail server again, from zero; or goes back to the server of before the last installation, and keeps the mail that arrived since | Each of the two says what is lost and what stays, and asks |

How to move around: arrows and Enter, or an entry's number; the space bar puts a mark on or takes it off; Tab goes to
the buttons; Esc goes back without changing anything. Before something is deleted or installed again the menu asks, and
the answer already selected is *No*.

**Step 2, the certificates and the keys.** Paste what Cloudflare shows, or write the paths: `/root/certs/panel-origin.pem`
and `/root/certs/panel-origin.key` for the panel, `/root/certs/webmail-origin.pem` and `/root/certs/webmail-origin.key` for the
webmail. A certificate for another name, or a key that is not its own, is refused there and then. Each name is looked up
in the DNS: if it is not there, or is not *Proxied*, the menu says which record to make, with this server's address.

**Step 3, while it installs.** Before touching anything it looks at what would stop it halfway: no network, a full disk,
the wrong FreeBSD, a folder the panel's own user cannot open. Then it downloads every package: if one cannot be
downloaded it stops there, with the server as it was. The page shows what is done and what is being done. The
installation does not depend on your connection: if it drops, sign in again and open the menu, and you find it there. If
a part does not work, the page says what happened and what to do, and *Try again* starts the installation from the
beginning, without downloading again the packages that are already there. Each installation writes a log of its own in
`/var/log/daemoxcp-mail/`: the page shows its name.

**If something does not work, now or later: 6, Check the installation.** It goes through everything from the beginning,
changes nothing, and for each thing that is not as it should be says why and what to do. It asks for the panel by its
name, through Cloudflare, as a stranger would: so it also tells you whether other people see your sign-in page. It looks at
the mail too: whether its name leads here, the reverse DNS, whether port 25 is open on the way out. The same without the
menu, with the panel running or not, and in the panel under *Diagnostics*:

```bash
cd /home/panel && java -jar daemoxcp-mail.jar --check
```

```
 [OK   ] System: FreeBSD 15.1-RELEASE-p8 (aarch64).
 [OK   ] The panel's name: mail1.example.net
 [LOOK ] The panel's certificate: It is self-signed, no authority vouches for
         it: the browser warns, and Cloudflare in Full (strict) mode refuses it
         (error 526).
         -> With Cloudflare's proxy: on Cloudflare, SSL/TLS, Origin Server,
            Create Certificate for mail1.example.net. Without it: a
            certificate for mail1.example.net from an authority the browsers
            know. Then terminal menu, option 2.
 [OK   ] The mail server's name: mail.example.com leads to this server.
 [FIX  ] Reverse DNS: 203.0.113.10: The address has no reverse DNS. Many mail
         servers refuse the mail of an address that does not give back the
         server's name.
         -> In your provider's panel set the reverse DNS of 203.0.113.10 to
            mail.example.com (on Hetzner Cloud: the server, Networking).
```

An installation that stopped halfway (the server restarted, say) is found again in the menu: number 3 says where it
stopped, and starts it again.

### Step 7 — The first sign-in, and the panel's own set-up

1. Open `https://mail1.example.net:2096`. On the sign-in page choose **Code from the server console** and type
   the 12-digit code that step 4 of the menu showed. It is valid for 15 minutes: number 5 makes another. The panel takes
   you to *Account*.
2. **Passkeys.** In *Account*, register a passkey (fingerprint, face, device PIN or a hardware key), better two
   on two different devices. From now on you sign in with a passkey, or with a 6-digit code sent to your email.
   The code by email needs the server to send mail (outgoing port 25, step 1); until then, a passkey or a code
   from the console.
3. Try a restart, now that nobody uses the server yet: `shutdown -r now`, and after a minute or two the panel answers
   again by itself. Step 4 of the menu made it a FreeBSD service, `daemoxcp_mail`: from the shell,
   `service daemoxcp_mail status`, `start`, `stop`, `restart`.
4. **Cloudflare** (skip it if you keep the DNS elsewhere). On the *Cloudflare* page add the account with the token of step 2 (**Test token** first),
   then choose it for the mail server's certificate.
5. **Let's Encrypt.** On the *SSL certificates* page, card "Let's Encrypt is not ready: acme.sh or its account is missing": write the email for the
   Let's Encrypt account and press **Install acme.sh**. It installs the FreeBSD package `security/acme.sh`,
   which runs as its own user `acme`, and creates the account.
6. **Domains.** On *Domains*, **Add domain** for each mail domain. On *Mailboxes*, **Add mailbox**: yours, where you
   will read what other servers write. Then on *DNS* choose the domain (*Change domain*, at the top) and press
   **Set up everything**: DKIM, SPF, DMARC, autoconfig, the SRV records and MTA-STS, with a Let's Encrypt certificate
   for the mail name and the MTA-STS names. An SPF, DKIM or DMARC record that is already there is never overwritten.
   It also makes `dmarc@`, for the DMARC reports, `postmaster@` and `abuse@`, as aliases to where another domain's
   already go, or to the only mailbox there is. With several mailboxes and nothing to copy from, their lines are
   FAILED: choose the mailbox for the reports on the same page, the one for the other two on *Domains*, then press
   **Set up everything** again. Every step gets a line with its outcome; a FAILED line says what it needs.
   Without Cloudflare, copy the records the *DNS* page shows, then *SSL certificates* for the mail name's certificate;
   *Domains* makes `postmaster@` and `abuse@`.
7. **The provider's firewall.** *Firewall*, card **Your provider's firewall**: check its rules against the ones
   of step 1. If they name Cloudflare's addresses, put the list in the panel and webmail rule, then press **I have put
   this list in my provider's firewall**.
8. **Check everything.** *Diagnostics*, **Check everything**: what needs a look comes first, each with its next
   step.
9. **Mailboxes and a test message.** Create the other mailboxes (*Mailboxes*, **Add mailbox**). Then open the webmail,
    `https://webmail.example.com:8443`, sign in with a mailbox's full address and its password, send a message to
    an address of yours elsewhere (Gmail, iCloud…) and answer it from there. Both messages usually arrive within a
    minute; a message Rspamd finds doubtful may be asked to come back a few minutes later (greylisting). To set
    up mail programs, see [Mail programs](#mail-programs).

---

## Daily use

| Page | What you do there |
|---|---|
| **Home** | the state of the server at a glance, and the DNS still to set up |
| **Domains**, **Mailboxes**, **Aliases** | the mail itself, catch-all addresses included; from a mailbox: password, Sieve filters, vacation reply, Apple profile, webmail sign-in |
| **Mail queue** | what is waiting, why, and what to do with it |
| **Sending limits** | messages per hour and per day for each mailbox, recipients per message, the maximum message size |
| **Statistics** | mail sent and received per day and per domain, spam, bounces, and spam training from Rspamd |
| **DNS** | the records of each domain, *Set up everything*, MTA-STS, DKIM rotation |
| **SSL certificates** | Let's Encrypt, the panel's and the webmail's certificates, their expiry |
| **Cloudflare** | accounts and tokens, which zones each one sees |
| **Fail2ban**, **Firewall** | jails and bans, pf policy, countries, your provider's firewall |
| **Updates** | FreeBSD, packages, restarts, the package branch |
| **Diagnostics** | *Check everything*, with the next step for each finding |
| **Logs**, **System paths** | what the services write, and where everything is |
| **Administrators** | who can sign in, with which role; the audit log |
| **Settings**, **Account** | the panel's options, among them IPv4, IPv6 or both; your passkeys and sessions |

---

## Mail programs

Every mailbox works with any mail program (Apple Mail, Thunderbird, Outlook, a phone's mail app) with these
settings:

| | Server | Port | Security |
|---|---|---|---|
| Incoming mail (IMAP) | `mail.example.com` | 993 | SSL/TLS |
| Outgoing mail (SMTP) | `mail.example.com` | 465, or 587 | SSL/TLS on 465, STARTTLS on 587 |

- **User name**: the mailbox's full address, for example `alice@example.com`, both for incoming and outgoing mail.
  **Password**: the mailbox's password.
- **Apple Mail** (Mac, iPhone, iPad): on *Mailboxes*, the mailbox's *Client configuration* button (the phone icon),
  tab *iPhone/Mac*, **Download the profile**. Open it on the device and the account sets itself up. Tested on macOS. It is signed with the mail
  server's certificate when that is the Let's Encrypt one, and Apple devices show it as verified (seen on a real
  iPhone); with the
  installation's own certificate it is not signed, shows as not verified and installs all the same. On an iPhone, the settings above entered by hand work
  too: tested, receiving and sending.
- **Thunderbird** finds the settings by itself from the mail address, through the autoconfig records that *Set up
  everything* writes. Not tried with a real Thunderbird yet.
- **The webmail**: `https://webmail.example.com:8443`, or **Open the webmail** from a mailbox in the panel.
- **POP3** (995, SSL/TLS) only if it is turned on in *Settings*.
- A mailbox sends only from its own addresses: its own and those of the aliases that point to it.
- Users change their password in the webmail: *Settings* → *Password*.

---

## Backups

The panel does not back the server up. What it keeps before an installation or an update is on the same disk, and is lost with it.

**Your provider's**: many have backups or snapshots of the whole machine, turned on in their console. They are the simplest way
back: the whole server returns as it was.

**A copy of your own**, for the day the provider is the problem: the mail, the databases, the keys and the configuration in one
file, on another computer. It wants ZFS, which FreeBSD's installer proposes. On the server, once, as root:

```bash
cat > /root/mail-copy.sh << 'END'
#!/bin/sh
# What it takes to put this mail server on another one, on the standard output
mount -p | awk '$2 ~ "^/(var|usr)$" || $2 ~ "^/(var/vmail|var/db|usr/local)" { print "on a file system of its own, it would not be in the copy: " $2; bad = 1 } END { exit bad }' >&2 || exit 1
s="$(zfs list -H -o name /)@mail-copy"
zfs destroy "$s" 2>/dev/null
zfs snapshot "$s" || exit 1
cd /.zfs/snapshot/mail-copy || exit 1
E=usr/local/etc
tar -czf - --exclude '*.sock' $(ls -d var/vmail var/db/mysql var/db/daemoxcp-mail var/db/rspamd var/db/redis var/db/acme \
  $E/daemoxcp-mail $E/postfix $E/dovecot $E/rspamd $E/redis.conf $E/clamd.conf $E/mysql $E/nginx $E/php.ini $E/php-fpm.conf \
  $E/php-fpm.d $E/fail2ban $E/ssl $E/mail $E/newsyslog.conf.d usr/local/www/roundcube/config \
  etc/pf.conf etc/pf.conf.local etc/pf.anchors etc/mail/aliases 2>/dev/null) \
  -C / $(cd / && ls -d home/panel/database var/mail/sieve 2>/dev/null)
r=$?
cd / && zfs destroy "$s"
exit $r
END
```

Then, from the other computer, each time (a job of yours can do it every night):

```bash
ssh root@mail.example.com sh /root/mail-copy.sh > mail-copy.tar.gz && tar -tzf mail-copy.tar.gz > /dev/null && echo "the copy is whole"
```

The mail does not stop: the copy is taken from a ZFS snapshot, the server as it was in one instant, and the snapshot goes at the
end. **Whoever has this file has all the mail and all the keys**: keep it on an encrypted disk. A copy never put back is only a
hope: try it once, on a machine you then throw away.

**To put it back**, on a new server:

1. Install FreeBSD and the panel as in [Installation](#installation): the same version of the panel, and the menu's steps 1, 2,
   3 and 4 with the same names.
2. Bring the copy there: `scp mail-copy.tar.gz root@<the new address>:/root/`
3. As root, in place of what the installation has just made:

```bash
cd /
for s in daemoxcp_mail fail2ban nginx php_fpm postfix dovecot rspamd redis clamav_clamd mysql-server; do service $s onestop; done
rm -rf /var/db/mysql
tar -xzpf /root/mail-copy.tar.gz -C / && newaliases && shutdown -r now
```

4. The server restarts with its mail, its mailboxes and its passwords. If the address has changed, correct the DNS (the panel's
   *DNS* page says what is missing) and the reverse name (PTR) at the provider.
5. Send yourself a message and read it; then delete `/root/mail-copy.tar.gz`.

What Rspamd has learned in the last minutes before the copy may be missing: Redis writes it to disk now and then.

---

## Keeping it up to date

- **FreeBSD and the mail software**: the *Updates* page. It says what is new and does every step in order, with
  its checks. The mail packages are locked against a plain `pkg upgrade`, so the panel updates them itself, one
  at a time, after checking that the new version would not break the mail. No update is left halfway: if the power
  goes or the panel stops in the middle, at the next start the panel puts the packages and the services in order,
  then goes on by itself with the changes you confirmed and nothing else, once, and says how it ended. An update of
  FreeBSD that somebody left halfway is finished first: until it is, `freebsd-update` refuses every new patch. The
  big moves are not resumed, because each has its own copy and its own way back: Dovecot to 2.4, MySQL 8.0 to 8.4,
  and the change of package branch. The Java the panel runs on is the last step of *Update everything*: the panel
  stops for about a minute, the mail does not. If the new Java does not work, or the panel does not answer on it, the
  one from before comes back by itself and the panel starts again on it: the *Updates* page then says what happened
  and why.
- **A new FreeBSD release** (15.2 after 15.1): the panel reads which releases there are, and until when each is
  supported, on [FreeBSD's own page](https://www.freebsd.org/security/), once a day and with *Check for updates*. The
  *Updates* page then offers the move, within the same major version, and guides you through it: the download of the new
  release is one command at the terminal, the rest is on the page. Once it has started, neither a restart nor a power
  cut leaves it halfway: the server goes on by itself. The request says nothing about your server (FreeBSD sees its address, as with every update).
- **The panel itself**: one button. When a new version is out, the panel tells you. Once a day it reads the list
  of releases of [DaemoxCP/DaemoxCP-mail](https://github.com/DaemoxCP/DaemoxCP-mail/releases) on GitHub. If one is
  newer than the panel, it says so, with the link to the release page:
  - on the *Home* page;
  - on the *Updates* page, which also has *Check now*;
  - in the periodic report.

  On the *Updates* page, *Install version X* (after a fresh confirmation: your passkey, or a code) starts the update
  program, `daemoxcp-mail-update`, in the background, detached from the panel. The page shows each step, waits while
  the panel restarts, then asks you to sign in again and says how it ended. Before touching anything the program:
  - downloads the release and checks its Ed25519 signature with the project's public key, written inside it, and
    the jar's SHA-256 against the signed one;
  - refuses a version that is not newer than the running one;
  - photographs the server's state;
  - keeps a boot environment and a copy of the panel.

  Then it starts the new panel twice and stops at the first sign that something is wrong or different:
  - the first start may only run the new version's migrations;
  - the second must have nothing left to do.

  If something goes wrong after the new jar is in place, the panel from before comes back by itself. An upgrade
  restarts the panel, so everyone signs in again; the mail is not interrupted. From the server's terminal it is the
  same program, with the same checks:

  ```bash
  daemoxcp-mail-update upgrade
  ```

  `daemoxcp-mail-update rollback` brings back the panel from before; `rollback --full` everything, MySQL included,
  with a restart, without losing the mail. A jar you built yourself goes in with
  `daemoxcp-mail-update upgrade --jar <file> --sha256 <SHA-256>`. The whole guide, with the test mailbox, what each
  step checks and how to go back, is in [`tools/upgrade/README.md`](tools/upgrade/README.md).

  A panel older than 1.0.3 does not have the program yet: download it once from the release page, as in
  [step 5](#step-5--the-panel-and-the-certificates-on-the-server), and run `sh daemoxcp-mail-update.sh upgrade`.
  From then on the panel keeps it up to date at every start.

  The daily check downloads nothing: a release is downloaded only when you press *Install* or run the program. The
  check sends GitHub nothing but the request itself (GitHub sees the server's address). It can be turned off on the
  *Updates* page. A beta panel (0.x) is also told about pre-releases; a 1.x panel only about releases.
- **Cloudflare's addresses**: the panel keeps the list it trusts, and pf's, up to date by itself (see
  [Network](#network)). The one in your provider's firewall is yours: when *Diagnostics* says Cloudflare changed its
  list, update the panel and webmail rule there and confirm it on the *Firewall* page.

### The tests

`tests/` holds the panel's tests, one Java class each, plus browser tests with Playwright. They are run by hand on a
FreeBSD test machine before every release, together with an installation from scratch that follows this README: how,
in [`tests/README.md`](tests/README.md).

---

## Reference

### Commands

| Command (from `/home/panel`) | What it does |
|---|---|
| `java -jar daemoxcp-mail.jar` | the terminal menu |
| `java -jar daemoxcp-mail.jar --check` | the whole installation looked at, with what to do about what is wrong (as root; it changes nothing) |
| `java -jar daemoxcp-mail.jar --web` | only the web server, no menu (what the service runs) |
| `java -jar daemoxcp-mail.jar --access-code [name]` | a one-time 12-digit sign-in code for an administrator |
| `java -jar daemoxcp-mail.jar --create-admin <name> <email>` | the first administrator, when there is none |
| `java -jar daemoxcp-mail.jar --ip-family both\|ipv4\|ipv6\|ipv6out` | IPv4, IPv6, both, or both with mail over IPv6 only going out, as in *Settings*, as root: the way back when a choice cut you off from the panel |
| `java -jar daemoxcp-mail.jar --addresses show\|ipv6-off\|ipv4-dhcp` | the server's addresses, as root: show them, remove the IPv6 the panel added (the previous `rc.conf` lines come back), or take IPv4 again by DHCP |
| `java -jar daemoxcp-mail.jar --empty-folders junk\|trash\|both all\|<mailbox>...` | empties *Junk*, *Trash* or both, in every active mailbox or in the active ones named, as root: it shows how many messages it deletes and asks you to type that number |
| `java -jar daemoxcp-mail.jar --pf-rules` | the pf rules the panel would write now, for who keeps a `pf.conf` of their own (as root; it changes nothing) |
| `java -jar daemoxcp-mail.jar --panel-port everyone\|cloudflare` | the panel's port open to every address, or only to Cloudflare's when the panel's name goes through Cloudflare's proxy, as root: pf is written again at once |
| `service daemoxcp_mail start\|stop\|restart\|status` | the panel as a service |
| `daemoxcp-mail-update check\|upgrade\|rollback\|status` | the panel's update, as root: the newest release and its signature, its installation (the *Install* button runs the same), the way back, how the last one ended |

The console commands must run from `/home/panel`: the panel's database is in `database/` next to the jar.

The jar is called `daemoxcp-mail.jar`, without the version: the version is inside it, and on the *Home* page.

### The terminal menu

What each number does is in [Step 6](#step-6--the-terminal-menu). It opens with the panel on or off, and opening it
changes nothing on the server.

*Maintenance* goes back to the boot environment taken before the last installation, and restarts the server after asking:
the mail that arrived since stays, the MySQL database (domains, mailboxes, aliases, administrators) goes back to that
moment.

**Go back with this, or with `daemoxcp-mail-update rollback --full`, not with `bectl activate` typed by hand.** A boot
environment holds the whole `/`, and there FreeBSD's installer leaves the mail (`/var/vmail`) and MySQL (`/var/db/mysql`) too:
the two commands copy today's mail into it first, `bectl` alone does not. If you have already done it, nothing is lost: the mail
is in the environment you left, and `bectl mount <its name> /mnt` shows it.

### In an emergency, from the server's terminal

What to do when the panel cannot be reached or you cannot sign in. Everything here is done as root over SSH. If SSH does
not answer either, your address may be banned: the ban for wrong sign-ins to the panel and the one for repeated bans
close every port, SSH's too unless the *Fail2ban* page leaves it out, as new installations do. An SSH session
that was open already goes on, unless the ban was made by hand: use it. Otherwise come in from another address (a phone's
connection) or from your provider's console, and lift it with `fail2ban-client unban <address>`:
the address is the one `fail2ban-client banned` shows, and with IPv6 the ban of one keeps out its whole /64. A ban an administrator made by
hand is lifted by taking its line out of `/var/db/daemoxcp-mail/permaban.list`. The commands that start with
`java` are run from the panel's folder, `/home/panel`, with the panel running or not.

| What happened | What to do |
|---|---|
| **You do not know what is wrong** | `cd /home/panel && java -jar daemoxcp-mail.jar --check` looks at everything, from the server to what a stranger sees through Cloudflare, and says what to do |
| **The panel does not open, and its name goes through Cloudflare**: the name changed, Cloudflare's proxy was turned off, or Cloudflare is down, so pf, which lets the panel's port in only from Cloudflare, keeps you out | `cd /home/panel && java -jar daemoxcp-mail.jar --panel-port everyone` lets every address in at once. Set things right from the panel, then turn it on again: `java -jar daemoxcp-mail.jar --panel-port cloudflare` (or the switch in *Diagnostics*). With MySQL stopped only the choice is saved, and the command says how to open the port meanwhile |
| **Cloudflare shows its block page**: your address changed and is no longer in your list at Cloudflare | not on the server: add the new address to the list in Cloudflare's dashboard (*Configurations* › *Lists*), which you reach from anywhere |
| **You cannot sign in**: the passkey is lost, the email code does not arrive | `cd /home/panel && java -jar daemoxcp-mail.jar --access-code` (or `--access-code <name>` for a given administrator): a one-time code for the sign-in page, *Code from the server console*. The same command gives the code when a dangerous action asks to confirm who you are |
| **The panel stopped answering after choosing IPv4 only or IPv6 only** | `cd /home/panel && java -jar daemoxcp-mail.jar --ip-family both` |
| **The panel stopped answering after a step of *Server addresses*** | `cd /home/panel && java -jar daemoxcp-mail.jar --addresses show`, then `--addresses ipv6-off` or `--addresses ipv4-dhcp`. Without network, your provider's web console still reaches the server |
| **The panel does not answer at all** | `service daemoxcp_mail status`, then `service daemoxcp_mail restart`. What it did is in its log: `tail -n 50 /var/db/daemoxcp-mail/panel.log` |
| **An upgrade of the panel went wrong** | `daemoxcp-mail-update status` says how it ended. The panel from before: `daemoxcp-mail-update rollback`. Everything from before, MySQL included: `daemoxcp-mail-update rollback --full`, then `shutdown -r now`. See [tools/upgrade/README.md](tools/upgrade/README.md) |
| **A reinstallation from the menu went wrong** | the terminal menu, *Maintenance*: the boot environment taken before it, then a reboot after asking. The mail that arrived since stays; the MySQL database (domains, mailboxes, aliases) goes back to that moment |
| **Junk or Trash filled the mailboxes** | `cd /home/panel && java -jar daemoxcp-mail.jar --empty-folders junk all` (or `trash`, `both`, or the mailboxes by name): it says how many messages it deletes and asks you to type that number |
| **The *Fail2ban* page says that fail2ban refuses its own configuration** | a mistake in a file changed by hand: the sentence has fail2ban's words, with the file and the line. Correct it, then `service fail2ban start`; `fail2ban-client -t` says the same from the terminal. Meanwhile nobody is banned automatically, and the bans by hand stay |
| **pf seems to block something it should not** | `pfctl -sr` shows the rules in use; the panel keeps the last ten copies of the `/etc/pf.conf` it replaced next to it, as `/etc/pf.conf.bak.<time>`. `pfctl -d` turns pf off for the moment and `pfctl -e` on again: turn it on yourself, because the panel keeps a pf that someone turned off as it is |
| **You need the terminal menu** (change the panel's name, port or certificate) | `cd /home/panel && java -jar daemoxcp-mail.jar`, with the panel on or off. If you change something it reads only when it starts, the menu offers to restart it |

### Where things are

| Path | What |
|---|---|
| `/home/panel/` | the jar, `database/` (the panel's configuration), `install_scripts/` |
| `/usr/local/etc/daemoxcp-mail/` | the panel's secrets |
| `/var/db/daemoxcp-mail/` | the panel's state: its logs `panel.log` and `panel-web.log` (past 10 MB copied to `.1` and emptied), jobs, reports, locked packages, public MTA-STS files |
| `/var/log/daemoxcp-mail/` | installation logs, and the terminal menu's, `menu.log` |
| `/var/log/daemoxcp-mail-auth.log` | sign-ins, for fail2ban |
| `/var/log/nginx/` | nginx's logs: the webmail, the public addresses. The panel has them rotated every night, 14 kept, unless a newsyslog file of yours does it already |
| `/usr/local/etc/rc.d/daemoxcp_mail` | the service |
| `/usr/local/etc/postfix/`, `/usr/local/etc/dovecot/`, `/usr/local/etc/rspamd/` | the mail services, as FreeBSD expects |
| `/usr/local/www/roundcube/` | the webmail |
| `/var/vmail/<domain>/<user>/` | the mailboxes |

### Ports

| Port | Service | Open to |
|---|---|---|
| 22 | SSH (its configuration is never changed by the panel) | your own address |
| 25 | SMTP | everyone |
| 465, 587 | SMTP submission (TLS, STARTTLS) | everyone |
| 143, 993 | IMAP (STARTTLS, TLS) | everyone |
| 110, 995 | POP3, only if turned on | everyone |
| 80, 443 | certificates, MTA-STS | everyone |
| 2096 | the panel | Cloudflare only (at your provider; in pf too, when its name goes through Cloudflare); without Cloudflare, your own address |
| 8443 | the webmail | Cloudflare only (at your provider); without Cloudflare, everyone |
| 3306, 11332–11334, 53 | MySQL, Rspamd, the resolver | the server itself |

### Languages

The panel speaks English and Italian. It uses, in this order:

1. the language chosen with the globe in the top bar, saved with the account (it follows you on every browser);
2. the one chosen before signing in;
3. the browser's preferred language, among the panel's;
4. English.

Every text of the interface is in `src/main/resources/lang/`, one file per language named with its ISO 639-1 code
(`it.json`, `en.json`): flat keys, no text in the pages or in the code. A new language is a new file:

1. Copy `en.json` to the new code, for example `es.json`, and translate the values. Leave the keys and the
   `{values}` in braces as they are. The `.html` texts may use only `<strong>`, `<em>`, `<code>`, `<kbd>` and
   `<br>`.
2. Plural forms. A counted text has `key.one` and `key.other`. A language with more forms adds the ones CLDR
   gives it (`key.few`, `key.many`…). The panel picks the form with the CLDR rules: `I18n.pluralCategory` on
   the server, `Intl.PluralRules` in the browser. A language missing from `I18n.PLURAL_RULES` needs its rule
   written there first.
3. Rebuild the jar (`tools/build-jar.sh`) and run `I18nTest` and `layout-browser-test.js`
   ([tests/README.md](tests/README.md)). They refuse a key Italian does not have, a missing `{value}` and a plural
   form the language does not have.

At the next start the language is in the list behind the globe, at the top right of every page and of the
sign-in page, written in its own language (*Español*, *Français*). The file may be partial: a missing text is
shown in English, then in Italian. The dates in the pages follow the language.

The console (the on-screen menu and the commands such as `--access-code` or `--ip-family`) runs as root and cannot
know who is at the terminal. It takes, in this order:

1. `--lang en` (or `it`), for one command: `java -jar daemoxcp-mail.jar --lang en --access-code`;
2. the language chosen in the terminal menu: it asks the first time it opens, and **L** changes it;
3. the terminal's language: the first of `LC_ALL`, `LC_MESSAGES`, `LANG` that is set, if it is a language of the panel
   (`it_IT.UTF-8`, `en_US.UTF-8`). FreeBSD's default `C.UTF-8` is no language;
4. for a command about one administrator (`--access-code name`), the language that administrator chose in the panel;
5. the panel's language: the one chosen by the first active administrator;
6. English.

The buttons of the menu's windows come from Lanterna, which has its own translations; the Italian ones are in
`src/main/resources/multilang/lanterna-ui_it.properties`, and a new language may need its file there too.
Logs and operation journals stay in English, the same for everyone.

`FixedTextsTest` keeps all of this true: a fixed text in a page, a script, an attribute, an answer of the server or a
window of the console makes it fail.

> [!NOTE]
> Right-to-left languages (Arabic, Hebrew, Persian…) need a frame that does not exist yet: `dir="rtl"`,
> Bootstrap's RTL build and mirrored icons. The tests refuse them until then.

---

## Troubleshooting

Start from **Diagnostics › Check everything**: it reads the whole server and says what is wrong and what to do
next, in order of importance. If the panel does not open, `java -jar daemoxcp-mail.jar --check` from `/home/panel` looks at
the installation from the terminal, step by step. Then:

| Symptom | Look at |
|---|---|
| mail does not go out | *Diagnostics*, "Outgoing mail (port 25)": most often the provider still blocks port 25; then the reverse DNS |
| mail does not arrive | the MX record, the *Mail queue*, `/var/log/maillog` |
| mail arrives as spam at the other side | *DNS*: DKIM, SPF and DMARC in place (*Set up everything*); the reverse DNS of the server's address is the mail name |
| a client cannot sign in | the user name is the full address; *Fail2ban*: the address may be banned; the mailbox may be disabled |
| the webmail or the panel does not open, with Cloudflare | the name is **Proxied** in Cloudflare, SSL/TLS is **Full (strict)**, and the provider's firewall lets Cloudflare's addresses reach 2096 and 8443 |
| the panel does not open after its name changed, or after Cloudflare's proxy was turned off | as root, from `/home/panel`: `java -jar daemoxcp-mail.jar --panel-port everyone`, then `--panel-port cloudflare` when it is set right ([In an emergency](#in-an-emergency-from-the-servers-terminal)) |
| the webmail or the panel answers "403", or says that your address is banned | a ban keeps your address out: [In an emergency](#in-an-emergency-from-the-servers-terminal) |
| the panel does not answer | `service daemoxcp_mail status`, then `/var/db/daemoxcp-mail/panel.log` |
| "Misdirected request" (421) | the panel was reached by IP or by another name: use its own name |
| the 12-digit code expired, or was lost | a new one, from `/home/panel`: `java -jar daemoxcp-mail.jar --access-code [name]` (the name when there are several administrators) |
| the code by email does not arrive | the server cannot send mail yet (outgoing port 25): sign in with a passkey or a code from the console |
| everyone was signed out | the panel was restarted (an upgrade, a reboot): it ends every session, by design |
| no administrator can sign in | `java -jar daemoxcp-mail.jar --access-code [name]` from `/home/panel` |
| the panel stopped answering after choosing IPv4 only or IPv6 only | as root, from `/home/panel`: `java -jar daemoxcp-mail.jar --ip-family both` |
| the panel stopped answering after a step of *Server addresses* | as root, from `/home/panel`: `java -jar daemoxcp-mail.jar --addresses show`, then `--addresses ipv6-off` or `--addresses ipv4-dhcp`; your provider's web console works even without network |

---

## Support the project

I accept donations, through these links:

- [Buy me a coffee](https://buymeacoffee.com/pietrogdamico)
- [PayPal](https://www.paypal.com/paypalme/pietrogdamico28)
- [Patreon](https://www.patreon.com/cw/pietrogdamico)

**Bugs and requests** go in this repository's [Issues](../../issues).

**Questions, ideas and help**: the [Telegram group](https://t.me/DaemoxCPchat). The project's news: the
[Telegram channel](https://t.me/DaemoxCP). Never post passwords, access codes, private keys or your server's
address there.

---

## Credits and license

**Created by Pietro Giuseppe D'Amico.**

Copyright © 2025–2026 Pietro Giuseppe D'Amico.

DaemoxCP Mail is free software, licensed under the **GNU Affero General Public License, version 3 only**
([LICENSE](LICENSE)). You may use, study, modify and share it. If you distribute a modified version, or let others
use it over a network, you must give them its source under the same license, with this copyright notice.

FreeBSD is a registered trademark of The FreeBSD Foundation. Redis is a registered trademark of Redis Ltd. Any rights
therein are reserved to Redis Ltd. Cloudflare, the Cloudflare logo, and Cloudflare Workers are trademarks and/or
registered trademarks of Cloudflare, Inc. in the United States and other jurisdictions. Linux® is the registered
trademark of Linus Torvalds in the U.S. and other countries. Every other owner's notice is in
[TRADEMARKS.md](TRADEMARKS.md): DaemoxCP is not affiliated with, sponsored or endorsed by any of them, and shows none of
their logos. The libraries the panel ships keep their own licences, listed with their texts in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The 😈 is a plain emoji, used as a nod to the BSD Daemon: the official
BSD Daemon artwork is © Marshall Kirk McKusick and is not included here. All the other software DaemoxCP Mail installs
belongs to its authors, under its own license.