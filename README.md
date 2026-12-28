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

Written: 17 November 2026 · Last changed: 28 December 2026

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
(`/usr/local/etc`). An administrator who knows FreeBSD finds nothing unusual on the machine.

It is **careful**. The panel never changes anything it cannot check, and it says why when it refuses:

- the configurations of the services are tested before they are used (`postfix check`, `doveconf`, `nginx -t`,
  `pfctl -nf`, `fail2ban-client -t`);
- an update of the mail packages is rehearsed before it runs;
- every risky operation keeps a way back, as a ZFS boot environment or a copy of the file.

---

## What it does

**Mail**
- Domains, mailboxes, aliases and forwarding, address transforms.
- Catch-all addresses, from the *Aliases* page. A domain's catch-all takes the mail of every address that is not an
  alias or a mailbox that receives, so mailboxes and aliases keep theirs. Spam sent to invented addresses
  arrives there too, and so does the mail of a mailbox that is turned off or does not receive.
- Mailbox passwords as BLF-CRYPT hashes, and an encrypted copy the administrator can reveal. The copy is
  encrypted with a public key, and only the root part of the panel can read it.
- Users change their password from the webmail (*Settings* → *Password*), with the current one. The change goes
  through the panel, which checks it and writes the hash and the encrypted copy together. The panel turns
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
- Sensitive operations (settings, keys, the vault) ask for a fresh confirmation, valid 5 minutes: the passkey, a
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

---

## Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/en/login.png" alt="Sign-in page: passkey, a code by email, or a code from the server console"><br><sub>Sign-in: a passkey, a code by email, or a code from the server console. No passwords.</sub></td>
<td width="50%"><img src="docs/screenshots/en/mailboxes.png" alt="Mailboxes page with a mailbox's client configuration window on the iPhone/Mac tab, the Apple Mail profile first"><br><sub>Mailboxes: a mailbox's client configuration, with the Apple Mail profile first.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/en/dns.png" alt="DNS page: Set up everything and the MTA-STS sequence"><br><sub>DNS: one button writes the records on Cloudflare; MTA-STS in the right order.</sub></td>
<td><img src="docs/screenshots/en/security.png" alt="Fail2ban page: every check of the jails and of the firewall"><br><sub>Fail2ban: the jails, the logs they read, and the bans really in pf.</sub></td>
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
| **local-unbound** | the server's own DNS resolver, recursive, so DNSBL lookups work | 127.0.0.1:53 |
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
| **Dovecot** | main process, `config`, `log`, `anvil`, `lmtp` | `root` | Opens the IMAP/POP3 ports, starts each login and each mailbox with the right user; with Dovecot 2.4 `anvil` must reach every session's process to count and close connections; `lmtp` starts as root and changes to the mailbox's user before it delivers. |
| | `auth` | `dovecot` | Looks up passwords. |
| | logins | `dovenull` | Unauthenticated network side. |
| | IMAP, POP3, mailboxes | `vmail` | The mail itself. |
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
| `…/root-secrets.properties` | `0600` | `root:wheel` | root part's secrets: MySQL administrative access, the private key of the password vault |
| `…/panel-secrets.properties` | `0640` | `root:daemoxcp_mail` | web part's secrets, **read-only** for it: encryption keys, its MySQL password, the vault's public key |
| `…/firewall.json` | `0600` | `root:wheel` | the firewall state |
| `/home/panel/` | `0755` | `root:wheel` | the panel's folder |
| `/home/panel/daemoxcp-mail.jar` | `0644` | `root:wheel` | the program: the web part can read it, nobody but root can change it |
| `/home/panel/database/` | `0750` | `root:daemoxcp_mail` | the panel's configuration (SQLite) |
| `/var/run/daemoxcp-mail/root.sock` | `0660` | `root:daemoxcp_mail` | the channel between the two parts |
| `/var/run/daemoxcp-mail/web/` | `0750` | `daemoxcp_mail:daemoxcp_mail` | the web part's pidfiles, written by its supervisor |
| `/var/db/daemoxcp-mail/` | `0755` | `root:wheel` | the panel's state, logs, public MTA-STS files |
| `/var/db/daemoxcp-mail/banned/` | `0711` | `root:wheel` | one file for each banned address: the web part and nginx look whether it is there, only root lists them |
| `/var/log/daemoxcp-mail-auth.log` | `0640` | `daemoxcp_mail:wheel` | sign-ins, read by fail2ban |
| `/var/vmail/` | `0770` | `vmail:vmail` | the mailboxes (Maildir) |
| `/usr/local/etc/postfix/mysql-*.cf` | `0640` | `root:postfix` | Postfix's MySQL lookups |
| `/usr/local/etc/dovecot/conf.d/auth-sql.conf.ext` | `0600` | `root:dovecot` | Dovecot's MySQL lookup |
| `/usr/local/www/roundcube/config/config.inc.php` | `0640` | `root:roundcube` | Roundcube's configuration |
| `/usr/local/etc/php-fpm.d/roundcube.conf` | `0640` | `root:roundcube` | the webmail's pool: PHP-FPM's master reads it as `roundcube`, only root changes it |
| `/var/run/php-fpm/` | `0750` | `roundcube:roundcube_fpm` | PHP-FPM's socket and pidfile (`/var/run/php-fpm.pid` is a link to it, for the rc script) |
| `/var/run/php-fpm/roundcube.sock` | `0660` | `roundcube:roundcube_fpm` | only nginx and Roundcube can use it: the group `roundcube_fpm` holds just `roundcube` and `www` |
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
- **Mailbox passwords** are stored as BLF-CRYPT hashes, the form Dovecot reads. The copy the administrator can
  reveal is encrypted for each password:
  - a fresh AES-256-GCM key;
  - that key wrapped with RSA-OAEP 3072 in the root part's public key.

  Whoever took over the web part could not read them.
- **The panel's answers** carry a strict Content-Security-Policy (no inline scripts, every asset served by the
  panel itself, no CDN), HSTS, `nosniff`, `frame-ancestors 'none'`.
- The panel answers **only to its own name**: reached by IP address or another name, it answers
  `421 Misdirected Request`.

### Network

- **pf**: default deny on inbound traffic. Open: SSH, on the ports sshd uses, the mail ports and the web ports. SSH's
  own configuration is never changed. One thing to know: an address banned for guessing (three bans in a day, or five
  wrong sign-ins to the panel) is closed out of every port, SSH's too, until the ban ends.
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
  sign-in and of the repeated bans every TCP port, SSH's too. How many tries, within how long and banned for how long
  are yours to change, jail by jail, and so are the addresses a jail never bans.
- **Bans an address you choose, for as long as you choose**: from a minute to 365 days, or for ever; an IPv4 or IPv6
  address, or a network. It counts at once, closes everything, SSH included, ends the connections the address has open,
  and ends by itself, within half a minute of its time. The time can be changed, and a ban ended, whenever you want. A
  ban by hand works with fail2ban stopped too.
- Has the panel and the webmail refuse a banned address **by themselves too**: behind Cloudflare's proxy `pf` sees only
  Cloudflare's addresses. Of an IPv6 address they refuse the whole `/64` network, which is what a single line has.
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
it becomes a comment.

The same from the server's terminal, as root (`198.51.100.7` is an example):

```bash
fail2ban-client status                                    # the jails
fail2ban-client get postfix-auth banip --with-time        # who one of them has banned, until when
fail2ban-client unban 198.51.100.7                        # ends fail2ban's bans of an address
cat /var/db/daemoxcp-mail/permaban.list                   # the bans by hand
sed -i '' '/^198\.51\.100\.7\( \|$\)/d' /var/db/daemoxcp-mail/permaban.list   # ends one, within half a minute
pfctl -t permaban -T show                                 # what pf blocks of them now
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
| **Menu, 1** | the time zone, and `ntpd` in `/etc/rc.conf`. The DNS resolvers (`/etc/resolvconf.conf`, or `/etc/resolv.conf` where you write it by hand) only if you mark them |
| **Menu, 2** | only the panel's own settings: its name and its certificate, the webmail's, and who the first administrator is |
| **Menu, 3** | the mail server. **What was there is deleted**, after asking: the configuration of Postfix, Dovecot and Rspamd, the mail server's certificate, the mail in `/var/vmail/`, and the panel's tables in MySQL (domains, mailboxes, aliases, filters, administrators, settings, the log of the actions); nginx's, PHP's and Roundcube's configuration is written again; before, on ZFS, a copy of the whole system is made, and the menu's maintenance goes back to it. The packages postfix-mysql, dovecot, rspamd, redis, clamav, mysql84-server, nginx, PHP, roundcube, fail2ban and bind-tools, with their configuration and their users; `vmail`, the owner of the mail, and `roundcube`, for the webmail, also without a password or a shell. FreeBSD's own sendmail is turned off, and the system's messages go through Postfix. The server gets a DNS resolver of its own, `local_unbound`. The firewall `pf`, only when the server has no `/etc/pf.conf`: SSH stays open as it was, then mail, 80, 443, the webmail and the panel; in a `pf.conf` of yours the panel only adds its own lines, for the bans and the blocked addresses, after making a copy and only if `pfctl` accepts them, and it does not turn `pf` on |
| **Menu, 4** | the service `/usr/local/etc/rc.d/daemoxcp_mail`, and `daemoxcp_mail_enable="YES"` in `/etc/rc.conf` |
| ***SSL certificates***, the first request to Let's Encrypt | the package acme.sh, with its user `acme` |
| ***Diagnostics***, "Start at boot" | the same service, for a panel installed before the menu did it |
| **Each mailbox** | its folder in `/var/vmail/`; no user of the system |

In `/etc/rc.conf` it adds the lines that start these services with the server, those that keep sendmail off, the users of
Rspamd and PHP, and `syslogd_flags="-ss"`, so that the system's log takes nothing from the network. In
`/etc/periodic.conf`, the daily checks that belong to sendmail are turned off.

**It never changes** SSH's configuration (its port, how one signs in), the other users and their folders, the rules
of a `pf.conf` that is not its own (the *Fail2ban* page adds to its end the lines the bans need, only if you ask it to), and the packages and services that are not in this table. Root's SSH keys change only
when you add or remove one yourself, in *Settings*, *Root's SSH keys*.

### Removing the panel, keeping the mail

The mail does not go through the panel: Postfix, Dovecot, Rspamd and the webmail go on without it, also after a restart.
What stops is what the panel did: the limits on what each mailbox sends, the spam filter learning from what people move
into *Junk*, the change of password from the webmail, the automatic configuration of mail programs, the MTA-STS policy, the
reports. And **nobody renews the Let's Encrypt certificates**: before they expire, renew them another way.

As root:

```bash
service daemoxcp_mail stop
sysrc -x daemoxcp_mail_enable
rm /usr/local/etc/rc.d/daemoxcp_mail /usr/local/sbin/daemoxcp-mail-update
rm -f /usr/local/etc/newsyslog.conf.d/daemoxcp-mail-auth.conf   # its user goes away below, and newsyslog would stop at it
postconf -e "smtpd_data_restrictions = $(postconf -h smtpd_data_restrictions | sed 's/check_policy_service { unix:private.daemoxcp-sending-limits[^}]*}[, ]*//')"
rm -f /usr/local/etc/dovecot/conf.d/16-learn-from-users.conf   # nobody would empty the folder it fills
service postfix reload && service dovecot reload
rm -rf /var/spool/daemoxcp-learn
pw userdel daemoxcp_mail
chown -R root:wheel /usr/local/etc/daemoxcp-mail && chmod -R go-rwx /usr/local/etc/daemoxcp-mail
cd /home/panel && rm -rf daemoxcp-mail.jar database install_scripts admin run.sh
```

- `/usr/local/etc/daemoxcp-mail/` stays, for root alone: MySQL's passwords are in it (`root-secrets.properties`).
- `/var/db/daemoxcp-mail/` and `/usr/local/libexec/daemoxcp-mail/` stay: `pf`, fail2ban, PHP and the webmail read their
  lists and their keys there. MySQL's database stays too: the domains, the mailboxes and the aliases are in it.
- If you had turned on MTA-STS, delete the `_mta-sts` record of each domain from the DNS: the policy it announces no longer
  answers.
- `/etc/pf.conf` stays, and goes on protecting the server: it is yours from now on.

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
| **1** Time zone, clock and DNS | Sets the time zone, chosen from a list: the area, then the city (later also in the browser, on the *Diagnostics* page). Keeps the clock right with `ntpd`, a part of FreeBSD, because with a wrong clock certificates and access codes are refused | The DNS. It changes only if you mark Cloudflare's resolvers: then a copy of `/etc/resolv.conf` and of `/etc/resolvconf.conf` stays beside each, named `.before-daemoxcp`. Step 3 then gives the server a resolver of its own, because the lists against spam refuse to answer the shared ones |
| **2** Names of panel and webmail, certificates, administrator | Asks one thing at a time and checks each answer before the next: the panel's name (`mail1.example.net`) with its certificate, the webmail's (`webmail.example.com`) with its own, your user name and your email. *Everything on one page* has the ports too | The DNS and Cloudflare: it says which record to make, and tries again when you are ready |
| **3** Install the mail server | Asks the mail name (`mail.example.com`), which must lead to this server, *DNS only*. Then it installs and configures MySQL, Postfix, Dovecot, Rspamd, ClamAV, Redis, nginx, PHP, Roundcube, fail2ban and the firewall, one after the other. Every package is downloaded first, and on ZFS a copy of the server as it was is made: until then nothing is stopped or deleted | SSH, and a `pf.conf` of yours. **A mail server that is already there is deleted**, with its mail: if you made it yourself, the menu names the files and asks; if it is the panel's, the installation is in *Maintenance*, and asks too. A MySQL whose root password the panel does not know stops the installation before anything is touched |
| **4** Turn on the panel | First it says what its start changes on the server, and why. Then it starts it as a FreeBSD service, now and every time the server starts, and asks for it by its name, as a browser would. Then it shows the address and a code for the first sign-in | The mail and the webmail: they work with the panel off too |
| **5** Emergency access code | A 12-digit code that signs in the administrator you choose, once, within 15 minutes. It is written in the panel's activity log, and an email tells that administrator | Their passkeys and their email stay as they are |
| **6** Check the installation | Looks at everything from the beginning, and says what to do about what is not right | It changes nothing |
| **7** Maintenance | Installs the mail server again, from zero; or goes back to the server of before the last installation, and keeps the mail that arrived since | Each of the two says what is lost and what stays, and asks |

How to move around: arrows and Enter, or an entry's number; the space bar puts a mark on or takes it off; Tab goes to
the buttons; Esc goes back without changing anything. Before something is changed or installed again the menu asks, and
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
6. **Domains.** On *Domains*, **Add domain** for each mail domain. Then on *DNS* choose the domain (*Change domain*,
   at the top) and press **Set up everything**: DKIM, SPF, DMARC, autoconfig, the SRV records and MTA-STS, with a
   Let's Encrypt certificate for the mail name and the MTA-STS names. An SPF, DKIM or DMARC record that is already
   there is never overwritten. Under the card every step gets a line with its outcome; a FAILED line says what it
   needs. The first time DMARC is FAILED, because its reports need the domain's `dmarc@` address: make it on the same
   page with *Create the mailbox* or *Create the forwarding*, then press **Set up everything** again. Without
   Cloudflare, copy the records the same page shows, then *SSL certificates* for the mail name's certificate.
7. **The provider's firewall.** *Firewall*, card **Your provider's firewall**: check its rules against the ones
   of step 1. If they name Cloudflare's addresses, put the list in the panel and webmail rule, then press **I have put
   this list in my provider's firewall**.
8. **Check everything.** *Diagnostics*, **Check everything**: what needs a look comes first, each with its next
   step.
9. **Mailboxes and a test message.** Create the mailboxes (*Mailboxes*, **Add mailbox**). Then open the webmail,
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

### In an emergency, from the server's terminal

What to do when the panel cannot be reached or you cannot sign in. Everything here is done as root over SSH. If SSH does
not answer either, your address may be banned: the ban for wrong sign-ins to the panel and the one for repeated bans
close every port. Come in from another address (a phone's
connection) or from your provider's console, and lift it with `fail2ban-client unban <your address>`; one an administrator made by
hand, by taking its line out of `/var/db/daemoxcp-mail/permaban.list`. The commands that start with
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