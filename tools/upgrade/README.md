# Upgrading the panel

**English** · [Italiano](README.it.md)

Written: 5 November 2026 · Last changed: 29 December 2026

How to replace the panel running on a server with a newer release, and how to go back. One program does it all,
`daemoxcp-mail-update`: the *Install* button of the *Updates* page runs it, and so can you, from the server's
terminal. It puts the new jar in place and stops at the first sign that something is wrong. If that happens after
the swap, it brings back the panel from before by itself. When you ask, it puts the whole server back as it was,
without losing the mail that arrived in the meantime.

The mail keeps working for the whole upgrade: only the panel stops while it restarts. An upgrade restarts the
panel, so everyone signs in to it again. Some versions also reload nginx, PHP or Postfix while they start, and
the webmail may not answer for an instant.

## Where the program is

The panel installs it as `/usr/local/sbin/daemoxcp-mail-update` at every start, from its own jar: after an upgrade
it is the new version's. Every release also carries it, as `daemoxcp-mail-update.sh`. That copy is for a new server
(the main [README](../../README.md), step 5) and for a panel older than 1.0.3, which does not have it yet:

```bash
fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
```

```bash
sha256 daemoxcp-mail-update.sh
```

The SHA-256 must be the one in the release notes. Then, in the commands below, write `sh daemoxcp-mail-update.sh`
instead of `daemoxcp-mail-update`.

`upgrade-panel.sh` and `rollback-panel.sh`, in this folder, are the names used until 1.0.3. They still work: they
call `daemoxcp-mail-update`.

## What you need

The program checks all of this before it changes anything, and stops if something is missing:

- a server installed as the main [README](../../README.md) describes, with the panel running as the service
  `daemoxcp_mail`;
- FreeBSD on ZFS boot environments (`bectl check` must succeed), with at least 1 GiB free in the pool;
- no `pkg` running at the same time, and no other upgrade;
- for the terminal, a root shell on the server.

## 1. Which release

- **The newest release**, from the *Updates* page, or with no option on the terminal. When the panel finds a newer
  release (once a day, or with *Check now*), the page shows *Install version X*. From the terminal, to see what
  would be installed:

  ```bash
  daemoxcp-mail-update check
  ```

  The program downloads these files of the release page, and nothing else:
  - `daemoxcp-mail-release.txt`: product, version, build, commit and the jar's SHA-256;
  - `daemoxcp-mail-release.txt.sig`: its Ed25519 signature, made with the project's key;
  - `daemoxcp-mail.jar`.

  It installs the jar only if all of these hold:
  - the signature is valid with the project's public key, written inside the program;
  - the product is this one;
  - the version is newer than the running one;
  - the jar's SHA-256 is the signed one.

  A page, a redirect or a file name changed on the way is not enough to install anything.
- **A given version**: `--version 1.0.3`, on the terminal. It must still be newer than the running one.
- **A jar built by you**: on any computer with Java 25 and Maven, from the repository at the commit you want:

  ```bash
  tools/build-jar.sh
  ```

  It writes `target/daemoxcp-mail.jar`, with the build number and the commit inside (the *Home* page shows them),
  and prints the jar's SHA-256. Take the SHA-256 on the computer where you built it, not on the server. Create a
  folder for it on the server:

  ```bash
  install -d -m 700 /root/panel-upgrade
  ```

  Copy the jar there from your computer:

  ```bash
  scp target/daemoxcp-mail.jar root@203.0.113.10:/root/panel-upgrade/
  ```

  Then use `--jar` and `--sha256`, as in step 3.

## 2. A test mailbox (recommended, on the terminal)

With `-m` and `-p` the program also tries, before and after the upgrade:

- the sign-in to the mailbox;
- a delivery to it (the test message is then deleted);
- the sign-in to the webmail with its address and password.

Create a mailbox for this on *Mailboxes*, for example `upgrade-test@example.com`. Put its password on one line in
a file that only root can read:

```bash
install -d -m 700 /root/panel-upgrade
```

```bash
install -m 600 /dev/null /root/panel-upgrade/test.pass
```

```bash
ee /root/panel-upgrade/test.pass
```

The password never leaves that file: the program reads it from there and does not print it.

## 3. The upgrade

**From the *Updates* page:** *Install version X*, then confirm (the panel asks for your passkey). The page shows
each step as it goes. Then it waits while the panel restarts and asks you to sign in again; after that it says how
it ended.

**From the terminal**, as root:

```bash
daemoxcp-mail-update upgrade -m upgrade-test@example.com -p /root/panel-upgrade/test.pass
```

Without a test mailbox:

```bash
daemoxcp-mail-update upgrade
```

With a jar built by you:

```bash
daemoxcp-mail-update upgrade --jar /root/panel-upgrade/daemoxcp-mail.jar --sha256 <SHA-256>
```

It takes a few minutes. If the terminal closes, the upgrade goes on by itself; `daemoxcp-mail-update status` says
where it is. Ctrl-C stops it, the same way as a failed check. What it does, in order:

| Step | What it does | It stops if |
|---|---|---|
| 1 | the release: download, signature, fingerprint | the signature is not the project's; the description is not this product's, or not newer than the running panel; the jar is not the signed one, or not an intact archive, or not the version signed |
| 2 | the checks | it is not run as root, or not on FreeBSD; the panel is not running as a service; this jar is already running; there is no ZFS boot environment, or less than 1 GiB free; a `pkg` or another upgrade is running |
| 3 | the snapshot of the server's state: the services turned on in `rc.conf`, MySQL, the listening ports, `nginx -t`, `postfix check`, `doveconf`, fail2ban, the panel on port 2096, MTA-STS on 443, the webmail's login page, the test mailbox, the locked packages | something is already down or refused: fix that first |
| 4 | stops the panel, creates the boot environment `before-panel-upgrade-<date>`, copies the panel's folder | the panel does not stop, or `bectl` or the copy fails: it starts the previous panel again |
| 5 | puts the new jar in place and starts it, then reads the log of the start | the panel stops while starting, the start does not finish within 15 minutes, or the log has a warning, an error or an exception |
| 6 | compares the state with the snapshot | a line changed, or a package that was locked is not any more (newly locked packages are only listed) |
| 7 | restarts the panel | the log of the second start has a migration or a warning: a second start must have nothing left to do |
| 8 | compares the state with the snapshot again | as in step 6 |

A warning that the panel of before wrote too at its last start, in the same words, is a state of your server and stops
nothing: the program did not make it, and going back would not take it away.

With a jar built by you, step 1 is the SHA-256 you gave.

The first start of a new version may run its migrations: the changes that bring an existing server in line with
the new version. The program lists them. They must all succeed, and the second start must find nothing left to do.

At the end it prints `DONE`, and what it leaves for the way back. It keeps the three newest upgrade folders and the
three newest boot environments it made, and removes older ones: they are whole old copies of the system.

### If it stops

It prints `STOPPED`, the step and the reason. The *Updates* page and `daemoxcp-mail-update status` say the same.

- **Before the new jar is in place** (steps 1 to 4) nothing was changed: the panel runs as it was.
- **After** (steps 5 to 8) the program brings back the panel from before by itself (its folder and its jar), and
  starts it. The page says so, and the boot environment stays for the complete way back below.

### The record of the upgrade

Everything the program sees goes into a folder next to the panel's, `/home/panel-upgrade-<date>/`. The date is in
UTC, and the program prints the folder's name when it begins. `/home` is outside the boot environments, so the
folder stays even after going back. It holds:

- `summary.txt`: the jars before and after, the boot environment, the outcome and the migrations;
- the snapshot and the state after each start, with their differences;
- the log of each start, and the migrations it ran;
- the copy of the panel's folder (`panel-dir.tar`) and the previous jar.

An upgrade started from the page also writes what it prints in `/var/log/daemoxcp-mail/panel-update-<date>.log`.
The last state of every upgrade is in `/var/log/daemoxcp-mail/panel-update.status`.

To read a log again with the same rules as the program:

```bash
daemoxcp-mail-update --check-log /home/panel-upgrade-<date>/first-start.log first
```

(`second` for the second start). It ends with `outcome: go` or `outcome: STOPPED`.

## Going back

Once the new jar has started, go back only with the program. Copying the old jar over the new one is not a way
back, because the new version's migrations may have changed the system in ways the previous panel does not know.

### The panel from before

```bash
daemoxcp-mail-update rollback
```

It stops the panel, puts back its folder and its jar from the copy of the last upgrade, and starts it. The newer
folder stays next to it, in `/home/panel.after-upgrade-<date>`. The rest of the system stays as it is now. To go
back from an older upgrade, name its folder: `daemoxcp-mail-update rollback /home/panel-upgrade-<date>`.

### Everything from before

```bash
daemoxcp-mail-update rollback --full
```

```bash
shutdown -r now
```

It does not reboot by itself, so that you choose the moment; Postfix and Dovecot stay stopped until you do.
What it does:

- **It keeps the mail.** `/var/vmail` is inside the boot environment, so a plain `bectl activate` would lose the
  mail that arrived after the upgrade. The program stops Postfix and Dovecot and copies the current mail into the
  previous boot environment. The mail that was there at the time of the upgrade stays next to it, in
  `/var/vmail.before-rollback-<date>`.
- **It activates the boot environment** created by the upgrade, for the next start.
- **It puts the panel's folder back** from its copy. The one from after the upgrade stays next to it, in
  `/home/panel.after-upgrade-<date>`.
- **It puts back what the migrations changed outside the boot environment**: the names of a few logs in
  `/var/log` and the owner of two of them. It also removes the empty system mailboxes in `/var/mail` of users
  that did not exist before.

After the restart, the whole system is back as it was at the moment of the upgrade, **MySQL included**. Domains,
mailboxes and aliases created after the upgrade must be created again, so it is best to decide early. If Postfix's
queue is not empty, it goes back to the queue of that moment, and the program says so.

The way back has been tried several times on a test machine: each time the state matched the snapshot again and
the mail that arrived after the upgrade was still there. After going back, the same upgrade can be run again.

## Afterwards

- The *Home* page shows the new version and build.
- *Diagnostics* → *Check everything* has nothing new to report.
- On the *Diagnostics* page, *Service users* has no warnings.

The next successful upgrade removes the older copies by itself, keeping the three newest. To remove one earlier,
when the new panel has worked for a few days:

```bash
bectl destroy -o before-panel-upgrade-<date>
```

```bash
rm -r /home/panel-upgrade-<date>
```

Then remove the test mailbox on *Mailboxes*, and its password file:

```bash
rm /root/panel-upgrade/test.pass
```
