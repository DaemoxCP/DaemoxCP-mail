#!/usr/bin/env python3
"""Stage 4q: FullMailServerScript's installation script into one class per phase, by line ranges of the original.

The text of every part is the original's lines, untouched; only the joints are new: an opening `return \"\"\"` and a
closing `\"\"\";` at column 0 (so that no text block's incidental indentation changes). The check that counts is done
on the VM: the generated script before and after, byte for byte. The line numbers are those of FullMailServerScript
at main 55c1a56d: the script is a record of how the cut was made, not a tool to run again.
Run: python3 tools/splits/2026-12-16-install-script.py <checkout>
"""
import re
import sys

W = sys.argv[1]
PKG = W + '/src/main/java/org/daemoxcp/mail/scripts/'
SRC = PKG + 'FullMailServerScript.java'
lines = open(SRC, encoding='utf-8').read().split('\n')


def L(a, b):
    """Original lines a..b, 1-based, both included."""
    return lines[a - 1:b]


# Sanity checks on the cuts: the lines the plan expects where it expects them
def expect(n, text):
    got = lines[n - 1]
    if got != text:
        sys.exit(f'line {n}: expected {text!r}, found {got!r}')


SEP = '# ' + '=' * 77
expect(25, '    private final String data = """')
expect(216, SEP)
expect(320, '"""')
expect(323, '            + org.daemoxcp.mail.security.SafeOwnership.shell("/var/vmail", "vmail", "vmail") + middle()')
expect(326, '            + org.daemoxcp.mail.security.SafeOwnership.shell("/var/vmail", "vmail", "vmail") + """')
expect(333, '# ' + '=' * 77)
expect(349, SEP)
expect(602, SEP)
expect(626, SEP)
expect(720, SEP)
expect(870, SEP)
expect(976, 'exit 0')
expect(977, '        """;')
expect(984, '    private static String middle() {')
expect(985, '        return """')
expect(986, 'chmod 770 /var/vmail')
expect(990, SEP)
expect(1077, SEP)
expect(1370, SEP)
expect(1382, '""";')
for n in (215, 348, 601, 625, 719, 869, 989, 1076, 1369, 1381):
    expect(n, '')

OPEN = ['        return """']
CLOSE = ['""";']

line323 = lines[322]
assert line323.endswith(' + middle()')
parts = [
    ('MailInstallOpening', [
        'The opening of the mail server\'s installation script: its arguments and the two passwords it takes from the',
        'environment, the colours of its output, root, the turn of the package jobs it shares with the panel, the',
        'checks of its parameters (Roundcube is required), and the locked packages, read before anything is stopped.',
    ], OPEN + L(26, 215) + CLOSE),
    ('MailInstallPackages', [
        'Phases 1 and 2 of the mail server\'s installation script: the services and the files of an installation of',
        'before stopped and removed, then the packages, each through install_packages, and the vmail user that owns',
        'the mail folders.',
    ], OPEN + L(216, 322) + [line323[:-len(' + middle()')] + ' + """'] + L(986, 989) + CLOSE),
    ('MailInstallFirewall', [
        'The mail server\'s installation script, after the packages: pf, the firewall, without which fail2ban\'s bans',
        'stop nothing.',
    ], OPEN + L(990, 1076) + CLOSE),
    ('MailInstallDatabase', [
        'Phase 3 of the mail server\'s installation script: MySQL, its root, the panel\'s database and its tables, and',
        'the users of the mail services.',
    ], OPEN + L(1077, 1369) + CLOSE),
    ('MailInstallFolders', [
        'Phases 4 and 5 of the mail server\'s installation script: the folders of the mail services, and the',
        'self-signed certificate they start with until the panel gets a real one.',
    ], OPEN + L(1370, 1381) + ['"""'] + L(324, 348) + CLOSE),
    ('MailInstallPostfix', [
        'Phase 6 of the mail server\'s installation script: Postfix, its main.cf and master.cf, its MySQL maps and its',
        'compatibility level.',
    ], OPEN + L(349, 601) + CLOSE),
    ('MailInstallDovecot', [
        'Phase 7 of the mail server\'s installation script: Dovecot, with the panel\'s configuration and its master',
        'user.',
    ], OPEN + L(602, 625) + CLOSE),
    ('MailInstallSpamFilter', [
        'Phase 8 of the mail server\'s installation script: Rspamd as Postfix\'s milter, with Redis on its Unix socket',
        'only, ClamAV, the check of the From header and the local recursive resolver the lists are asked through.',
    ], OPEN + L(626, 719) + CLOSE),
    ('MailInstallWebmail', [
        'Phase 9 of the mail server\'s installation script: Roundcube, the webmail, with its database account, PHP and',
        'its own PHP-FPM pool, and nginx.',
    ], OPEN + L(720, 869) + CLOSE),
    ('MailInstallServices', [
        'Phase 10 of the mail server\'s installation script: the services enabled and started, in their order.',
    ], OPEN + L(870, 976) + CLOSE),
]

for name, doc, body in parts:
    text = ['package org.daemoxcp.mail.scripts;', '', '/**']
    text += [' * ' + d for d in doc]
    text += [' *',
             ' * <p>Split out of {@link FullMailServerScript} (CLASS-SPLIT.md, stage 4q): the text is the same, only',
             ' * in a class of its own.', ' */',
             f'final class {name} {{', '', f'    private {name}() {{', '    }', '',
             '    /** This part of the script, as the installation runs it. */',
             '    static String text() {']
    text += body
    text += ['    }', '}', '']
    open(PKG + name + '.java', 'w', encoding='utf-8').write('\n'.join(text))

# FullMailServerScript: the class comment and the fields up to data, then data as the parts in order, then what
# follows middle() (the writing and the content).
head = L(1, 24)
tail = L(1384, len(lines))
expect(1383, '    }')
data = ['    /**',
        '     * The script, phase by phase, each part in a class of its own (CLASS-SPLIT.md, stage 4q). Each part is'
        ' an',
        '     * expression of its own too: when the whole script was one, its fixed parts ended up in a single',
        '     * invokedynamic "recipe", which cannot exceed 64 KB (reached on 2026-11-20).',
        '     */',
        '    private final String data = MailInstallOpening.text()']
data += ['            + ' + name + '.text()' for name, _, _ in parts[1:]]
data[-1] += ';'
out = head + data + tail
open(SRC, 'w', encoding='utf-8').write('\n'.join(out))
print('parts:', ', '.join(f'{n} {len(b)}' for n, _, b in parts))
print('FullMailServerScript', len(out))
