// postmaster@ and abuse@, end to end on the FreeBSD test machine: the Domains page says where they are missing and makes
// them. Here only the browser runs; the panel is the test machine's own, through an ssh tunnel.
//
//   1. A domain of this run (duty-<token>.test) with one mailbox: from outside, postmaster@ of the domain is refused.
//   2. The Domains page names both addresses, asks which mailbox and makes them; then it says nothing more.
//   3. From outside both are accepted, and a message to abuse@ arrives in the mailbox. They are in the Aliases page's list.
//   4. A destination that is not a mailbox of the panel is refused, and nothing is made.
//   5. Everything removed: the aliases of this run (other domains' too, if it made them), the mailbox, the domain, its folder.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/duty-addresses-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const TOKEN = 'duty' + Date.now().toString(36);
const OUTSIDE = REMOTE.split('@').pop();
const PW = 'Duty' + TOKEN + 'Pw8Mz3';
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd, input) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8', input: input, maxBuffer: 16 * 1024 * 1024 }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// The helpers run on the test machine with its Python, from a file of this run.
const HELPER = `
import imaplib, os, smtplib, ssl, sys
from email.message import EmailMessage
what = sys.argv[1]
if what == 'send':
    sender, rcpt, subject, size = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
    m = EmailMessage(); m['From'] = sender; m['To'] = rcpt; m['Subject'] = subject
    m.set_content('quota test ' + subject)
    if size:
        m.add_attachment(os.urandom(size), maintype='application', subtype='octet-stream', filename='fill.bin')
    with smtplib.SMTP('127.0.0.1', 25, timeout=60) as s:
        s.send_message(m)
    print('sent')
elif what == 'rcpt':
    host, sender, rcpt = sys.argv[2], sys.argv[3], sys.argv[4]
    with smtplib.SMTP(host, 25, timeout=30) as s:
        s.ehlo('probe.example.net'); s.mail(sender); code, msg = s.rcpt(rcpt); s.rset()
    print(code, msg.decode())
elif what == 'quotaroot':
    user, password = sys.argv[2], sys.stdin.read()
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    m = imaplib.IMAP4_SSL('127.0.0.1', 993, ssl_context=ctx); m.login(user, password)
    typ, data = m.getquotaroot('INBOX'); m.logout()
    print(' '.join(x.decode() if isinstance(x, bytes) else str(x) for x in sum(data, [])))
`;
// The helpers in a folder of this run's own, made by mktemp: root never writes and runs a file whose name someone else
// can make first (until 14/12/2026 /tmp/quota-test-<time>.py, a name from the clock).
const HELPERS = remote('mktemp -d /var/tmp/quota-test.XXXXXX').trim();
const HELPER_FILE = HELPERS + '/quota.py';
const py = (args, input) => remote('/usr/local/bin/python3.12 ' + HELPER_FILE + ' ' + args, input).trim();
const has = (mailbox, header, value) => remote('doveadm search -u ' + mailbox + ' mailbox INBOX header ' + header + ' "' + value + '" 2>/dev/null || true').trim() !== '';
async function waitFor(fn, seconds) { for (let i = 0; i < seconds; i++) { if (fn()) return true; await sleep(1000); } return false; }

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    for (let i = 0; i < 40 && !(await portOpen(PORT)); i++) await sleep(250);
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const made = { mailboxes: [], domain: 0, folder: '' };
    let page;
    const api = (path, method, body) => page.evaluate(({ path, method, body }) => fetch(path, {
        method, headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(Object.assign({ csrf_token: document.getElementById('csrf_token').value }, body))
    }).then(r => r.json()), { path, method, body });
    try {
        remote('cat > ' + HELPER_FILE, HELPER);
        page = await (await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' })).newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        await page.goto(BASE + '/mailboxes');

        console.log('== 1. The domain of this run (' + TOKEN + ') ==');
        const D = TOKEN + '.test', BOX = 'reader-' + TOKEN + '@' + D, MINE = ['postmaster@' + D, 'abuse@' + D];
        const listed = async () => ((await api('/api/aliases?duty=1', 'GET')).duty || {}).missing || [];
        const dom = await api('/api/domains', 'POST', { domain: D, description: 'duty addresses test' });
        check('domain ' + D + ' created', dom.success === true);
        made.domain = dom.id || 0;
        made.folder = '/var/vmail/' + D;
        const box = await api('/api/mailboxes', 'POST', { email: BOX, password: PW, name: 'Duty test', quota_mb: 0, receive_enabled: true });
        check('mailbox ' + BOX + (box.success ? '' : ' (' + box.error + ')'), box.success === true);
        ((await api('/api/mailboxes', 'GET')).mailboxes || []).filter(b => b.email.includes(TOKEN)).forEach(b => made.mailboxes.push(b.id));
        const before = await listed();
        check('the server names both as missing', MINE.every(m => before.includes(m)));
        const refused = py('rcpt ' + OUTSIDE + ' ' + BOX + ' ' + MINE[0]);
        check('from outside, postmaster@ is refused (' + refused + ')', /^55\d/.test(refused));

        console.log('\n== 2. The Domains page ==');
        await page.goto(BASE + '/domains');
        await page.waitForSelector('#dutyCreate');
        const text = await page.locator('#dutyNotice').innerText();
        check('the notice names them', MINE.every(m => text.includes(m)));
        await page.selectOption('#dutyTo', BOX);
        await page.screenshot({ path: (process.argv[2] || '/tmp') + '/duty-addresses.png', fullPage: true }).catch(() => {});
        await page.click('#dutyCreate');
        await page.waitForFunction(() => !document.getElementById('dutyCreate'), null, { timeout: 15000 });
        check('made: the notice is gone', (await listed()).length === 0);
        const said = await page.locator('.alert-success, .toast, [role="status"]').allInnerTexts();
        check('and what was made is said', said.join(' ').includes(MINE[1]));

        console.log('\n== 3. The mail ==');
        for (const m of MINE) { const r = py('rcpt ' + OUTSIDE + ' ' + BOX + ' ' + m); check('from outside, ' + m.split('@')[0] + '@ is accepted (' + r + ')', r.startsWith('250')); }
        console.log('  (sent: ' + py('send ' + BOX + ' ' + MINE[1] + ' DUTY' + TOKEN + ' 0') + ')');
        check('a message to abuse@ arrives in the mailbox', await waitFor(() => has(BOX, 'subject', 'DUTY' + TOKEN), 40));
        const aliases = ((await api('/api/aliases', 'GET')).aliases || []).filter(a => a.destination === BOX);
        check('they are aliases like the others', MINE.every(m => aliases.some(a => a.source === m)));

        console.log('\n== 4. What is refused ==');
        await api('/api/aliases?id=' + (aliases.find(a => a.source === MINE[0]) || {}).id, 'DELETE', {});
        const no = await api('/api/aliases', 'POST', { action: 'duty_addresses', destination: 'someone@example.net' });
        check('an address outside the panel (' + no.error + ')', no.success === false && (await listed()).includes(MINE[0]));
        check('no error in the page' + (errors.length ? ': ' + errors[0] : ''), errors.length === 0);
    } catch (e) {
        check('the run went to the end (' + e.message.split('\n')[0] + ')', false);
    } finally {
        console.log('\n== 5. Everything removed ==');
        try {
            for (const x of ((await api('/api/aliases', 'GET')).aliases || []).filter(x => x.destination.includes(TOKEN))) await api('/api/aliases?id=' + x.id, 'DELETE', {});
            for (const id of made.mailboxes) await api('/api/mailboxes?id=' + id, 'DELETE', {});
            if (made.domain) await api('/api/domains?id=' + made.domain, 'DELETE', {});
            if (made.folder.includes(TOKEN)) remote('rm -rf -- "' + made.folder + '"');
            remote('rm -rf -- ' + HELPERS);
            const left = ((await api('/api/mailboxes', 'GET')).mailboxes || []).filter(b => b.email.includes(TOKEN));
            const leftDomains = ((await api('/api/domains', 'GET')).domains || []).filter(d => d.domain.includes(TOKEN));
            check('mailboxes, domain and mail folder of this run removed', left.length === 0 && leftDomains.length === 0
                && remote('test -e "' + made.folder + '" && echo there || true').trim() === '');
        } catch (e) {
            check('the cleanup went to the end (' + e.message.split('\n')[0] + ')', false);
        }
        await browser.close();
        tunnel.kill();
    }
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
