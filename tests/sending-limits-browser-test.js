// The sending limits applied for real, end to end on the FreeBSD test machine (SendingLimits: the panel as Postfix's
// policy service): real submissions with authentication on 587, and what Postfix answers. Here only the browser runs;
// the panel is the test machine's own, through an ssh tunnel.
//
//   1. A domain of this run (sl-<token>.test), a sender and a receiver; Postfix asks the panel (smtpd_data_restrictions).
//   2. The sender gets a limit of 3 messages per hour, from the panel. The periodic report is turned on for this run,
//      to the receiver (its settings put back exactly as they were at the end).
//   3. Three messages go; the fourth gets 450 4.7.1 at DATA, saying the hourly limit. The receiver gets the panel's
//      notice that the sender was stopped. A mailbox without any limit sends: it passes and is counted.
//   4. Incoming mail for the sender (no authentication, from outside mynetworks) is not counted and goes.
//   5. The Sending limits page: "Applied", the sender's row says 3 in the hour and the refusal, it is among the senders
//      of the day, and the stopped mailboxes are listed with what it means for a site and that the report's recipient
//      is told.
//   6. The limit raised to 10 from the panel: the fourth goes at once.
//   7. The counts are saved on disk within a minute.
//   8. The panel stopped: Postfix gets no answer and lets the mail pass (default_action=DUNNO). Started again, the
//      counts are back from the disk, the refusals too, and a refusal right after does not send a second notice.
//   9. Global limits the sender went over, once its own limit is gone: the page says so before saving, and Cancel
//      saves nothing; confirmed, they are saved.
//  10. A mailbox left without any limit (the third choice, 20/12/2026), from the page's window: the risk said there
//      first, saved only when confirmed; it then sends past the global limits and nothing is refused, the report's
//      recipient told once that it went over its count; put back to the global limit from the same window, the next
//      message is refused.
//  11. Everything removed: the limits, mailboxes, domain, mail folder, the report's settings and the global limit as
//      they were (a fresh installation has one since 20/12/2026; the run takes it away and puts it back).
//
// ONLY on the test machine: it stops and starts the panel. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/sending-limits-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const TOKEN = 'sl' + Date.now().toString(36);
const OUTSIDE = REMOTE.split('@').pop();
const PW = 'Limit' + TOKEN + 'Pw4Rt6';
const STATE = '/var/db/daemoxcp-mail/sending-counts.txt';
const REFUSALS = '/var/db/daemoxcp-mail/sending-refusals.txt';
const fs = require('fs'), path = require('path');
const LANG = l => JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'src', 'main', 'resources', 'lang', l + '.json'), 'utf8'));
const EN = LANG('en'), IT = LANG('it');
// The panel's database as root, only for the report's settings and the global limit: read before the run, put back
// after it. A small script on the test machine (written through stdin, so nothing is quoted through ssh) that reads
// the password from root's file into a client file of its own and removes it.
const SQL_HELPER = String.raw`umask 077
f=$(mktemp /root/.slsql.XXXXXX) || exit 1
pw=$(sed -n 's/^mysql_root_password=//p' /usr/local/etc/daemoxcp-mail/root-secrets.properties | sed 's/\\\(.\)/\1/g')
printf '[client]\nuser=root\npassword="%s"\n' "$pw" > "$f"
/usr/local/bin/mysql --defaults-extra-file="$f" -N -B daemoxcp_mail
rc=$?
rm -f "$f"
exit $rc
`;
const SQL_FILE = '/root/.sending-limits-sql-' + Date.now().toString(36) + '.sh';
const SQL = q => remote('/bin/sh ' + SQL_FILE, q);
// The messages in a folder: subject, then the plain text, one line each (Python's email parser decodes them).
const READER = String.raw`import sys, os, email
from email import policy
for d, _, files in os.walk(sys.argv[1]):
    if os.path.basename(d) not in ('new', 'cur'): continue
    for f in files:
        with open(os.path.join(d, f), 'rb') as fh:
            m = email.message_from_binary_file(fh, policy=policy.default)
        b = m.get_body(preferencelist=('plain',))
        print(d + '\t' + str(m['subject']).replace('\n', ' ') + '\t' + (b.get_content() if b else '').replace('\n', ' '))
`;
// A text of the language file with its values; {name} left without a value matches anything.
const fill = (key, v) => EN[key].replace(/\{(\w+)\}/g, (m, k) => k in v ? String(v[k]) : m);
const esc = x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const pattern = (key, v) => new RegExp('^' + EN[key].split(/(\{\w+\})/).map(x => {
    const k = (x.match(/^\{(\w+)\}$/) || [])[1];
    return k ? (k in v ? esc(String(v[k])) : '.*') : esc(x);
}).join('') + '$');
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd, input) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8', input: input }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// On the test machine: a submission with authentication (587, STARTTLS), or a message from outside (25, no
// authentication). It prints "250" or the code and text of the refusal. The password goes on stdin.
const HELPER = `
import smtplib, ssl, sys
from email.message import EmailMessage
what, sender, rcpt, subject = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
m = EmailMessage(); m['From'] = sender; m['To'] = rcpt; m['Subject'] = subject; m.set_content('sending limits test')
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    if what == 'submit':
        with smtplib.SMTP('127.0.0.1', 587, timeout=60) as s:
            s.starttls(context=ctx); s.login(sender, sys.stdin.read()); s.send_message(m)
    else:
        with smtplib.SMTP(what, 25, timeout=60) as s:
            s.ehlo('probe.example.net'); s.send_message(m)
    print('250')
except smtplib.SMTPDataError as e:
    print(e.smtp_code, e.smtp_error.decode())
except smtplib.SMTPRecipientsRefused as e:
    c, t = list(e.recipients.values())[0]; print(c, t.decode())
`;
// The helpers in a folder of this run's own, made by mktemp: root never writes and runs a file whose name someone else
// can make first (until 14/12/2026 /tmp/sending-limits-<time>.py and -read-<time>.py, a name from the clock).
const HELPERS = remote('mktemp -d /var/tmp/sending-limits.XXXXXX').trim();
const HELPER_FILE = HELPERS + '/send.py';
const READER_FILE = HELPERS + '/read.py';

(async () => {
    let tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    for (let i = 0; i < 40 && !(await portOpen(PORT)); i++) await sleep(250);
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
    const made = { mailboxes: [], domain: 0, folder: '', limit: 0, freeLimit: false, report: null, globalBefore: null, globalRow: '' };
    let page;
    const api = (path, method, body) => page.evaluate(({ path, method, body }) => fetch(path, {
        method, headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(Object.assign({ csrf_token: document.getElementById('csrf_token').value }, body))
    }).then(r => r.json()), { path, method, body });
    async function signIn(where) {
        page = await context.newPage();
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        await page.goto(BASE + where);
    }
    const submit = (from, to, subject) => remote('/usr/local/bin/python3.12 ' + HELPER_FILE + ' submit ' + from + ' ' + to + ' ' + subject, PW).trim();
    const fromOutside = (from, to, subject) => remote('/usr/local/bin/python3.12 ' + HELPER_FILE + ' ' + OUTSIDE + ' ' + from + ' ' + to + ' ' + subject).trim();
    let SENDER = '', RCV = '', FREE = '';
    // The panel's notices in the receiver's folder: those whose subject names the sender as stopped.
    const notices = () => remote('/usr/local/bin/python3.12 ' + READER_FILE + ' "' + made.folder + '" 2>/dev/null || true').split('\n')
        .map(l => l.split('\t')).filter(x => x.length === 3 && x[0].includes('/rcv-' + TOKEN + '/') && pattern('mail.limitStop.subject', { mailbox: SENDER }).test(x[1]));
    const setLimit = async (hourly) => {
        const box = ((await api('/api/mailboxes', 'GET')).mailboxes || []).find(b => b.email === SENDER);
        return api('/api/ratelimits', 'POST', { action: 'save_mailbox', mailbox_id: box.id, mode: 'own', hourly: hourly, daily: 100, recipients: 50 });
    };
    try {
        remote('cat > ' + HELPER_FILE, HELPER);
        remote('cat > ' + READER_FILE, READER);
        remote('umask 077; cat > ' + SQL_FILE, SQL_HELPER);
        await signIn('/ratelimits');
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));

        console.log('== 1. The mailboxes of this run (' + TOKEN + ') ==');
        const D = TOKEN + '.test';
        SENDER = 'sender-' + TOKEN + '@' + D; RCV = 'rcv-' + TOKEN + '@' + D; FREE = 'free-' + TOKEN + '@' + D;
        const dom = await api('/api/domains', 'POST', { domain: D, description: 'sending limits test' });
        check('domain ' + D + ' created', dom.success === true);
        made.domain = dom.id || 0;
        made.folder = '/var/vmail/' + D;
        for (const email of [SENDER, RCV, FREE]) {
            const r = await api('/api/mailboxes', 'POST', { email, password: PW, name: 'Limits test', quota_mb: 50, receive_enabled: true });
            check('mailbox ' + email + (r.success ? '' : ' (' + r.error + ')'), r.success === true);
        }
        ((await api('/api/mailboxes', 'GET')).mailboxes || []).filter(b => b.email.includes(TOKEN)).forEach(b => made.mailboxes.push(b.id));
        check('Postfix asks the panel at DATA (' + remote('postconf -h smtpd_data_restrictions').trim() + ')',
            remote('postconf -h smtpd_data_restrictions').includes('private/daemoxcp-sending-limits'));

        console.log('\n== 2. A limit of 3 per hour, and the report on to the receiver ==');
        // The global limit as it was (a fresh installation has 50 per hour since 20/12/2026), taken away for the run
        // through the panel, which reads the limits again at once; put back at the end
        made.globalBefore = (await api('/api/ratelimits', 'GET')).global || {};
        made.globalRow = SQL("SELECT max_per_hour, max_per_day, max_recipients, enabled, no_limit FROM rate_limits WHERE target_type = 'global';").trim();
        const globalId = SQL("SELECT id FROM rate_limits WHERE target_type = 'global';").trim();
        if (/^\d+$/.test(globalId)) await api('/api/ratelimits', 'POST', { action: 'delete', id: Number(globalId) });
        check('no global limit for the run (before: ' + (made.globalRow || 'none') + ')', ((await api('/api/ratelimits', 'GET')).global || {}).notSet === true);
        made.report = SQL("SELECT setting_key, HEX(setting_value) FROM panel_settings WHERE setting_key LIKE 'report%' ORDER BY setting_key;");
        SQL("INSERT INTO panel_settings (setting_key, setting_value) VALUES ('report_enabled', '0'), ('report_to', '" + RCV + "'), ('report_lang', 'en')"
            + " ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value);");
        check('the report off, even with a recipient: nobody is told', (await api('/api/ratelimits', 'GET')).enforcement.alerts === false);
        SQL("UPDATE panel_settings SET setting_value = '1' WHERE setting_key = 'report_enabled';");
        check('the report on, to ' + RCV + ': the recipient is told', (await api('/api/ratelimits', 'GET')).enforcement.alerts === true);
        const saved = await setLimit(3);
        check('saved from the panel', saved.success === true);
        const lim = ((await api('/api/ratelimits', 'GET')).limits || []).find(l => l.email === SENDER);
        made.limit = lim ? lim.id : 0;

        console.log('\n== 3. Real submissions ==');
        const sent = [1, 2, 3].map(i => submit(SENDER, RCV, 'M' + i + TOKEN));
        check('three messages go (' + sent.join(', ') + ')', sent.every(s => s === '250'));
        const fourth = submit(SENDER, RCV, 'M4' + TOKEN);
        check('the fourth: 450 4.7.1, the hourly limit (' + fourth + ')', /^450 4\.7\.1 .*3 messages per hour/.test(fourth));
        let told = [];
        for (let i = 0; i < 60 && !told.length; i++) { told = notices(); if (!told.length) await sleep(1000); }
        check('the receiver, the report\'s recipient, got the notice that the sender was stopped (' + (told[0] || [])[1] + ')', told.length === 1);
        const said = (told[0] || ['', '', ''])[2];
        check('it says the hourly limit with its number, in English', said.includes(fill('mail.limitStop.what.hour', { mailbox: SENDER, n: 3 })));
        check('and what it means for a site, and what to do', said.includes(EN['mail.limitStop.sites']) && said.includes(fill('mail.limitStop.todo', { mailbox: SENDER })));
        const free = submit(FREE, RCV, 'F1' + TOKEN);
        const freeUse = ((await api('/api/ratelimits', 'GET')).enforcement.usage || {})[FREE] || {};
        check('a mailbox without any limit: it goes (' + free + ') and is counted all the same (' + JSON.stringify(freeUse) + ')', free === '250' && freeUse.day === 1);

        console.log('\n== 4. Incoming mail ==');
        const inbound = fromOutside(RCV, SENDER, 'IN' + TOKEN);
        check('mail for the sender from outside is not counted and goes (' + inbound + ')', inbound === '250');

        console.log('\n== 5. The Sending limits page ==');
        await page.reload();
        await page.waitForSelector('#rlEnforcement:not([hidden])', { timeout: 30000 });
        const enf = (await page.locator('#rlEnforcement').innerText()).trim();
        check('"Applied" (' + enf.slice(0, 60) + '...)', /^Applied/.test(enf) && /alert-success/.test(await page.locator('#rlEnforcement').getAttribute('class')));
        const row = page.locator('#limitsBody tr', { hasText: SENDER });
        const sentCell = (await row.locator('td').nth(2).innerText()).trim().split('\n').map(x => x.trim());
        check('the column that says which limit applies: its own, 3 per hour (' + (await row.locator('td').nth(1).innerText()).trim() + ')',
            (await row.locator('td').nth(1).innerText()).trim() === fill('rl.appliesOwn', { hour: 3, day: 100, recipients: 50 }));
        check('the sender\'s row: 3 in the hour, 3 in the day, and 1 refused (' + sentCell.join(' | ') + ')',
            sentCell[0] === '3 / 3' && sentCell[1] === fill('rl.refusedCell', { n: 1 }));
        await page.waitForSelector('#rlRefused:not([hidden])', { timeout: 10000 });
        const stopped = page.locator('#rlRefusedList li', { hasText: SENDER });
        const stoppedText = (await stopped.innerText()).trim();
        const stoppedButton = (await stopped.locator('button').innerText()).trim();
        check('the stopped mailboxes: the sender, 1 refused in 24 hours, 1 in the hour, and when (' + stoppedText + ')',
            pattern('rl.refusedLine', { mailbox: SENDER, day: 1, hour: 1 }).test(stoppedText.slice(0, stoppedText.length - stoppedButton.length).trim()));
        const when = ((((await api('/api/ratelimits', 'GET')).enforcement || {}).refused || {})[SENDER] || {}).last_human || '';
        check('"the latest" says when, in words (' + when + ')', when !== '' && stoppedText.includes(' ' + when + '.'));
        check('with the button that opens its own limit (' + stoppedButton + ')', stoppedButton === fill('rl.editOf', { mailbox: SENDER }));
        check('what it means for a site, and that the report\'s recipient is told', (await page.locator('#rlRefused').innerText()).includes(EN['rl.refusedWhat'])
            && (await page.locator('#rlRefusedAlerts').innerText()).trim() === EN['rl.refusedAlerts']);
        // The page names the 5 that sent most: earlier runs' mailboxes (counted for 24 hours) can be ahead of this one.
        const top = (await page.locator('#rlTopSenders').innerText()).trim();
        const day = (await api('/api/ratelimits', 'GET')).enforcement.usage || {};
        const ahead = Object.keys(day).filter(k => k !== SENDER && day[k].day >= 3).length;
        check('among the senders of the day, or after 5 that sent as much or more (' + top + ')', ahead < 5 ? top.includes(SENDER + ' (3)')
            : (top.match(/\((\d+)\)/g) || []).length === 5 && (top.match(/\((\d+)\)/g) || []).every(x => Number(x.slice(1, -1)) >= 3));

        console.log('\n== 6. Raised to 10 ==');
        await setLimit(10);
        check('the fourth goes at once (' + submit(SENDER, RCV, 'M5' + TOKEN) + ')', submit(SENDER, RCV, 'M6' + TOKEN) === '250');

        console.log('\n== 7. Saved on disk ==');
        // This run's sender in each file: a file of an earlier run (or of the version before) may already be there, and
        // the two are written by the same periodic save, which may come between the counts and the refusal. A file not
        // written yet (the first save on a new server, or just after an upgrade) is not there: grep then prints nothing,
        // not 0, and until 13/12/2026 that empty answer passed as "there" and the test did not wait for the save
        const has = f => !['', '0'].includes(remote('grep -c "^' + SENDER + ' " ' + f + ' 2>/dev/null || true').trim());
        const mode = f => remote('stat -f "%Sp %Su" ' + f + ' 2>&1 || true').trim();
        let counts = false, refusals = false;
        for (let i = 0; i < 75 && !(counts && refusals); i++) { counts = has(STATE); refusals = has(REFUSALS); if (!(counts && refusals)) await sleep(1000); }
        check('the counts are in ' + STATE + ' within a minute', counts);
        check('only root reads them (' + mode(STATE) + ')', mode(STATE) === '-rw------- root');
        check('the refusals too, in ' + REFUSALS + ', only root (' + mode(REFUSALS) + ')', refusals && mode(REFUSALS) === '-rw------- root');

        console.log('\n== 8. The panel stopped ==');
        await setLimit(5);
        const blocked = submit(SENDER, RCV, 'M7' + TOKEN);
        check('with the panel running, over the limit: refused (' + blocked + ')', blocked.startsWith('450'));
        remote('service daemoxcp_mail stop >/dev/null 2>&1 || true');
        const passed = submit(SENDER, RCV, 'M8' + TOKEN);
        check('stopped: Postfix gets no answer and lets it pass (' + passed + ')', passed === '250');
        remote('service daemoxcp_mail start >/dev/null 2>&1 || true');
        tunnel.kill();
        let back = false;
        for (let i = 0; i < 120 && !back; i++) { await sleep(1000); back = remote('sockstat -l | grep -c ":2096 " || true').trim() !== '0'; }
        check('the panel is back', back);
        // The socket's file stays when the panel stops: who listens on it is what counts. The repairs of the start go on for a minute after this
        const listens = () => remote('sockstat -lu | grep "^root .*java" | grep -c /var/spool/postfix/pr || true').trim() === '1';
        let watched = listens();
        for (let i = 0; i < 10 && !watched; i++) { await sleep(1000); watched = listens(); }
        check('the limits are watched within 10 seconds of that, before the repairs', watched);
        tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
        for (let i = 0; i < 40 && !(await portOpen(PORT)); i++) await sleep(250);
        await sleep(3000);
        await signIn('/ratelimits');
        const after = await api('/api/ratelimits', 'GET');
        const u = ((after.enforcement || {}).usage || {})[SENDER] || {};
        check('the counts are back from the disk (' + JSON.stringify(u) + ': the 5 counted before the stop)', u.hour === 5);
        const r = ((after.enforcement || {}).refused || {})[SENDER] || {};
        check('the refusals are back from the disk (' + JSON.stringify(r) + ': the fourth and M7, M7 saved at the stop)', r.day === 2);
        const again = submit(SENDER, RCV, 'M9' + TOKEN);
        check('and the limit holds again (' + again + ')', again.startsWith('450'));
        await sleep(20000);
        check('a refusal right after the restart: no second notice (' + notices().length + ')', notices().length === 1);

        console.log('\n== 9. Global limits that would stop the sender ==');
        await api('/api/ratelimits', 'POST', { action: 'delete', id: made.limit });
        made.limit = 0;
        await page.goto(BASE + '/ratelimits');
        await page.waitForSelector('#rlRefused:not([hidden])', { timeout: 30000 });
        const give = page.locator('#rlRefusedList li', { hasText: SENDER }).locator('button');
        check('without its own limit the button gives it one (' + (await give.innerText()).trim() + ')', (await give.innerText()).trim() === fill('rl.giveLimit', { mailbox: SENDER }));
        await give.click();
        await page.waitForSelector('#addLimitModal.show', { timeout: 10000 });
        const box = ((await api('/api/mailboxes', 'GET')).mailboxes || []).find(b => b.email === SENDER);
        check('the dialog opens with the sender already chosen', (await page.locator('#limitMailbox').inputValue()) === String(box.id));
        await page.click('#addLimitModal [data-bs-dismiss="modal"]');
        await page.waitForSelector('#addLimitModal', { state: 'hidden', timeout: 10000 });
        await page.fill('#globalHourly', '2');
        await page.fill('#globalDaily', '3');
        await page.click('[data-on-click="saveGlobalLimits()"]');
        // Either the question or the outcome of a save: the first is right, the second means it saved without asking
        await page.waitForSelector('#panelAskModal.show, #rlMsg .alert', { timeout: 15000 });
        check('asked first, not saved at once', await page.locator('#panelAskModal.show').count() === 1);
        const ask = (await page.locator('#panelAskBody').innerText()).trim();
        const use = ((await api('/api/ratelimits', 'GET')).enforcement.usage || {})[SENDER] || {};
        const item = fill('server.rl.usageItem', { mailbox: SENDER, hour: use.hour, day: use.day });
        check('the question says these limits would have stopped mailboxes (' + ask.slice(0, 80) + '...)', pattern('server.rl.wouldStop', {}).test(ask));
        // The question names the first 10 (most in the day, then in the hour, then by name) and says how many more:
        // with earlier runs' mailboxes counted for 24 hours this run's sender can be past the tenth.
        const more = (ask.match(new RegExp(esc(EN['server.rl.andMore']).replace('\\{n\\}', '(\\d+)'))) || [])[1];
        const days = [...ask.matchAll(new RegExp(esc(EN['server.rl.usageItem']).replace('\\{mailbox\\}', '\\S+')
            .replace('\\{hour\\}', '(?<hour>\\d+)').replace('\\{day\\}', '(?<day>\\d+)'), 'g'))].map(m => Number(m.groups.day));
        check('among them the sender, with what it sent: "' + item + '"' + (more ? ', or the first 10 sent as much or more, and ' + more + ' more' : ''),
            ask.includes(item) || (Number(more) >= 1 && days.length === 10 && days.every(d => d >= use.day)));
        check('the mailbox that sent 1 is not among them', !ask.includes(FREE));
        await page.click('#panelAskModal .modal-footer [data-bs-dismiss="modal"]');
        await page.waitForSelector('#panelAskModal', { state: 'hidden', timeout: 10000 });
        await sleep(1000);
        check('Cancel: nothing saved', ((await api('/api/ratelimits', 'GET')).global || {}).notSet === true);
        await page.click('[data-on-click="saveGlobalLimits()"]');
        await page.waitForSelector('#panelAskModal.show', { timeout: 15000 });
        await page.click('#panelAskGo');
        await page.waitForFunction(() => /alert-success/.test((document.querySelector('#rlMsg .alert') || {}).className || ''), null, { timeout: 15000 });
        const g = (await api('/api/ratelimits', 'GET')).global || {};
        check('confirmed: saved, 2 per hour and 3 per day (' + JSON.stringify(g) + ')', g.hourly === 2 && g.daily === 3 && !g.notSet);
        await page.waitForFunction(t => document.getElementById('rlGlobalState').textContent === t, EN['rl.globalSet'], { timeout: 15000 }).catch(() => {});
        check('and the page reads the state again: "' + (await page.locator('#rlGlobalState').innerText()).trim().slice(0, 50) + '..."',
            (await page.locator('#rlGlobalState').innerText()).trim() === EN['rl.globalSet']);

        console.log('\n== 10. A mailbox without any limit ==');
        const freeBox = ((await api('/api/mailboxes', 'GET')).mailboxes || []).find(b => b.email === FREE);
        await page.click('[data-on-click="newLimit()"]');
        await page.waitForSelector('#addLimitModal.show', { timeout: 10000 });
        await page.selectOption('#limitMailbox', String(freeBox.id));
        await page.check('#limitModeNone');
        check('"No limit": the warning in the window, and the notice goes to the report\'s recipient',
            (await page.locator('#limitNoneFields .alert-warning').innerText()).trim() === EN['rl.noLimitWarn']
            && (await page.locator('#limitTellAboveHint').innerText()).trim() === EN['rl.tellAboveHint']);
        await page.fill('#limitTellAbove', '3');
        await page.click('#limitSave');
        await page.waitForSelector('#limitRisk:not([hidden])', { timeout: 15000 });
        check('the server\'s risk in the window, with the address (' + (await page.locator('#limitRisk').innerText()).trim().slice(0, 70) + '...)',
            (await page.locator('#limitRisk').innerText()).trim() === fill('server.rl.noLimitRisk', { mailbox: FREE })
            && (await page.locator('#limitSave').innerText()).trim() === EN['rl.confirmNoLimit']);
        check('not saved yet', !((await api('/api/ratelimits', 'GET')).limits || []).some(l => l.email === FREE));
        await page.click('#limitSave');
        await page.waitForSelector('#addLimitModal', { state: 'hidden', timeout: 15000 });
        made.freeLimit = true;
        const freeRow = ((await api('/api/ratelimits', 'GET')).limits || []).find(l => l.email === FREE) || {};
        check('confirmed: saved as no limit, told above 3 (' + JSON.stringify(freeRow) + ')', freeRow.mode === 'none' && freeRow.tell_above === 3);
        const freeCell = page.locator('#limitsBody tr', { hasText: FREE }).locator('td').nth(1);
        await freeCell.waitFor({ timeout: 10000 });
        // What a screen reader reads: the badge, a pause, the sentence ("No limit: never stopped; ...")
        const freeText = (await freeCell.textContent()).replace(/\s+/g, ' ').trim();
        check('its row says "No limit" in words (' + freeText + ')', freeText === EN['rl.badgeNone'] + ': ' + fill('rl.appliesNone', { n: 3 }));
        const many = [2, 3, 4, 5].map(i => submit(FREE, RCV, 'F' + i + TOKEN));
        check('four more with the global limit at 2 per hour: every one goes (' + many.join(', ') + ')', many.every(x => x === '250'));
        const busyNotices = () => remote('/usr/local/bin/python3.12 ' + READER_FILE + ' "' + made.folder + '" 2>/dev/null || true').split('\n')
            .map(l => l.split('\t')).filter(x => x.length === 3 && x[0].includes('/rcv-' + TOKEN + '/')
                && pattern('mail.limitBusy.subject', { mailbox: FREE }).test(x[1]));
        let busy = [];
        for (let i = 0; i < 60 && !busy.length; i++) { busy = busyNotices(); if (!busy.length) await sleep(1000); }
        check('the report\'s recipient told that it went over 3 in the hour (' + (busy[0] || [])[1] + ')', busy.length === 1);
        check('it says nothing was refused, and what to do if it is not the site', (busy[0] || ['', '', ''])[2].includes('Nothing was refused')
            && (busy[0] || ['', '', ''])[2].includes(fill('mail.limitBusy.todo', { mailbox: FREE })));
        check('one more: it goes, and no second notice', submit(FREE, RCV, 'F6' + TOKEN) === '250' && (await sleep(8000), busyNotices().length === 1));
        const freeRefused = ((((await api('/api/ratelimits', 'GET')).enforcement || {}).refused || {})[FREE] || {}).day || 0;
        check('never refused (' + freeRefused + ')', freeRefused === 0);
        await page.click('[data-limit-edit="' + freeRow.id + '"]');
        await page.waitForSelector('#addLimitModal.show', { timeout: 10000 });
        check('edit: "No limit" chosen, 3 filled in', await page.isChecked('#limitModeNone') && (await page.inputValue('#limitTellAbove')) === '3');
        await page.check('#limitModeGlobal');
        await page.click('#limitSave');
        await page.waitForSelector('#addLimitModal', { state: 'hidden', timeout: 15000 });
        check('back to the global limit: its row gone', !((await api('/api/ratelimits', 'GET')).limits || []).some(l => l.email === FREE));
        made.freeLimit = false;
        const stoppedNow = submit(FREE, RCV, 'F7' + TOKEN);
        check('and the next message is refused by the global limit (' + stoppedNow + ')', /^450 4\.7\.1 .*2 messages per hour/.test(stoppedNow));
        check('no script errors (' + errors.join(' | ').slice(0, 160) + ')', errors.length === 0);
    } catch (e) {
        check('the run went to the end (' + e.message.split('\n')[0] + ')', false);
    } finally {
        console.log('\n== 11. Everything removed ==');
        try {
            if (made.limit) await api('/api/ratelimits', 'POST', { action: 'delete', id: made.limit });
            if (made.freeLimit) {
                const fb = ((await api('/api/mailboxes', 'GET')).mailboxes || []).find(b => b.email === FREE);
                if (fb) await api('/api/ratelimits', 'POST', { action: 'save_mailbox', mailbox_id: fb.id, mode: 'global' });
            }
            // The global limit as it was: removed through the panel (which reads the limits again at once), then saved
            // again with its values if there was one (max_size_mb left out: Postfix's size is not touched)
            const gid = SQL("SELECT id FROM rate_limits WHERE target_type = 'global';").trim();
            if (/^\d+$/.test(gid)) await api('/api/ratelimits', 'POST', { action: 'delete', id: Number(gid) });
            if (made.globalRow) {
                const [h, d, rc] = made.globalRow.split('\t').map(Number);
                await api('/api/ratelimits', 'POST', { action: 'save_global', hourly: h, daily: d, recipients: rc, confirmed: true });
            }
            check('the global limit as it was (' + (made.globalRow || 'none') + ')', SQL("SELECT max_per_hour, max_per_day, max_recipients,"
                + " enabled, no_limit FROM rate_limits WHERE target_type = 'global';").trim() === made.globalRow);
            // The report's settings as they were: the same keys with the same bytes, the others removed
            if (made.report !== null) {
                const rows = made.report.split('\n').filter(Boolean).map(l => l.split('\t'));
                SQL("DELETE FROM panel_settings WHERE setting_key LIKE 'report%'" + rows.map(x => " AND setting_key <> '" + x[0] + "'").join('') + ';'
                    + rows.map(x => "UPDATE panel_settings SET setting_value = UNHEX('" + x[1] + "') WHERE setting_key = '" + x[0] + "';").join(''));
                check('the report\'s settings as they were', SQL("SELECT setting_key, HEX(setting_value) FROM panel_settings WHERE setting_key LIKE 'report%' ORDER BY setting_key;") === made.report);
            }
            for (const id of made.mailboxes) await api('/api/mailboxes?id=' + id, 'DELETE', {});
            if (made.domain) await api('/api/domains?id=' + made.domain, 'DELETE', {});
            if (made.folder.includes(TOKEN)) remote('rm -rf -- "' + made.folder + '"');
            remote('rm -rf -- ' + HELPERS + '; rm -f ' + SQL_FILE);
            const left = ((await api('/api/mailboxes', 'GET')).mailboxes || []).filter(b => b.email.includes(TOKEN));
            const leftLimits = ((await api('/api/ratelimits', 'GET')).limits || []).filter(l => String(l.email).includes(TOKEN));
            check('limit, mailboxes, domain and mail folder of this run removed', left.length === 0 && leftLimits.length === 0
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
