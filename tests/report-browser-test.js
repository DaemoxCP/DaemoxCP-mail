// The periodic report's card in Settings, end to end on the FreeBSD test machine: the signed-in page draws it from the
// panel's own API, and the test asks the same API through the page's fetch. No live test opened this card before
// CLASS-SPLIT.md stage 4c moved the report's sender (ReportSender), its delivery followed in Postfix's log
// (ReportDelivery) and its warnings (ReportWarnings) out of PeriodicReport: each is reached here.
//
//   1. The card as the page draws it: the sender's part and the schedule's fields, with no page error. The API's
//      status and identity: the same panel's domain in both, the managed domains and the mailboxes to choose from as
//      lists, and the page's sender list the same mailboxes.
//   2. The preview, from the card's button: the sender and the subject on the page as the API gives them, the server's
//      name in the subject, the text; as many things to do numbered in the text as the answer counts, in the order of
//      their urgency (Urgent, then Important, then When you can).
//   3. "Send a test now" from the card, to a mailbox of the test machine: the panel's question, the send started and
//      followed until its end, its outcome on the page. Without a sender (the test machine has none) the outcome is
//      the panel's own "choose the sender first"; with one, the report is handed to Postfix and its outcome says where.
//   4. At the end the schedule's state the same as at the start (a send from the page is not the schedule's).
// It prints what it read as one line, "REPORT FACTS {...}", the same for two jars that behave the same.
//
// It sends at most one report, to a mailbox of the test machine. ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/report-browser-test.js [screenshot folder]
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');
const path = require('path');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 27000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const SHOTS = process.argv[2] || '';
// The panel's texts, by key, with their {placeholders} filled.
const EN = require(path.join(__dirname, '..', 'src/main/resources/lang/en.json'));
function tr(key, vars) { return (EN[key] || '?' + key).replace(/\{(\w+)\}/g, (m, k) => vars && k in vars ? vars[k] : m); }
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    let page;
    const api = (action, extra) => page.evaluate(b => fetch('/api/report', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(b) }).then(r => r.json()), Object.assign({ action: action }, extra || {}));
    // A recent confirmation, when the panel asks for one: given with a console code.
    async function confirmIfAsked(timeout) {
        const asked = await page.waitForSelector('#panelConfirmModal.show', { timeout: timeout }).then(() => true, () => false);
        if (!asked) return false;
        await page.click('#panelConfirmModal [data-confirm="console"]');
        await page.waitForSelector('#panelConfirmConsoleCode', { state: 'visible' });
        const command = (await page.locator('#panelConfirmConsoleCommand').innerText()).trim();
        await page.fill('#panelConfirmConsoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/' + command + ' 2>/dev/null')));
        await page.click('#panelConfirmModal [data-confirm="console-verify"]');
        console.log('  (the recent confirmation asked and given with a console code)');
        return true;
    }
    const facts = {};
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        console.log('== 1. The card, the status and the sender ==');
        await page.goto(BASE + '/settings');
        await page.waitForSelector('#repTo', { timeout: 30000 });
        await page.waitForLoadState('networkidle');
        const status = await api('status'), identity = await api('identity');
        check('the status answers (' + status.frequency + ', ' + (status.active ? 'on' : 'off') + ')',
            status.success === true && ['daily', 'weekly', 'monthly'].includes(status.frequency) && typeof status.active === 'boolean');
        check('the identity answers, with the same panel\'s domain as the status (' + identity.panelDomain + ')',
            identity.success === true && identity.panelDomain === status.domain && identity.panelDomain.length > 0);
        check('the managed domains and the mailboxes to choose from are lists',
            Array.isArray(identity.managedDomains) && identity.managedDomains.length > 0 && Array.isArray(identity.availableMailboxes));
        const pageChoices = await page.$$eval('#repFrom option', o => o.map(x => x.value));
        const noneShown = await page.$('#repFrom-none') !== null;
        check('the page offers the same mailboxes as the identity (' + identity.availableMailboxes.length + ')',
            identity.availableMailboxes.length ? same(pageChoices, identity.availableMailboxes) : noneShown);
        check('the page\'s schedule fields are the status\'s', await page.inputValue('#repTo') === status.recipient);
        facts.status = { domain: status.domain, sender: status.sender, recipient: status.recipient, frequency: status.frequency,
            active: status.active, lastSend: status.lastSend, lastOutcome: status.lastOutcome };
        facts.identity = identity;

        console.log('\n== 2. The preview ==');
        await page.click('#report-card button[data-on-click="repPreview()"]');
        await page.waitForSelector('#rep-body pre.upd-log', { timeout: 60000 });
        const shown = await page.$eval('#rep-body', el => ({ codes: [...el.querySelectorAll('code')].map(c => c.textContent), text: el.querySelector('pre').textContent }));
        const preview = await api('preview');
        check('the preview answers', preview.success === true && typeof preview.text === 'string' && preview.text.length > 200);
        check('the page shows the sender and the subject the API gives (' + preview.from + ')',
            shown.codes[0] === preview.from && shown.codes[1] === preview.subject);
        const server = (preview.subject.match(/^\[([^\]]+)\]/) || [])[1] || '';
        check('the subject opens with the server\'s name, which the text has too (' + server + ')', server.length > 0 && preview.text.includes(server));
        const todo = preview.text.split(tr('mail.report.todoHeading'))[1] || '';
        const labels = [...todo.matchAll(/^\d+\. \[([^\]]+)\]/gm)].map(m => m[1]);
        check('as many things to do numbered in the text as the answer counts (' + preview.thingsToDo + ')',
            Number.isInteger(preview.thingsToDo) && labels.length === preview.thingsToDo);
        const rank = l => [1, 2, 3].find(u => tr('mail.report.urgency.' + u) === l) || 99;
        check('in the order of their urgency (' + labels.join(', ') + ')',
            labels.every(l => rank(l) < 99) && labels.every((l, i) => i === 0 || rank(labels[i - 1]) <= rank(l)));
        facts.preview = { from: preview.from, thingsToDo: preview.thingsToDo, labels: labels,
            subject: preview.subject.replace(/ - .*$/, '') };
        if (SHOTS) await page.screenshot({ path: SHOTS + '-preview.png', fullPage: true });

        console.log('\n== 3. A report sent from the card ==');
        await page.click('#rep-body button[data-on-click="repLoad()"]');
        await page.waitForSelector('#repTo', { timeout: 30000 });
        await page.waitForLoadState('networkidle');
        const to = 'probe@' + identity.managedDomains[0];
        await page.fill('#repTo', to);
        await page.click('#rep-body button[data-on-click="repTest()"]');
        await page.waitForSelector('#panelAskGo', { state: 'visible', timeout: 15000 });
        check('the panel asks first, naming the address',
            (await page.locator('#panelAskBody').innerText()).includes(tr('rep.confirmSend', { address: to })));
        await page.click('#panelAskGo');
        await confirmIfAsked(5000);
        await page.waitForSelector('#rep-outcome .alert', { timeout: 10 * 60000 });
        const outcome = await page.$eval('#rep-outcome .alert', el => ({ cls: el.className, text: el.textContent.trim() }));
        const state = await api('send_status');
        check('the send ran to its end, and send_status has its result', state.success === true && state.running === false && !!state.result);
        if (!status.sender) {
            check('without a sender: the panel\'s own "choose the sender first", in red',
                outcome.text === tr('server.rp.noSender') && /alert-danger/.test(outcome.cls) && state.result.success === false);
        } else {
            check('with a sender: handed to Postfix, and the outcome says where (' + outcome.text.slice(0, 80) + ')',
                state.result.success === true && /alert-(success|warning)/.test(outcome.cls) && outcome.text.length > 0);
        }
        facts.send = { success: state.result ? state.result.success : null, outcome: outcome.text };
        if (SHOTS) await page.screenshot({ path: SHOTS + '-send.png', fullPage: true });

        console.log('\n== 4. The schedule as it was ==');
        const after = await api('status');
        check('the schedule\'s state the same as at the start', ['sender', 'recipient', 'frequency', 'active', 'lastSend', 'lastOutcome']
            .every(k => same(after[k], status[k])));
        check('no script error on the page' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
        console.log('\nREPORT FACTS ' + JSON.stringify(facts));
    } catch (e) {
        console.log(e);
        failures++;
    } finally {
        await browser.close();
        tunnel.kill();
    }
    console.log(failures ? '\n' + failures + ' FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
