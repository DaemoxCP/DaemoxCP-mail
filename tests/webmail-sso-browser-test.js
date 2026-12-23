// «Open webmail», end to end on the FreeBSD test machine: the token the panel gives (/api/webmail/open), the SSO plugin
// it writes into Roundcube (RoundcubeSsoManager), and Roundcube after. Here only the browser runs; the panel and the
// webmail are the test machine's own, through ssh tunnels.
//
//   1. A domain and a mailbox of this run (sso-<token>.test), made with the panel's API.
//   2. A token, opened in a browser: the mailbox, signed in; Roundcube keeps a file for it, and the files of tokens
//      older than two minutes go.
//   3. The same token again, in another browser: Roundcube's sign-in form. Until 14/12/2026 a token worked as many
//      times as it was opened in its 60 seconds, and it travels in the address (history, nginx's log).
//   4. A token that is not valid (made up, or already used) opened where the webmail is signed in: still signed in.
//      Until 14/12/2026 any "_sso=" signed the user out before the token was even read.
//   5. One token opened by two browsers at the same moment: one of them signed in, not both.
//   6. A token opened after 60 seconds: the sign-in form.
//   7. Everything removed: mailbox, domain, mail folder.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> WEBMAIL=<webmail name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/webmail-sso-browser-test.js
// The webmail's port on the machine is 8443 (the panel's nginx, behind Cloudflare); WEBMAIL_PORT for another one.
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST, WEBMAIL = process.env.WEBMAIL;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000), WPORT = PORT + 1000;
const BASE = 'https://' + HOST + ':' + PORT, WBASE = 'https://' + WEBMAIL + ':' + WPORT;
const TOKEN = 'sso' + Date.now().toString(36);
const P1 = 'First' + TOKEN + 'Pw7Kd2';
const TEMP = '/usr/local/www/roundcube/temp';
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd, input) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8', input: input }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
    const tunnels = [
        spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' }),
        spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', WPORT + ':127.0.0.1:' + (process.env.WEBMAIL_PORT || '8443'), REMOTE]), { stdio: 'ignore' })];
    for (let i = 0; i < 40 && !(await portOpen(PORT) && await portOpen(WPORT)); i++) await sleep(250);
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM,
        args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1, MAP ' + WEBMAIL + ' 127.0.0.1'] });
    const made = { mailbox: 0, domain: 0, folder: '' };
    let panel;
    const api = (path, method, body) => panel.evaluate(({ path, method, body }) => fetch(path, {
        method, headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(Object.assign({ csrf_token: document.getElementById('csrf_token').value }, body))
    }).then(r => r.json()), { path, method, body });
    // A fresh browser (its own cookies), as someone else who has the address.
    const fresh = async () => (await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' })).newPage();
    // The token's address as the panel gives it, through this run's tunnel to the webmail.
    const through = url => { const u = new URL(url); return WBASE + u.pathname + u.search; };
    const token = async email => {
        const r = await api('/api/webmail/open', 'POST', { email });
        return r.success === true && r.redirect_url ? through(r.redirect_url) : '';
    };
    // Where a page of the webmail stands: "mailbox" signed in, "form" Roundcube's sign-in form.
    const where = async page => {
        await page.waitForLoadState('load');
        if (await page.locator('#rcmloginuser').count() > 0) return 'form';
        return /_task=mail/.test(page.url()) && await page.evaluate(() => !!(window.rcmail && rcmail.env.task === 'mail'))
            ? 'mailbox' : 'other (' + page.url().replace(/_token=[^&]*/, '_token=...') + ')';
    };
    // The file Roundcube keeps for a used token: named after its first 12 bytes, the random IV.
    const marker = url => TEMP + '/daemoxcp-sso-' + Buffer.from(new URL(url).searchParams.get('_sso'), 'base64url').subarray(0, 12).toString('hex');
    const exists = path => remote('test -e ' + path + ' && echo there || true').trim() === 'there';
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        panel = await context.newPage();
        await panel.goto(BASE + '/index');
        await panel.click('#linkConsole');
        await panel.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([panel.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), panel.click('#btnConsole')]);
        await panel.goto(BASE + '/mailboxes');

        console.log('== 1. A domain and a mailbox of this run (' + TOKEN + ') ==');
        const D = TOKEN + '.test', USER = 'user-' + TOKEN + '@' + D;
        const dom = await api('/api/domains', 'POST', { domain: D, description: 'webmail sso test' });
        check('domain ' + D + ' created', dom.success === true);
        made.domain = dom.id || 0;
        made.folder = '/var/vmail/' + D;
        const mb = await api('/api/mailboxes', 'POST', { email: USER, password: P1, name: 'SSO test', quota_mb: 50, receive_enabled: true });
        check('mailbox ' + USER + ' created' + (mb.success ? '' : ' (' + mb.error + ')'), mb.success === true);
        const box = ((await api('/api/mailboxes', 'GET')).mailboxes || []).find(b => b.email === USER);
        made.mailbox = box ? box.id : 0;

        console.log('\n== 2. A token, opened ==');
        // A file of a token used ten minutes ago, as Roundcube would have left it
        const OLD = TEMP + '/daemoxcp-sso-' + '0'.repeat(24);
        remote('touch -d ' + new Date(Date.now() - 600000).toISOString().slice(0, 19) + 'Z ' + OLD
            + ' && chown roundcube:roundcube ' + OLD + ' && chmod 640 ' + OLD);
        const t1 = await token(USER);
        check('the panel gives a token in the webmail\'s address', /\/\?_sso=[A-Za-z0-9_-]{40,}$/.test(t1));
        const a = await fresh();
        await a.goto(t1);
        check('the mailbox, signed in', await where(a) === 'mailbox');
        check('Roundcube remembered the token (a file named after it in its temp folder)', exists(marker(t1)));
        check('and the file of the token of ten minutes ago went', !exists(OLD));

        console.log('\n== 3. The same token again, elsewhere ==');
        const b = await fresh();
        await b.goto(t1);
        const again = await where(b);
        check('the sign-in form, not the mailbox (' + again + ')', again === 'form');

        console.log('\n== 4. A token that is not valid, where the webmail is signed in ==');
        await a.goto(WBASE + '/?_sso=' + 'A'.repeat(64));
        await a.goto(WBASE + '/?_task=mail');
        check('a made-up token: still signed in', await where(a) === 'mailbox');
        await a.goto(t1);
        await a.goto(WBASE + '/?_task=mail');
        check('the used token: still signed in', await where(a) === 'mailbox');

        console.log('\n== 5. One token, two browsers at the same moment ==');
        const t3 = await token(USER);
        const c1 = await fresh(), c2 = await fresh();
        await Promise.all([c1.goto(t3), c2.goto(t3)]);
        const both = [await where(c1), await where(c2)];
        check('one signed in, the other at the form (' + both.join(', ') + ')',
            both.filter(w => w === 'mailbox').length === 1 && both.filter(w => w === 'form').length === 1);

        console.log('\n== 6. A token after 60 seconds ==');
        const t2 = await token(USER);
        await sleep(63000);
        const late = await fresh();
        await late.goto(t2);
        const expired = await where(late);
        check('the sign-in form (' + expired + ')', expired === 'form');
        check('the files Roundcube keeps for the used tokens are its own, and only for those',
            remote('find ' + TEMP + ' -name "daemoxcp-sso-*" ! -user roundcube | wc -l').trim() === '0');
    } catch (e) {
        check('the run went to the end (' + e.message.split('\n')[0] + ')', false);
    } finally {
        console.log('\n== 7. Everything removed ==');
        try {
            if (made.mailbox) await api('/api/mailboxes?id=' + made.mailbox, 'DELETE', {});
            if (made.domain) await api('/api/domains?id=' + made.domain, 'DELETE', {});
            if (made.folder.includes(TOKEN)) remote('rm -rf -- "' + made.folder + '"');
            const left = ((await api('/api/mailboxes', 'GET')).mailboxes || []).filter(b => b.email.includes(TOKEN));
            const leftDomains = ((await api('/api/domains', 'GET')).domains || []).filter(d => d.domain.includes(TOKEN));
            check('mailbox, domain and mail folder of this run removed', left.length === 0 && leftDomains.length === 0
                && remote('test -e "' + made.folder + '" && echo there || true').trim() === '');
        } catch (e) {
            check('the cleanup went to the end (' + e.message.split('\n')[0] + ')', false);
        }
        await browser.close();
        tunnels.forEach(t => t.kill());
    }
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
