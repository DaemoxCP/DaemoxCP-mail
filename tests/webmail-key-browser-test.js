// The webmail's private key stays on the server, end to end on the FreeBSD test machine: the panel signed in, the
// Settings page's webmail card used as a person uses it, every key compared by its hash on the machine. Here only the
// browser runs; the panel is the test machine's own, through an ssh tunnel.
//
//   1. What the pages get: /api/roundcube-domain (Home asks it at every visit, Settings when the card opens) has the
//      certificate and the chain, and only whether a key is in place. Until 14/12/2026 it had the key's text, and by
//      default that key is the mail server's own (/usr/local/etc/ssl/mail/privkey.pem).
//   2. The card: the certificate filled in, the key field empty, the line that says a key is in place and an empty field
//      keeps it, tied to the field (aria-describedby).
//   3. "Save" with the certificate as it is and the key field empty: the panel keeps the key in place. nginx's key for
//      the webmail is then a copy of it (the same hash), the webmail answers with the same certificate, and the key in
//      place is never written by the page.
//   4. A key with no certificate is refused by the page, as before.
//   At the end the webmail goes back to the files it had (the mail server's, by an empty save) and the folder the save
//   made is removed if it was not there.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/webmail-key-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const OWN = '/usr/local/etc/ssl/roundcube';
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const hash = path => remote('sha256 -q ' + path + ' 2>/dev/null || true').trim();
// The certificate the webmail answers with, by its fingerprint.
function served(port, name) {
    return remote('echo | openssl s_client -connect 127.0.0.1:' + port + ' -servername ' + name
        + ' 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true').trim();
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    let page, before = null;
    const ownBefore = remote('[ -e ' + OWN + ' ] && echo yes || echo no').trim() === 'yes';
    // After a click that saves: the shared dialog of the recent confirmation, answered with a console code, if it opens.
    async function confirmIfAsked() {
        if (!(await page.waitForSelector('#panelConfirmModal.show', { timeout: 8000 }).then(() => true, () => false))) return;
        await page.click('#panelConfirmModal [data-confirm="console"]');
        await page.waitForSelector('#panelConfirmConsoleCode', { state: 'visible' });
        const command = (await page.locator('#panelConfirmConsoleCommand').innerText()).trim();
        await page.fill('#panelConfirmConsoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/' + command + ' 2>/dev/null')));
        await page.click('#panelConfirmModal [data-confirm="console-verify"]');
        console.log('  (the recent confirmation asked and given with a console code)');
    }
    const state = () => page.evaluate(() => fetch('/api/roundcube-domain').then(r => r.text()));
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        console.log('== 1. What the pages get ==');
        await page.goto(BASE + '/settings');
        await page.waitForLoadState('networkidle');
        const text = await state();
        before = JSON.parse(text);
        const port = before.port || '8443';
        const keyBefore = hash(before.nginx_ssl_key), certBefore = served(port, before.domain);
        console.log('    the webmail on ' + before.nginx_ssl_cert + ' and ' + before.nginx_ssl_key + ', served ' + certBefore.slice(-17));
        check('no private key in the answer', !/PRIVATE KEY/.test(text) && !('ssl_key_content' in before));
        check('it says a key is in place', before.ssl_key_set === true);
        check('the certificate is there', /BEGIN CERTIFICATE/.test(before.ssl_cert_content || ''));

        console.log('\n== 2. The card ==');
        await page.click('[data-on-click="openChangeRcDomain()"]');
        await page.waitForFunction(() => document.getElementById('rcSslCertInput').value.includes('BEGIN CERTIFICATE'), null, { timeout: 15000 });
        check('the key field is empty', await page.inputValue('#rcSslKeyInput') === '');
        const help = page.locator('#rcSslKeyHelp');
        check('the line about the key in place is shown (' + (await help.isVisible() ? (await help.innerText()).trim() : 'hidden') + ')',
            await help.isVisible());
        check('and tied to the field', await page.getAttribute('#rcSslKeyInput', 'aria-describedby') === 'rcSslKeyHelp');

        console.log('\n== 3. Save with the key field empty ==');
        await page.click('[data-on-click="executeRcSslChange()"]');
        await confirmIfAsked();
        const done = await page.waitForFunction(() => getComputedStyle(document.getElementById('rcDomainStep3')).display !== 'none'
            || document.querySelector('#panelNotices .alert'), null, { timeout: 60000 }).then(() => true, () => false);
        const notice = await page.locator('#panelNotices .alert').allInnerTexts().catch(() => []);
        check('saved, no "both are needed" (' + (notice.join(' | ').replace(/\s+/g, ' ') || 'steps shown') + ')', done && notice.length === 0);
        const after = JSON.parse(await state());
        check('nginx\'s key for the webmail is now its own copy (' + after.nginx_ssl_key + ')', after.nginx_ssl_key === OWN + '/privkey.pem');
        check('the same key, by its hash', keyBefore !== '' && hash(after.nginx_ssl_key) === keyBefore);
        check('the key in place before is the same file it was', hash(before.nginx_ssl_key) === keyBefore);
        check('the webmail answers with the same certificate', served(port, before.domain) === certBefore && certBefore !== '');
        check('its key readable by root only', remote('stat -f "%Su %Lp" ' + OWN + '/privkey.pem').trim() === 'root 600');

        console.log('\n== 4. A key with no certificate ==');
        await page.goto(BASE + '/settings');
        await page.waitForLoadState('networkidle');
        await page.click('[data-on-click="openChangeRcDomain()"]');
        await page.waitForFunction(() => document.getElementById('rcSslCertInput').value.includes('BEGIN CERTIFICATE'), null, { timeout: 15000 });
        await page.fill('#rcSslCertInput', '');
        await page.fill('#rcSslKeyInput', '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----');
        await page.click('[data-on-click="executeRcSslChange()"]');
        const refused = await page.waitForSelector('#panelNotices .alert-warning', { timeout: 10000 }).then(() => true, () => false);
        check('refused by the page, nothing sent', refused && JSON.parse(await state()).nginx_ssl_key === OWN + '/privkey.pem');
        check('no page error' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    } catch (e) { console.log('  FAILED ' + e.stack); failures++; }
    finally {
        // Back to the files it had: an empty save gives the webmail the mail server's certificate again.
        try {
            if (before && page && before.nginx_ssl_key.startsWith('/usr/local/etc/ssl/mail/')) {
                const back = page.evaluate(csrf => fetch('/api/roundcube-domain', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'update_ssl', ssl_cert: '', ssl_key: '', ssl_chain: '', csrf_token: csrf }) }).then(r => r.json()),
                    await page.$eval('#csrf_token', e => e.value));
                await confirmIfAsked();
                const b = await back;
                const now = JSON.parse(await state());
                check('back to ' + before.nginx_ssl_key + ' (' + (b.success ? 'saved' : b.error) + ')',
                    now.nginx_ssl_cert === before.nginx_ssl_cert && now.nginx_ssl_key === before.nginx_ssl_key);
            }
            if (!ownBefore) remote('rm -f ' + OWN + '/fullchain.pem ' + OWN + '/privkey.pem ' + OWN + '/chain.pem; rmdir ' + OWN + ' 2>/dev/null || true');
            check('the folder the save made removed', ownBefore || remote('[ -e ' + OWN + ' ] && echo yes || echo no').trim() === 'no');
        } catch (e) { console.log('  FAILED putting it back: ' + e.message); failures++; }
        await browser.close(); tunnel.kill();
        console.log(failures === 0 ? '\nALL OK' : '\n' + failures + ' FAILED');
        process.exit(failures === 0 ? 0 : 1);
    }
})();
