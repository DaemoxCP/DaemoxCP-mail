// The SSL page's certificate orders in the browser, on the real panel of the TEST VM, with the orders' answers
// played by the test: nothing reaches Let's Encrypt (the orders themselves are proved against Pebble by
// AcmeManagerPebbleTest; here, what the page does with every kind of answer).
//
//  1. The three choices are buttons: reached and pressed from the keyboard, the one chosen said (aria-pressed).
//  2. A manual DNS order: one block per record, name and value with their labels and copy buttons; a value that
//     is markup stays text; the request carries the action, the host and the CSRF token. Copy puts the text in the
//     clipboard and says so.
//  3. The records not visible yet: the message (in the page's language) and the panel's lines both shown, a red
//     notice read by screen readers, the order still waiting (steps 2 and 3 stay). Then issued: a notice, back to
//     step 1.
//  4. A certificate already waiting (CERT_EXISTS): installed with one button. Every name still validated (no
//     records): issued at once, back to step 1.
//  5. The HTTP order refused: the message and the lines shown, a red notice. Then issued.
//  6. Installing acme.sh: a wrong address refused in the page with nothing sent; a right one sent, the answer shown.
//  No script error, no browser dialog.
//
// Through an SSH tunnel to the VM's port 2096 (self-signed certificate: errors ignored, for this test machine only);
// the panel's name resolved to the tunnel. Sign-in with a console code.
//
// Usage:
//   ssh -i ~/.ssh/freebsd_test_vm -N -L 127.0.0.1:2096:127.0.0.1:2096 root@192.168.1.20 &
//   HOST=panel.rehearsal.test NODE_PATH=<playwright node_modules> node tests/ssl-orders-browser-test.js [screenshot-folder]
const { chromium } = require('playwright');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const HOST = process.env.HOST || '127.0.0.1';
const BASE = 'https://' + HOST + ':2096';
const OUT = process.argv[2];
const VM = 'ssh -i ' + process.env.HOME + '/.ssh/freebsd_test_vm -o IdentitiesOnly=yes -o ConnectTimeout=10 root@192.168.1.20';
const EN = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'src', 'main', 'resources', 'lang', 'en.json'), 'utf8'));
let failed = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; };
const vm = cmd => execSync(VM + " '" + cmd + "'").toString().trim();
const tr = (key, values) => (EN[key] || key).replace(/\{(\w+)\}/g, (m, k) => (values && k in values ? values[k] : m));

(async () => {
    const browser = await chromium.launch({ headless: true, channel: 'chrome', args: HOST === '127.0.0.1' ? [] : ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 }, locale: 'en-US' });
        await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: BASE });
        const page = await context.newPage();
        const errors = [], dialogs = [];
        page.on('pageerror', e => errors.push(String(e)));
        page.on('dialog', async d => { dialogs.push(d.message()); await d.dismiss(); });

        // The orders' answers: the next one queued per action; what the page sent is kept. An action that orders,
        // installs or renews never reaches the panel (it would reach Let's Encrypt): answered by the test, or refused.
        // The rest (the status, the automatic renewal's settings) is the panel's own.
        const ORDERS = ['issue_http01', 'generate_dns_challenge', 'verify_dns_and_issue', 'deploy_existing_cert', 'install_acme',
            'upload_manual', 'renew', 'trigger_manual_check', 'set_auto_renewal_settings'];
        const answers = {}, sent = [];
        await page.route('**/api/ssl', async route => {
            const req = route.request();
            if (req.method() !== 'POST') return route.continue();
            const body = JSON.parse(req.postData() || '{}');
            if (!ORDERS.includes(body.action)) return route.continue();
            sent.push(body);
            const queue = answers[body.action] || [];
            if (!queue.length) return route.fulfill({ status: 500, contentType: 'application/json', body: '{"success":false,"message":"no answer planted"}' });
            return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(queue.shift()) });
        });
        const answer = (action, reply) => { (answers[action] = answers[action] || []).push(reply); };
        const notices = () => page.evaluate(() => [...document.querySelectorAll('#panelNotices .alert')]
            .map(n => ({ cls: n.className, role: n.getAttribute('role'), text: n.innerText.replace(/\s+/g, ' ').trim() })));
        const clearNotices = () => page.evaluate(() => { const b = document.getElementById('panelNotices'); if (b) b.replaceChildren(); });
        const visible = sel => page.isVisible(sel);

        const code = vm('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')
            .match(/([0-9]{4} [0-9]{4} [0-9]{4})/)[1];
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code);
        await page.click('#btnConsole');
        await page.waitForURL(u => !String(u).includes('/index'), { timeout: 30000 });
        const renewal = page.waitForResponse(r => r.url().endsWith('/api/ssl') && (r.request().postData() || '').includes('get_auto_renewal_settings'));
        await page.goto(BASE + '/ssl');
        const renewalAnswer = await (await renewal).json();
        await page.waitForSelector('#certInfo .cert-info, #certInfo .alert', { timeout: 30000 });
        const host = await page.inputValue('#dns01Hostname');
        check('the page knows the mail name (' + host + ')', /^[a-z0-9.-]+\.[a-z]+$/.test(host));
        await page.waitForTimeout(500);
        const lastCheck = (await page.textContent('#autoRenewLastCheck')).trim();
        console.log('  (the panel\'s automatic renewal: ' + JSON.stringify(renewalAnswer) + ')');
        check('the automatic renewal as the panel has it: on, checked at the start (' + lastCheck + ')',
            await page.isChecked('#autoRenewEnabled') && lastCheck !== tr('ssl.never') && /[0-9]/.test(lastCheck));

        console.log('\n== 1. The three choices');
        const cards = await page.$$eval('.option-card', els => els.map(e => ({ tag: e.tagName, type: e.type, pressed: e.getAttribute('aria-pressed'), controls: e.getAttribute('aria-controls') })));
        check('three buttons, none chosen yet', cards.length === 3 && cards.every(c => c.tag === 'BUTTON' && c.type === 'button' && c.pressed === 'false'));
        check('  each says which form it opens', cards.map(c => c.controls).join(',') === 'option1Form,option2Form,option3Form');
        await page.focus('.option-card >> nth=1');
        await page.keyboard.press('Enter');
        check('Enter on the second: the DNS form open, the others closed', await visible('#option2Form') && !await visible('#option1Form') && !await visible('#option3Form'));
        check('  and it is the one said chosen', (await page.$$eval('.option-card', els => els.map(e => e.getAttribute('aria-pressed')))).join(',') === 'false,true,false');
        await page.keyboard.press('Shift+Tab');
        await page.keyboard.press('Space');
        check('Shift+Tab and Space: the HTTP form open, said chosen', await visible('#option1Form') && !await visible('#option2Form')
            && (await page.$$eval('.option-card', els => els.map(e => e.getAttribute('aria-pressed')))).join(',') === 'true,false,false');
        const outline = await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle);
        check('  the focus seen on it (' + outline + ')', outline !== 'none');

        console.log('\n== 2. A manual DNS order: the records');
        await page.click('.option-card >> nth=1');
        const records = [
            { name: '_acme-challenge.' + host, value: 'Zm9vYmFyLXRva2VuLW9uZQ' },
            { name: '_acme-challenge.autoconfig.' + host.replace(/^[^.]+\./, ''), value: '<img src=x onerror=alert(1)>' },
            { name: '_acme-challenge.mta-sts.' + host.replace(/^[^.]+\./, ''), value: 'dGhpcmQtdG9rZW4' },
        ];
        answer('generate_dns_challenge', { success: true, message: 'Records to add', records: records });
        sent.length = 0;
        await page.click('#dns01Step1 button');
        await page.waitForSelector('#dns01Step2:not(.d-none)', { timeout: 10000 });
        check('the request: the action, the host, the CSRF token', sent.length === 1 && sent[0].action === 'generate_dns_challenge'
            && sent[0].hostname === host && typeof sent[0].csrf_token === 'string' && sent[0].csrf_token.length >= 32);
        const blocks = await page.$$eval('#dnsRecords > div', els => els.map(b => [...b.querySelectorAll('.dns-record span')].map(s => s.textContent)));
        check('one block per record, name and value as sent', blocks.length === 3
            && records.every((r, i) => blocks[i][0] === r.name && blocks[i][1] === r.value));
        check('  the markup stays text (no image in the page)', await page.$$eval('#dnsRecords img', els => els.length) === 0);
        const labels = await page.$$eval('#dnsRecords .dns-record span', els => els.map(e => document.getElementById(e.getAttribute('aria-labelledby'))?.textContent));
        check('  every field with its label', labels.length === 6 && labels.every((l, i) => l === (i % 2 ? tr('ssl.recordValue') : tr('ssl.recordName'))));
        const copies = await page.$$eval('#dnsRecords button.copy-btn', els => els.map(e => ({ type: e.type, label: e.getAttribute('aria-label') })));
        check('  a copy button for each, said what it copies', copies.length === 6 && copies.every((c, i) => c.type === 'button'
            && c.label === tr('common.copy') + ': ' + (i % 2 ? tr('ssl.recordValue') : tr('ssl.recordName'))));
        check('steps 2 and 3 shown, step 1 hidden', await visible('#dns01Step2') && await visible('#dns01Step3') && !await visible('#dns01Step1'));
        await clearNotices();
        await page.click('#dnsRecords > div >> nth=1 >> button.copy-btn >> nth=1');
        await page.waitForFunction(() => document.querySelector('#panelNotices .alert'), null, { timeout: 5000 });
        const clip = await page.evaluate(() => navigator.clipboard.readText());
        check('copy: the value in the clipboard as it is', clip === records[1].value);
        check('  and said', (await notices()).some(n => n.text.includes(tr('dns.copiedClipboard')) && n.role === 'status'));

        console.log('\n== 3. Not visible yet, then issued');
        const notYet = 'The records are not visible everywhere yet: ns2 does not answer. Wait a few minutes and press the button again.';
        answer('verify_dns_and_issue', { success: false, message: notYet, output: 'the records looked up on every name server\nns2: no answer' });
        await clearNotices();
        sent.length = 0;
        await page.click('#dns01Step3 button.btn-primary');
        await page.waitForFunction(() => document.querySelector('#panelNotices .alert-danger'), null, { timeout: 10000 });
        const pre = await page.textContent('#dns01Output pre');
        check('the request names the host of the order', sent.length === 1 && sent[0].action === 'verify_dns_and_issue' && sent[0].hostname === host);
        check('the message first, then the panel\'s lines', pre.startsWith(notYet) && pre.includes('ns2: no answer'));
        const red = (await notices()).find(n => /alert-danger/.test(n.cls));
        check('  a red notice with the message, read at once (role alert)', red && red.role === 'alert' && red.text.includes(notYet)
            && red.text.includes(tr('notice.danger')));
        check('  the order still waiting: steps 2 and 3 there', await visible('#dns01Step2') && await visible('#dns01Step3')
            && await page.$$eval('#dnsRecords > div', e => e.length) === 3);
        answer('verify_dns_and_issue', { success: true, message: 'Certificate issued with 3 names and installed.', output: 'installed' });
        await clearNotices();
        await page.click('#dns01Step3 button.btn-primary');
        await page.waitForSelector('#dns01Step1:not(.d-none)', { timeout: 10000 });
        check('issued: a notice, back to step 1', (await notices()).some(n => /alert-success/.test(n.cls) && n.text.includes(tr('ssl.generated')))
            && !await visible('#dns01Step2') && !await visible('#dns01Output'));

        console.log('\n== 4. A certificate waiting; every name still validated');
        answer('generate_dns_challenge', { success: false, message: 'CERT_EXISTS' });
        await page.click('#dns01Step1 button');
        await page.waitForSelector('#dns01CertExists:not(.d-none)', { timeout: 10000 });
        check('the waiting certificate offered, step 1 hidden', !await visible('#dns01Step1'));
        answer('deploy_existing_cert', { success: true, message: 'deployed', output: 'Dovecot on 993: the new certificate' });
        await clearNotices();
        sent.length = 0;
        await page.click('#dns01CertExists button.btn-primary');
        await page.waitForSelector('#dns01Step1:not(.d-none)', { timeout: 10000 });
        check('installed with one button (the host sent), said, back to step 1', sent[0]?.action === 'deploy_existing_cert' && sent[0].hostname === host
            && (await notices()).some(n => n.text.includes(tr('ssl.deployed'))) && !await visible('#dns01CertExists'));
        answer('generate_dns_challenge', { success: true, message: 'Every name still validated: certificate issued and installed.', records: [] });
        await clearNotices();
        await page.click('#dns01Step1 button');
        await page.waitForFunction(() => document.querySelector('#panelNotices .alert-success'), null, { timeout: 10000 });
        check('no records to write: issued at once, said, still at step 1', (await notices()).some(n => n.text.includes('Every name still validated'))
            && await visible('#dns01Step1') && !await visible('#dns01Step2'));

        console.log('\n== 5. The HTTP order');
        await page.click('.option-card >> nth=0');
        const busy = 'Port 80 is in use by another program: the order needs it for a moment.';
        answer('issue_http01', { success: false, message: busy, output: 'a new key and its request made for ' + host });
        await clearNotices();
        sent.length = 0;
        await page.click('#http01Form button[type="submit"]');
        await page.waitForFunction(() => document.querySelector('#panelNotices .alert-danger'), null, { timeout: 10000 });
        const preH = await page.textContent('#http01Output pre');
        check('refused: the message and the lines shown', sent[0]?.action === 'issue_http01' && sent[0].hostname === host
            && preH.startsWith(busy) && preH.includes('a new key and its request made'));
        check('  a red notice with the message', (await notices()).some(n => /alert-danger/.test(n.cls) && n.text.includes(busy)));
        answer('issue_http01', { success: true, message: 'Certificate issued with 3 names and installed.', output: 'port 80 closed again' });
        await clearNotices();
        await page.click('#http01Form button[type="submit"]');
        await page.waitForFunction(() => document.querySelector('#panelNotices .alert-success'), null, { timeout: 10000 });
        check('issued: said, and the lines kept under the message', (await notices()).some(n => n.text.includes(tr('ssl.generated')))
            && (await page.textContent('#http01Output pre')).includes('port 80 closed again'));

        console.log('\n== 6. Installing acme.sh');
        await page.evaluate(() => acmeShow(false));
        check('the card shown', await visible('#acmeCard'));
        sent.length = 0;
        await page.fill('#acmeEmail', 'not an address');
        await page.click('#acmeGo');
        check('a wrong address: said in the page, nothing sent', sent.length === 0
            && (await page.textContent('#acmeOutcome')).includes(tr('acm.badEmail')));
        answer('install_acme', { success: false, message: 'Let\'s Encrypt did not accept the account: invalid contact domain.', output: 'the package is installed' });
        await page.fill('#acmeEmail', 'admin@' + host.replace(/^[^.]+\./, ''));
        await page.click('#acmeGo');
        await page.waitForFunction(() => document.querySelector('#acmeOutcome .alert'), null, { timeout: 10000 });
        check('a right one sent (only the address), the refusal shown', sent.length === 1 && sent[0].action === 'install_acme'
            && sent[0].email === 'admin@' + host.replace(/^[^.]+\./, '') && (await page.textContent('#acmeOutcome')).includes('did not accept the account')
            && await page.isEnabled('#acmeGo'));

        if (OUT) await page.screenshot({ path: path.join(OUT, 'ssl-orders.png'), fullPage: true });
        check('no script error (' + errors.join(' | ') + ')', errors.length === 0);
        check('no browser dialog (' + dialogs.join(' | ') + ')', dialogs.length === 0);
    } finally {
        await browser.close();
    }
    console.log(failed ? '\n' + failed + ' FAILED' : '\nALL OK');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(String(e).replace(/[0-9]{4} [0-9]{4} [0-9]{4}/g, '<code hidden>')); process.exit(2); });
