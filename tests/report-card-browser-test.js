// The periodic report's card in Settings (PeriodicReport, 26/11/2026), in Chromium with a simulated server and the
// panel's Content-Security-Policy:
//
//  1. A new server: no sender chosen and no mailbox on the panel's domain: the card offers to create the suggested
//     no-reply@ of the panel's domain (before, the button appeared only with a sender already saved).
//  2. The schedule in words: "every week, on Monday", "every month, on the 1st", "At (the server's time)".
//  3. "Send a test now": the panel's question, then the send runs on the server and the page follows it (send_status)
//     until its outcome; before, the page waited for the whole send in one request, which behind Cloudflare ends at
//     100 seconds with a page of its own, and the spinner stayed forever.
//  4. An answer that is not the panel's (that page of Cloudflare, HTML): said in words, no spinner forever.
//  5. A real sender whose domain has no DKIM key: yellow, not green (the real panel promised a signature it could not
//     give); with its key, or from a panel that does not say, green.
//  6. Italian; no policy violation, no page error.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/report-card-browser-test.js $D [screenshot-folder]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2];
const shots = process.argv[3];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
const IT = JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'it.json'), 'utf8'));
const EN = JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'en.json'), 'utf8'));
const BASE = 'https://panel.test';
let failed = 0;
const ERRORS = [];
function check(what, ok) {
    console.log((ok ? '  OK   ' : '  FAILED ') + what);
    if (!ok) failed++;
}
const fill = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (k in v ? String(v[k]) : m));

const STATUS = { success: true, active: false, sender: '', recipient: '', frequency: 'weekly', now: '8', domain: 'example.org', lastSend: '',
    lastOutcome: '', next: 'The report is off.' };
const IDENTITY = { success: true, managedDomains: ['example.org'], sender: '', panelDomain: 'example.org', panelDomainManaged: true,
    availableMailboxes: [], suggested: 'no-reply@example.org', suggestedExists: false, exists: false, managedDomain: false, toChoose: true,
    note: 'Choose the sender.' };

async function open(ctx, lang, answers) {
    const page = await ctx.newPage();
    const seen = [];
    page.on('pageerror', e => ERRORS.push(String(e)));
    csp.watch(page, ERRORS);
    await page.route('**/*', async route => {
        const req = route.request();
        const p = new URL(req.url()).pathname;
        if (p.startsWith('/assets/')) return csp.asset(route, pages, p);
        if (p.startsWith('/i18n/')) return route.fulfill({ status: 200, contentType: 'text/javascript', body: fs.readFileSync(path.join(pages, p)) });
        if (p.startsWith('/vendor/') || p.startsWith('/fa/')) {
            const f = path.join(resources, p);
            if (!fs.existsSync(f)) return route.fulfill({ status: 404, body: '' });
            const type = p.endsWith('.css') ? 'text/css' : p.endsWith('.js') ? 'text/javascript' : p.endsWith('.woff2') ? 'font/woff2' : 'application/octet-stream';
            return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(f) });
        }
        if (p === '/api/report') {
            let body = {};
            try { body = JSON.parse(req.postData() || '{}'); } catch (e) { /* not JSON */ }
            seen.push(body);
            const a = answers[body.action];
            const reply = typeof a === 'function' ? a(body) : a;
            if (reply && reply.html) return route.fulfill({ status: 524, contentType: 'text/html', body: reply.html });
            if (reply) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply) });
        }
        if (p.startsWith('/api/')) return route.fulfill({ status: 200, contentType: 'application/json', body: '{"success":false,"error":"mock"}' });
        const f = path.join(pages, 'settings' + (lang === 'it' ? '' : '.' + lang) + '.html');
        const html = fs.readFileSync(f, 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light').replace(/\{\{[A-Z_]+\}\}/g, 'x');
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html, headers: csp.headers(pages) });
    });
    await page.goto(BASE + '/settings');
    await page.click('button[data-on-click="repLoad()"]');
    await page.waitForSelector('#repTo', { timeout: 15000 });
    return { page, seen };
}

(async () => {
    const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, timezoneId: 'Europe/Rome' });

    console.log('== 1. A new server ==');
    let polls = 0;
    const answers = {
        status: STATUS, identity: IDENTITY,
        send: { success: true, started: true },
        send_status: () => (++polls < 3 ? { success: true, running: true }
            : { success: true, running: false, result: { success: true, warning: false, note: 'Delivered to mx.example.net.', subject: '[mail.example.org] All good' } }),
    };
    let { page, seen } = await open(ctx, 'en', answers);
    const create = await page.$('button[data-on-click="repCreateIdentity(this.dataset.address)"]');
    check('no sender and no mailbox: a button to create the suggested no-reply@ of the panel\'s domain',
        !!create && (await create.getAttribute('data-address')) === 'no-reply@example.org'
            && (await create.innerText()).includes('no-reply@example.org'));

    console.log('\n== 2. The schedule in words ==');
    const freq = await page.$$eval('#repFreq option', o => o.map(x => x.textContent));
    check('every week, on Monday; every month, on the 1st', freq.includes(EN['rep.weekly']) && freq.includes(EN['rep.monthly'])
        && EN['rep.weekly'].includes('Monday') && EN['rep.monthly'].includes('1st'));
    check('the hour: "At (the server\'s time)", 24 choices', (await page.innerText('label[for="repHour"]')) === EN['rep.notBefore']
        && (await page.$$('#repHour option')).length === 24);

    console.log('\n== 3. Send a test now ==');
    await page.fill('#repTo', 'admin@example.org');
    await page.click('button[data-on-click="repTest()"]');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    await page.click('#panelAskGo');
    await page.waitForFunction(() => /Delivered to mx\.example\.net/.test(document.getElementById('rep-outcome').innerText), null, { timeout: 30000 });
    check('the send ran on the server and the page followed it to its outcome', polls >= 3
        && seen.filter(x => x.action === 'send').length === 1 && seen.some(x => x.action === 'send' && x.confirm === 'SEND' && x.recipient === 'admin@example.org'));
    check('  the outcome in green, with the subject', !!(await page.$('#rep-outcome .alert-success'))
        && (await page.innerText('#rep-outcome')).includes('[mail.example.org] All good'));
    await page.close();

    console.log('\n== 4. An answer that is not the panel\'s ==');
    answers.send = { html: '<html><body>A timeout occurred (524)</body></html>' };
    ({ page, seen } = await open(ctx, 'en', answers));
    await page.fill('#repTo', 'admin@example.org');
    await page.click('button[data-on-click="repTest()"]');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    await page.click('#panelAskGo');
    await page.waitForSelector('#rep-outcome .alert-danger', { timeout: 15000 });
    check('said in words, no spinner forever', (await page.innerText('#rep-outcome')).startsWith(fill(EN['common.networkError'], { message: '' }).trim().slice(0, 10))
        && !(await page.$('#rep-outcome .fa-spinner')));
    await page.close();

    console.log('\n== 5. A real sender without a DKIM key: a warning, not green ==');
    const sender = { success: true, managedDomains: ['example.org'], sender: 'no-reply@example.org', panelDomain: 'example.org', panelDomainManaged: true,
        availableMailboxes: ['no-reply@example.org'], suggested: 'no-reply@example.org', suggestedExists: true, exists: true, managedDomain: true,
        toChoose: false, note: 'The mailbox exists.' };
    ({ page } = await open(ctx, 'en', Object.assign({}, answers, { identity: Object.assign({}, sender, { dkim: false }) })));
    check('without a key: the sender in yellow, not green', !!(await page.$('#rep-body .alert-warning')) && !(await page.$('#rep-body .alert-success')));
    await page.close();
    ({ page } = await open(ctx, 'en', Object.assign({}, answers, { identity: Object.assign({}, sender, { dkim: true }) })));
    check('with its key: green', !!(await page.$('#rep-body .alert-success')));
    await page.close();
    ({ page } = await open(ctx, 'en', Object.assign({}, answers, { identity: sender })));
    check('an answer of an earlier version, without the dkim field: green as before', !!(await page.$('#rep-body .alert-success')));
    await page.close();

    console.log('\n== 6. Italian, the policy ==');
    ({ page } = await open(ctx, 'it', answers));
    const freqIt = await page.$$eval('#repFreq option', o => o.map(x => x.textContent));
    check('in Italian: the texts of it.json', freqIt.includes(IT['rep.weekly']) && (await page.innerText('label[for="repHour"]')) === IT['rep.notBefore']);
    if (shots) await page.locator('#rep-body').screenshot({ path: shots + '/report-card-it.png' });
    await page.close();
    check('no policy violation, no page error' + (ERRORS.length ? ': ' + ERRORS.join(' | ') : ''), ERRORS.length === 0);

    await browser.close();
    console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' CHECKS FAILED');
    process.exit(failed === 0 ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
