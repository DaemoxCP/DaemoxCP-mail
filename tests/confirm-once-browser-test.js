// The confirmation window sends one confirmation at a time (21/12/2026). Before, a second click while the first was on
// its way sent a second passkey, or a second code: the server, taking two passkeys in the other order, saw a counter
// that went back, and every code asked counted towards the limit; both are failed sign-ins for fail2ban, which then
// blocked the administrator's own address (measured on DaemoxCP Web's test machine, with the same window). The window's
// buttons now stay disabled until the answer, as the sign-in page's do, and Enter in a code field sends nothing meanwhile.
//
// The server is simulated and slow (each answer after SLOW ms); the browser's passkey too (navigator.credentials, a
// signature after a moment). Every way is tried with clicks and Enter repeated while the first is on its way: exactly
// one request goes out, the buttons are disabled and the window says it is busy (aria-busy) until the answer, a refusal
// gives them back with the server's words, and a success closes the window with the confirmation done.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/confirm-once-browser-test.js $D
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
const BASE = 'http://panel.test';
const SLOW = 900;
// The server's words, in no language file: if the window shows them, they came from the answer.
const REFUSAL = 'Refused by the test server, reason 4711';
let failures = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; };
const json = (route, body, status) => route.fulfill({ status: status || 200, contentType: 'application/json', body: JSON.stringify(body) });

// Every confirmation request (POST /api/account), by action, in the order sent.
const sent = [];
// Refused once, then accepted.
const refuseNext = new Set(['stepup_verify', 'stepup_code_verify', 'stepup_console_verify']);

async function serve(route) {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (p === '/mailboxes') {
        const html = fs.readFileSync(path.join(pages, 'mailboxes.en.html'), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light');
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html, headers: csp.headers(pages) });
    }
    if (p.startsWith('/assets/')) return csp.asset(route, pages, p);
    if (p.startsWith('/i18n/')) return route.fulfill({ status: 200, contentType: 'application/javascript', body: fs.readFileSync(path.join(pages, p)) });
    if (p.startsWith('/vendor/') || p.startsWith('/fa/')) {
        const f = path.join(resources, p);
        if (!fs.existsSync(f)) return route.fulfill({ status: 404, body: '' });
        const type = p.endsWith('.css') ? 'text/css' : p.endsWith('.js') ? 'application/javascript' : p.endsWith('.woff2') ? 'font/woff2' : 'application/octet-stream';
        return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(f) });
    }
    if (p === '/api/account' && req.method() === 'GET') {
        return json(route, { success: true, username: 'admin', email: 'admin@example.test', passkeysAvailable: true, passkeys: [{ id: 1 }] });
    }
    if (p === '/api/account') {
        let body = {};
        try { body = JSON.parse(req.postData() || '{}'); } catch (e) { body = {}; }
        const action = String(body.action || '');
        sent.push(action);
        await new Promise(r => setTimeout(r, SLOW));
        if (action === 'stepup_options') {
            // The options as the server passes them from the WebAuthn library, read by the page's webauthnGetOptions.
            return json(route, { success: true, request: 'r' + sent.length, options: JSON.parse('{"publicKey":{"challenge":"AAECAwQFBgcICQoLDA0ODw","allowCredentials":[]}}') });
        }
        if (action === 'stepup_code_request') return json(route, { success: true, message: 'A code was sent' });
        if (refuseNext.delete(action)) return json(route, { success: false, error: REFUSAL }, 401);
        return json(route, { success: true });
    }
    if (p === '/api/mailboxes') return json(route, { success: true, mailboxes: [] });
    if (p === '/api/domains') return json(route, { success: true, domains: [] });
    return json(route, { success: false, error: 'not simulated' });
}

/** The window's state: which buttons are disabled, whether it says it is busy, its message, whether it is open. */
function windowState(page) {
    return page.evaluate(() => {
        const m = document.getElementById('panelConfirmModal');
        const part = n => m.querySelector('[data-confirm="' + n + '"]');
        return [['passkey', 'email', 'verify', 'console-verify'].map(n => part(n).disabled), m.getAttribute('aria-busy'),
            document.getElementById('panelConfirmMsg').textContent, m.classList.contains('show')];
    });
}

/** The window fully closed, its fade and backdrop gone: before, Bootstrap ignores a new show(). */
const closed = page => page.waitForFunction(() => { const m = document.getElementById('panelConfirmModal');
    return !m || (getComputedStyle(m).display === 'none' && !document.querySelector('.modal-backdrop')); }, null, { timeout: 5000 }).catch(() => { });

/** Opens the window; the confirmation's own promise is kept in the page, to read how it ended. */
async function open(page) {
    await closed(page);
    await page.evaluate(() => { window.confirmEnded = 'waiting'; window.panelConfirmIdentity().then(ok => { window.confirmEnded = String(ok); }); });
    await page.waitForSelector('#panelConfirmModal.show', { timeout: 5000 });
    await page.waitForTimeout(400);
}

/** The window's buttons and Enter tried `times` times while the first request is on its way. */
async function hammer(page, press, times) {
    for (let i = 0; i < times; i++) {
        await press();
        await page.waitForTimeout(120);
    }
}

const waitAnswer = page => page.waitForFunction(() => !document.getElementById('panelConfirmModal').hasAttribute('aria-busy'), null, { timeout: 15000 }).catch(() => { });
const ended = page => page.waitForFunction(() => window.confirmEnded !== 'waiting', null, { timeout: 15000 }).catch(() => { });

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'en-GB' });
    await ctx.route('**/*', serve);
    // The browser's passkey: a signature a moment after it is asked, as a device that asks for a touch. The page is not
    // a secure context (http), so the browser has no WebAuthn of its own: both are given here.
    await ctx.addInitScript(() => {
        const bytes = n => new Uint8Array(Array.from({ length: n }, (x, i) => i + 1)).buffer;
        const credential = { type: 'public-key', id: 'AQID', rawId: bytes(3),
            response: { clientDataJSON: bytes(8), authenticatorData: bytes(37), signature: bytes(16), userHandle: bytes(4) } };
        window.passkeysAsked = 0;
        window.PublicKeyCredential = window.PublicKeyCredential || function PublicKeyCredential() { };
        const credentials = { get: () => { window.passkeysAsked++; return new Promise(r => setTimeout(() => r(credential), 300)); } };
        Object.defineProperty(navigator, 'credentials', { configurable: true, get: () => credentials });
    });
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    csp.watch(page, errors);
    await page.goto(BASE + '/mailboxes');
    await page.waitForTimeout(1500);

    console.log('== The passkey, clicked five times while the first is on its way, refused, then once more');
    await open(page);
    let before = sent.length;
    const clickPasskey = () => page.evaluate(() => document.querySelector('#panelConfirmModal [data-confirm="passkey"]').click());
    await clickPasskey();
    await page.waitForTimeout(150);
    let [disabled, busy] = await windowState(page);
    check('on its way: the four buttons disabled (' + disabled + '), the window busy (aria-busy ' + busy + ')', disabled.every(Boolean) && busy === 'true');
    await hammer(page, clickPasskey, 4);
    await waitAnswer(page);
    let mine = sent.slice(before);
    check('one confirmation sent, not five (' + mine.join(', ') + ')', mine.join(',') === 'stepup_options,stepup_verify');
    check('the browser asked for the passkey once (' + await page.evaluate(() => window.passkeysAsked) + ')', await page.evaluate(() => window.passkeysAsked) === 1);
    let [after, busyAfter, message, shown] = await windowState(page);
    check('refused: the server\'s words in the window, which stays open (' + message + ')', message.includes(REFUSAL) && shown);
    check('refused: the buttons given back (' + after + '), no longer busy (' + busyAfter + ')', after.every(b => !b) && busyAfter === null);
    before = sent.length;
    await clickPasskey();
    await ended(page);
    mine = sent.slice(before);
    check('accepted at the next click: the window closed, the confirmation done (' + await page.evaluate(() => window.confirmEnded) + ', ' + mine.join(', ') + ')',
        await page.evaluate(() => window.confirmEnded) === 'true' && mine.join(',') === 'stepup_options,stepup_verify');

    console.log('== The code by email: asked three times, then Enter and the button four times on a refused code');
    await open(page);
    before = sent.length;
    const clickEmail = () => page.evaluate(() => document.querySelector('#panelConfirmModal [data-confirm="email"]').click());
    await clickEmail();
    await hammer(page, clickEmail, 2);
    await waitAnswer(page);
    mine = sent.slice(before);
    check('one code asked, not three (' + mine.join(', ') + ')', mine.join(',') === 'stepup_code_request');
    await page.fill('#panelConfirmCode', '123456');
    before = sent.length;
    await page.focus('#panelConfirmCode');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(150);
    [disabled, busy] = await windowState(page);
    check('the code on its way: the four buttons disabled (' + disabled + '), busy (' + busy + ')', disabled.every(Boolean) && busy === 'true');
    await hammer(page, async () => { await page.keyboard.press('Enter'); await page.evaluate(() => document.querySelector('#panelConfirmModal [data-confirm="verify"]').click()); }, 2);
    await waitAnswer(page);
    mine = sent.slice(before);
    check('one code checked, not five (' + mine.join(', ') + ')', mine.join(',') === 'stepup_code_verify');
    [after, busyAfter, message] = await windowState(page);
    check('refused: the server\'s words, the buttons given back (' + after + ', ' + message + ')', message.includes(REFUSAL) && after.every(b => !b) && busyAfter === null);
    before = sent.length;
    await page.keyboard.press('Enter');
    await ended(page);
    check('accepted at the next Enter: the confirmation done (' + await page.evaluate(() => window.confirmEnded) + ', ' + sent.slice(before).join(', ') + ')',
        await page.evaluate(() => window.confirmEnded) === 'true' && sent.slice(before).join(',') === 'stepup_code_verify');

    console.log('== The code of the server\'s console: Enter four times on a refused code, then once more');
    await open(page);
    await page.evaluate(() => document.querySelector('#panelConfirmModal [data-confirm="console"]').click());
    await page.fill('#panelConfirmConsoleCode', '1234 5678 9012');
    await page.focus('#panelConfirmConsoleCode');
    before = sent.length;
    await page.keyboard.press('Enter');
    await hammer(page, () => page.keyboard.press('Enter'), 3);
    await waitAnswer(page);
    mine = sent.slice(before);
    check('one console code checked, not four (' + mine.join(', ') + ')', mine.join(',') === 'stepup_console_verify');
    [after, busyAfter, message] = await windowState(page);
    check('refused: the server\'s words, the buttons given back (' + after + ', ' + message + ')', message.includes(REFUSAL) && after.every(b => !b) && busyAfter === null);
    before = sent.length;
    await page.keyboard.press('Enter');
    await ended(page);
    check('accepted at the next Enter: the confirmation done (' + await page.evaluate(() => window.confirmEnded) + ', ' + sent.slice(before).join(', ') + ')',
        await page.evaluate(() => window.confirmEnded) === 'true' && sent.slice(before).join(',') === 'stepup_console_verify');

    console.log('== The window closed while a confirmation is on its way, then opened again');
    refuseNext.add('stepup_verify');
    await open(page);
    await clickPasskey();
    await page.waitForTimeout(200);
    await page.keyboard.press('Escape');
    await ended(page);
    check('closed: the confirmation not done (' + await page.evaluate(() => window.confirmEnded) + ')', await page.evaluate(() => window.confirmEnded) === 'false');
    await closed(page);
    await page.waitForTimeout(SLOW * 3);
    await open(page);
    [after, busyAfter] = await windowState(page);
    check('opened again after the answer: the buttons usable (' + after + '), not busy (' + busyAfter + ')', after.every(b => !b) && busyAfter === null);
    await page.keyboard.press('Escape');

    check('no error in the page, no refusal of the policy' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    await browser.close();
    console.log(failures === 0 ? '\nALL GREEN' : '\n' + failures + ' CHECKS FAILED');
    process.exit(failures === 0 ? 0 : 1);
})();
