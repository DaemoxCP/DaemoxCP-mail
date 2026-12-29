// "If the spam filter stops" on the Settings page, in Chromium, in English and in Italian, with the panel's answers
// simulated: the page shows Postfix's value of now, also one written by hand; the button is there only for a change; the
// outcome, a refusal and no answer; the notices (the server's own mail waits too, master.cf, Rspamd stopped); 320 px.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/filter-stopped-browser-test.js $D [folder for the pictures]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2], pictures = process.argv[3];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
const TEXTS = { en: JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'en.json'), 'utf8')), it: JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'it.json'), 'utf8')) };
const BASE = 'http://panel.test';
let failures = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; };

const NOW = { installed: true, running: true, asked: true, action: 'tempfail', own: 'accept', master: [] };
let lang = 'en', reply = null;
const calls = [];

async function serve(route) {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    const json = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    if (p === '/settings') {
        const html = fs.readFileSync(path.join(pages, 'settings' + (lang === 'en' ? '.en.html' : '.html')), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light').replace(/\{\{[A-Z_]+\}\}/g, 'x');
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
    if (p === '/api/filter-stopped') {
        if (req.method() === 'POST') calls.push(JSON.parse(req.postData()));
        return reply ? json(reply) : route.abort();
    }
    return json({ success: false, error: 'not simulated' });
}

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    for (lang of ['en', 'it']) {
        const T = TEXTS[lang], say = (k, v) => Object.entries(v || {}).reduce((s, [a, b]) => s.split('{' + a + '}').join(String(b)), T[k]);
        console.log('== ' + lang + ' ==');
        const ctx = await browser.newContext({ viewport: { width: 1366, height: 1000 }, locale: lang === 'en' ? 'en-GB' : 'it-IT', timezoneId: 'Europe/Rome' });
        await ctx.route('**/*', serve);
        const page = await ctx.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(String(e)));
        csp.watch(page, errors);
        const now = page.locator('#fsNow'), waits = page.locator('#fsWaits'), passes = page.locator('#fsPasses'), button = page.locator('#fsApply'), result = page.locator('#fsResult');
        const until = async f => { for (let i = 0; i < 100; i++) { if (await f()) return true; await page.waitForTimeout(50); } return false; };
        const has = (where, words) => until(async () => (await where.innerText()).includes(words));
        const open = async values => { reply = { success: true, now: { ...NOW, ...values } }; await page.goto(BASE + '/settings'); await page.waitForSelector('#fsNow .alert'); };
        const picture = async name => { if (pictures) await page.locator('#filterStopped').screenshot({ path: path.join(pictures, 'filter-stopped-' + name + '-' + lang + '.png') }); };

        await open({});
        check('a new installation: the mail waits, said and marked; nothing to apply', await has(now, T['set.fsNowWaits']) && await waits.isChecked() && await button.isDisabled() && await now.locator('.alert').count() === 1);
        const card = await page.locator('#filterStopped').innerText();
        check('  both ways explained, with the file and the command', card.includes(T['set.fsWaitsMeans']) && card.includes(T['set.fsPassesMeans']) && card.includes('/usr/local/etc/postfix/main.cf') && card.includes('postconf milter_default_action'));
        await picture('waits');
        await open({ action: 'accept' });
        check('a server of before: it passes, said; still nothing to apply', await has(now, T['set.fsNowPasses']) && await passes.isChecked() && await button.isDisabled());
        await waits.check();
        check('  the other choice: now it can be applied', await button.isEnabled());
        calls.length = 0;
        reply = null;
        await button.click();
        check('no answer: said, the button is there again', await has(result, T['common.noAnswer']) && await button.isEnabled());
        reply = { success: false, error: 'refused <b>so</b>', now: { ...NOW, action: 'accept' } };
        await button.click();
        check('refused: why, as text, and the page shows what is true', await has(result, 'refused <b>so</b>') && await passes.isChecked() && await has(now, T['set.fsNowPasses']));
        await waits.check();
        reply = { success: true, now: NOW };
        await button.click();
        check('applied: said, and the page shows the new value', await has(result, T['set.fsDone']) && await has(now, T['set.fsNowWaits']) && await waits.isChecked() && await button.isDisabled());
        check('  asked of the server: waits, with the token', calls.length === 3 && calls.every(c => c.waits === true && 'csrf_token' in c));
        await open({ action: 'reject', own: 'reject', running: false, asked: false, master: ['smtp/inet/smtpd_milters ='] });
        const words = await now.innerText();
        check('a value written by hand: shown, neither choice marked, nothing to apply', words.includes(say('set.fsNowOther', { a: 'reject' })) && !await waits.isChecked() && !await passes.isChecked() && await button.isDisabled());
        check('  the notices: own mail, master.cf, not asked, Rspamd stopped', [T['set.fsOwnWaits'], T['set.fsNotAsked'], T['set.fsStopped'], say('set.fsMaster', { l: 'smtp/inet/smtpd_milters =' })].every(w => words.includes(w)));
        await picture('by-hand');
        await page.setViewportSize({ width: 320, height: 900 });
        check('no sideways scroll at 320 px', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
        await open({ installed: false });
        check('Postfix not installed: said, nothing to choose', await has(now, T['set.fsNoPostfix']) && await waits.isDisabled() && await passes.isDisabled() && await button.isDisabled());
        check('no page errors' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
        await ctx.close();
    }
    await browser.close();
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
