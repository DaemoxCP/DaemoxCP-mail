// "The server's time" (Diagnostics page) in Chromium, in both languages, on a computer and on a phone: what the clock says, the
// area and the city of now already chosen, the cities that follow the area, the change asked with the zone's own name and
// nothing else, what it says afterwards, a refusal in the server's words, the keyboard alone.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/server-time-browser-test.js $D [screenshot-folder]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
const BASE = 'https://panel.test';
let failed = 0;
function check(what, ok, detail) {
    console.log((ok ? '  OK   ' : '  FAILED ') + what + (ok || !detail ? '' : '\n         ' + detail));
    if (!ok) failed++;
}
const XSS = '<img src=x onerror="window.injected=1">';
let LANG = 'en', TEXTS = {};
const say = (key, values) => TEXTS[key].replace(/\{([A-Za-z0-9_]{1,40})\}/g, (all, name) => (values && name in values) ? String(values[name]) : all);

let state, refuse, off;
const asked = [];
function fresh() {
    asked.length = 0;
    refuse = false;
    off = '';
    state = { success: true, clock: true, zone: 'Europe/Rome', now: 'Dec 28, 2026, 2:34 PM CET', areas: [
        { area: 'America', zones: [{ zone: 'America/Argentina/Buenos_Aires', city: 'Argentina / Buenos Aires', distance: 'UTC-03:00' }, { zone: 'America/New_York', city: 'New York', distance: 'UTC-05:00' }] },
        { area: 'Europe', zones: [{ zone: 'Europe/Lisbon', city: 'Lisbon', distance: 'UTC+00:00' }, { zone: 'Europe/Rome', city: 'Rome' + XSS, distance: 'UTC+01:00' }] },
        { area: 'UTC', zones: [{ zone: 'UTC', city: 'UTC', distance: 'UTC+00:00' }] }] };
}
function json(route, body) { return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) }); }
async function serve(route) {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (p.startsWith('/assets/')) return csp.asset(route, pages, p);
    if (p === '/diagnostics') {
        const file = 'diagnostics' + (LANG === 'it' ? '' : '.' + LANG);
        const html = fs.readFileSync(path.join(pages, file + '.html'), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light').replace(/\{\{[A-Z_]+\}\}/g, 'x');
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: csp.headers(pages), body: html });
    }
    if (p.startsWith('/i18n/')) return route.fulfill({ status: 200, contentType: 'text/javascript', body: fs.readFileSync(path.join(pages, p)) });
    if (p.startsWith('/vendor/') || p.startsWith('/fa/')) {
        const f = path.join(resources, p);
        if (!fs.existsSync(f)) return route.fulfill({ status: 404, body: '' });
        const type = p.endsWith('.css') ? 'text/css' : p.endsWith('.js') ? 'text/javascript' : p.endsWith('.woff2') ? 'font/woff2' : 'application/octet-stream';
        return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(f) });
    }
    let body = {};
    try { body = JSON.parse(req.postData() || '{}'); } catch (e) { /* not JSON */ }
    if (p !== '/api/updates') return json(route, { success: true });
    if (body.action === 'time_status') return json(route, state);
    if (body.action === 'time_clock') { asked.push(body); state = { ...state, clock: true }; return json(route, state); }
    if (body.action === 'time_zone') {
        asked.push(body);
        if (refuse) return json(route, { success: false, error: 'tzsetup did not set it.' + XSS });
        state = { ...state, zone: body.zone, now: 'Dec 28, 2026, 8:34 AM EST' };
        return json(route, { ...state, changed: true, off });
    }
    return json(route, { success: false, error: 'not in this test' });
}

(async () => {
    const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
    for (const lang of ['en', 'it']) for (const wide of [true, false]) {
        LANG = lang;
        TEXTS = JSON.parse(fs.readFileSync(path.join(resources, 'lang', lang + '.json'), 'utf8'));
        fresh();
        const where = lang + (wide ? ', computer' : ', phone');
        console.log('== ' + where);
        const ctx = await browser.newContext({ viewport: wide ? { width: 1280, height: 900 } : { width: 320, height: 640 } });
        await ctx.route('**/*', serve);
        const page = await ctx.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));
        csp.watch(page, errors);
        await page.goto(BASE + '/diagnostics');
        await page.waitForSelector('#time-change:enabled');
        const text = s => page.locator(s).innerText();
        const cities = () => page.$$eval('#time-city option', o => o.map(x => x.textContent));
        check(where + ': what the clock says, with its zone', (await text('#time-now')) === say('serverTime.now', { time: 'Dec 28, 2026, 2:34 PM CET', zone: 'Europe/Rome' }));
        check(where + ': the area and the city of now chosen', await page.$eval('#time-area', s => s.selectedOptions[0].textContent) === 'Europe'
            && await page.inputValue('#time-city') === 'Europe/Rome');
        check(where + ': each city with how far it is, its name as text', (await cities()).join('|') === 'Lisbon (UTC+00:00)|Rome' + XSS + ' (UTC+01:00)');
        await page.selectOption('#time-area', { label: 'America' });
        check(where + ': the cities follow the area', (await cities()).join('|') === 'Argentina / Buenos Aires (UTC-03:00)|New York (UTC-05:00)' && asked.length === 0);
        await page.selectOption('#time-city', 'America/New_York');
        // The keyboard alone: from the city, Tab to the button, Enter.
        await page.focus('#time-city');
        await page.keyboard.press('Tab');
        await page.keyboard.press('Enter');
        await page.waitForSelector('#time-result .alert-success');
        check(where + ': the zone asked by its own name, nothing else with it', asked.length === 1 && asked[0].zone === 'America/New_York'
            && Object.keys(asked[0]).filter(k => !['action', 'zone', 'csrf_token'].includes(k)).length === 0, JSON.stringify(asked));
        const said = await text('#time-result');
        check(where + ': done, and what still keeps the one of before', said.includes(say('serverTime.done', { zone: 'America/New_York' })) && said.includes(say('serverTime.after'))
            && (await text('#time-now')).includes('Dec 28, 2026, 8:34 AM EST'));
        off = 'fail2ban did not start again.' + XSS;
        await page.click('#time-change');
        await page.waitForSelector('#time-result .alert-warning');
        check(where + ': what did not start again in it is said, and not in green', (await text('#time-result')).includes(off) && await page.locator('#time-result .alert-success').count() === 0);
        refuse = true;
        await page.click('#time-change');
        const refusal = page.locator('.alert-danger[role="alert"]', { hasText: 'tzsetup' });
        await refusal.waitFor();
        check(where + ': a refusal in the server\'s words, the page still usable', (await refusal.innerText()).includes('tzsetup did not set it.' + XSS)
            && await page.locator('#time-change').isEnabled() && await page.locator('#time-result .alert-success').count() === 0);
        check(where + ': ntpd keeps the clock right: said, no button', (await text('#time-clock')) === say('serverTime.clock') && !await page.isVisible('#time-keep'));
        state = { ...state, clock: false };
        await page.reload();
        await page.waitForSelector('#time-keep:visible');
        const clock = await text('#time-clock');
        asked.length = 0;
        await page.click('#time-keep');
        await page.waitForSelector('#time-keep', { state: 'hidden' });
        check(where + ': ntpd off: said, and turned on from there', clock === say('serverTime.clockNot') && asked.length === 1 && asked[0].action === 'time_clock' && (await text('#time-clock')) === say('serverTime.clock'));
        // The Home page's link to this card: the card's title below the top bar, which stays over the page.
        await page.goto('about:blank');
        await page.goto(BASE + '/diagnostics#server-time');
        await page.waitForSelector('#time-change:enabled');
        await page.waitForTimeout(300);
        const [card, bar, screen, atEnd] = await page.evaluate(() => [document.getElementById('server-time').getBoundingClientRect().top,
            document.querySelector('.topbar').getBoundingClientRect().bottom, innerHeight, Math.ceil(scrollY + innerHeight) >= document.documentElement.scrollHeight]);
        check(where + ': a link to the card stops with its top in sight, below the top bar', card >= bar - 1 && card < screen * (atEnd ? 1 : .6), [card, bar, screen, atEnd].join(' '));
        const wideness = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        check(where + ': nothing goes out of the screen', wideness <= 0, String(wideness));
        check(where + ': no error, nothing injected, nothing refused by the page\'s policy', errors.length === 0 && !(await page.evaluate(() => window.injected)),
            errors.join(' '));
        if (process.argv[3]) await page.locator('.card', { has: page.locator('#time-area') }).screenshot({ path: path.join(process.argv[3], 'server-time-' + lang + (wide ? '' : '-phone') + '.png') });
        await ctx.close();
    }
    await browser.close();
    console.log(failed ? '\n' + failed + ' FAILED' : '\nALL OK');
    process.exit(failed ? 1 : 0);
})();
