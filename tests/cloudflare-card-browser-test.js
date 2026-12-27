// Who the panel recognizes as Cloudflare (CloudflareRanges, 26/11/2026) and the panel's port only from Cloudflare
// (PfPolicy), in Chromium with a simulated server and the panel's Content-Security-Policy:
//
//  1. Diagnostics, the card at the bottom: the list in use when the page opens, without the network (the ranges in the
//     code, not checked yet), and the panel's port only from Cloudflare, the switch on.
//  2. "Check now": a list updated (what was added and removed), a list that could not be read, a list refused because
//     a range is far too wide (nothing to take), a list refused because more than half of a family would go (what it
//     changes, and "Take the new lists": a confirmation in the panel's window, then the list taken); a list pf did not take.
//  3. The switch: off (every address), an error (the switch goes back), the name that does not go through Cloudflare,
//     the name that cannot be resolved now.
//  4. Home: the button reads the list in use and says when it was checked, or that the last check was refused.
//  5. In Italian the texts of it.json; at 375 px no horizontal scrolling; no policy violation, no page error.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/cloudflare-card-browser-test.js $D [screenshot-folder]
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
// Every page's errors and policy violations, for the last check.
const ERRORS = [];
function check(what, ok) {
    console.log((ok ? '  OK   ' : '  FAILED ') + what);
    if (!ok) failed++;
}
const fill = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (k in v ? String(v[k]) : m));

const V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
const V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'];
const PORT = { success: true, port: 2096, from: 'cloudflare', name: 'panel.example.com', viaCloudflare: true, resolved: true, cloudflareOnly: true };

function status(o) {
    return Object.assign({ success: true, v4: V4, v6: V6, urlV4: 'https://www.cloudflare.com/ips-v4', urlV6: 'https://www.cloudflare.com/ips-v6',
        builtInOn: '2026-09-02', source: 'built-in', updatedAt: '', panelPort: PORT }, o || {});
}

// A page with its simulated server; answers[action] is the reply (an object, or a function of the request body).
async function open(ctx, file, lang, answers) {
    const page = await ctx.newPage();
    const seen = [], errors = ERRORS;
    page.on('pageerror', e => errors.push(file + ': ' + String(e)));
    csp.watch(page, errors);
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
        if (p === '/api/updates') {
            let body = {};
            try { body = JSON.parse(req.postData() || '{}'); } catch (e) { /* not JSON */ }
            seen.push(body);
            const a = answers[body.action];
            const reply = typeof a === 'function' ? a(body) : a;
            if (reply) return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply) });
        }
        if (p.startsWith('/api/')) return route.fulfill({ status: 200, contentType: 'application/json', body: '{"success":false,"error":"mock"}' });
        const f = path.join(pages, file + (lang === 'it' ? '' : '.' + lang) + '.html');
        const html = fs.readFileSync(f, 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light').replace(/\{\{[A-Z_]+\}\}/g, 'x');
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html, headers: csp.headers(pages) });
    });
    await page.goto(BASE + '/' + file);
    return { page, seen, errors };
}

const text = (page, sel) => page.$eval(sel, el => el.textContent.replace(/\s+/g, ' ').trim());
const body = page => text(page, '#cf-body');
async function waitBody(page, re) {
    await page.waitForFunction(r => new RegExp(r).test(document.getElementById('cf-body').textContent), re.source, { timeout: 15000 });
}

(async () => {
    const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, timezoneId: 'Europe/Rome' });

    console.log('== 1. Diagnostics: the list in use, when the page opens ==');
    const checked = { ok: true, checkedAt: '2026-11-26T08:00:00Z', v4: { added: ['198.51.100.0/24'], removed: [] },
        v6: { added: [], removed: ['2c0f:f248::/32'] } };
    const a = {
        cf_intervals: status(),
        cf_check: status({ source: 'cloudflare.com', updatedAt: '2026-11-26T08:00:00Z', v4: V4.concat(['198.51.100.0/24']), v6: V6.slice(0, 6),
            last: checked, changed: true }),
    };
    let { page, seen } = await open(ctx, 'diagnostics', 'en', a);
    await waitBody(page, /compiled into the panel/);
    let b = await body(page);
    check('not checked yet, and the ranges written in the code, lined up on 2026-09-02',
        b.includes(EN['cfi.neverChecked']) && b.includes('lined up by hand on 2026-09-02'));
    check('the list in use: 15 IPv4 and 7 IPv6 ranges, one badge each',
        b.includes('Cloudflare IPv4 (15)') && b.includes('Cloudflare IPv6 (7)') && (await page.$$('#cf-body .badge')).length === 22);
    check('read without the network: the page asked only cf_intervals', seen.filter(x => /^cf_/.test(x.action)).map(x => x.action).join() === 'cf_intervals');
    check('the panel\'s port only from Cloudflare, said in words', await text(page, '#panel-port-state')
        === fill(EN['cfi.panelPort.cloudflare'], { port: 2096, name: 'panel.example.com' }));
    check('  the switch on, and usable', await page.isChecked('#panel-port-cloudflare') && !(await page.isDisabled('#panel-port-cloudflare')));
    check('  the way back from the terminal is written under it', (await text(page, '#panel-port-hint')).includes('--panel-port everyone'));
    if (shots) await page.locator('#cf-body').locator('xpath=ancestor::div[contains(@class,"card")][1]').screenshot({ path: shots + '/cloudflare-card-open.png' });

    console.log('\n== 2. Check now ==');
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /Updated from Cloudflare/);
    b = await body(page);
    check('updated: how many ranges added and removed', b.includes(fill(EN['cfi.updated'], { added: 1, removed: 1 })));
    check('  which ones, family by family', b.includes('Added: IPv4') && b.includes('198.51.100.0/24') && b.includes('Removed: IPv6')
        && b.includes('2c0f:f248::/32'));
    check('  and the list in use is Cloudflare\'s, taken on a date', b.includes('comes from Cloudflare\'s official lists, taken on'));
    check('  pf goes by it too', b.includes(EN['cfi.inForce']) && !b.includes('Not everything on the server'));
    await page.close();

    // Until 27/12/2026 a list pf had refused was said "in use" there too.
    const refusal = "pf's table NOT replaced (pfctl: Cannot allocate memory.)";
    a.cf_check = Object.assign({}, a.cf_check, { behind: refusal });
    a.cf_intervals = status({ behind: refusal });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    check('pf did not take the last list: said when the page opens', (await body(page)).includes(fill(EN['cfi.behind'], { what: refusal })));
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /Updated from Cloudflare/);
    b = await body(page);
    check('  and after a check: the list taken, who did not take it, and not "pf now uses it"', b.includes(fill(EN['cfi.behind'], { what: refusal }))
        && !b.includes(EN['cfi.inForce']));
    a.cf_intervals = status();
    await page.close();

    a.cf_check = status({ last: { ok: false, checkedAt: '2026-11-26T08:00:00Z', error: 'network', url: 'https://www.cloudflare.com/ips-v4',
        detail: 'HttpTimeoutException: request timed out' } });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /could not be read/);
    b = await body(page);
    check('could not read: says so, with the reason in words, and the list stays', b.includes(fill(EN['cfi.error.network'],
        { url: 'https://www.cloudflare.com/ips-v4', detail: 'HttpTimeoutException: request timed out' })) && b.includes('stays as it is')
        && b.includes('Cloudflare IPv4 (15)'));
    await page.close();

    a.cf_check = status({ last: { ok: true, checkedAt: '2026-11-26T08:00:00Z', refused: 'too_wide_v4', v4: { added: ['10.0.0.0/8'], removed: [] },
        v6: { added: [], removed: [] } } });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /NOT taken/);
    b = await body(page);
    check('a range far too wide: NOT taken, the reason in words', b.includes(fill(EN['cfi.refused.tooWide'], { family: 'IPv4' })));
    check('  and nothing to take: a broken answer never is', !(await page.$('button[data-on-click="cfAccept()"]')));
    await page.close();

    const half = { ok: true, checkedAt: '2026-11-26T08:00:00Z', refused: 'half_gone_v4', v4: { added: [], removed: V4.slice(6) },
        v6: { added: [], removed: [] } };
    a.cf_check = status({ last: half, pending: true });
    a.cf_accept = status({ v4: V4.slice(0, 6), source: 'cloudflare.com', updatedAt: '2026-11-26T09:00:00Z', changed: true, taken: true,
        last: { ok: true, checkedAt: '2026-11-26T08:00:00Z', takenAt: '2026-11-26T09:00:00Z', v4: { added: [], removed: V4.slice(6) }, v6: { added: [], removed: [] } } });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /NOT taken/);
    b = await body(page);
    check('more than half of the IPv4 ranges gone: NOT taken, the reason in words', b.includes(fill(EN['cfi.refused.halfGone'], { family: 'IPv4' })));
    check('  what the new lists would remove, so a person can look', b.includes('Removed: IPv4') && b.includes(V4[14]));
    check('  and the button to take them, with what it means', b.includes(EN['cfi.pending']) && !!(await page.$('button[data-on-click="cfAccept()"]')));
    if (shots) await page.locator('#cf-body').screenshot({ path: shots + '/cloudflare-card-pending.png' });
    await page.click('button[data-on-click="cfAccept()"]');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    check('a confirmation in the panel\'s window first', (await text(page, '#panelAskModal')).includes(EN['cfi.takeConfirm']));
    await page.click('#panelAskGo');
    await waitBody(page, /new lists taken/);
    b = await body(page);
    check('taken: how many removed, and the list in use is the new one (6 IPv4)',
        b.includes(fill(EN['cfi.taken'], { added: 0, removed: 9 })) && b.includes('Cloudflare IPv4 (6)'));
    check('  the page asked cf_accept once', seen.filter(x => x.action === 'cf_accept').length === 1);
    await page.close();

    console.log('\n== 3. The switch ==');
    a.panel_port_from = body => Object.assign({}, PORT, { from: body.from, cloudflareOnly: body.from !== 'everyone' });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    await page.click('#panel-port-cloudflare');
    await page.waitForFunction(() => /by your choice/.test(document.getElementById('panel-port-state').textContent), null, { timeout: 10000 });
    check('off: every address, by your choice, and the switch off', await text(page, '#panel-port-state')
        === fill(EN['cfi.panelPort.everyone'], { port: 2096 }) && !(await page.isChecked('#panel-port-cloudflare')));
    check('  the request said everyone', seen.some(x => x.action === 'panel_port_from' && x.from === 'everyone'));
    await page.click('#panel-port-cloudflare');
    await page.waitForFunction(() => /Only Cloudflare/.test(document.getElementById('panel-port-state').textContent), null, { timeout: 10000 });
    check('on again: only Cloudflare', await page.isChecked('#panel-port-cloudflare'));
    a.panel_port_from = { success: false, error: 'the choice could not be saved' };
    await page.click('#panel-port-cloudflare');
    await page.waitForFunction(() => /could not be saved/.test(document.getElementById('panel-port-state').textContent), null, { timeout: 10000 });
    check('an error: said, and the switch goes back as it was', await page.isChecked('#panel-port-cloudflare')
        && !(await page.isDisabled('#panel-port-cloudflare')));
    await page.close();

    a.cf_intervals = status({ panelPort: Object.assign({}, PORT, { viaCloudflare: false, cloudflareOnly: false }) });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    check('a name that does not go through Cloudflare: open to everyone, and why', await text(page, '#panel-port-state')
        === fill(EN['cfi.panelPort.notVia'], { port: 2096, name: 'panel.example.com' }) && await page.isChecked('#panel-port-cloudflare'));
    await page.close();
    a.cf_intervals = status({ panelPort: Object.assign({}, PORT, { viaCloudflare: false, resolved: false, cloudflareOnly: false }) });
    ({ page, seen } = await open(ctx, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    check('a name that cannot be resolved now: said so, not "it does not go through Cloudflare"', await text(page, '#panel-port-state')
        === fill(EN['cfi.panelPort.unresolved'], { port: 2096, name: 'panel.example.com' }));
    await page.close();

    console.log('\n== 4. Home ==');
    a.cf_intervals = status({ source: 'cloudflare.com', updatedAt: '2026-11-26T08:00:00Z', last: { ok: true, checkedAt: '2026-11-26T08:00:00Z' } });
    ({ page, seen } = await open(ctx, 'home', 'en', a));
    await page.waitForSelector('#home-trust button', { timeout: 15000 });
    check('a button, and nothing asked before it is pressed', seen.every(x => !/^cf_/.test(x.action)));
    await page.click('#home-trust button');
    await page.waitForSelector('#home-trust .alert', { timeout: 15000 });
    let h = await text(page, '#home-trust');
    check('the list in use and its last check', /^The panel recognizes 15 IPv4 and 7 IPv6 ranges as Cloudflare, kept up to date by itself: last check .*2026/.test(h)
        && !!(await page.$('#home-trust a[href="/diagnostics#cf-body"]')));
    await page.close();
    a.cf_intervals = status({ last: half, pending: true });
    ({ page, seen } = await open(ctx, 'home', 'en', a));
    await page.waitForSelector('#home-trust button', { timeout: 15000 });
    await page.click('#home-trust button');
    await page.waitForSelector('#home-trust .alert', { timeout: 15000 });
    h = await text(page, '#home-trust');
    check('a refused check: said, in a warning', /did NOT take/.test(h) && !!(await page.$('#home-trust .alert-warning')));
    await page.close();

    console.log('\n== 5. Italian, a phone, the policy ==');
    a.cf_intervals = status();
    ({ page, seen } = await open(ctx, 'diagnostics', 'it', a));
    await waitBody(page, /compilato/);
    check('in Italian: the texts of it.json', await text(page, '#panel-port-state') === fill(IT['cfi.panelPort.cloudflare'], { port: 2096, name: 'panel.example.com' })
        && (await body(page)).includes(IT['cfi.neverChecked']));
    await page.close();
    const phone = await browser.newContext({ viewport: { width: 375, height: 800 }, timezoneId: 'Europe/Rome' });
    a.cf_check = status({ last: half, pending: true });
    ({ page, seen } = await open(phone, 'diagnostics', 'en', a));
    await waitBody(page, /compiled/);
    await page.click('button[data-on-click="cfCheck()"]');
    await waitBody(page, /NOT taken/);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    check('at 375 px no horizontal scrolling, with the lists and the button (' + wide + ' px)', wide <= 0);
    if (shots) await page.screenshot({ path: shots + '/cloudflare-card-375.png', fullPage: false });
    const all = ERRORS;
    check('no policy violation, no page error' + (all.length ? ': ' + all.join(' | ') : ''), all.length === 0);

    await browser.close();
    console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' CHECKS FAILED');
    process.exit(failed === 0 ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
