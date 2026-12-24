// "Check the installation" (Diagnostics page) and "Who can open this panel" (Settings page) in Chromium with a simulated
// server and the panel's Content-Security-Policy, in both languages: the list of the installation, the rule for
// Cloudflare written from the addresses, every wrong address refused with its own words, the copy, the check from
// outside; on a phone nothing goes out of the screen. The same checks as DaemoxCP Web's.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/panel-door-browser-test.js $D [screenshot-folder]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2];
const shots = process.argv[3];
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

let door, outside, report;
const requests = [];
function fresh() {
    requests.length = 0;
    door = { success: true, name: 'panel.example.net', named: true, port: '2096', address: '198.51.100.7',
        server: ['203.0.113.10', '2001:db8::10'], shared: false };
    outside = { success: true, answer: 'CLOSED', state: 'ok', text: 'Strangers get the block page.' + XSS, fix: '' };
    report = { success: true, wrong: 1, look: 1, summary: '1 thing to fix, 1 to look at.' + XSS, items: [
        { id: 'system', state: 'ok', title: 'Server', text: 'FreeBSD 15.1.', fix: 'not to be shown' },
        { id: 'name', state: 'wrong', title: 'Name', text: 'No name.' + XSS, fix: 'Give it a name.' + XSS },
        { id: 'pf', state: 'look', title: 'Firewall', text: 'Not running.', fix: 'Turn it on.' },
        { id: 'boot', state: 'unknown', title: 'Restart', text: 'Not known.', fix: '' }] };
}
function json(route, body, status) { return route.fulfill({ status: status || 200, contentType: 'application/json', body: JSON.stringify(body) }); }
async function serve(route) {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (p.startsWith('/assets/')) return csp.asset(route, pages, p);
    if (p === '/diagnostics' || p === '/settings') {
        const file = p.slice(1) + (LANG === 'it' ? '' : '.' + LANG);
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
    if (p === '/api/panel-door') {
        requests.push(Object.assign({ path: p, method: req.method(), query: new URL(req.url()).search }, { body: body }));
        return json(route, req.method() === 'GET' ? door : body.action === 'check' ? outside : { success: false, error: 'not in this test' });
    }
    if (p === '/api/updates' && body.action === 'install_check') {
        requests.push({ path: p, method: req.method(), body: body });
        return json(route, report);
    }
    return json(route, p.startsWith('/api/') ? { success: false, error: 'mock' } : { success: true });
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
        await ctx.grantPermissions([]);
        await ctx.route('**/*', serve);
        const page = await ctx.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));
        csp.watch(page, errors);
        const text = sel => page.locator(sel).innerText();
        const fits = async what => {
            const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            check(where + ': ' + what + ': nothing out of the screen', over <= 0, over + ' px');
        };

        // ----- the Diagnostics page -----
        await page.goto(BASE + '/diagnostics');
        check(where + ': the installation is not looked at by itself', !requests.some(r => r.body.action === 'install_check'));
        await page.click('[data-on-click="installCheck()"]');
        await page.waitForSelector('#install-check-list li');
        const rows = await page.locator('#install-check-list li').allInnerTexts();
        check(where + ': one row for each thing', rows.length === 4, rows.join(' | '));
        check(where + ': the states are said in words', ['ok', 'wrong', 'look', 'unknown'].every((s, i) => rows[i].includes(say('installCheck.state.' + s))), rows.join(' | '));
        check(where + ': what to do under what is not right, and only there', !rows[0].includes('not to be shown') && rows[1].includes('Give it a name.')
            && rows[2].includes('Turn it on.') && !rows[3].includes(say('installCheck.fix')));
        check(where + ': the summary first, in red when something is to fix', (await text('#install-check-summary .alert-danger')).includes('1 thing to fix'));
        check(where + ': only the summary is announced', await page.locator('#install-check-list').getAttribute('aria-live') === null
            && await page.locator('#install-check-summary').getAttribute('aria-live') === 'polite');
        await fits('the installation');
        const cut = await page.$$eval('#install-check-list li, #install-check-list li p, #install-check-summary .alert', els => els.filter(e => e.scrollWidth > e.clientWidth + 1 || e.getBoundingClientRect().right > document.documentElement.clientWidth).map(e => e.innerText.slice(0, 40)));
        check(where + ': a long word goes to the next line, nothing is cut', cut.length === 0, cut.join(' | '));
        if (shots) await page.locator('#installCheckTitle').locator('xpath=ancestor::section[1]').screenshot({ path: path.join(shots, 'install-check-' + lang + (wide ? '' : '-phone') + '.png') });
        report = { success: false, error: 'The check is already running.' };
        await page.click('[data-on-click="installCheck()"]');
        const said = part => page.waitForFunction(x => [...document.querySelectorAll('.alert-danger[role="alert"]')].some(n => n.innerText.includes(x)), part, { timeout: 5000 }).then(() => true, () => false);
        check(where + ': a refusal is said, and no old list stays under it', await said('already running')
            && await page.locator('#install-check-list li').count() === 0 && await page.locator('#install-check-summary').innerText() === '');

        // ----- the Settings page -----
        await page.goto(BASE + '/settings');
        await page.waitForSelector('#door-body:not([hidden])');
        const rule = () => text('#door-rule');
        check(where + ': the address you are at is there, and said so', (await text('#door-list')).includes('198.51.100.7') && (await text('#door-list')).includes(say('door.here')));
        check(where + ': the rule for the whole domain is proposed', await page.isChecked('#door-scope-domain') && await rule() === '(not ip.src in {198.51.100.7})', await rule());
        const refused = async (value, key) => {
            await page.fill('#door-address', value);
            await page.click('[data-on-click="doorAdd()"]');
            check(where + ': refused "' + value + '"', await text('#door-address-error') === say('door.error.' + key)
                && await page.getAttribute('#door-address', 'aria-invalid') === 'true', await text('#door-address-error'));
        };
        for (const v of ['', 'home', '198.51.100', '198.51.100.300', '198.51.100.7/33', '198.51.100.7/a', '1/2/3', '2001:db8::1::2', '2001:db8::1/129', 'fe80::1%en0', '198.51.100.7;', '};true or (', '2001:db8:1:2:3:4:5:6:7'])
            await refused(v, 'bad');
        for (const v of ['192.168.1.20', '10.0.0.4', '172.16.3.1', '172.31.255.1', '127.0.0.1', '169.254.3.3', '100.64.0.9', '0.0.0.0', '224.0.0.1', 'fe80::1', 'fd12:3456::1', '::1', '::'])
            await refused(v, 'home');
        for (const v of ['198.51.100.7/8', '198.51.0.0/15', '2001:db8::/20']) await refused(v, 'wide');
        await refused('198.51.100.7', 'twice');
        await refused('198.51.100.7/32', 'twice');
        check(where + ': nothing refused got in', await rule() === '(not ip.src in {198.51.100.7})', await rule());
        const add = async v => { await page.fill('#door-address', v); await page.press('#door-address', 'Enter'); };
        await add(' 2001:0DB8:1:2:aaaa:bbbb:cccc:dddd ');
        check(where + ': an IPv6 address is taken with its network', await rule() === '(not ip.src in {198.51.100.7 2001:db8:1:2::/64})', await rule());
        check(where + ': the field is empty again, without an error', await page.inputValue('#door-address') === '' && await text('#door-address-error') === '');
        await refused('2001:db8:1:2::99', 'twice');
        await add('203.0.113.0/24');
        await add('2001:db8:ff00:1200::/56');
        await add('2001:db8:9::1/128');
        check(where + ': networks and a single IPv6 address as they were given', await rule()
            === '(not ip.src in {198.51.100.7 2001:db8:1:2::/64 203.0.113.0/24 2001:db8:ff00:1200::/56 2001:db8:9::1})', await rule());
        await page.check('#door-scope-name');
        const dots = await page.evaluate(() => ['domain', 'name'].map(x => document.getElementById('door-scope-' + x).getBoundingClientRect().left));
        check(where + ': the two choices one under the other', dots[0] === dots[1], dots.join(' '));
        check(where + ': the panel\'s name only, with its port too', (await rule()).startsWith('(http.host in {"panel.example.net" "panel.example.net:2096"} and not ip.src in {198.51.100.7 '), await rule());
        await page.check('#door-scope-domain');
        for (let i = 0; i < 3; i++) await page.locator('[data-on-click^="doorRemove("]').last().click();
        check(where + ': taken away one by one', await rule() === '(not ip.src in {198.51.100.7 2001:db8:1:2::/64})', await rule());
        check(where + ': no warning while you are in the list', await page.isHidden('#door-without-you'));
        check(where + ': the remove buttons say which address', await page.locator('[data-on-click^="doorRemove("]').first().getAttribute('aria-label') === say('door.removeOne', { address: '198.51.100.7' }));
        await page.locator('[data-on-click^="doorRemove("]').first().click();
        check(where + ': without your own address it warns you', await page.isVisible('#door-without-you'));
        await page.locator('[data-on-click^="doorRemove("]').first().click();
        check(where + ': no address, no rule to copy', await page.isDisabled('#door-copy') && await rule() === say('door.ruleNone'));
        await add('198.51.100.7');
        check(where + ': your own address added again is recognised', (await text('#door-list')).includes(say('door.here')) && await page.isHidden('#door-without-you'));
        await page.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async v => { window.copied = v; } } }); });
        await page.click('#door-copy');
        check(where + ': the rule is copied as it is', await page.evaluate(() => window.copied) === '(not ip.src in {198.51.100.7})' && await text('#door-copied') === say('door.copied'));
        await page.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('no'); } } }); });
        await page.click('#door-copy');
        check(where + ': without the clipboard it is selected', await page.evaluate(() => String(window.getSelection())) === '(not ip.src in {198.51.100.7})' && await text('#door-copied') === say('door.copyFailed'));
        check(where + ': the command by the server\'s address', (await text('#door-direct-command')).includes('https://203.0.113.10:2096/'));
        await page.click('[data-on-click="doorCheck()"]');
        await page.waitForSelector('#door-result .alert-success');
        check(where + ': closed to strangers, in green', (await text('#door-result')).includes('Strangers get the block page.'));
        outside = { success: true, answer: 'OPEN', state: 'look', text: 'Everyone sees the sign-in page.', fix: 'Copy the rule.' };
        await page.click('[data-on-click="doorCheck()"]');
        await page.waitForSelector('#door-result .alert-warning');
        check(where + ': open to everyone, with what to do', (await text('#door-result')).includes('Copy the rule.'));
        outside = { success: false, error: 'Too many checks.' };
        await page.click('[data-on-click="doorCheck()"]');
        check(where + ': a refusal is said', await said('Too many checks.') && await text('#door-result') === '');
        check(where + ': the addresses never leave the page', requests.filter(r => r.path === '/api/panel-door')
            .every(r => r.query === '' && Object.keys(r.body).every(k => k === 'action')) && requests.some(r => r.body.action === 'check'));
        await fits('who can open this panel');
        if (shots) await page.locator('#door-title').locator('xpath=ancestor::section[1]').screenshot({ path: path.join(shots, 'panel-door-' + lang + (wide ? '' : '-phone') + '.png') });

        // A shared domain, an address of the local network, IPv6 only, no name.
        door = Object.assign({}, door, { shared: true, address: '192.168.1.20', server: ['2001:db8::10'] });
        await page.goto(BASE + '/settings');
        await page.waitForSelector('#door-body:not([hidden])');
        check(where + ': sites in the same domain: the panel\'s name only', await page.isChecked('#door-scope-name') && await page.isVisible('#door-shared'));
        check(where + ': an address of the local network is not proposed', await page.isDisabled('#door-copy') && await page.locator('#door-list li').count() === 0);
        check(where + ': a server with IPv6 only', (await text('#door-direct-command')).includes('https://[2001:db8::10]:2096/'));
        door = Object.assign({}, door, { name: '', named: false, server: [] });
        await page.goto(BASE + '/settings');
        await page.waitForSelector('#door-no-name:not([hidden])');
        check(where + ': without a name it says to give one, and no rule', await page.isHidden('#door-body'));
        door = { success: false, error: 'Not allowed.' };
        await page.goto(BASE + '/settings');
        check(where + ': a state refused is said', await said('Not allowed.') && await page.isHidden('#door-body'));

        check(where + ': the server\'s words are never HTML', !(await page.evaluate(() => window.injected)));
        check(where + ': no error in the pages, nothing refused by the policy', errors.length === 0, errors.join(' | '));
        await ctx.close();
    }
    await browser.close();
    console.log(failed ? failed + ' FAILED' : 'ALL OK');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
