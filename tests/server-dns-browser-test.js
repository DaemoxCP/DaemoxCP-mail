// "The server's DNS" (Diagnostics page) in Chromium, in both languages, on a computer and on a phone: whom the server asks now, the
// choices with their words, the field for the addresses only with the choice that wants them, the change asked with its kind
// and nothing else, the steps while it is at work, how it ended with every check, a change that went back, a refusal, a
// server that goes silent for a while, a resolver that is somebody else's, the keyboard alone.
//
// Usage (from the project root): as server-time-browser-test.js.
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

let state, answer, steps, last, silent;
const asked = [];
function fresh() {
    asked.length = 0;
    steps = [];
    silent = 0;
    last = null;
    answer = null;
    state = { success: true, signed: false, customText: 'One to three addresses.', customUsed: false, now: { kind: 'network', name: 'The network\'s', servers: ['192.0.2.1'], encrypted: false, line: 'the network\'s: 192.0.2.1' + XSS },
        options: [{ kind: 'own', name: 'The server itself', servers: [], encrypted: false, text: 'It asks whoever publishes each name.', used: false },
            { kind: 'cloudflare', name: 'Cloudflare', servers: ['1.1.1.1', '1.0.0.1'], encrypted: true, text: 'Encrypted.', used: false },
            { kind: 'network', name: 'The network\'s', servers: ['192.0.2.1'], encrypted: false, text: 'As the provider gives it.' + XSS, used: true }] };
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
    if (body.action === 'dns_status') {
        if (silent > 0) { silent--; return route.abort(); }
        if (steps.length) return json(route, { ...state, step: steps.shift() });
        return json(route, last ? { ...state, last } : state);
    }
    if (body.action === 'dns_change' || body.action === 'dns_check') {
        asked.push(body);
        return json(route, answer || { success: true, step: 'Beginning' + XSS });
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
        await page.waitForSelector('#dns-kind-network');
        const text = s => page.locator(s).innerText();
        const only = o => Object.keys(o).filter(k => !['action', 'kind', 'servers', 'csrf_token'].includes(k)).length === 0;
        check(where + ': whom it asks now, and that nobody checks the signatures', (await text('#dns-now')) === say('serverDns.now', { dns: state.now.line }) + ' ' + say('serverDns.signedNot'));
        const lines = await page.$$eval('#dns-options .form-check', o => o.map(x => x.innerText.replace(/\s+/g, ' ').trim()));
        check(where + ': each choice with its addresses and its words, the last for addresses of one\'s own', lines.length === 4 && lines[1].startsWith('Cloudflare (1.1.1.1, 1.0.0.1)')
            && lines[2].includes(XSS) && lines[3].startsWith(say('serverDns.custom')), lines.join(' | '));
        check(where + ': the one of now marked and chosen, itself recommended', lines[2].includes(say('dns.current')) && await page.isChecked('#dns-kind-network') && lines[0].includes(say('dns.recommended')));
        check(where + ': no field for the addresses until they are wanted', !await page.isVisible('#dns-servers'));
        // The keyboard alone: the arrows go through the choices, Tab to the button, Enter.
        await page.focus('#dns-kind-network');
        await page.keyboard.press('ArrowDown');
        check(where + ': the last choice opens the field', await page.isVisible('#dns-servers') && await page.isChecked('#dns-kind-custom'));
        await page.keyboard.press('ArrowUp');
        await page.keyboard.press('ArrowUp');
        check(where + ': another closes it', !await page.isVisible('#dns-servers') && await page.isChecked('#dns-kind-cloudflare') && asked.length === 0);
        steps = ['Looking at Cloudflare', 'Checking' + XSS];
        const after = { ...state, signed: true, options: state.options.map(o => ({ ...o, used: o.kind === 'cloudflare' })), now: { kind: 'cloudflare', name: 'Cloudflare', servers: ['1.1.1.1', '1.0.0.1'], encrypted: true, line: 'Cloudflare: 1.1.1.1, 1.0.0.1' } };
        last = { done: true, text: 'The server asks Cloudflare.', checks: [{ state: 'ok', text: 'Names are found.' }, { state: 'note', text: 'A note.' + XSS }] };
        await page.keyboard.press('Tab');
        await page.keyboard.press('Enter');
        await page.waitForFunction(() => document.getElementById('dns-result').innerText.includes('Checking'), null, { timeout: 6000 });
        check(where + ': at work: the step, and no second change meanwhile', await page.isDisabled('#dns-change') && await page.isDisabled('#dns-check'));
        state = after;
        await page.waitForSelector('#dns-result .alert-success');
        check(where + ': asked once, by its kind, nothing else with it', asked.length === 1 && asked[0].action === 'dns_change' && asked[0].kind === 'cloudflare' && asked[0].servers === '' && only(asked[0]), JSON.stringify(asked));
        const said = await text('#dns-result');
        check(where + ': how it ended, with each check, and the line of now', said.includes(last.text) && said.includes('Names are found.') && said.includes('A note.' + XSS)
            && (await text('#dns-now')) === say('serverDns.now', { dns: state.now.line }) + ' ' + say('serverDns.signed') && await page.isChecked('#dns-kind-cloudflare') && await page.isEnabled('#dns-change'));
        await page.check('#dns-kind-custom');
        await page.fill('#dns-servers', '198.51.100.53');
        silent = 2;
        last = { done: false, text: 'It does not work: back to Cloudflare.', checks: [{ state: 'bad', text: 'No name was found.' }] };
        await page.click('#dns-change');
        await page.waitForSelector('#dns-result .alert-danger', { timeout: 15000 });
        check(where + ': addresses of one\'s own; the server silent for a while is waited for; gone back, with why', asked[1].kind === 'custom' && asked[1].servers === '198.51.100.53'
            && (await text('#dns-result')).includes('No name was found.') && await page.isChecked('#dns-kind-cloudflare'));
        answer = { success: false, error: '"x" is not an address.' + XSS };
        await page.click('#dns-change');
        const refusal = page.locator('.alert-danger[role="alert"]', { hasText: 'is not an address' });
        await refusal.waitFor();
        check(where + ': a refusal in the server\'s words, the page still usable', (await refusal.innerText()).includes(XSS) && await page.isEnabled('#dns-change'));
        answer = null;
        last = { done: true, text: 'All is well.', checks: [{ state: 'ok', text: 'Names are found.' }] };
        await page.click('#dns-check');
        await page.waitForSelector('#dns-result .alert-success');
        check(where + ': the checks alone', asked[asked.length - 1].action === 'dns_check' && (await text('#dns-result')).includes('All is well.'));
        const wideness = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        check(where + ': nothing goes out of the screen', wideness <= 0, String(wideness));
        check(where + ': no error, nothing injected, nothing refused by the page\'s policy', errors.length === 0 && !(await page.evaluate(() => window.injected)),
            errors.join(' '));
        if (process.argv[3]) await page.locator('.card', { has: page.locator('#dns-now') }).screenshot({ path: path.join(process.argv[3], 'server-dns-' + lang + (wide ? '' : '-phone') + '.png') });
        state = { ...state, not: 'Another program answers for names here: unbound.' };
        last = null;
        await page.reload();
        await page.waitForSelector('#dns-not:visible');
        check(where + ': somebody else\'s resolver: said, nothing to change, the checks still there', !await page.isVisible('#dns-form') && !await page.isVisible('#dns-change')
            && await page.isVisible('#dns-check') && (await text('#dns-not')).includes('unbound'));
        await ctx.close();
    }
    await browser.close();
    console.log(failed ? '\n' + failed + ' FAILED' : '\nALL OK');
    process.exit(failed ? 1 : 0);
})();
