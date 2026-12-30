// "Changed by hand" on the Diagnostics page, and its line on the Home, in Chromium, in English and in Italian, with the panel's
// answers simulated: what is written there beside what the panel would write, both as text; "leave mine" and "use the panel's",
// with its confirmation, the copy it names, a refusal; nothing changed by hand; long files; 320 px.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/by-hand-browser-test.js $D [folder for the pictures]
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

let lang = 'en', items = [], answer = null, statusFails = false;
const calls = [];
const ITEM = { id: 'vrfy', where: '/usr/local/etc/postfix/main.cf', kept: false, gone: false, yours: ['disable_vrfy_command = no'], panels: ['disable_vrfy_command = yes'] };

async function serve(route) {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    const json = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    if (p === '/diagnostics' || p === '/home') {
        const html = fs.readFileSync(path.join(pages, p.slice(1) + (lang === 'en' ? '.en.html' : '.html')), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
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
    if (p === '/api/updates' && req.method() === 'POST') {
        const body = JSON.parse(req.postData());
        if (body.action === 'hand_status') return json(statusFails ? { success: false, error: 'not <b>read</b>' } : { success: true, items: items });
        if (body.action === 'hand_choose') { calls.push(body); return json(answer()); }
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
        const state = page.locator('#by-hand-state'), list = page.locator('#by-hand-list'), kept = page.locator('#by-hand-kept-box');
        const until = async f => { for (let i = 0; i < 100; i++) { if (await f()) return true; await page.waitForTimeout(50); } return false; };
        const has = (where, words) => until(async () => (await where.innerText()).includes(words));
        const open = async (values, words) => { items = values; await page.goto(BASE + '/diagnostics'); return has(state, words); };
        const picture = async name => { if (pictures) await page.locator('#by-hand').screenshot({ path: path.join(pictures, 'by-hand-' + name + '-' + lang + '.png') }); };

        check('nothing changed by hand: said, no list', await open([], T['byHand.none']) && await list.locator('button').count() === 0 && await kept.isHidden());

        const what = T['hand.vrfy'], evil = '<img src=x onerror=alert(1)> = <b>mine</b>';
        const one = { ...ITEM, what: what }, two = { id: 'filters-12', where: '/var/vmail/sieve/example.net/anna/panel.sieve', kept: false, gone: true, what: T['hand.filters'], yours: [], panels: ['keep;'] };
        const many = { id: 'nginx', where: '/usr/local/etc/nginx/nginx.conf', kept: false, gone: false, what: T['hand.nginx'], yours: [evil].concat(Array.from({ length: 59 }, (_, i) => 'line ' + i)), panels: [] };
        check('three things: how many, and that they stay as they are', await open([one, two, many], say('byHand.some.other', { n: 3 })));
        const first = list.locator('> div').nth(0), second = list.locator('> div').nth(1), third = list.locator('> div').nth(2);
        const words = await first.innerText();
        check('  what it is for, where it is, the two texts', words.includes(what) && words.includes(ITEM.where) && words.includes('disable_vrfy_command = no') && words.includes('disable_vrfy_command = yes')
            && words.includes(T['byHand.yours']) && words.includes(T['byHand.panels']));
        check('  one taken away: said', (await second.innerText()).includes(T['byHand.gone']));
        check('  what is written there is shown as text', (await third.innerText()).includes(evil) && await third.locator('img, b').count() === 0);
        check('  a long one is cut, and says of how much; the panel would only take away', (await third.innerText()).includes(say('byHand.more.other', { n: 20 }))
            && (await third.innerText()).includes(T['byHand.takesAway']));
        await picture('three');

        calls.length = 0;
        answer = () => { items = [{ ...one, kept: true }, two, many]; return { success: true, copy: '' }; };
        await first.getByRole('button', { name: T['byHand.leave'] }).click();
        check('"leave mine": asked of the server, no confirmation needed, one less', await has(state, say('byHand.some.other', { n: 2 })) && await has(state, T['byHand.left'])
            && calls.length === 1 && calls[0].id === 'vrfy' && calls[0].text === 'mine' && 'csrf_token' in calls[0]);
        check('  it is among the ones left, with only the other button', await kept.isVisible() && (await page.locator('#by-hand-kept-title').innerText()) === T['byHand.kept.one']
            && await page.locator('#by-hand-kept button').count() === 1);

        const dialog = page.locator('.modal.show');
        calls.length = 0;
        await first.getByRole('button', { name: T['byHand.use'] }).click();
        check('"use the panel\'s" asks first, naming the file', await until(async () => await dialog.count() === 1) && await has(dialog, two.where));
        await dialog.getByRole('button', { name: T['common.cancel'], exact: true }).click();
        check('  no: nothing asked of the server', await until(async () => await dialog.count() === 0) && calls.length === 0);
        answer = () => ({ success: false, error: 'the service <i>did not</i> start' });
        await first.getByRole('button', { name: T['byHand.use'] }).click();
        await until(async () => await dialog.count() === 1);
        await dialog.getByRole('button', { name: T['byHand.use'] }).click();
        check('  refused: why, as text, and the buttons are there again', await has(first, 'the service <i>did not</i> start') && await first.locator('button').first().isEnabled());
        await until(async () => await dialog.count() === 0);
        answer = () => { items = [{ ...one, kept: true }]; return { success: true, copy: '/var/db/daemoxcp-mail/by-hand/20261229-120000-filters-12' }; };
        await first.getByRole('button', { name: T['byHand.use'] }).click();
        await until(async () => await dialog.count() === 1);
        await dialog.getByRole('button', { name: T['byHand.use'] }).click();
        check('  done: said, with the copy of what was there', await has(state, say('byHand.usedCopy', { copy: '/var/db/daemoxcp-mail/by-hand/20261229-120000-filters-12' }))
            && await has(state, T['byHand.noOther']) && calls.length === 2 && calls.every(c => c.id === 'filters-12' && c.text === 'panel'));
        await until(async () => await dialog.count() === 0);

        const target = '/usr/local/dotfiles/<i>one</i>.conf';
        await open([{ ...one, link: target }], T['byHand.some.one']);
        check('a link of theirs: where it leads, as text', (await first.innerText()).includes(ITEM.where + ', ' + T['byHand.link'] + ' ' + target));
        await first.getByRole('button', { name: T['byHand.use'] }).click();
        await until(async () => await dialog.count() === 1);
        check('  the question says that the link goes, and their file stays', await has(dialog, say('byHand.useLink', { to: target })));
        await dialog.getByRole('button', { name: T['common.cancel'], exact: true }).click();
        await until(async () => await dialog.count() === 0);
        await open([{ ...one, link: target, folder: true }], T['byHand.some.one']);
        await first.getByRole('button', { name: T['byHand.use'] }).click();
        await until(async () => await dialog.count() === 1);
        check('  the folder is the link: the question says that their file is written, after a copy', await has(dialog, say('byHand.useFolder', { to: target }))
            && !(await dialog.innerText()).includes(say('byHand.useLink', { to: target })));
        await dialog.getByRole('button', { name: T['common.cancel'], exact: true }).click();
        await until(async () => await dialog.count() === 0);

        await open([one, many], say('byHand.some.other', { n: 2 }));
        await page.setViewportSize({ width: 320, height: 900 });
        check('no sideways scroll at 320 px', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
        await picture('320');
        await page.setViewportSize({ width: 1366, height: 1000 });
        statusFails = true;
        check('the server does not say: why, as text', await open([], 'not <b>read</b>'));
        statusFails = false;

        const home = page.locator('#home-by-hand');
        items = [one, two, { ...many, kept: true }];
        await page.goto(BASE + '/home');
        check('the Home says how many, without the ones left, and leads to the card', await has(home, say('hs.byHand.other', { n: 2 }))
            && await home.locator('a').getAttribute('href') === '/diagnostics#by-hand');
        items = [{ ...one, kept: true }];
        await page.goto(BASE + '/home');
        await page.waitForTimeout(500);
        check('  and nothing when all were left so', (await home.innerText()).trim() === '');
        check('no page errors' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
        await ctx.close();
    }
    await browser.close();
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
