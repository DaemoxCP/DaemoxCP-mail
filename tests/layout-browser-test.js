// The frame of the mail panel pages in Chromium: the sectioned sidebar, the top bar, the panel that
// opens on a phone, the "Skip to content" link and the language menu, also on the login page.
// With three or more languages the switch is a menu: PageGenerator writes it (language-select.html) and
// the page /home3 is the home page with that menu in place of the buttons. The plural forms: the
// category Java gives (plural-categories.json) must be the one Chromium's Intl.PluralRules gives.
// The server is simulated: it serves the pages as the panel completes them (PageGenerator, Italian
// or English according to the chosen language) and answers /api/language like the panel.
//
// Usage (from the project root, after mvn package):
//   D=$(mktemp -d) && javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/content/PageGenerator.java \
//     && java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageGenerator $D >/dev/null
//   NODE_PATH=$(npm root -g) node tests/layout-browser-test.js $D [screenshot-folder]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');
const { componentFaults } = require('./component-colours');

const pages = process.argv[2];
const shots = process.argv[3];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
// The Italian page is checked against the texts of it.json, never written here.
const IT = JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'it.json'), 'utf8'));
const EN = JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'en.json'), 'utf8'));
// The language menu as Layout writes it. Whatever the panel's languages are, the pages here get the one of Italian and
// English (language-menu.xx.html), and /home3 the one of three languages.
const SWITCH = /<div class="dropdown lang-switch">[\s\S]*?<\/ul><\/div>/g;
let menuSwaps = 0;
const BASE = 'http://panel.test';
let failed = 0;
function check(what, ok) {
    console.log((ok ? '  OK   ' : '  FAILED ') + what);
    if (!ok) failed++;
}

let language = 'it';
let theme = 'auto';
const changes = [];
const PAGES = { '/home': 'home', '/home3': 'home', '/updates': 'updates', '/queue': 'queue', '/dns': 'dns', '/admins': 'admins', '/index': 'index', '/setup': 'setup' };

async function serve(route) {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (PAGES[p]) {
        const f = path.join(pages, PAGES[p] + (language === 'it' ? '' : '.' + language) + '.html');
        let html = fs.readFileSync(f, 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, theme).replace(/\{\{COLOR_SCHEME\}\}/g, theme === 'auto' ? 'light dark' : theme);
        const choice = fs.readFileSync(path.join(pages, p === '/home3' ? 'language-menu-three.html' : 'language-menu.' + language + '.html'), 'utf8');
        html = html.replace(SWITCH, () => { if (p === '/home3') menuSwaps++; return choice; });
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
    if (p === '/api/language') {
        const body = JSON.parse(req.postData() || '{}');
        changes.push(body);
        if (body.csrf_token !== 'csrf-test' || !['it', 'en'].includes(body.language)) {
            return route.fulfill({ status: 403, contentType: 'application/json', body: '{"success":false}' });
        }
        language = body.language;
        return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, language }) });
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: '{"success":false}' });
}

async function text(page, sel) { return (await page.textContent(sel)).replace(/\s+/g, ' ').trim(); }

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
    await ctx.route('**/*', serve);
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    csp.watch(page, errors);

    console.log('\n== The sidebar ==');
    await page.goto(BASE + '/home');
    const sections = await page.$$eval('.sidebar-section-title', e => e.map(x => x.textContent.trim()));
    check('four sections: ' + sections.join(', '), JSON.stringify(sections) === JSON.stringify(['nav.section.mail', 'nav.section.dns', 'nav.section.security', 'nav.section.system'].map(k => IT[k])));
    const items = await page.$$eval('.sidebar-link', e => e.map(x => x.textContent.trim()));
    check(items.length + ' items, from Home to Settings', items.length === 18 && items[0] === IT['nav.home'] && items[items.length - 1] === IT['nav.settings']);
    check('the pages no link reached before are in the menu (queue, limits, statistics, admins, diagnostics)', await page.evaluate(() =>
        ['/queue', '/ratelimits', '/statistics', '/admins', '/diagnostics'].every(h => document.querySelector('.sidebar-link[href="' + h + '"]'))));
    check('Home marked as the current page', await page.getAttribute('.sidebar-link.active', 'href') === '/home'
        && await page.getAttribute('.sidebar-link.active', 'aria-current') === 'page' && await page.locator('.sidebar-link.active').count() === 1);
    check('the sidebar is visible and fixed on the left', await page.isVisible('#sidebar')
        && await page.evaluate(() => getComputedStyle(document.getElementById('sidebar')).position) === 'fixed');
    check('the menu button is hidden on a computer', !(await page.isVisible('.topbar-toggle')));
    check('the sections are lists with their name (aria-labelledby)', await page.evaluate(() =>
        [...document.querySelectorAll('.sidebar-section ul')].every(u => document.getElementById(u.getAttribute('aria-labelledby')))));
    check('the old top menu is gone', await page.locator('nav.navbar-mail').count() === 0);
    if (shots) await page.screenshot({ path: path.join(shots, 'frame-home.png') });

    await page.goto(BASE + '/updates');
    check('Updates: active item and "System > Updates" on top', await page.getAttribute('.sidebar-link.active', 'href') === '/updates'
        && await text(page, '.topbar-title') === IT['nav.section.system'] + ' › ' + IT['nav.updates']);
    await page.goto(BASE + '/queue');
    check('Queue: "Mail > Mail queue" on top', await text(page, '.topbar-title') === IT['nav.section.mail'] + ' › ' + IT['nav.queue']);

    console.log('\n== Skip to content ==');
    await page.goto(BASE + '/dns');
    await page.keyboard.press('Tab');
    check('the first Tab reaches the skip link (' + IT['layout.skipToContent'] + ')', await page.evaluate(() => document.activeElement.textContent.trim()) === IT['layout.skipToContent']
        && await page.evaluate(() => document.activeElement.classList.contains('skip-link')));
    await page.keyboard.press('Enter');
    check('and Enter moves to the page content', await page.evaluate(() => document.activeElement.id) === 'main');

    console.log('\n== The language menu ==');
    const GLOBE = '.lang-switch .dropdown-toggle';
    const choose = async l => { await page.click(GLOBE); await page.click(`[data-set-lang="${l}"]`); };
    const ticked = () => page.$$eval('.lang-switch [aria-current="true"]', e => e.map(x => x.dataset.setLang).join(' '));
    check('Italian: the globe says it, the list is closed', await text(page, GLOBE) === IT['layout.language'] + ': ItalianoIT'
        && await page.isVisible('.lang-switch .fa-globe') && await page.isVisible('.lang-switch .lang-name') && !await page.isVisible('.lang-switch .lang-code')
        && !await page.isVisible('[data-set-lang="en"]') && await page.getAttribute('html', 'lang') === 'it');
    await page.focus(GLOBE);
    await page.keyboard.press('Enter');
    await page.keyboard.press('ArrowDown');
    check('with the keyboard: Enter opens it, the arrow goes to the first language', await page.isVisible('[data-set-lang="en"]')
        && await page.evaluate(() => document.activeElement.dataset.setLang) === 'it' && await page.getAttribute(GLOBE, 'aria-expanded') === 'true');
    check('each language in its own language, the one in use ticked and no other', await ticked() === 'it'
        && await page.$$eval('.lang-switch [data-set-lang]', e => e.map(x => x.lang + ':' + x.textContent + ':' + getComputedStyle(x.querySelector('.fa-check')).visibility).join(' ')) === 'it:Italiano:visible en:English:hidden');
    if (shots) await page.screenshot({ path: path.join(shots, 'language-menu.png') });
    await page.keyboard.press('Escape');
    check('Esc closes it and gives the focus back to the globe', !await page.isVisible('[data-set-lang="en"]')
        && await page.evaluate(() => document.activeElement.classList.contains('dropdown-toggle')));
    await Promise.all([page.waitForNavigation(), choose('en')]);
    check('the request: language and CSRF token', changes.length === 1 && changes[0].language === 'en' && changes[0].csrf_token === 'csrf-test');
    check('the page comes back in English: lang, sections, top bar, logout', await page.getAttribute('html', 'lang') === 'en'
        && JSON.stringify(await page.$$eval('.sidebar-section-title', e => e.map(x => x.textContent.trim()))) === JSON.stringify(['Mail', 'DNS and certificates', 'Security', 'System'])
        && await text(page, '.topbar-title') === 'DNS and certificates › DNS' && await text(page, '#logoutButton') === 'Log out');
    check('English ticked, the title and the footer in English', await ticked() === 'en'
        && (await page.title()) === 'DNS - DaemoxCP Mail' && (await text(page, 'footer')).replace(/( DaemoxCP \w+) \d+\.\d+\.\d+,/, '$1 {version},').includes(EN['footer.textVersion']));
    check('the script dictionary is the English one', await page.evaluate(() => window.I18N_LANG === 'en' && t('nav.updates') === 'Updates'));
    if (shots) await page.screenshot({ path: path.join(shots, 'frame-english.png') });
    await choose('en');
    await page.waitForTimeout(300);
    check('choosing the current language again sends nothing', changes.length === 1);
    await Promise.all([page.waitForNavigation(), choose('it')]);
    check('and back to Italian', await page.getAttribute('html', 'lang') === 'it' && await text(page, '.topbar-title') === IT['nav.section.dns'] + ' › ' + IT['nav.dns']);

    console.log('\n== With three languages: the same menu ==');
    menuSwaps = 0;
    await page.goto(BASE + '/home3');
    const names = await page.$$eval('.lang-switch [data-set-lang]', e => e.map(x => x.dataset.setLang + ':' + x.lang + ':' + x.textContent));
    check('one more line in the list, nothing else changes: ' + names.join(' '), menuSwaps === 1 && await ticked() === 'it'
        && names.join(' ') === 'it:it:Italiano en:en:English es:es:Español');
    await page.evaluate(() => { panelSay('danger', 'a long notice in the same corner '.repeat(4)); });
    await page.click(GLOBE);
    check('open, it is above a notice that comes out at the same corner', await page.evaluate(() => {
        const b = document.querySelector('[data-set-lang="es"]').getBoundingClientRect(), n = document.querySelector('#panelNotices .alert').getBoundingClientRect();
        return n.top < b.bottom && n.left < b.right && document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2).closest('.lang-switch') !== null;
    }));
    await page.click(GLOBE);
    const before = changes.length;
    await Promise.all([page.waitForNavigation(), choose('en')]);
    check('choosing English sends the request with the token and reloads in English', changes.length === before + 1
        && changes[before].language === 'en' && changes[before].csrf_token === 'csrf-test' && await page.getAttribute('html', 'lang') === 'en');
    await choose('es');
    await page.waitForSelector('#panelNotices [role=alert]');
    check('a language the server refuses: the error, in a notice the screen reader reads', changes.length === before + 2
        && (await text(page, '#panelNotices [role=alert]')).includes(EN['layout.languageError']) && await page.getAttribute('html', 'lang') === 'en');
    language = 'it';

    console.log('\n== Plural forms ==');
    const javaPlurals = JSON.parse(fs.readFileSync(path.join(pages, 'plural-categories.json'), 'utf8'));
    const pluralLangs = Object.keys(javaPlurals);
    const differences = await page.evaluate(table => {
        const out = [];
        for (const lang of Object.keys(table)) {
            const rules = new Intl.PluralRules(lang);
            for (const n of Object.keys(table[lang])) {
                const browser = rules.select(Number(n));
                if (browser !== table[lang][n]) out.push(lang + ' ' + n + ': Java ' + table[lang][n] + ', browser ' + browser);
            }
        }
        return out;
    }, javaPlurals);
    check(pluralLangs.length + ' languages, ' + Object.keys(javaPlurals.it || {}).length + ' numbers each: Java gives the plural form the browser gives'
        + (differences.length ? ': ' + differences.slice(0, 8).join('; ') : ''), pluralLangs.length >= 20 && differences.length === 0);
    await page.goto(BASE + '/home');
    const plural = Object.keys(IT).find(k => k.endsWith('.one') && IT[k.slice(0, -4) + '.other'] && IT[k.slice(0, -4) + '.other'].includes('{n}'));
    const base = plural.slice(0, -4);
    check('tn() in Italian: 1 is .one, 2 is .other, a million (CLDR "many", no such text) falls back to .other (' + base + ')',
        await page.evaluate(b => tn(b, 1) === t(b + '.one', { n: 1 }) && tn(b, 2) === t(b + '.other', { n: 2 })
            && tn(b, 1000000) === t(b + '.other', { n: 1000000 }) && new Intl.PluralRules('it').select(1000000) === 'many', base));

    console.log('\n== Before logging in ==');
    await page.goto(BASE + '/index');
    check('the login page has the language menu and the theme button, without the frame', await page.isVisible(GLOBE)
        && await page.isVisible('.theme-toggle-login') && await page.locator('#sidebar').count() === 0);
    const beforeLogin = changes.length;
    await Promise.all([page.waitForNavigation(), choose('en')]);
    check('it switches with the login page token', changes.length === beforeLogin + 1 && changes[beforeLogin].csrf_token === 'csrf-test'
        && await page.getAttribute('html', 'lang') === 'en');
    await page.goto(BASE + '/setup');
    check('the setup page has the menu too', await page.isVisible(GLOBE) && await ticked() === 'en');
    language = 'it';

    console.log('\n== On a phone ==');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(BASE + '/admins');
    check('the globe shows the code alone, the name stays for a screen reader', await page.isVisible('.lang-switch .lang-code')
        && await page.evaluate(() => document.querySelector('.lang-switch .lang-name').offsetWidth) <= 1);
    await page.click(GLOBE);
    check('and its list stays inside the page', await page.evaluate(() => {
        const box = document.querySelector('.lang-switch .dropdown-menu').getBoundingClientRect();
        return box.width > 0 && box.left >= 0 && box.right <= window.innerWidth;
    }));
    await page.click(GLOBE);
    check('the sidebar is closed, the menu button is visible', !(await page.isVisible('.sidebar-link.active')) && await page.isVisible('.topbar-toggle'));
    const wide = await page.evaluate(() => document.documentElement.scrollWidth);
    check('the page does not scroll sideways: ' + wide + 'px', wide <= 390);
    check('on a phone the page name stays, without the section', await page.isVisible('.topbar-title') && !(await page.isVisible('.topbar-section')));
    await page.click('.topbar-toggle');
    await page.waitForSelector('#sidebar.show');
    await page.waitForTimeout(400);
    check('the button opens the menu, with the active item', await page.isVisible('.sidebar-link.active')
        && await page.getAttribute('.topbar-toggle', 'aria-controls') === 'sidebar');
    check('the focus goes into the open menu', await page.evaluate(() => document.getElementById('sidebar').contains(document.activeElement)));
    if (shots) await page.screenshot({ path: path.join(shots, 'frame-phone-menu.png') });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('sidebar').classList.contains('show'));
    check('Esc closes it', !(await page.isVisible('.sidebar-link.active')));
    await page.click('.topbar-toggle');
    await page.waitForSelector('#sidebar.show');
    await page.waitForTimeout(400);
    await page.click('#sidebar .btn-close');
    await page.waitForFunction(() => !document.getElementById('sidebar').classList.contains('show'));
    check('the X closes it too', !(await page.isVisible('.sidebar-link.active')));

    console.log('\n== Dark theme ==');
    await page.setViewportSize({ width: 1366, height: 900 });
    theme = 'dark';
    await page.goto(BASE + '/home');
    await page.waitForTimeout(300);
    check('the top bar takes the dark theme colors', await page.evaluate(() =>
        getComputedStyle(document.querySelector('.topbar')).backgroundColor) === 'rgb(11, 21, 39)');
    check('the theme button shows the moon', await page.getAttribute('#themeIcon', 'class') === 'fas fa-moon');
    if (shots) await page.screenshot({ path: path.join(shots, 'frame-dark.png') });

    // The same switch and the same theme before and after signing in: until 1.0.8 the language in use was red on the sign-in
    // page and grey inside, and the mail panel's sign-in page kept the sun in the dark theme (seen by the owner, 25/12/2026).
    console.log('\n== The top right, before and after signing in ==');
    const LOOK = ['color', 'backgroundColor', 'borderTopColor', 'fontSize', 'fontWeight', 'height'];
    const corner = async () => {
        await page.click(GLOBE);
        await page.waitForTimeout(400); // Bootstrap's buttons fade from one colour to the other
        const seen = await page.evaluate(names => ['.dropdown-toggle', '.dropdown-menu', '.active', '[data-set-lang]:not(.active)'].map(w => {
            const s = getComputedStyle(document.querySelector('.lang-switch ' + w));
            return names.map(n => s[n]).join(' ');
        }), LOOK);
        await page.click(GLOBE);
        return seen;
    };
    for (const chosen of ['light', 'dark']) {
        theme = chosen;
        await page.evaluate(v => localStorage.setItem('theme', v), chosen);
        await page.goto(BASE + '/index');
        await page.waitForTimeout(300);
        const before = await corner();
        const icon = await page.getAttribute('#themeIconLogin', 'class');
        check('sign-in, ' + chosen + ': the theme button shows the ' + (chosen === 'dark' ? 'moon' : 'sun'), icon === (chosen === 'dark' ? 'fas fa-moon' : 'fas fa-sun'));
        await page.goto(BASE + '/home');
        await page.waitForTimeout(300);
        const after = await corner();
        check('  the language menu looks the same as inside: ' + before[0], JSON.stringify(before) === JSON.stringify(after));
        if (JSON.stringify(before) !== JSON.stringify(after)) console.log('         inside: ' + after.join(' | ') + '\n         before: ' + before.join(' | '));
    }
    for (const saved of ['auto', null]) {
        await page.goto(BASE + '/index');
        await page.evaluate(v => { if (v) localStorage.setItem('theme', v); else localStorage.removeItem('theme'); }, saved);
        await page.emulateMedia({ colorScheme: 'light' });
        await page.goto(BASE + '/index');
        const seen = () => page.evaluate(() => document.documentElement.getAttribute('data-theme') + ' ' + document.getElementById('themeIconLogin').className);
        const day = await seen();
        await page.emulateMedia({ colorScheme: 'dark' });
        await page.waitForTimeout(200);
        const night = await seen();
        check('no choice (' + saved + '): the sign-in page follows the system', day === 'light fas fa-sun' && night === 'dark fas fa-moon');
    }
    await page.emulateMedia({ colorScheme: null });

    console.log('\n== Every component of Bootstrap in the panel\'s colours ==');
    for (const chosen of ['light', 'dark']) {
        theme = chosen;
        for (const where of ['/home', '/index', '/setup']) {
            await page.goto(BASE + where);
            const faults = await componentFaults(page);
            check(where + ', ' + chosen + ': no blue of its own, readable, its marks seen' + (faults.length ? ': ' + faults.join(' | ') : ''), faults.length === 0);
        }
    }

    check('no page errors' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    await browser.close();
    console.log('\n' + (failed === 0 ? 'ALL GREEN' : failed + ' CHECKS FAILED'));
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
