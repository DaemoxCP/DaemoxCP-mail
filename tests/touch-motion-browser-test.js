// Every page of the panel under a finger, and for who asked the system for less motion, signed in, on the FreeBSD test
// machine. On a phone (touch, 390 px wide) every button, field, menu entry, tab, summary and check box's label shown is
// at least 44 by 44 px (a label, 44 px high: its width is its words), in the page and in each of its dialogs, and a
// field's text is at least 16 px (with less, iOS zooms into the page and does not zoom back). The screen must say it
// is a touch screen (pointer: coarse), or nothing here would be measured. With the system asking for less motion
// nothing on the page has a transition and panelScrollBehavior() says 'auto'; without, it says 'smooth'. Narrow: a
// table shown as cards keeps each cell's column name, and at 320 px no page scrolls sideways. On 14/12/2026
// only the 50 buttons given the class touch-target by hand had 44 px; the small buttons were 31 px high, the fields'
// text 14 px; the transitions ran for everyone and six scrolls in four scripts were smooth for everyone. A check box or
// a radio inside its label is measured by the label; a btn-check (hidden) by its .btn label. On /dns the first domain
// is chosen, so that its records are drawn and measured.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/touch-motion-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 27000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const PAGES = ['/home', '/account', '/domains', '/mailboxes', '/aliases', '/queue', '/ratelimits', '/statistics', '/dns',
    '/ssl', '/cloudflare', '/security', '/firewall', '/updates', '/diagnostics', '/logs', '/paths', '/admins', '/settings'];

function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
let failed = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; }

async function signIn(page) {
    await page.goto(BASE + '/index');
    await page.click('#linkConsole');
    await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
    await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
}

// The controls shown inside `scope` (a selector, or the page) that are smaller than 44 px, and how many were measured.
function measure(scope) {
    const root = scope ? document.querySelector(scope) : document;
    const name = el => (el.id ? '#' + el.id : el.tagName.toLowerCase() + (el.className && typeof el.className === 'string'
        ? '.' + el.className.trim().split(/\s+/).slice(0, 3).join('.') : '')) + " '" + (el.textContent || el.value || el.getAttribute('aria-label') || '')
        .replace(/\s+/g, ' ').trim().slice(0, 25) + "'";
    const controls = [...root.querySelectorAll('button, .btn, input:not([type=hidden]), select, textarea, .sidebar-link, '
        + '.nav-link, .dropdown-item, summary, .form-check-label, .footer-links a')]
        .filter(el => (scope || !el.closest('.modal')) && el.checkVisibility() && !el.closest('.visually-hidden, .visually-hidden-focusable'))
        // A btn-check is a hidden radio or check box: the .btn label beside it is the target, measured on its own.
        .filter(el => !el.classList.contains('btn-check'));
    const small = [], tinyText = [];
    let measured = 0;
    for (const el of controls) {
        if (!el.getBoundingClientRect().width || !el.getBoundingClientRect().height) continue;
        // A check box or a radio inside its label is reached through the label: the label is measured.
        const holder = el.matches('input[type=checkbox], input[type=radio]') && el.closest('label');
        const r = (holder || el).getBoundingClientRect();
        measured++;
        const label = el.classList.contains('form-check-label');
        // A check box or a radio inside a .form-check is reached through its label, measured on its own.
        const inCheck = el.matches('input[type=checkbox], input[type=radio]') && el.closest('.form-check')
            && el.closest('.form-check').querySelector('.form-check-label');
        if (!inCheck && (r.height < 43.5 || (!label && r.width < 43.5)))
            small.push(name(holder || el) + ' ' + Math.round(r.width) + 'x' + Math.round(r.height));
        if (el.matches('input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=button]):not([type=submit]), select, textarea')
            && parseFloat(getComputedStyle(el).fontSize) < 16)
            tinyText.push(name(el) + ' ' + getComputedStyle(el).fontSize);
    }
    return { measured, small, tinyText };
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    try {
        console.log('== Under a finger (390 px, touch) ==');
        const phone = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB', viewport: { width: 390, height: 844 },
            deviceScaleFactor: 2, isMobile: true, hasTouch: true });
        const page = await phone.newPage();
        page.on('pageerror', e => errors.push(String(e)));
        await page.goto(BASE + '/index');
        check('the browser says it is a touch screen (pointer: coarse)', await page.evaluate(() => matchMedia('(pointer: coarse)').matches));
        const login = await page.evaluate(measure, null);
        check('/index: ' + login.measured + ' controls, each at least 44 px' + (login.small.length ? ': ' + login.small.join('; ') : ''), login.small.length === 0);
        check('/index: every field\'s text at least 16 px' + (login.tinyText.length ? ': ' + login.tinyText.join('; ') : ''), login.tinyText.length === 0);
        await signIn(page);
        let total = login.measured, dialogs = 0, tableCells = 0;
        for (const path of PAGES) {
            await page.goto(BASE + path);
            await page.waitForLoadState('networkidle').catch(() => {});
            await page.waitForTimeout(1200);
            if (path === '/dns') {
                // The records (with their copy buttons and Cloudflare's steps) are drawn once a domain is chosen.
                const domain = await page.evaluate(() => (([...document.querySelectorAll('#domainSelect option')]
                    .find(o => o.dataset.id) || {}).value || ''));
                if (domain) {
                    await page.selectOption('#domainSelect', domain);
                    await page.waitForFunction(() => document.querySelectorAll('#dnsRecordsContainer .dns-record').length >= 3, null, { timeout: 30000 }).catch(() => {});
                    await page.waitForTimeout(1000);
                }
                check('/dns: a domain chosen and its records drawn (' + domain + ')',
                    !!domain && await page.evaluate(() => document.querySelectorAll('#dnsRecordsContainer .dns-record').length >= 3));
            }
            // What a tap would show: the menu, collapsed sections, the other tabs.
            await page.evaluate(() => {
                document.querySelectorAll('.collapse:not(.show)').forEach(e => e.classList.add('show'));
                document.querySelectorAll('.tab-pane:not(.active)').forEach(e => e.classList.add('show', 'active'));
                document.querySelectorAll('details').forEach(e => { e.open = true; });
            });
            const r = await page.evaluate(measure, null);
            total += r.measured;
            check(path + ': ' + r.measured + ' controls, each at least 44 px' + (r.small.length ? ': ' + r.small.slice(0, 12).join('; ')
                + (r.small.length > 12 ? ' (+' + (r.small.length - 12) + ')' : '') : ''), r.small.length === 0);
            check(path + ': every field\'s text at least 16 px' + (r.tinyText.length ? ': ' + r.tinyText.slice(0, 8).join('; ') : ''), r.tinyText.length === 0);
            // Below 992 px a table-cards table is a pile of cards: each row a block, each cell showing which column
            // it was (data-label, written before it by ::before). An attribute nobody shows, or a table still drawn
            // as a table with its header hidden, would not do.
            const cells = await page.evaluate(() => {
                const name = td => (td.closest('table').id || td.closest('table').getAttribute('aria-labelledby') || 'table')
                    + " '" + td.textContent.trim().slice(0, 20) + "'";
                const rows = [...document.querySelectorAll('.table-cards tbody tr')].filter(tr => tr.cells.length > 1 && tr.checkVisibility());
                const all = rows.flatMap(tr => [...tr.cells]).filter(td => td.checkVisibility() && td.textContent.trim());
                const shown = td => getComputedStyle(td, '::before').content.replace(/^"|"$/g, '');
                return { count: all.length, bare: all.filter(td => !td.dataset.label).slice(0, 6).map(name),
                    unshown: all.filter(td => td.dataset.label && shown(td) !== td.dataset.label).slice(0, 6).map(name),
                    notCards: rows.filter(tr => getComputedStyle(tr).display !== 'block').slice(0, 6).map(tr => name(tr.cells[0])) };
            });
            tableCells += cells.count;
            if (cells.bare.length) check(path + ': a table shown as cards, a cell without its column\'s name: ' + cells.bare.join('; '), false);
            if (cells.unshown.length) check(path + ': a table shown as cards, a column\'s name not written before its cell: ' + cells.unshown.join('; '), false);
            if (cells.notCards.length) check(path + ': a table-cards row still drawn as a table row: ' + cells.notCards.join('; '), false);
            const modals = await page.evaluate(() => [...document.querySelectorAll('.modal[id]')].map(m => m.id));
            for (const id of modals) {
                await page.evaluate(i => { const m = document.getElementById(i); m.classList.add('show'); m.style.display = 'block'; }, id);
                const d = await page.evaluate(measure, '#' + id);
                await page.evaluate(i => { const m = document.getElementById(i); m.classList.remove('show'); m.style.display = 'none'; }, id);
                dialogs++; total += d.measured;
                if (d.small.length || d.tinyText.length)
                    check(path + ' #' + id + ': ' + d.measured + ' controls at least 44 px, text at least 16 px: '
                        + d.small.concat(d.tinyText).slice(0, 10).join('; '), false);
            }
        }
        // The side menu, opened as a finger would.
        await page.goto(BASE + '/home');
        const toggle = await page.$('[data-bs-toggle="offcanvas"][data-bs-target="#sidebar"]');
        check('the button that opens the menu is there', !!toggle);
        if (toggle) { await toggle.click(); await page.waitForTimeout(600); }
        const menu = await page.evaluate(() => [...document.querySelectorAll('.sidebar-link')].filter(el => el.checkVisibility({ visibilityProperty: true }))
            .map(el => Math.round(el.getBoundingClientRect().height)));
        check('the menu, opened: ' + menu.length + ' entries, each at least 44 px high (' + [...new Set(menu)].join(', ') + ')',
            menu.length >= 15 && menu.every(h => h >= 44));
        check('at least 19 pages, 1400 controls and 60 dialogs measured (' + PAGES.length + ', ' + total + ', ' + dialogs + ')',
            PAGES.length >= 19 && total >= 1400 && dialogs >= 60);
        // Each cell is checked above; this floor only says the tables were found at all. How many rows they have
        // depends on the server's data: 137 cells on a panel just installed and upgraded (17/12/2026), more after the
        // suite, 0 if the pages lost table-cards.
        check('the tables shown as cards: ' + tableCells + ' cells, each a block with its column\'s name written before it (at least 100)',
            tableCells >= 100);
        // At 320 px (r9) nothing makes the page scroll sideways.
        await page.setViewportSize({ width: 320, height: 700 });
        const wide = [];
        for (const path of ['/index'].concat(PAGES)) {
            await page.goto(BASE + path);
            await page.waitForLoadState('networkidle').catch(() => {});
            await page.waitForTimeout(600);
            const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            if (over > 1) wide.push(path + ' +' + over + ' px');
        }
        check('at 320 px no page scrolls sideways (' + (PAGES.length + 1) + ' pages' + (wide.length ? ': ' + wide.join(', ') : '') + ')', wide.length === 0);
        await phone.close();

        console.log('\n== Less motion asked, and not ==');
        for (const motion of ['reduce', 'no-preference']) {
            const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB', reducedMotion: motion });
            const p = await context.newPage();
            p.on('pageerror', e => errors.push(String(e)));
            await signIn(p);
            for (const path of ['/home', '/ssl', '/firewall', '/diagnostics']) {
                await p.goto(BASE + path);
                await p.waitForLoadState('networkidle').catch(() => {});
                const r = await p.evaluate(() => {
                    const moving = [...document.querySelectorAll('*')].filter(el => getComputedStyle(el).transitionDuration
                        .split(',').some(d => parseFloat(d) > 0));
                    return {
                        moving: moving.length, sample: moving.slice(0, 4).map(el => el.tagName.toLowerCase() + '.' + String(el.className).split(' ')[0]),
                        scroll: typeof panelScrollBehavior === 'function' ? panelScrollBehavior() : '(not defined)'
                    };
                });
                if (motion === 'reduce') {
                    check(path + ', less motion: no transition (' + r.moving + (r.moving ? ': ' + r.sample.join(', ') : '') + ')', r.moving === 0);
                    check(path + ", less motion: scripts scroll at once ('" + r.scroll + "')", r.scroll === 'auto');
                } else {
                    check(path + ', motion allowed: the transitions are there (' + r.moving + ')', path !== '/home' || r.moving > 0);
                    check(path + ", motion allowed: scripts scroll smoothly ('" + r.scroll + "')", r.scroll === 'smooth');
                }
            }
            await context.close();
        }
        check('no script error (' + errors.slice(0, 3).join(' | ') + ')', errors.length === 0);
    } catch (e) { console.log('  FAILED ' + e.stack); failed++; }
    finally {
        await browser.close(); tunnel.kill();
        console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' FAILED');
        process.exit(failed === 0 ? 0 : 1);
    }
})();
