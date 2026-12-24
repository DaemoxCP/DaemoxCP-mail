// Every page of the panel with its icons (18/12/2026, the owner's wish: a free Font Awesome icon on everything that has
// one, in both panels), signed in on the panel of a FreeBSD test machine. Measured on the page as the browser has it,
// after its scripts have run on the panel's real answers, hidden parts too (a dialog's, a tab's, a step of the sign-in):
// what a script writes counts as much as the template.
//
//   1. Every button, button-looking link, tab, menu entry and dropdown item with words has an icon beside them. The
//      language switch's buttons are the languages' codes (IT, EN): the icon before the group names them.
//   2. Every heading (h1 to h4) has an icon, or says that its icon is the one drawn right above it (data-icon-above:
//      the sign-in page's name under the mark, the passkey's heading under its fingerprint), and that one is there.
//   3. Every notice (.alert) with words shows an icon: its own, or the one state-icons.css draws for its kind.
//   4. Every icon is decorative (aria-hidden="true"): the words beside it say what it is (r9). Or it stands alone for a
//      state, as an image with a name (role="img" and aria-label: the tick and the cross of the home page's DNS table).
//   5. Every badge coloured for good, bad or watch out (green, red, yellow) shows an icon, its own or the one
//      state-icons.css draws for its colour; every role's badge shows the role's icon. Grey and blue badges (numbers,
//      versions, names) need none.
// On 18/12/2026, before (with a domain, a mailbox and an alias on the panel): 138 buttons, 39 headings, 30 notices and 68
// green, red, yellow and role badges without an icon, and the language switch without its name: 78 checks failed.
//
// It changes nothing. ONLY on the test machine: it signs in with a console code made on the machine (--access-code),
// through an SSH tunnel to its port 2096 (self-signed certificate: errors ignored, for this test machine only).
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/icons-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 26000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const PAGES = ['/home', '/account', '/domains', '/mailboxes', '/aliases', '/queue', '/ratelimits', '/statistics', '/dns',
    '/ssl', '/cloudflare', '/security', '/firewall', '/updates', '/diagnostics', '/logs', '/paths', '/admins', '/settings'];

// Floors, measured on the test machine's panel (18/12/2026): they only say that the pages were found and read.
// 865 controls, 271 headings and 73 badges with a domain, a mailbox and an alias; 851, 266 and 67 on an empty panel.
const MIN_CONTROLS = 750, MIN_HEADINGS = 230, MIN_BADGES = 60;

function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
let failed = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; }

// What the page lacks, as [kind, words, id, dialog] rows, and how many of each kind were read. Arrays, not objects: the
// browser tests' object keys are the server's names (MockKeysTest).
function measure() {
    const words = el => (el.tagName === 'INPUT' ? el.value : el.textContent).replace(/\s+/g, ' ').trim().slice(0, 50);
    const ICON = 'i[class*="fa-"], svg, img';
    const hasIcon = el => !!el.querySelector(ICON);
    const missing = [], counted = [0, 0, 0, 0];
    const row = (kind, el) => missing.push([kind, words(el), el.id || '', (el.closest('.modal') || {}).id || '']);
    const controls = new Set(document.querySelectorAll('button, input[type=submit], input[type=button], a.btn, .nav-link, '
        + '.sidebar-menu a, .dropdown-item'));
    for (const el of controls) {
        if (el.closest('template') || el.classList.contains('btn-close') || !words(el)) continue;
        counted[0]++;
        if (el.matches('[data-set-lang]')) {
            const group = el.closest('.lang-switch');
            if (!group || !group.querySelector(':scope > i[class*="fa-"]')) row('language', el);
            continue;
        }
        if (!hasIcon(el)) row('control', el);
    }
    for (const el of document.querySelectorAll('h1, h2, h3, h4')) {
        if (el.closest('template') || !words(el)) continue;
        counted[1]++;
        if (hasIcon(el)) continue;
        const above = el.previousElementSibling;
        if (el.hasAttribute('data-icon-above') && above && (above.matches(ICON) || above.querySelector(ICON))) continue;
        row('heading', el);
    }
    for (const el of document.querySelectorAll('.alert')) {
        if (el.closest('template') || !words(el)) continue;
        counted[2]++;
        const own = [...el.querySelectorAll('i[class*="fa-"]')].some(i => !i.closest('button, a'));
        const drawn = getComputedStyle(el, '::before').content;
        if (!own && (!drawn || drawn === 'none' || drawn === 'normal')) row('notice', el);
    }
    const drawn = el => { const c = getComputedStyle(el, '::before').content; return !!c && c !== 'none' && c !== 'normal'; };
    for (const el of document.querySelectorAll('.badge')) {
        if (el.closest('template') || !words(el)) continue;
        const state = el.matches('.bg-success, .text-bg-success, .bg-danger, .text-bg-danger, .bg-warning, .text-bg-warning');
        const role = el.matches('.role-badge');
        if (!state && !role) continue;
        counted[3]++;
        if (role ? !drawn(el) : !(hasIcon(el) || drawn(el))) row('badge', el);
    }
    const spoken = [...document.querySelectorAll('i[class*="fa-"]')].filter(i => i.getAttribute('aria-hidden') !== 'true' && !i.closest('template')
        && !(i.getAttribute('role') === 'img' && (i.getAttribute('aria-label') || '').trim()))
        .map(i => i.className + ' in ' + ((i.closest('[id]') || {}).id || i.parentElement.tagName));
    return [missing, counted, spoken.slice(0, 5), spoken.length];
}

function report(path, r, totals) {
    const [missing, counted, spoken, spokenCount] = r;
    totals[0] += counted[0]; totals[1] += counted[1]; totals[2] += counted[2]; totals[3] += counted[3];
    console.log(path + ' (' + counted[0] + ' controls, ' + counted[1] + ' headings, ' + counted[2] + ' notices, ' + counted[3] + ' state and role badges)');
    const of = kind => missing.filter(m => m[0] === kind).map(m => "'" + m[1] + "'" + (m[2] ? ' #' + m[2] : '') + (m[3] ? ' in #' + m[3] : ''));
    for (const [kind, what] of [['control', 'every button, tab and menu entry with an icon'], ['language', 'the language switch named by its icon'],
        ['heading', 'every heading with an icon'], ['notice', 'every notice with an icon'],
        ['badge', 'every green, red, yellow and role badge with an icon']]) {
        const list = of(kind);
        check(what + (list.length ? ': not ' + list.slice(0, 8).join(', ') + (list.length > 8 ? ' and ' + (list.length - 8) + ' more' : '') : ''), list.length === 0);
    }
    check('every icon decorative (aria-hidden), or an image with a name' + (spokenCount ? ': not ' + spoken.join(', ') : ''), spokenCount === 0);
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [], totals = [0, 0, 0, 0];
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();
        page.on('pageerror', e => errors.push(String(e)));
        await page.goto(BASE + '/index');
        report('/index', await page.evaluate(measure), totals);
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        for (const path of PAGES) {
            await page.goto(BASE + path);
            await page.waitForLoadState('networkidle', { timeout: 60000 }).catch(() => {});
            await page.waitForTimeout(1500);
            if (path === '/dns') {
                // The records are drawn only once a domain is chosen: the first one is, as a person would.
                const domain = await page.evaluate(() => (([...document.querySelectorAll('#domainSelect option')].find(o => o.dataset.id) || {}).value || ''));
                if (domain) {
                    await page.selectOption('#domainSelect', domain);
                    await page.waitForFunction(() => document.querySelectorAll('#dnsRecordsContainer .dns-record').length >= 3, null, { timeout: 30000 }).catch(() => {});
                    await page.waitForTimeout(1000);
                } else console.log('  (no domain on this panel: the records of /dns are not read)');
            }
            report(path, await page.evaluate(measure), totals);
        }
        console.log('');
        check('at least ' + MIN_CONTROLS + ' controls, ' + MIN_HEADINGS + ' headings and ' + MIN_BADGES + ' state and role badges read ('
            + totals[0] + ', ' + totals[1] + ', ' + totals[3] + '; ' + totals[2] + ' notices)',
            totals[0] >= MIN_CONTROLS && totals[1] >= MIN_HEADINGS && totals[3] >= MIN_BADGES);
        check('no script error (' + errors.slice(0, 3).join(' | ') + ')', errors.length === 0);
    } catch (e) { console.log('  FAILED ' + e.stack); failed++; }
    finally {
        await browser.close(); tunnel.kill();
        console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' FAILED');
        process.exit(failed === 0 ? 0 : 1);
    }
})();
