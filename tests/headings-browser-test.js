// Every page of the panel, signed in, on the FreeBSD test machine: the outline a screen reader walks with its heading
// keys. One h1, the page's title, first; then no level skipped on the way down (h2 under h1, h3 under h2...), among the
// headings shown and the hidden ones too (a screen reader reads them once they are shown). A dialog is a context of its
// own: its title is an h2 and its other headings are h3 or below, without skipping either. Measured on the page as the
// browser has it, after its scripts have run, so the headings a script writes count too (the outline as written, with
// the hidden sections, is read by PageHeadingsTest). On 14/12/2026 no page had an h1 (the title was an h2) and most went
// from h2 to h5 or h6 (the cards' titles); the dialogs' titles were h5. Also checked, page by page: the tab's
// title says which page it is (each different), <html lang> is the language shown, and the first thing the keyboard
// reaches is the link that skips to the content. On /dns the first domain is chosen, so that its records are drawn.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/headings-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 26000 + Math.floor(Math.random() * 1000);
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

// The levels of a list of headings that skip one on the way down, as "h2>h5 'text'"
function skips(list, start) {
    const out = []; let prev = start;
    for (const h of list) { if (h.level > prev + 1) out.push('h' + prev + '>h' + h.level + " '" + h.text + "'"); prev = h.level; }
    return out;
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        const titles = new Map();
        let pageHeadings = 0, dialogs = 0;
        for (const path of PAGES) {
            await page.goto(BASE + path);
            await page.waitForLoadState('networkidle').catch(() => {});
            await page.waitForTimeout(1500);
            if (path === '/dns') {
                // The records (their summary, one section per record, the explanations) are drawn only once a domain
                // is chosen: the first one is, as a person would.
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
            const r = await page.evaluate(() => {
                const text = el => el.textContent.replace(/\s+/g, ' ').trim().slice(0, 40);
                const all = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')];
                const level = el => Number(el.tagName[1]);
                const outline = all.filter(el => !el.closest('.modal, .offcanvas'));
                const shown = outline.filter(el => el.checkVisibility());
                const modals = [...document.querySelectorAll('.modal')].map(m => ({
                    id: m.id || '(no id)',
                    list: [...m.querySelectorAll('h1, h2, h3, h4, h5, h6')].map(el => ({ level: level(el), text: text(el) }))
                }));
                // The first element the Tab key reaches
                const focusable = [...document.querySelectorAll('a[href], button, input, select, textarea, [tabindex]')]
                    .filter(el => el.tabIndex >= 0 && !el.disabled && !el.closest('[hidden], template'));
                const first = focusable[0];
                return {
                    list: outline.map(el => ({ level: level(el), text: text(el) })), shown: shown.length, modals,
                    title: document.title, lang: document.documentElement.lang,
                    skip: first ? (first.getAttribute('href') || '') + ' ' + text(first) : '(nothing)',
                    skipTarget: first && /^#/.test(first.getAttribute('href') || '') ? !!document.querySelector(first.getAttribute('href')) : false
                };
            });
            pageHeadings += r.list.length;
            const h1 = r.list.filter(h => h.level === 1);
            console.log(path + ' (' + r.list.length + ' headings, ' + r.shown + ' shown; ' + r.modals.length + ' dialogs)');
            check('one h1, first' + (h1.length === 1 && r.list[0].level === 1 ? " ('" + h1[0].text + "')"
                : ': ' + r.list.slice(0, 3).map(h => 'h' + h.level + " '" + h.text + "'").join(', ')), h1.length === 1 && r.list[0].level === 1);
            const s = skips(r.list.slice(1), 1);
            check('no level skipped' + (s.length ? ': ' + s.join('; ') : ''), s.length === 0);
            for (const m of r.modals) {
                dialogs++;
                if (!m.list.length) continue;
                const ms = skips(m.list.slice(1), m.list[0].level)
                    .concat(m.list.slice(1).filter(h => h.level < 3).map(h => 'h' + h.level + " '" + h.text + "' beside the title"));
                if (m.list[0].level !== 2 || ms.length)
                    check('dialog ' + m.id + ': title h2, no level skipped (h' + m.list[0].level + " '" + m.list[0].text + "'"
                        + (ms.length ? '; ' + ms.join('; ') : '') + ')', false);
            }
            check("the tab's title: '" + r.title + "'", r.title.trim().length > 0 && !titles.has(r.title));
            titles.set(r.title, path);
            check('<html lang="' + r.lang + '">', r.lang === 'en');
            check('the first thing the keyboard reaches skips to the content (' + r.skip + ')', r.skipTarget);
        }
        console.log('');
        check('at least 19 pages, 170 headings and 60 dialogs measured (' + PAGES.length + ', ' + pageHeadings + ', ' + dialogs + ')',
            PAGES.length >= 19 && pageHeadings >= 170 && dialogs >= 60);
    } catch (e) { console.log('  FAILED ' + e.stack); failed++; }
    finally {
        await browser.close(); tunnel.kill();
        console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' FAILED');
        process.exit(failed === 0 ? 0 : 1);
    }
})();
