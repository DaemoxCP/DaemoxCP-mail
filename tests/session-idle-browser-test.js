// The session's half hour without activity (r14) and its warning (r9), signed in, on the FreeBSD test machine, with
// the browser's clock in the test's hands (Playwright's clock: the page's timers run when the test says so).
//  A. Every page: ten minutes left alone, every request the page makes by itself carries X-Panel-Background, so the
//     server does not count it as activity. On 14/12/2026 logs, queue, security, home and updates re-read themselves
//     for ever without it, and a session left open on one of them never ended for inactivity.
//  B. The warning: nothing at 26 minutes; at 28 a dialog, the focus on "Stay signed in", the half hour and the time
//     left written; Enter stays (one request to /api/session), the focus goes back; after it the time starts again;
//     Esc stays too.
//  C. Two tabs: one used every five minutes, the other left alone for 31 minutes: the one left alone neither warns
//     nor signs out (BroadcastChannel).
//  D. Nobody answers: the page signs out by itself, the sign-in page says why, and the session is really gone.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/session-idle-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 26000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const PAGES = ['/home', '/account', '/domains', '/mailboxes', '/aliases', '/queue', '/ratelimits', '/statistics', '/dns',
    '/ssl', '/cloudflare', '/security', '/firewall', '/updates', '/diagnostics', '/logs', '/paths', '/admins', '/settings'];
const MINUTE = 60 * 1000;
let failed = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
const pause = ms => new Promise(r => setTimeout(r, ms));
// The page's own data requests: the panel's origin, not its files.
function own(url) {
    const u = new URL(url);
    return u.origin === BASE && !/^\/(vendor|fa|assets|i18n|static)\//.test(u.pathname) && !/\.(js|css|svg|woff2?|png|ico)$/.test(u.pathname);
}
// Time goes by in steps, for every tab of the context, so that what the timers start (requests, messages between
// tabs) has time to happen.
async function minutes(page, n) {
    for (let i = 0; i < n; i++) { await page.context().clock.runFor(MINUTE); await pause(150); }
}
async function shown(page) {
    return page.evaluate(() => { const m = document.getElementById('panelSessionModal'); return !!m && m.classList.contains('show'); });
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await pause(250); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        await context.clock.install();
        const requests = [];
        context.on('request', r => { if (own(r.url())) requests.push({ url: r.url(), method: r.method(), background: r.headers()['x-panel-background'] === '1', page: r.frame().page() }); });
        const page = await context.newPage();
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        console.log('\n== A. A page left alone: its own requests are not activity ==');
        let refreshing = 0;
        for (const path of PAGES) {
            await page.goto(BASE + path);
            // The page's opening first, whole: Updates reads its cards one after the other (upd-api.js), 16 s on the
            // VM and more while the panel is busy. With 30 s and the timeout swallowed, its last read fell inside the
            // ten minutes and was counted as a refresh the page did by itself.
            const quiet = await page.waitForLoadState('networkidle', { timeout: 120000 }).then(() => true, () => false);
            if (!quiet) console.log('  note   ' + path + ': still asking after two minutes, its opening may be counted');
            await pause(500);
            const from = requests.length;
            await minutes(page, 10);
            await pause(1500);
            const later = requests.slice(from).filter(r => r.page === page);
            const marked = later.filter(r => r.background).length;
            const unmarked = later.filter(r => !r.background).map(r => r.method + ' ' + new URL(r.url).pathname + new URL(r.url).search);
            if (marked) refreshing++;
            check(path + ': ' + later.length + ' requests in ten minutes alone, ' + marked + ' marked as the page\'s own'
                + (unmarked.length ? ', not marked: ' + [...new Set(unmarked)].join(', ') : ''), unmarked.length === 0);
        }
        // The pages that re-read themselves: logs, queue, security, home, updates. Fewer seen means the test saw
        // nothing.
        check('at least 5 pages re-read themselves, all marked (' + refreshing + ')', refreshing >= 5);

        console.log('\n== B. The warning ==');
        await page.goto(BASE + '/domains');
        await page.waitForLoadState('networkidle').catch(() => {});
        await page.focus('#logoutButton');
        await minutes(page, 26);
        check('26 minutes: no warning yet', !(await shown(page)));
        await minutes(page, 2);
        await page.context().clock.runFor(1000); await pause(600);
        const dialog = await page.evaluate(() => {
            const m = document.getElementById('panelSessionModal');
            const title = document.getElementById(m.getAttribute('aria-labelledby'));
            return { shown: m.classList.contains('show'), role: m.getAttribute('role'), modal: m.getAttribute('aria-modal'),
                title: title ? title.textContent.trim() : '', text: document.getElementById('panelSessionText').textContent,
                described: m.getAttribute('aria-describedby'), focus: document.activeElement && document.activeElement.id };
        });
        check('28 minutes: the warning is there, a modal dialog named by its title ("' + dialog.title + '")',
            dialog.shown && dialog.role === 'dialog' && dialog.modal === 'true' && dialog.title.length > 5);
        check('it says the half hour and the time left ("' + dialog.text + '")',
            dialog.described === 'panelSessionText' && /30 minutes/.test(dialog.text) && /\b[01]:[0-5]\d\b/.test(dialog.text));
        check('the focus is on "Stay signed in" (' + dialog.focus + ')', dialog.focus === 'panelSessionStay');
        let stays = requests.filter(r => new URL(r.url).pathname === '/api/session').length;
        const answer = page.waitForResponse(r => new URL(r.url()).pathname === '/api/session', { timeout: 10000 }).catch(() => null);
        await page.keyboard.press('Enter');
        await page.context().clock.runFor(1000); await pause(600);
        const response = await answer;
        check('Enter: the dialog closes and one request goes to /api/session, answered 200',
            !(await shown(page)) && requests.filter(r => new URL(r.url).pathname === '/api/session' && !r.background).length === stays + 1
            && response && response.status() === 200);
        check('the focus is back where it was (' + await page.evaluate(() => document.activeElement && document.activeElement.id) + ')',
            await page.evaluate(() => document.activeElement && document.activeElement.id === 'logoutButton'));
        await minutes(page, 26);
        check('after staying the half hour starts again: no warning 26 minutes later', !(await shown(page)));
        await minutes(page, 2);
        await page.context().clock.runFor(1000); await pause(600);
        check('28 minutes after staying: the warning again', await shown(page));
        stays = requests.filter(r => new URL(r.url).pathname === '/api/session').length;
        await page.keyboard.press('Escape');
        await page.context().clock.runFor(1000); await pause(800);
        check('Esc closes it and stays too: one more request to /api/session',
            !(await shown(page)) && requests.filter(r => new URL(r.url).pathname === '/api/session').length === stays + 1);

        console.log('\n== C. Two tabs: the one used keeps the other ==');
        const other = await context.newPage();
        await other.goto(BASE + '/aliases');
        await other.waitForLoadState('networkidle').catch(() => {});
        await page.goto(BASE + '/domains');
        await page.waitForLoadState('networkidle').catch(() => {});
        let warned = false;
        for (let m = 1; m <= 31; m++) {
            await minutes(page, 1);
            if (m % 5 === 0) { await other.evaluate(() => fetch('/api/theme')); await page.context().clock.runFor(2000); await pause(300); }
            warned = warned || await shown(page);
        }
        check('31 minutes alone while the other tab is used: no warning, still signed in (' + new URL(page.url()).pathname + ')',
            !warned && new URL(page.url()).pathname === '/domains');

        console.log('\n== D. Nobody answers ==');
        const logouts = requests.filter(r => new URL(r.url).pathname === '/api/logout').length;
        // From one last request of this tab's, so that the minutes count from a known moment.
        await page.evaluate(() => fetch('/api/theme'));
        await page.context().clock.runFor(2000); await pause(300);
        await minutes(page, 28);
        check('28 minutes without anything: the warning', await shown(page));
        const times = [];
        const t0 = Date.now(), note = what => times.push(what + ' ' + (Date.now() - t0) + ' ms');
        page.on('request', r => { if (r.url().includes('/api/logout') || r.isNavigationRequest()) note('asked ' + new URL(r.url()).pathname); });
        page.on('response', r => { if (r.url().includes('/api/logout')) note('answered ' + r.status()); });
        page.on('requestfailed', r => { if (r.url().includes('/api/logout') || r.isNavigationRequest()) note('failed ' + new URL(r.url()).pathname + ' ' + r.failure().errorText); });
        await minutes(page, 2);
        await page.waitForURL(u => u.pathname === '/index', { timeout: 15000 }).catch(() => note('still at ' + new URL(page.url()).pathname));
        console.log('    ' + times.join(', '));
        await page.waitForLoadState('networkidle').catch(() => {});
        const info = await page.evaluate(() => document.body.innerText);
        check('29 minutes: the page signed out by itself (' + (requests.filter(r => new URL(r.url).pathname === '/api/logout').length - logouts)
            + ' logout) and is on the sign-in page', new URL(page.url()).pathname === '/index'
            && requests.filter(r => new URL(r.url).pathname === '/api/logout').length > logouts);
        check('the sign-in page says why', /no activity for too long/.test(info));
        const after = await context.newPage();
        await after.goto(BASE + '/home');
        check('the session is really gone: /home goes to the sign-in page (' + new URL(after.url()).pathname + ')',
            new URL(after.url()).pathname === '/index');
    } catch (e) { console.log('  FAILED ' + e.stack); failed++; }
    finally {
        await browser.close(); tunnel.kill();
        console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' FAILED');
        process.exit(failed === 0 ? 0 : 1);
    }
})();
