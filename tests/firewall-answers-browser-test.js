// The Firewall page's answers, end to end on the FreeBSD test machine: every change the server refuses is said on the
// page, as a refusal (a red notice that a screen reader announces, role="alert"), in the server's own words; a change
// it accepts is said as a success. Here only the browser runs; the panel is the test machine's own, through an ssh
// tunnel. Until 15/12/2026 most of the page's changes only reloaded it: a mode, a country, an address or a preset the
// server refused changed nothing, without a word.
//
//   1. Refused, nothing changed: a mode that does not exist, a country code that is not one (refused by the check of
//      the request's shape, before the handler), a country that is not selected taken away, an address that is not in
//      the whitelist taken away, a preset that does not exist. Each: a new notice, red, role="alert", with the text of
//      en.json for that refusal.
//   2. Accepted: the automatic sync saved with the values the page shows (the ones it has): a new notice, green,
//      role="status", with the text of en.json.
//   The shared dialog that asks before taking an address away is never covered by the notices (three red ones are on
//   the page by then).
//   At the end the firewall's state file is the same as at the start (but the times of the panel's own automatic-sync
//   check, which it writes by itself), and the page had no script error.
//
// It sends refused changes and one change to the same values: nothing changes on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/firewall-answers-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');
const path = require('path');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 27000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const STATE = '/usr/local/etc/daemoxcp-mail/firewall.json';
const EN = require(path.join(__dirname, '..', 'src/main/resources/lang/en.json'));
function tr(key, vars) { return (EN[key] || '?' + key).replace(/\{(\w+)\}/g, (m, k) => vars && k in vars ? vars[k] : m); }
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
// The firewall's state as the page's changes leave it: the file without the times of the panel's own automatic-sync
// check, which the panel writes by itself (at its start, then on its schedule).
function firewallState() {
    const j = JSON.parse(remote('cat ' + STATE));
    delete j.last_auto_sync_check; delete j.last_auto_sync_run;
    return JSON.stringify(Object.keys(j).sort().map(k => [k, j[k]]));
}
const ACCESS_CODE = 'cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null';

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    const stateBefore = firewallState();
    let page;
    // A function of the page that changes something, called by its name (the page's CSP has no 'unsafe-eval'):
    // started, the shared question answered yes if it asks, the recent confirmation given with a console code if it
    // is asked; then the notice it brings, the newest one.
    async function said(fn, ...args) {
        const before = await page.locator('#panelNotices .alert').count();
        await page.evaluate(([f, a]) => { window[f](...a); }, [fn, args]);
        const deadline = Date.now() + 20000;
        while (Date.now() < deadline) {
            if (await page.locator('#panelAskModal.show').count()) {
                // The red notices stay until closed, above the page: with three of them the dialog's "yes" was under
                // the last one, and could not be pressed (15/12/2026). What is at the button's centre is the button.
                await page.waitForFunction(() => {
                    const m = document.getElementById('panelAskModal');
                    return m && m.classList.contains('show') && getComputedStyle(m).opacity === '1';
                }, null, { timeout: 5000 }).catch(() => {});
                const free = await page.evaluate(() => {
                    const b = document.getElementById('panelAskGo'), r = b.getBoundingClientRect();
                    const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                    return !!at && (at === b || b.contains(at));
                });
                const notices = await page.locator('#panelNotices .alert').count();
                check('the dialog\'s "yes" is not covered (' + notices + ' notices on the page)', free);
                await page.click('#panelAskGo', { timeout: 5000 });
                await page.waitForSelector('#panelAskModal.show', { state: 'detached', timeout: 5000 }).catch(() => {});
            }
            if (await page.locator('#panelConfirmModal.show').count()) {
                await page.click('#panelConfirmModal [data-confirm="console"]');
                await page.waitForSelector('#panelConfirmConsoleCode', { state: 'visible' });
                const command = (await page.locator('#panelConfirmConsoleCommand').innerText()).trim();
                await page.fill('#panelConfirmConsoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/' + command + ' 2>/dev/null')));
                await page.click('#panelConfirmModal [data-confirm="console-verify"]');
                // the dialog fades out: not asked again while it does
                await page.waitForSelector('#panelConfirmModal.show', { state: 'detached', timeout: 10000 }).catch(() => {});
                console.log('  (the recent confirmation asked and given with a console code)');
            }
            if (await page.locator('#panelNotices .alert').count() > before) break;
            await new Promise(r => setTimeout(r, 200));
        }
        const all = page.locator('#panelNotices .alert');
        if (await all.count() <= before) return null;
        const last = all.last();
        return { cls: await last.getAttribute('class'), role: await last.getAttribute('role'), text: (await last.innerText()).trim() };
    }
    function refused(what, notice, text) {
        check(what + ': ' + (notice ? '"' + notice.text.slice(0, 110) + '"' : 'nothing said'), !!notice
            && /\balert-danger\b/.test(notice.cls) && notice.role === 'alert' && notice.text.includes(text) && !text.startsWith('?'));
    }
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote(ACCESS_CODE)));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        await page.goto(BASE + '/firewall');
        await page.waitForLoadState('networkidle');
        const selected = await page.evaluate(() => (__fwState && __fwState.geo_countries) || []);
        const whitelist = await page.evaluate(() => (__fwState && __fwState.whitelist_cidrs) || []);
        check('the page read the firewall\'s state (' + selected.length + ' countries selected)', Array.isArray(selected));

        console.log('== 1. Refused, nothing changed ==');
        refused('a mode that does not exist', await said('fwSetMode', 'NO_SUCH_MODE'),
            tr('server.fw.badMode', { mode: 'NO_SUCH_MODE' }));
        // Refused before the handler, by the root part's check of the request's shape (a country is two letters)
        refused('a country code that is not one', await said('fwToggleCountry', '9z', true), tr('server.rootPart.refused'));
        const away = ['zz', 'zy', 'zx'].find(c => !selected.includes(c));
        refused('a country that is not selected taken away (' + away + ')', await said('fwToggleCountry', away, false),
            tr('server.fw.notPresent'));
        const notListed = ['192.0.2.251/32', '192.0.2.252/32'].find(c => !whitelist.includes(c));
        refused('an address not in the whitelist taken away (' + notListed + ')',
            await said('fwRemoveCidr', 'wl', notListed), tr('server.fw.notPresent'));
        refused('a preset that does not exist', await said('fwPost', { action: 'apply_preset_group', group_id: 'no-such-group' }),
            tr('server.fw.unknownPreset', { group: 'no-such-group' }));

        console.log('\n== 2. Accepted ==');
        const enabled = await page.evaluate(() => document.getElementById('fwAutoSyncEnabled').checked);
        const days = await page.evaluate(() => parseInt(document.getElementById('fwAutoSyncInterval').value, 10) || 7);
        const ok = await said('fwSaveAutoSync');
        const want = tr(enabled ? 'server.fw.autosyncOn' : 'server.fw.autosyncOff', { days: days });
        check('the automatic sync saved as it is: ' + (ok ? '"' + ok.text.slice(0, 110) + '"' : 'nothing said'), !!ok
            && /\balert-success\b/.test(ok.cls) && ok.role === 'status' && ok.text.includes(want) && !want.startsWith('?'));

        console.log('\n== The machine as it was ==');
        check('the firewall\'s state the same as at the start (but the times of its own automatic-sync check)',
            firewallState() === stateBefore);
        check('no script error on the page' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    } catch (e) {
        check('the test ran to its end: ' + e.message, false);
    } finally {
        await browser.close();
        tunnel.kill();
    }
    console.log(failures ? '\n' + failures + ' FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
