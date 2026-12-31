// The new-version notice (ReleaseCheck) in the panel's pages, end to end on the FreeBSD test machine. Here only the
// browser runs; the panel is the test machine's own, through an ssh tunnel.
//
//   1. Updates: the "DaemoxCP Mail version" card says the running version, and the daily check is on by default.
//   2. "Check now" asks GitHub for real. Until the repository is public GitHub answers 404, and the card says so in
//      words; the button is busy meanwhile. A second "Check now" within a minute does not ask again.
//   3. The daily check switched off and on. Off asks for the recent confirmation, like every system change: cancelled,
//      the switch goes back; confirmed with a console code, it goes off. The page and a reload agree, and each change
//      is in the audit log.
//   4. A newer release (the page's API answer replaced in the browser, since the real repository has none yet): the
//      card and the Home say it, with the link to the release page; a link that is not a GitHub release page is
//      not shown. Without a newer release the Home says nothing.
//   5. The Install button (PanelUpdate), with the server's answers given by the test, so nothing is installed: no
//      button without a newer release; with one, the button, the confirmation (Esc sends nothing), the refusal said
//      in words; the steps of an update running, each said in words too; the panel down while it restarts, and back
//      without the session (the sign-in link); every outcome (done, rolled back by itself and by hand, failed, way
//      back failed, interrupted) with its command; the program's message shown as text, never as markup; the
//      reasons the button cannot be pressed; the contrast of each outcome in both themes. The real update, which
//      restarts the panel, is tried on the VM on its own.
//   6. At 375 px the card fits the screen; no script errors.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/release-notice-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');
const fs = require('fs');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const AUDIT = '/var/log/daemoxcp-mail-auth.log';
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function auditCount(action) { return Number(remote('grep -c "' + action + '" ' + AUDIT + ' || true').trim() || 0); }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}

// Newer than the panel that runs (1.0.0 is the first release): a 1.0.0 here would be the same version, not a newer one.
const NEWER = { version: '1.1.0', tag: 'v1.1.0', url: 'https://github.com/DaemoxCP/DaemoxCP-mail/releases/tag/v1.1.0',
    publishedAt: '2026-12-01T10:00:00Z', preRelease: false };

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        console.log('== 1. The card on Updates ==');
        await page.goto(BASE + '/updates');
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
        const running = (await page.locator('#relRunning').innerText()).trim();
        check('it says the running version (' + running + ')', /^This panel runs version \d+\.\d+\.\d+\.$/.test(running));
        check('the daily check is on by default', await page.locator('#relAuto').isChecked());
        const hint = (await page.locator('#relAutoHint').innerText()).trim();
        check('the switch says what leaves the server (' + hint.slice(0, 70) + '...)', /api\.github\.com/.test(hint) && /DaemoxCP\/DaemoxCP-mail/.test(hint));
        check('the switch has its label', await page.locator('label[for="relAuto"]').count() === 1);

        console.log('\n== 2. Check now, for real ==');
        const button = page.locator('#relCheckButton');
        const asked = page.waitForResponse(r => r.url().endsWith('/api/updates') && r.request().postData().includes('panel_release_check'), { timeout: 60000 });
        await button.click();
        const busy = await button.isDisabled() && await page.locator('#relCheckIcon.fa-spinner').count() === 1;
        check('the button is busy meanwhile', busy);
        const answer = await (await asked).json();
        await page.waitForFunction(() => !document.getElementById('relCheckButton').disabled, null, { timeout: 60000 });
        const outcome = (await page.locator('#relOutcome').innerText()).trim();
        console.log('  (the panel got: ' + JSON.stringify({ ok: answer.ok, error: answer.error, newest: answer.newest }) + ')');
        check('GitHub was asked and the answer saved (' + answer.checkedAt + ')', !!answer.checkedAt);
        if (answer.error === 'not_found')
            check('404: the card says the repository is not there (' + outcome + ')', /is not there \(404\)/.test(outcome) && /DaemoxCP\/DaemoxCP-mail/.test(outcome));
        else
            check('the card says the outcome in words (' + outcome + ')', outcome.length > 20 && !/undefined|\{|null/.test(outcome));
        check('no release told, there is none', await page.locator('#relOutcome .alert').count() === 0 || !!answer.newest);
        await button.click();
        await page.waitForFunction(() => !document.getElementById('relCheckButton').disabled, null, { timeout: 30000 });
        const again = (await page.locator('#relOutcome').innerText()).trim();
        check('a second "Check now" within a minute does not ask again (' + again.split('\n').pop() + ')', /less than a minute ago/.test(again));

        console.log('\n== 3. The daily check off and on ==');
        const offBefore = auditCount('RELEASE_CHECK_OFF'), onBefore = auditCount('RELEASE_CHECK_ON');
        // Off is a system change (system.manage): the panel asks for a recent confirmation first, as for every other.
        await page.locator('#relAuto').click();
        await page.waitForSelector('#panelConfirmModal.show', { timeout: 20000 });
        check('switching it off asks for the confirmation', true);
        // Escape once the window has the focus (during its fade-in it does not listen yet).
        await page.waitForFunction(() => document.getElementById('panelConfirmModal').contains(document.activeElement), null, { timeout: 10000 });
        await page.keyboard.press('Escape');
        await page.waitForSelector('#panelConfirmModal', { state: 'hidden', timeout: 10000 });
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 20000 });
        check('cancelled: the switch goes back on, and says why (' + (await page.locator('#relAutoState').innerText()).trim() + ')',
            await page.locator('#relAuto').isChecked() && (await page.locator('#relAutoState').innerText()).trim() !== '');
        check('cancelled: nothing in the audit log', auditCount('RELEASE_CHECK_OFF') === offBefore);
        await page.locator('#relAuto').click();
        await page.waitForSelector('#panelConfirmModal.show', { timeout: 20000 });
        await page.click('#panelConfirmModal [data-confirm="console"]');
        await page.waitForSelector('#panelConfirmConsoleCode', { state: 'visible' });
        const command = (await page.locator('#panelConfirmConsoleCommand').innerText()).trim();
        await page.fill('#panelConfirmConsoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/' + command + ' 2>/dev/null')));
        await page.click('#panelConfirmModal [data-confirm="console-verify"]');
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled && /off/.test(document.getElementById('relAutoState').textContent), null, { timeout: 20000 });
        check('off: the card says so (' + (await page.locator('#relAutoState').innerText()).trim() + ')', !(await page.locator('#relAuto').isChecked()));
        await page.reload();
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
        check('after a reload it is still off', !(await page.locator('#relAuto').isChecked()));
        check('the audit log has it (RELEASE_CHECK_OFF)', auditCount('RELEASE_CHECK_OFF') === offBefore + 1);
        // On again within the five minutes of that confirmation: no window.
        await page.locator('#relAuto').click();
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled && /is on/.test(document.getElementById('relAutoState').textContent), null, { timeout: 20000 });
        await page.reload();
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
        check('on again, after a reload too', await page.locator('#relAuto').isChecked());
        check('the audit log has it (RELEASE_CHECK_ON)', auditCount('RELEASE_CHECK_ON') === onBefore + 1);

        console.log('\n== 4. A newer release ==');
        // The page's own API answer, with a release in it: the real repository has none yet. The real answer is read
        // through the page first (route.fetch would ask from Node, which does not know the test machine's name).
        const realStatus = await page.evaluate(() => updSend('panel_release'));
        check('the real answer, read first (' + JSON.stringify({ current: realStatus.current, error: realStatus.error }) + ')', realStatus.success === true);
        const fake = (release) => async route => {
            const body = route.request().postData() || '';
            if (!body.includes('"panel_release"')) return route.continue();
            const answer = Object.assign({}, realStatus, { newest: release, ok: true, checkedAt: '2026-12-06T08:00:00Z' });
            delete answer.error;
            return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(answer) });
        };
        await page.route('**/api/updates', fake(NEWER));
        await page.reload();
        await page.waitForSelector('#relOutcome .alert', { timeout: 60000 });
        const said = (await page.locator('#relOutcome .alert').innerText()).trim();
        check('the card says it (' + said + ')', new RegExp('Version ' + NEWER.version.replace(/\./g, '\\.') + ' is out, published on (1 December 2026|December 1, 2026)\\.').test(said));
        const link = page.locator('#relOutcome .alert a');
        check('with the link to the release page (' + await link.getAttribute('href') + ')', await link.getAttribute('href') === NEWER.url);
        await page.unroute('**/api/updates');
        await page.route('**/api/updates', fake(Object.assign({}, NEWER, { url: 'https://attacker.example/releases/tag/v1.1.0' })));
        await page.reload();
        await page.waitForSelector('#relOutcome .alert', { timeout: 60000 });
        check('a link that is not a GitHub release page is not shown', await page.locator('#relOutcome .alert a').count() === 0);
        await page.unroute('**/api/updates');

        const realUptime = await page.evaluate(() => fetch('/api/panel_info?action=uptime').then(r => r.json()));
        await page.goto(BASE + '/home');
        await page.waitForFunction(() => document.getElementById('panelInfoUptime').textContent.trim() !== '–', null, { timeout: 30000 });
        check('no newer release: the server sends none (' + JSON.stringify(realUptime.release) + ')', !realUptime.release);
        check('and the Home shows nothing', await page.locator('#panelReleaseNotice').isHidden());
        await page.route('**/api/panel_info?action=uptime', route => route.fulfill({ status: 200, contentType: 'application/json',
            body: JSON.stringify(Object.assign({}, realUptime, { release: Object.assign({ current: realStatus.current }, NEWER) })) }));
        await page.reload();
        await page.waitForSelector('#panelReleaseNotice:not([hidden])', { timeout: 30000 });
        const notice = (await page.locator('#panelReleaseNotice').innerText()).trim();
        check('with one, the Home says it (' + notice.replace(/\s+/g, ' ') + ')',
            notice.includes('DaemoxCP Mail ' + NEWER.version + ' is out: this panel runs ' + realStatus.current + '.'));
        check('and links the release page', await page.locator('#panelReleaseLink').getAttribute('href') === NEWER.url);
        // The link and the text against the notice, in both themes: at least 4.5:1 (WCAG 1.4.3).
        for (const theme of ['light', 'dark']) {
            const ratios = await page.evaluate(theme => {
                document.documentElement.setAttribute('data-theme', theme);
                const rgb = s => (s.match(/[\d.]+/g) || []).map(Number);
                const lum = c => { const v = c.slice(0, 3).map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); });
                    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
                // The notice's background over the card's, when it is see-through.
                const box = document.querySelector('#panelReleaseNotice .alert');
                let bg = rgb(getComputedStyle(box).backgroundColor);
                if (bg.length === 4 && bg[3] < 1) {
                    const under = rgb(getComputedStyle(box.closest('.card')).backgroundColor);
                    bg = [0, 1, 2].map(i => bg[i] * bg[3] + under[i] * (1 - bg[3]));
                }
                const ratio = el => { const a = lum(rgb(getComputedStyle(el).color)), b = lum(bg); return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05); };
                return { link: ratio(document.getElementById('panelReleaseLink')), text: ratio(document.getElementById('panelReleaseText')) };
            }, theme);
            check(theme + ' theme: link ' + ratios.link.toFixed(2) + ':1, text ' + ratios.text.toFixed(2) + ':1 (at least 4.5:1)', ratios.link >= 4.5 && ratios.text >= 4.5);
        }
        await page.unroute('**/api/panel_info?action=uptime');

        console.log('\n== 5. The Install button (the answers given here: nothing is installed) ==');
        await page.goto(BASE + '/updates');
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
        const realUpdate = realStatus.update || {};
        check('the real answer: the program installed, nothing to install (' + JSON.stringify({ installed: realUpdate.installed, notNow: realUpdate.notNow }) + ')',
            realUpdate.installed === true && realUpdate.canInstall === false && realUpdate.notNow === 'nothing_newer');
        check('and the card shows no button', await page.locator('#relInstallButton').count() === 0);
        // The real routes, before the answers given below: the state is read without a confirmation; the start
        // wants the word, then a valid version that is the newest release; every start asked for is audited.
        const en = JSON.parse(fs.readFileSync(__dirname + '/../src/main/resources/lang/en.json', 'utf8'));
        const realState = await page.evaluate(() => updSend('panel_update_status'));
        check('the real state, read like the release (' + JSON.stringify({ success: realState.success, installed: realState.installed, notNow: realState.notNow }) + ')',
            realState.success === true && realState.installed === true && realState.notNow === 'nothing_newer');
        const startsBefore = auditCount('PANEL_UPDATE');
        const noWord = await page.evaluate(() => updSend('panel_update_start', { version: '9.9.9' }));
        check('a start without the word is refused (' + noWord.error + ')', noWord.success === false && noWord.error === en['server.confirmMissing']);
        const badVersion = await page.evaluate(() => updSend('panel_update_start', { version: '1.0.3<b>', confirm: 'INSTALL' }));
        check('a version that is not one is refused (' + badVersion.error + ')', badVersion.success === false && badVersion.error === 'bad_version');
        const notOut = await page.evaluate(() => updSend('panel_update_start', { version: '9.9.9', confirm: 'INSTALL' }));
        check('a version that is not the newest release is refused (' + notOut.error + ')', notOut.success === false && notOut.error === 'not_newest');
        const audited = remote('grep "PANEL_UPDATE" ' + AUDIT + ' | tail -2');
        check('both refusals in the audit log, the bad version as "?" (' + audited.trim().split('\n').map(l => l.slice(-40)).join(' | ') + ')',
            auditCount('PANEL_UPDATE') === startsBefore + 2 && /to \? NOT started: bad_version/.test(audited) && /to 9\.9\.9 NOT started: not_newest/.test(audited));
        let started = 0, statusAnswer = null;
        const withUpdate = (update, release) => async route => {
            const body = route.request().postData() || '';
            if (body.includes('"panel_update_start"')) {
                started++;
                return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: false, error: 'package_job' }) });
            }
            if (body.includes('"panel_update_status"')) {
                if (statusAnswer === 'down') return route.abort('connectionrefused');
                // As the panel answers once it restarted: the session of the earlier run is gone (WebSessions).
                if (statusAnswer === 'signedOut') return route.fulfill({ status: 401, contentType: 'application/json',
                    headers: { 'X-Panel-Session': 'ended' }, body: '{"error":"Session expired: sign in again."}' });
                return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(update) });
            }
            if (!body.includes('"panel_release"')) return route.continue();
            const answer = Object.assign({}, realStatus, { newest: release, ok: true, checkedAt: '2026-12-06T08:00:00Z', update: update });
            delete answer.error;
            return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(answer) });
        };
        const show = async (update, release) => {
            await page.unroute('**/api/updates');
            await page.route('**/api/updates', withUpdate(Object.assign({ success: true, installed: true, running: false, canInstall: false }, update), release));
            await page.reload();
            await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
            return (await page.locator('#relUpdate').innerText()).trim();
        };
        await page.route('**/api/updates', route => route.continue());

        let text = await show({ canInstall: true }, NEWER);
        const label = (await page.locator('#relInstallButton').innerText()).trim();
        check('a newer release and the program there: the button (' + label + ')', label === 'Install version ' + NEWER.version);
        check('a real button, with what it does said next to it',
            await page.locator('#relInstallButton').evaluate(b => b.tagName === 'BUTTON' && b.type === 'button') && /checks its signature/.test(text));
        await page.click('#relInstallButton');
        await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
        const ask = (await page.locator('#panelAskModal').innerText()).replace(/\s+/g, ' ');
        check('it asks first, saying what happens (' + ask.slice(0, 80) + '...)', ask.includes('Install DaemoxCP Mail ' + NEWER.version + '?') && /everyone signs in again/.test(ask));
        // Esc reaches the dialog once the focus is inside it (Bootstrap moves it there when the dialog is shown).
        await page.waitForFunction(() => document.getElementById('panelAskModal').contains(document.activeElement), null, { timeout: 10000 });
        await page.keyboard.press('Escape');
        await page.waitForSelector('#panelAskModal', { state: 'hidden', timeout: 10000 });
        check('Esc: nothing sent to the server', started === 0);
        await page.click('#relInstallButton');
        await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
        await page.click('#panelAskGo');
        await page.waitForFunction(() => /package job/.test(document.getElementById('relUpdate').textContent), null, { timeout: 10000 });
        check('confirmed: one request, and the refusal said in words (a package job is running)', started === 1);
        // 31/12/2026: the refusal took the button's place, so nothing was left to press once the job had finished but a
        // reload of the page.
        const refusal = (await page.locator('#relInstallRefused').innerText().catch(() => '')).trim();
        check('the button is still there to press once the job has finished, the reason under it as an alert with an'
            + ' icon not read aloud (' + refusal.slice(0, 60) + ')', await page.locator('#relInstallButton').isEnabled().catch(() => false)
            && await page.locator('#relInstallButton + #relInstallRefused[role="alert"]').count() === 1
            && /package job/.test(refusal) && await page.locator('#relInstallRefused i[aria-hidden="true"]').count() === 1);
        await page.click('#relInstallButton');
        await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
        await page.click('#panelAskGo');
        for (let i = 0; i < 50 && started < 2; i++) await page.waitForTimeout(100);
        check('pressed again: a second request, and still one reason under the button', started === 2
            && await page.locator('#relInstallRefused').count() === 1 && await page.locator('#relInstallButton').count() === 1);

        const inProgress = { running: true, last: { state: 'running', step: 'first_start', command: 'upgrade', version: NEWER.version, from: '1.0.2', updated: '2026-12-16T10:00:00Z', message: 'x' } };
        text = await show(inProgress, NEWER);
        check('an update running: the steps, not the button (' + text.split('\n')[0] + ')',
            text.startsWith('Installing version ' + NEWER.version + ' (from 1.0.2).') && await page.locator('#relInstallButton').count() === 0);
        const steps = await page.$$eval('#relUpdate li', lis => lis.map(li => li.textContent.trim()));
        check('done, in progress and to do, said in words too (' + steps.length + ' steps)', steps.length === 12
            && steps[0] === 'Download of the release (done)' && steps[7] === 'New version in place (done)'
            && steps[8] === 'First start, with the migrations (in progress)' && steps[11] === 'State compared again (to do)');
        check('the icons are not read aloud', await page.$$eval('#relUpdate li i', is => is.every(i => i.getAttribute('aria-hidden') === 'true')));
        check('the card announces changes (aria-live on the outcome)', await page.locator('#relOutcome').getAttribute('aria-live') === 'polite');
        statusAnswer = 'down';
        await page.waitForFunction(() => /restarting/.test(document.getElementById('relUpdate').textContent), null, { timeout: 15000 });
        check('the panel down while it restarts: the page says so and waits', /reconnects by itself/.test(await page.locator('#relUpdate').innerText()));
        statusAnswer = 'signedOut';
        await page.waitForSelector('#relUpdate a.btn', { timeout: 15000 }).catch(() => {});
        // Until 16/12/2026 head.html took the page to the sign-in at the first 401 of the restarted panel (found with
        // the real button on the VM): the card never said the panel was back.
        check('back without the session: the page stays and says so, sign in again (' + new URL(page.url()).pathname + ')',
            new URL(page.url()).pathname === '/updates' && /Sign in again/.test(await page.locator('#relUpdate').innerText().catch(() => '')));
        check('the sign-in brings back to Updates afterwards', await page.locator('#relUpdate a.btn').getAttribute('href').catch(() => '') === '/index?then=updates');
        await page.waitForTimeout(4000);
        check('it stays: the next refused requests do not take it away', new URL(page.url()).pathname === '/updates');
        statusAnswer = null;
        await page.evaluate(() => { window.panelUpdatePending = false; });

        const last = (state, extra) => ({ last: Object.assign({ state: state, step: 'compare_first', command: 'upgrade', version: NEWER.version, from: '1.0.2',
            work: '/home/panel-upgrade-2026-12-16-100000', bootEnvironment: 'before-panel-upgrade-2026-12-16-100000',
            updated: '2026-12-16T10:05:00Z', message: 'the state changed from the snapshot: <b>nginx -t: ERROR</b>' }, extra || {}) });
        const outcomes = [
            ['done', last('done', { step: 'done', message: 'fine' }), /^Updated to version 1\.1\.0 \(from 1\.0\.2\) on /, 'daemoxcp-mail-update rollback', 'alert-success'],
            ['rolled back by itself', last('rolled_back'), /stopped at the step "State compared with the snapshot".*came back by itself/, 'daemoxcp-mail-update rollback --full /home/panel-upgrade-2026-12-16-100000', 'alert-warning'],
            ['rolled back by hand', last('rolled_back', { command: 'rollback', step: 'rollback', version: '1.0.2' }), /went back to version 1\.0\.2 on .*from the server's terminal/, '', 'alert-info'],
            ['failed before the swap', last('failed', { step: 'signature', message: 'the signature is not the project\'s' }), /did not go ahead \(step "Signature and fingerprint checked"/, '', 'alert-warning'],
            ['a way back from the terminal that did not go on', last('failed', { command: 'rollback', step: 'rollback', message: 'the panel does not stop within 60 s' }), /way back to the version from before, asked at the server's terminal, stopped at step/, 'daemoxcp-mail-update status', 'alert-warning'],
            ['way back failed', last('rollback_failed', { step: 'rollback' }), /the way back by itself did not finish/, 'daemoxcp-mail-update rollback --full /home/panel-upgrade-2026-12-16-100000', 'alert-danger'],
            ['interrupted', last('interrupted', { step: 'first_start' }), /was interrupted at the step "First start, with the migrations"/, 'daemoxcp-mail-update status', 'alert-danger'],
        ];
        const contrast = [];
        for (const [what, update, said, command, cls] of outcomes) {
            text = await show(update, null);
            const codes = await page.$$eval('#relUpdate pre code', cs => cs.map(c => c.textContent));
            check(what + ': said (' + text.split('\n')[0].slice(0, 80) + '...)', said.test(text.replace(/\s+/g, ' ')));
            check(what + ': ' + (command ? 'with the command ' + command : 'no command needed') + ', in a ' + cls + ' box',
                (command ? codes.includes(command) : !codes.some(c => c.startsWith('daemoxcp-mail-update'))) && await page.locator('#relUpdate .alert.' + cls).count() === 1);
            if (update.last.message.includes('<b>')) {
                // Gone back by hand from the terminal: the card says so, without the program's message.
                const shown = codes.some(c => c.includes('<b>nginx -t: ERROR</b>')), byHand = update.last.command === 'rollback';
                check(what + (byHand ? ': no program message, nor markup' : ': the program\'s message as text, not markup'),
                    (byHand ? !shown : shown) && await page.locator('#relUpdate b').count() === 0);
            }
            for (const theme of ['light', 'dark']) {
                const r = await page.evaluate(theme => {
                    document.documentElement.setAttribute('data-theme', theme);
                    const rgb = s => (s.match(/[\d.]+/g) || []).map(Number);
                    const lum = c => { const v = c.slice(0, 3).map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); });
                        return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
                    const bgOf = el => { let bg = [255, 255, 255, 0];
                        for (let e = el; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c.length === 3 || (c.length === 4 && c[3] > 0)) { bg = c; if (c.length === 3 || c[3] >= 1) break; } }
                        return bg; };
                    let worst = 99;
                    for (const el of document.querySelectorAll('#relUpdate p, #relUpdate code')) {
                        if (!el.textContent.trim()) continue;
                        let bg = bgOf(el);
                        if (bg.length === 4 && bg[3] < 1) { const under = rgb(getComputedStyle(document.getElementById('panelRelease')).backgroundColor); bg = [0, 1, 2].map(i => bg[i] * bg[3] + under[i] * (1 - bg[3])); }
                        const a = lum(rgb(getComputedStyle(el).color)), b = lum(bg);
                        worst = Math.min(worst, (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05));
                    }
                    return worst;
                }, theme);
                contrast.push(what + ' ' + theme + ' ' + r.toFixed(2));
                if (r < 4.5) check(what + ', ' + theme + ' theme: contrast ' + r.toFixed(2) + ':1', false);
            }
            await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
        }
        check('every outcome readable in both themes, at least 4.5:1 (lowest ' + contrast.map(c => Number(c.split(' ').pop())).reduce((a, b) => Math.min(a, b), 99).toFixed(2) + ':1)',
            contrast.every(c => Number(c.split(' ').pop()) >= 4.5));

        for (const [why, said] of [['package_job', /package job is running/], ['not_installed', /installs it at its next start/], ['no_daemon', /daemon\(8\) is missing/]]) {
            text = await show({ canInstall: false, notNow: why }, NEWER);
            check('cannot be pressed now (' + why + '): no button, the reason in words', await page.locator('#relInstallButton').count() === 0 && said.test(text));
        }
        await page.unroute('**/api/updates');

        console.log('\n== 6. A phone, and errors ==');
        await page.setViewportSize({ width: 375, height: 812 });
        await page.goto(BASE + '/updates');
        await page.waitForFunction(() => !document.getElementById('relAuto').disabled, null, { timeout: 30000 });
        const fits = await page.evaluate(() => {
            const card = document.getElementById('panelRelease').getBoundingClientRect();
            return card.right <= window.innerWidth + 1 && card.left >= -1;
        });
        check('at 375 px the card fits the screen', fits);
        check('no script errors (' + errors.join(' | ').slice(0, 160) + ')', errors.length === 0);

        console.log('\n== 7. Signed in again from the update\'s note: back to Updates ==');
        const landing = async (then, homeFirst) => {
            const fresh = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
            const p = await fresh.newPage();
            // An administrator with a passkey is sent to /home by the server (AuthHandlers): the answer of the real
            // sign-in, with that redirect, when this machine's administrator has none (changed in the page only).
            if (homeFirst) await p.addInitScript(() => {
                const send = window.fetch;
                window.fetch = async function (input, init) {
                    const res = await send.call(this, input, init);
                    if (!String(input).endsWith('/api/login')) return res;
                    const body = await res.clone().json().catch(() => null);
                    if (!body || !body.redirect) return res;
                    body.redirect = '/home';
                    return new Response(JSON.stringify(body), { status: res.status, headers: res.headers });
                };
            });
            await p.goto(BASE + '/index' + (then ? '?then=' + then : ''));
            await p.click('#linkConsole');
            await p.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
            await Promise.all([p.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), p.click('#btnConsole')]);
            const path = new URL(p.url()).pathname;
            await fresh.close();
            return path;
        };
        const plain = await landing('');
        // An administrator without a passkey is sent to make one first (AuthHandlers): that comes before any page.
        const home = plain === '/home';
        console.log('    without "then" the sign-in leads to ' + plain + (home ? '' : ': the passkey first, before any page'));
        for (const [then, where] of [['updates', home ? '/updates' : plain], ['%2F%2Fexample.org', plain], ['updates%3F', plain]]) {
            const path = await landing(then);
            check('then=' + then + ': ' + path + ' (only the pages named in index.html)', path === where);
        }
        if (!home) {
            check('the server says /home, then=updates: /updates', await landing('updates', true) === '/updates');
            check('the server says /home, then=//example.org: /home', await landing('%2F%2Fexample.org', true) === '/home');
        }
    } catch (e) {
        check('the run went to the end (' + e.message.split('\n')[0] + ')', false);
    } finally {
        await browser.close();
        tunnel.kill();
    }
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
