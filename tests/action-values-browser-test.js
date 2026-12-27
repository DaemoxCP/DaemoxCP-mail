// A value given to a page action (data-on-click="...") reaches the function exactly as it is, whatever it holds: an
// apostrophe, a backslash, double quotes, a tag. Before 14/12/2026 the pages built the action's text with the value
// inside a string, '...', escaped by hand: a Cloudflare account's label or a DKIM record went through an HTML escaping
// that left the double quotes (the attribute closed) and then had its apostrophes escaped (a backslash in the value
// turned the next one back into the end of the string, and what followed was read as more of the action). Now the
// value is a data- attribute, HTML-escaped, and the action reads it with this.dataset.
//
// Here the page's own code draws the rows from answers made up in the browser (page.route: nothing is asked of the
// server, nothing changed on it), the function the button calls is swapped for one that writes down what it got, and
// the button is clicked: the Cloudflare account on /dns (its label), a DKIM record left in the zone (its id and its
// selector), a domain of the MTA-STS table (its name), each with the hard characters.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/action-values-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 26000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const LABEL = 'O\'Brien \\\' "x" <b>&amp;';
const RECORD_ID = 'id\'1\\\\"2';
const SELECTOR = 'sel\'ector\\';
const DOMAIN = 'do\'main\\".example.test';
let failed = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();
        const actionErrors = [];
        page.on('console', m => { if (m.type() === 'error' && /action|panel-actions/i.test(m.text())) actionErrors.push(m.text()); });
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        let accountsServed = 0, orphansServed = 0;
        await page.route('**/api/cloudflare', route => {
            if (route.request().method() !== 'GET') return route.abort();
            accountsServed++;
            route.fulfill({ contentType: 'application/json', body: JSON.stringify({ success: true, domains: [],
                accounts: [{ id: 4242, label: LABEL, email: 'tricky@example.test', token_masked: '****abcd', created_at: '2026-12-14 00:00:00' }] }) });
        });
        await page.route('**/api/dkim', route => {
            let body = {};
            try { body = JSON.parse(route.request().postData() || '{}'); } catch (e) { /* not ours */ }
            if (body.action !== 'orphans_scan') return route.abort();
            orphansServed++;
            route.fulfill({ contentType: 'application/json', body: JSON.stringify({ success: true, domain: 'example.test',
                grace_period_days: 7, cloudflare_account: 'test', records: [{ selector: SELECTOR, name: 'x._domainkey.example.test',
                    record_id: RECORD_ID, is_orphan: true, in_grace_period: false, content_preview: 'v=DKIM1; p=...' }] }) });
        });

        console.log('== The Cloudflare account on /dns, its label: ' + LABEL);
        await page.goto(BASE + '/dns');
        await page.waitForSelector('button[data-on-click^="cfDeleteAccount"]', { state: 'attached', timeout: 20000 }).catch(() => {});
        check('the made-up account list was asked for', accountsServed > 0);
        const remove = await page.$('button[data-on-click^="cfDeleteAccount"]');
        check('its remove button is drawn', !!remove);
        if (remove) {
            check('the button\'s name has the label as it is', (await remove.getAttribute('aria-label') || '').endsWith(' ' + LABEL));
            await page.evaluate(() => { window.__got = null; window.cfDeleteAccount = function (id, label) { window.__got = [id, label]; }; });
            await remove.evaluate(b => b.click());
            const got = await page.evaluate(() => window.__got);
            check('cfDeleteAccount got 4242 and the label, byte for byte (got ' + JSON.stringify(got) + ')',
                !!got && got[0] === 4242 && got[1] === LABEL);
        }

        console.log('\n== A DKIM record left in the zone: id ' + RECORD_ID + ', selector ' + SELECTOR);
        await page.evaluate(() => { currentDomainId = 1; scanDkimOrphans(); });
        await page.waitForSelector('button[data-on-click^="deleteDkimOrphan"]', { state: 'attached', timeout: 20000 }).catch(() => {});
        check('the made-up scan was asked for', orphansServed > 0);
        const del = await page.$('button[data-on-click^="deleteDkimOrphan"]');
        check('its delete button is drawn', !!del);
        if (del) {
            await page.evaluate(() => { window.__got = null; window.deleteDkimOrphan = function (recordId, selector) { window.__got = [recordId, selector]; }; });
            await del.evaluate(b => b.click());
            const got = await page.evaluate(() => window.__got);
            check('deleteDkimOrphan got the id and the selector, byte for byte (got ' + JSON.stringify(got) + ')',
                !!got && got[0] === RECORD_ID && got[1] === SELECTOR);
        }

        console.log('\n== A domain of the MTA-STS table: ' + DOMAIN);
        await page.route('**/api/autodns', route => {
            let body = {};
            try { body = JSON.parse(route.request().postData() || '{}'); } catch (e) { /* not ours */ }
            if (body.action !== 'mtasts_status') return route.abort();
            route.fulfill({ contentType: 'application/json', body: JSON.stringify({ success: true, mode: 'testing', policy: 'version: STSv1',
                recordTxt: 'v=STSv1; id=1', domains: [{ id: 77, domain: DOMAIN, webName: 'mta-sts.example.test', txtName: '_mta-sts.example.test',
                    policyReachable: { ok: true } }] }) });
        });
        await page.evaluate(() => stsLoad());
        await page.waitForSelector('button[data-on-click^="stsPublish"]', { state: 'attached', timeout: 20000 }).catch(() => {});
        const publish = await page.$('button[data-on-click^="stsPublish"]');
        check('its publish button is drawn', !!publish);
        if (publish) {
            await page.evaluate(() => { window.__got = null; window.stsPublish = function (id, domain) { window.__got = [id, domain]; }; });
            await publish.evaluate(b => b.click());
            const got = await page.evaluate(() => window.__got);
            check('stsPublish got 77 and the domain, byte for byte (got ' + JSON.stringify(got) + ')', !!got && got[0] === 77 && got[1] === DOMAIN);
        }
        check('no action refused by the page' + (actionErrors.length ? ': ' + actionErrors.join(' | ') : ''), actionErrors.length === 0);
    } catch (e) {
        console.log('  FAILED ' + e.stack); failed++;
    } finally {
        await browser.close();
        tunnel.kill();
        console.log(failed === 0 ? '\nALL OK' : '\n' + failed + ' FAILED');
        process.exit(failed === 0 ? 0 : 1);
    }
})();
