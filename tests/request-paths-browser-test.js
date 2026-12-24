// What a request names is never a file outside the panel's own, end to end on the FreeBSD test machine: the panel
// signed in, then requests written by hand, as a browser never sends them. Here only the browser and Node run; the
// panel is the test machine's own, through an ssh tunnel.
//
//   1. A page is one of the routes declared as pages. The server hands "/home/../x" and "/homeanything" to the route
//      "/home" (the longest prefix), and until 14/12/2026 the request's own path became the file name, ".." included:
//      with a folder under the pages' folder whose name starts like a page's (the test makes "homeprobe" for a moment),
//      "/homeprobe/../../../../var/tmp/<probes>/probe" showed a .html file of the test's, outside the pages. Now
//      such a path answers 404 with the page-not-found text, and "/home" is still the home page.
//   2. Rspamd's quarantine is gone from /api/rspamd: no page used it, rspamd never writes those folders, "release"
//      deleted the message instead of delivering it, and "delete_quarantine" deleted, as root, the file its
//      message_id named, "../" included. With /var/mail/quarantine there (the mail group can make it), a message_id
//      of "../../tmp/<probes>/victim" deleted the test's file. Now both actions are unknown and the file stays.
//   At the end the probes, the folder under the pages and the quarantine folder the test made are removed.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/request-paths-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const https = require('https');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const PAGES = '/home/panel/admin';
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
// A request with the path exactly as written: neither the browser nor Node's URL take the ".." away here. The session
// is the browser's: its cookie, and its User-Agent, which the session is bound to.
function raw(path, session) {
    return new Promise((resolve, reject) => {
        const req = https.request({ host: '127.0.0.1', port: PORT, path, method: 'GET', servername: HOST, rejectUnauthorized: false,
            agent: false, timeout: 20000,
            headers: { Host: HOST + ':' + PORT, Cookie: session.cookie, 'User-Agent': session.agent, Connection: 'close' } }, res => {
            let body = ''; res.setEncoding('utf8'); res.on('data', d => body += d); res.on('end', () => resolve({ status: res.statusCode, body }));
        });
        req.on('timeout', () => req.destroy(new Error('no answer in 20 s: ' + path)));
        req.on('error', reject); req.end();
    });
}

(async () => {
    let page;
    // The page's fetch: a change without a recent confirmation opens the shared dialog, answered with a console code.
    async function post(path, body) {
        const answer = page.evaluate(([u, b]) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(b) }).then(r => r.json()), [path, body]);
        const asked = await Promise.race([answer.then(() => false),
            page.waitForSelector('#panelConfirmModal.show', { timeout: 15000 }).then(() => true, () => false)]);
        if (asked) {
            await page.click('#panelConfirmModal [data-confirm="console"]');
            await page.waitForSelector('#panelConfirmConsoleCode', { state: 'visible' });
            const command = (await page.locator('#panelConfirmConsoleCommand').innerText()).trim();
            await page.fill('#panelConfirmConsoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/' + command + ' 2>/dev/null')));
            await page.click('#panelConfirmModal [data-confirm="console-verify"]');
            console.log('  (the recent confirmation asked and given with a console code)');
        }
        return answer;
    }
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const probes = remote('mktemp -d /var/tmp/paths-test.XXXXXX').trim();
    const name = probes.split('/').pop();
    const marker = 'probe-' + name;
    let madeFolder = false, madeQuarantine = false;
    try {
        remote('chmod 755 ' + probes + ' && printf "<html><body>' + marker + '</body></html>" > ' + probes + '/probe.html && chmod 644 '
            + probes + '/probe.html && printf victim > ' + probes + '/victim');
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        await page.goto(BASE + '/security');
        // The Security page's opening asks fail2ban about every jail from several cards, one Python each: with the
        // panel just started, as every live test starts, it takes up to 30 s on the VM's four processors.
        await page.waitForLoadState('networkidle', { timeout: 90000 });
        const cookie = { cookie: (await context.cookies(BASE)).map(c => c.name + '=' + c.value).join('; '),
            agent: await page.evaluate(() => navigator.userAgent) };

        console.log('== 1. A page is a declared route ==');
        const home = await raw('/home', cookie);
        check('/home is the home page (' + home.status + ')', home.status === 200 && home.body.length > 5000);
        madeFolder = remote('[ -e ' + PAGES + '/homeprobe ] && echo there || { mkdir ' + PAGES + '/homeprobe && echo made; }').trim() === 'made';
        check('a folder under the pages whose name starts like a page\'s, for the test', madeFolder);
        for (const path of ['/homeprobe/../../../../var/tmp/' + name + '/probe', '/homeprobe/%2e%2e/%2e%2e/%2e%2e/%2e%2e/var/tmp/' + name + '/probe']) {
            const r = await raw(path, cookie);
            check(path.replace(name, '<probes>') + ': 404, and not the test\'s file (' + r.status
                + (r.body.includes(marker) ? ', THE TEST\'S FILE SHOWN' : '') + ')', r.status === 404 && !r.body.includes(marker) && /<h1>/.test(r.body));
        }
        const other = await raw('/homeanything', cookie);
        check('/homeanything: 404 (' + other.status + ')', other.status === 404);
        const setup = await raw('/home/../setup', cookie);
        check('/home/../setup: 404, not the pages folder\'s setup.html (' + setup.status + ')', setup.status === 404);

        console.log('\n== 2. No quarantine in /api/rspamd ==');
        madeQuarantine = remote('[ -e /var/mail/quarantine ] && echo there || { mkdir /var/mail/quarantine && echo made; }').trim() === 'made';
        check('/var/mail/quarantine made for the test', madeQuarantine);
        for (const action of ['delete_quarantine', 'release']) {
            const r = await post('/api/rspamd', { action, message_id: '../../tmp/' + name + '/victim' });
            const there = remote('[ -f ' + probes + '/victim ] && echo yes || echo no').trim();
            // Since 15/12/2026 /api/rspamd only reads: the root part's list refuses a POST before any handler
            check(action + ' with "../../tmp/<probes>/victim": refused (' + (r.error || JSON.stringify(r)) + '), the file still there',
                r.success !== true && typeof r.error === 'string' && there === 'yes');
        }
        const list = await page.evaluate(() => fetch('/api/rspamd?action=quarantine').then(r => r.json()));
        check('?action=quarantine lists nothing: the plain state instead (' + JSON.stringify(list) + ')', !('messages' in list) && 'running' in list);
        for (const action of ['train_spam', 'train_ham', 'scan']) {
            const r = await post('/api/rspamd', { action, content: 'Subject: x\n\nx\n' });
            check(action + ': gone, refused (' + (r.error || JSON.stringify(r)) + ')', r.success !== true && typeof r.error === 'string');
        }
        const stats = await page.evaluate(() => fetch('/api/rspamd?action=stats').then(r => r.json()));
        check('?action=stats still answers (' + (stats.success ? 'version ' + stats.version : stats.error) + ')', stats.success === true);
    } catch (e) { console.log('  FAILED ' + e.stack); failures++; }
    finally {
        if (madeFolder) remote('rmdir ' + PAGES + '/homeprobe');
        if (madeQuarantine) remote('rmdir /var/mail/quarantine');
        remote('rm -f ' + probes + '/probe.html ' + probes + '/victim && rmdir ' + probes);
        check('the probes, the folder under the pages and the quarantine folder removed',
            remote('ls -d ' + probes + ' ' + PAGES + '/homeprobe /var/mail/quarantine 2>/dev/null | wc -l').trim() === (madeQuarantine ? '0' : '1'));
        await browser.close(); tunnel.kill();
        console.log(failures === 0 ? '\nALL OK' : '\n' + failures + ' FAILED');
        process.exit(failures === 0 ? 0 : 1);
    }
})();
