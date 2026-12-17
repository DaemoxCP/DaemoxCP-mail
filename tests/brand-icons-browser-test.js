// DaemoxCP Mail's logo on the real panel, end to end on the FreeBSD test machine (here only the browser and Node run;
// the panel is the test machine's own, through the ssh tunnel on 127.0.0.1:2096). No sign-in: the sign-in page and
// the icons are public.
//
//   1. The sign-in page links the tab's icon and the home screen icon, and draws the mark (an image that loaded,
//      decorative: alt="").
//   2. The files as the panel serves them: favicon.svg and mark.svg as image/svg+xml, apple-touch-icon.png as
//      image/png, all with nosniff, and each byte for byte the file in the running jar.
//   3. A name outside vendor/ or with a folder in it: 404, not a file.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> PORT=2096 CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/brand-icons-browser-test.js [screenshot folder]
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const crypto = require('crypto');
const https = require('https');
const fs = require('fs');
const path = require('path');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST, PORT = process.env.PORT || '2096';
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const BASE = 'https://' + HOST + ':' + PORT;
const shots = process.argv[2];
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }

function remote(command) {
    return execFileSync('ssh', [...SSH, REMOTE, command], { encoding: 'utf8', maxBuffer: 1 << 24 });
}

/**
 * A GET to the panel through the tunnel on 127.0.0.1, with the panel's name for TLS and Host, and the path sent as it
 * is written (a browser, or Playwright's request, would resolve "..": and Node does not know the test name).
 */
function get(pathAsIs) {
    return new Promise((resolve, reject) => {
        const req = https.request({ host: '127.0.0.1', port: PORT, servername: HOST, path: pathAsIs, method: 'GET',
            headers: { Host: HOST + ':' + PORT }, rejectUnauthorized: false, timeout: 20000 }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        });
        req.on('timeout', () => req.destroy(new Error('no answer in 20 s: ' + pathAsIs)));
        req.on('error', reject);
        req.end();
    });
}

/** The SHA-256 of a file inside the jar that runs on the test machine. */
function jarSha(entry) {
    return remote('j=$(sysrc -n daemoxcp_mail_jar 2>/dev/null || echo /home/panel/daemoxcp-mail.jar); '
        + '[ -f "$j" ] || j=/home/panel/daemoxcp-mail.jar; unzip -p "$j" ' + entry + ' | sha256 -q').trim();
}

(async () => {
    const browser = await chromium.launch({
        executablePath: process.env.CHROMIUM,
        args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'],
    });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();

        console.log('== 1. The sign-in page ==');
        const response = await page.goto(BASE + '/index');
        check('the sign-in page (' + response.status() + ')', response.status() === 200);
        const links = await page.evaluate(() => ({
            icon: document.querySelector('link[rel="icon"]')?.getAttribute('href'),
            touch: document.querySelector('link[rel="apple-touch-icon"]')?.getAttribute('href'),
        }));
        check('the tab\'s icon is /vendor/favicon.svg (' + links.icon + ')', links.icon === '/vendor/favicon.svg');
        check('the home screen icon is /vendor/apple-touch-icon.png (' + links.touch + ')', links.touch === '/vendor/apple-touch-icon.png');
        await page.waitForFunction(() => { const m = document.querySelector('.login-logo img'); return m && m.complete; }, null, { timeout: 15000 });
        const mark = await page.evaluate(() => {
            const m = document.querySelector('.login-logo img');
            const r = m.getBoundingClientRect();
            return { src: m.getAttribute('src'), alt: m.getAttribute('alt'), natural: m.naturalWidth, width: Math.round(r.width) };
        });
        check('the mark is drawn (' + JSON.stringify(mark) + ')', mark.src === '/vendor/mark.svg' && mark.natural > 0 && mark.width >= 48);
        check('the mark is decorative: alt="" (the name follows it)', mark.alt === '');
        if (shots) { fs.mkdirSync(shots, { recursive: true }); await page.screenshot({ path: path.join(shots, 'sign-in.png') }); }

        console.log('\n== 2. The files as the panel serves them ==');
        for (const [file, type] of [['favicon.svg', 'image/svg+xml'], ['mark.svg', 'image/svg+xml'], ['apple-touch-icon.png', 'image/png']]) {
            const r = await get('/vendor/' + file);
            const sha = crypto.createHash('sha256').update(r.body).digest('hex');
            const headers = r.headers;
            check(file + ': ' + r.status + ', ' + headers['content-type'] + ', nosniff',
                r.status === 200 && headers['content-type'] === type && headers['x-content-type-options'] === 'nosniff');
            check(file + ': the file in the running jar, byte for byte', sha === jarSha('vendor/' + file));
        }
        const png = (await get('/vendor/apple-touch-icon.png')).body;
        check('the home screen icon is 180 x 180 (' + png.readUInt32BE(16) + ' x ' + png.readUInt32BE(20) + ')',
            png.readUInt32BE(16) === 180 && png.readUInt32BE(20) === 180);

        console.log('\n== 3. Names that are not a vendor file ==');
        for (const name of ['/vendor/../vendor/mark.svg', '/vendor/sub/mark.svg', '/vendor/nothing.png', '/vendor/%2e%2e%2fbuild-info.properties']) {
            const r = await get(name);
            const text = r.body.toString('utf8');
            check(name + ': not a file (' + r.status + ')', r.status === 404 || (r.status === 200 && !text.includes('<svg') && !text.includes('version=')));
        }
    } finally {
        await browser.close();
    }
    console.log(failures === 0 ? '\nALL OK' : '\nFAILED: ' + failures);
    process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.log('Error: ' + e.message); process.exit(1); });
