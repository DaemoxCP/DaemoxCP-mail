// Every page of the panel, signed in, on the FreeBSD test machine: the names its own scripts call exist on the page.
// Home and the Settings card called escapeHtml, which their pages do not define (found 14/12/2026): on Home the error
// was swallowed by a catch and the line for the webmail's name never came, so a page that "loads" says nothing. Here
// the page's own scripts (inline and the panel's files, not the vendor's libraries) are read; the names called and not
// declared anywhere in them are looked up in the loaded page, and one that is not there fails.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/page-names-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 26000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const PAGES = ['/home', '/account', '/domains', '/mailboxes', '/aliases', '/queue', '/ratelimits', '/statistics', '/dns',
    '/ssl', '/cloudflare', '/security', '/firewall', '/updates', '/diagnostics', '/logs', '/paths', '/admins', '/settings'];
const KEYWORDS = new Set(('if for while switch catch function return typeof new await async do else try finally throw '
    + 'delete void in of instanceof yield super this class import export case with').split(' '));
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/One-time access code for [^:]*: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
// Without strings and comments, roughly: enough for names.
function strip(src) {
    return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:\\])\/\/[^\n]*/g, '$1 ')
        .replace(/'(?:\\.|[^'\\\n])*'/g, "''").replace(/"(?:\\.|[^"\\\n])*"/g, '""');
}
function declared(src) {
    const names = new Set();
    const add = re => { let m; while ((m = re.exec(src)) !== null) names.add(m[1]); };
    add(/function\s*\*?\s*([A-Za-z_$][\w$]*)/g);
    add(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g);
    add(/(?:window|globalThis|self)\.([A-Za-z_$][\w$]*)\s*=/g);
    add(/\b([A-Za-z_$][\w$]*)\s*=(?!=)/g);
    add(/\b([A-Za-z_$][\w$]*)\s*=>/g);
    add(/class\s+([A-Za-z_$][\w$]*)/g);
    add(/catch\s*\(\s*([A-Za-z_$][\w$]*)/g);
    // Parameters and destructured names: every name inside a parameter list.
    let m; const lists = /(?:function\s*\*?\s*[\w$]*\s*\(([^()]*)\)|\(([^()]*)\)\s*=>|(?:const|let|var)\s*[\[{]([^\]}]*)[\]}])/g;
    while ((m = lists.exec(src)) !== null) for (const n of (m[1] || m[2] || m[3] || '').match(/[A-Za-z_$][\w$]*/g) || []) names.add(n);
    return names;
}
function called(src) {
    const names = new Set(); let m; const re = /(^|[^.\w$])([A-Za-z_$][\w$]*)\s*\(/g;
    while ((m = re.exec(src)) !== null) if (!KEYWORDS.has(m[2])) names.add(m[2]);
    return names;
}

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    let found = 0;
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        const page = await context.newPage();
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        for (const path of PAGES) {
            await page.goto(BASE + path);
            await page.waitForLoadState('networkidle').catch(() => {});
            const sources = await page.evaluate(async () => {
                const out = [];
                for (const s of document.scripts) {
                    // The vendor's libraries (Bootstrap) are not the panel's: only the panel's own scripts.
                    if (s.src) { if (!/\/vendor\//.test(s.src)) { try { out.push(await fetch(s.src).then(r => r.text())); } catch (e) { /* not ours */ } } }
                    else out.push(s.textContent);
                }
                return out;
            });
            const src = strip(sources.join('\n;\n'));
            const decl = declared(src);
            const calls = called(src);
            const candidates = [...calls].filter(n => !decl.has(n));
            // A page whose scripts were not read would pass with nothing looked up.
            if (calls.size < 50) { console.log('  FAILED ' + path + ': only ' + calls.size + ' names called: its scripts were not read'); found++; continue; }
            const missing = await page.evaluate(names => names.filter(n => {
                try { return typeof eval(n) === 'undefined'; } catch (e) { return true; }
            }), candidates);
            const srcs = await page.evaluate(() => [...document.scripts].map(s => s.src).filter(Boolean));
            console.log((missing.length ? '  FAILED ' : '  OK     ') + path + ': ' + (missing.length ? 'not defined: ' + missing.join(', ')
                : 'every name it calls is there') + ' (' + candidates.length + ' names looked up, ' + srcs.length + ' script files)');
            found += missing.length;
        }
    } catch (e) { console.log('  FAILED ' + e.stack); found++; }
    finally {
        await browser.close(); tunnel.kill();
        console.log(found === 0 ? '\nALL OK' : '\n' + found + ' FAILED');
        process.exit(found === 0 ? 0 : 1);
    }
})();
