// The Logs page, end to end on the FreeBSD test machine: the page signed in, its log list, its ready filters, its search,
// and what a person can write in its two fields. Every count is compared with grep on the machine's own logs. Here only
// the browser runs; the panel is the test machine's own, through an ssh tunnel. It only reads, apart from the files the
// test's own probes would create if a field were shell (they must not exist), in a folder of its own it removes.
//
//   1. The page loads with no script error; its list has the logs the machine has, Fail2ban's among them.
//   2. Each ready filter: the log it reads (Fail2ban's for two, Rspamd's for spam, the mail log for the others but
//      "errors", which stays on the log chosen), the lines it shows, as many as grep -iE finds in that log's last lines. Until 14/12/2026 the
//      filter was read as a basic expression, where the | and the parentheses of twelve of the thirteen are plain
//      characters: they found nothing. "Panel brute force" looked for a word the panel never writes, and it and
//      "Fail2ban events" read a log that has no Fail2ban line. Then what each finds, on lines as the programs write them:
//      until 27/12/2026 "Mail delivered" took the bounced and the deferred too (relay=), "Bounced and rejected" left out
//      what Rspamd refuses (milter-reject), and "Spam and viruses" read the mail log, where neither of the two writes.
//   3. The search: the results of an extended expression, as many as grep -E finds.
//   4. The page's two fields never run anything: a quote, $( ) and backticks written in the filter and in the search
//      leave no file behind (until 14/12 the filter's quote ran its command in the root part), and a search for -v
//      answers (it waited for ever on grep's standard input).
//   5. How many lines a request may ask: a negative number gives one line, a huge one at most 5,000.
//   At the end no grep is left running and the probes' folder is empty and removed.
//
// ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/logs-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
// A text for the machine's shell, as it is: base64 here, decoded there, never between quotes.
function sh64(text) { return '"$(printf %s ' + Buffer.from(text).toString('base64') + ' | /usr/bin/b64decode -r)"'; }
// grep on the machine: how many of a log's last lines match an expression (extended, without minding case).
function grepCount(path, last, expression, flags) {
    return parseInt(remote('tail -n ' + last + ' -- ' + path + ' | grep -c ' + flags + ' -e ' + sh64(expression) + ' || true').trim(), 10);
}
// Lines written meanwhile move a busy log's window: a few of difference are the log's, not the panel's.
function near(a, b) { return Math.abs(a - b) <= 3; }

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    const probes = remote('mktemp -d /var/tmp/logs-test.XXXXXX').trim();
    let page;
    const api = q => page.evaluate(u => fetch(u).then(r => r.json()), '/api/logs' + q);
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        console.log('== 1. The page and its logs ==');
        await page.goto(BASE + '/logs');
        await page.waitForLoadState('networkidle');
        const list = await api('');
        const paths = {};
        for (const l of list.logs || []) paths[l.id] = l.path;
        const present = (list.logs || []).filter(l => remote('test -e ' + l.path + ' && echo yes || echo no').trim() === 'yes').map(l => l.id);
        const options = await page.$$eval('#logSelect option', os => os.map(o => o.value));
        check('the list has the logs the machine has: ' + options.join(', '), JSON.stringify(options) === JSON.stringify(present));
        check('Fail2ban\'s log is among them', options.includes('fail2ban'));
        await page.waitForFunction(() => document.querySelector('#logViewer .log-entry'), null, { timeout: 10000 }).catch(() => {});
        check('the first one is shown at once, not after the first half minute', await page.$$eval('#logViewer .log-entry', es => es.length) > 0);
        check('  read again by itself, it stays where the reader is; asked by the reader, it goes to its end', await page.evaluate(async () => {
            const viewer = document.getElementById('logViewer'), wait = () => new Promise(r => setTimeout(r, 1500));
            if (viewer.scrollHeight <= viewer.clientHeight + 100) return false;
            viewer.scrollTop = 40; loadLogs(true); await wait();
            const stayed = viewer.scrollTop === 40;
            loadLogs(); await wait();
            return stayed && viewer.scrollTop + viewer.clientHeight >= viewer.scrollHeight - 5;
        }));

        console.log('\n== 2. The ready filters ==');
        const presets = await page.$$eval('.log-preset-btn', bs => bs.map(b => ({ id: b.dataset.preset, regex: (b.title.match(/^REGEX: (.*)$/m) || [])[1] })));
        check('thirteen ready filters, each with its expression', presets.length === 13 && presets.every(p => p.regex));
        let telling = 0;
        const read = {};   // the filters with | or parentheses that have lines to find here: the ones that tell
        for (const p of presets) {
            const answer = page.waitForResponse(r => r.url().includes('/api/logs?log='));
            await page.click('.log-preset-btn[data-preset="' + p.id + '"]');
            const data = await (await answer).json();
            await page.waitForTimeout(200);
            const log = await page.$eval('#logSelect', s => s.value);
            read[p.id] = log;
            const shown = await page.$$eval('#logViewer .log-entry', es => es.length);
            const want = Math.min(200, grepCount(paths[log], 400, p.regex, '-iE'));
            if (/[|()]/.test(p.regex) && want > 3) telling++;
            check(p.id + ' on ' + log + ': ' + shown + ' lines, grep finds ' + want, shown === (data.entries || []).length && near(shown, want));
        }
        check('"Panel brute force" and "Fail2ban events" read Fail2ban\'s log', await (async () => {
            const logs = [];
            for (const id of ['brute-panel', 'banned']) {
                const answer = page.waitForResponse(r => r.url().includes('/api/logs?log='));
                await page.click('.log-preset-btn[data-preset="' + id + '"]');
                await answer;
                logs.push(await page.$eval('#logSelect', s => s.value));
            }
            return logs.every(l => l === 'fail2ban');
        })());
        check('the mail log\'s filters read it, also after Fail2ban\'s (scanners: ' + read['scanners'] + ', tls: ' + read['tls'] + ')',
            presets.filter(p => !['brute-panel', 'banned', 'errors', 'spam'].includes(p.id)).every(p => read[p.id] === 'maillog'));
        check('"Spam and viruses" reads Rspamd\'s log (' + read['spam'] + ')', read['spam'] === 'rspamd');
        // Lines as the programs write them, taken from a real server with other names: which filters find each
        const LINES = [
            [['mail-sent'], 'postfix/smtp[1]: A1: to=<a@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, delays=0/0/0/1, dsn=2.0.0, status=sent (250 2.0.0 Ok)'],
            [['mail-sent'], 'postfix/lmtp[1]: A1: to=<a@example.com>, relay=mail.example.com[private/dovecot-lmtp], delay=1, dsn=2.0.0, status=sent (250 2.0.0 <a@example.com> x Saved)'],
            [['mail-bounce'], 'postfix/smtp[1]: A2: to=<b@example.net>, relay=mx.example.net[192.0.2.1]:25, delay=1, dsn=5.1.1, status=bounced (host said: 550 5.1.1 no such user (in reply to RCPT TO command))'],
            [['mail-bounce'], 'postfix/smtp[1]: A3: to=<b@example.net>, relay=none, delay=30, dsn=4.4.1, status=deferred (connect to mx.example.net[192.0.2.1]:25: Operation timed out)'],
            [['mail-bounce'], 'postfix/qmgr[1]: A3: from=<a@example.com>, status=expired, returned to sender'],
            [['mail-bounce'], 'postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[192.0.2.9]: 454 4.7.1 <x@example.org>: Relay access denied; proto=ESMTP helo=<x>'],
            [['mail-bounce'], 'postfix/cleanup[1]: A4: milter-reject: END-OF-MESSAGE from unknown[192.0.2.9]: 5.7.1 Gtube pattern; proto=ESMTP helo=<x>'],
            [['scanners'], 'postfix/smtpd[1]: lost connection after CONNECT from unknown[192.0.2.9]'],
            [['scanners'], 'postfix/smtpd[1]: improper command pipelining after CONNECT from unknown[192.0.2.9]: x'],
            [['brute-smtp'], 'postfix/smtpd[1]: warning: unknown[192.0.2.9]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=x'],
            [['connections'], 'postfix/smtpd[1]: disconnect from unknown[192.0.2.9] ehlo=1 quit=1 commands=2'],
            [['anvil'], 'postfix/anvil[1]: statistics: max cache size 1 at Dec 27 10:00:00'],
            [['spam'], '2026-12-27 13:12:01 #1(rspamd_proxy) <a>; proxy; rspamd_task_write_log: id: <x>, qid: <A4>, ip: 192.0.2.9, from: <x@example.org>, (default: T (reject): [18.20/15.00] [X(1.00){}]), len: 9'],
            [['spam'], '2026-12-27 13:12:01 #1(rspamd_proxy) <a>; proxy; rspamd_task_write_log: id: <x>, qid: <A5>, ip: 192.0.2.9, from: <x@example.org>, (default: F (no action): [4.00/15.00] [CLAM_VIRUS(4.00){Eicar-Test-Signature;}]), len: 9'],
            [[], '2026-12-27 13:12:01 #1(rspamd_proxy) <a>; proxy; rspamd_task_write_log: id: <x>, qid: <A6>, ip: 192.0.2.9, from: <x@example.org>, (default: F (no action): [-0.10/15.00] [CLAM_VIRUS_FAIL(0.00){timeout;}]), len: 9'],
            [['banned'], '2026-12-27 13:12:01,000 fail2ban.actions [1]: NOTICE  [dovecot] Unban 192.0.2.9'],
            [['banned', 'brute-panel'], '2026-12-27 13:12:01,000 fail2ban.filter [1]: INFO    [daemoxcp-mail-auth] Found 192.0.2.9 - 2026-12-27 13:12:01'],
        ];
        const about = presets.filter(p => !['errors', 'tls', 'known-scanners'].includes(p.id));
        for (const [ids, line] of LINES) {
            const found = about.filter(p => new RegExp(p.regex, 'i').test(line)).map(p => p.id).sort();
            check('found by ' + (ids.join(' and ') || 'none') + ': ' + line.replace(/^[-0-9]+ [0-9:,]+ /, '').slice(0, 90) + (found.join() === ids.slice().sort().join() ? '' : ' -> ' + found.join(' and ')), found.join() === ids.slice().sort().join());
        }
        check('at least three filters with | or parentheses have lines to find on this machine (' + telling + ')', telling >= 3);

        console.log('\n== 3. The search ==');
        await page.selectOption('#logSelect', 'maillog');
        const pattern = 'status=sent|connect from';
        await page.fill('#searchPattern', pattern);
        let answer = page.waitForResponse(r => r.url().endsWith('/api/logs') && r.request().method() === 'POST');
        await page.press('#searchPattern', 'Enter');
        const searched = await (await answer).json();
        const want = Math.min(50, parseInt(remote('grep -c -E -e ' + sh64(pattern) + ' -- /var/log/maillog || true').trim(), 10));
        check('"' + pattern + '": ' + searched.count + ' results, grep finds ' + want, searched.success === true && near(searched.count, want) && searched.count > 0);

        console.log('\n== 4. The page\'s fields run nothing ==');
        const tries = [['filter-quote', "x'; touch " + probes + '/filter-quote #'], ['filter-dollar', '$(touch ' + probes + '/filter-dollar)'],
            ['filter-backtick', '`touch ' + probes + '/filter-backtick`']];
        for (const [name, text] of tries) {
            await page.fill('#logFilter', text);
            answer = page.waitForResponse(r => r.url().includes('/api/logs?log='));
            await page.press('#logFilter', 'Enter');
            const got = await (await answer).json();
            check('the filter ' + name + ': answered, nothing run', got.success === true && remote('test -e ' + probes + '/' + name + ' && echo yes || echo no').trim() === 'no');
        }
        for (const [name, text] of [['search-quote', "x'; touch " + probes + '/search-quote #'], ['search-dollar', '$(touch ' + probes + '/search-dollar)']]) {
            await page.fill('#searchPattern', text);
            answer = page.waitForResponse(r => r.url().endsWith('/api/logs') && r.request().method() === 'POST');
            await page.press('#searchPattern', 'Enter');
            const got = await (await answer).json();
            check('the search ' + name + ': answered, nothing run', got.success === true && remote('test -e ' + probes + '/' + name + ' && echo yes || echo no').trim() === 'no');
        }
        await page.fill('#searchPattern', '-v');
        const started = Date.now();
        answer = page.waitForResponse(r => r.url().endsWith('/api/logs') && r.request().method() === 'POST', { timeout: 20000 }).then(r => r.json(), () => null);
        await page.press('#searchPattern', 'Enter');
        const dash = await answer;
        check('a search for -v answers (' + (dash ? (Date.now() - started) + ' ms, ' + dash.count + ' results' : 'no answer in 20 s') + ')', dash !== null && dash.success === true);
        const dashFilter = await api('?log=maillog&lines=50&filter=' + encodeURIComponent('-v'));
        check('a filter for -v answers with lines that hold it, not grep\'s complaint', dashFilter.success === true
            && (dashFilter.entries || []).every(e => /-v/i.test(e.message || '')));

        console.log('\n== 5. How many lines ==');
        const negative = await api('?log=maillog&lines=-5');
        check('lines=-5: one line (' + negative.count + ')', negative.success === true && negative.count === 1);
        const huge = await api('?log=maillog&lines=999999999');
        const all = parseInt(remote('grep -c . /var/log/maillog').trim(), 10);
        check('lines=999999999: ' + huge.count + ' lines, at most 5,000 (the log has ' + all + ')', huge.success === true
            && huge.count <= 5000 && near(huge.count, Math.min(5000, all)));

        check('no script error on the page' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    } catch (e) {
        console.log('  FAILED ' + e.stack);
        failures++;
    } finally {
        const left = remote('ls -A ' + probes).trim();
        check('the probes\' folder is empty' + (left ? ': ' + left.replace(/\n/g, ' ') : ''), left === '');
        remote('rm -rf ' + probes);
        // grep's own processes, not the line of this check (which holds "[g]rep")
        const greps = remote("ps -axo pid,args | grep -E '[g]rep (-i )?-E' | grep -v '\\[g\\]rep' || true").trim();
        check('no grep left running' + (greps ? ': ' + greps : ''), greps === '');
        await browser.close();
        tunnel.kill();
        console.log(failures === 0 ? '\nALL OK' : '\n' + failures + ' FAILED');
        process.exit(failures === 0 ? 0 : 1);
    }
})();
