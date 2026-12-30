// The Security page's Fail2ban, end to end on the FreeBSD test machine: the panel's own API called from the signed-in
// page, through the page's fetch (its CSRF token, its recent confirmation), and every answer compared with what
// fail2ban-client and pf say on the machine. Here only the browser runs; the panel is the test machine's own, through
// an ssh tunnel. No live test opened this page before CLASS-SPLIT.md stage 4b moved most of Fail2banManager into six
// parts: each of them is reached here at least once.
//
//   1. The page loads with no script error; the status says fail2ban is installed and running.
//   2. Each jail's state as the running fail2ban reports it (live_state_all, live_state): every active jail, with the
//      numbers fail2ban-client gives.
//   3. A jail's settings (get_jail_config) are fail2ban-client's; changed (max retry + 1) and put back
//      (update_jail_config): fail2ban-client and the jail's file follow both times. The filter set to the one it has
//      (set_jail_filter) changes nothing.
//   4. An address never banned (add_jail_ignoreip, remove_jail_ignoreip), from a documentation range: fail2ban-client
//      lists it, then no longer.
//   5. A jail's ban of a documentation address: the page has it with its end, pf's table and the comparison with pf too;
//      given another time by hand it is in the table that closes every port, and ends by itself after its minute. A ban
//      for ever, an IPv6 address (its whole /64), the addresses that must not be banned; a ban ended.
//   6. The checks: the filter tried on each jail's log (verify_filter), the address lookup (ip_info) and a wrong
//      address refused, the Fail2ban health report (the watched logs, the bans applied in pf).
//   7. The mail jails installed again (install_mail_jails): fail2ban running, the same jails.
//   8. The repairs the health page offers (CLASS-SPLIT.md stage 4j moved them to Fail2banRepairs; no test reached them
//      before): fix_all on a machine where all is in place does nothing; with fail2ban and pf off at boot it turns
//      both on; each repair alone (on at boot, started, restarted, reloaded; the anchor, the minimal pf.conf and the
//      module already there) does what it says and nothing more; a reload with fail2ban stopped refused, naming the
//      command. Not start_pf, which runs "service pf start" and flushes pf's states, nor install_fail2ban, which would
//      ask pkg for a newer fail2ban.
//   9. The answers in Italian, from a second browser that speaks it: two refusals of the bans by hand, a jail's settings saved, a reload, the health page's reload, each the text of
//      it.json (they were fixed English sentences until 14/12/2026, the health page's reload until 15/12/2026).
//   At the end the jails' settings, their never-banned lists and their files, pf.conf, loader.conf and the rc.conf
//   values of fail2ban and pf are the same as at the start, and neither the machine this test runs from nor the test's
//   addresses are banned anywhere.
//
// It changes the test machine's fail2ban for a moment and puts every setting back. ONLY on the test machine. Usage:
//   HOST=<panel name> CHROMIUM=<chrome binary> REMOTE=root@<test machine> REMOTE_KEY=<ssh key> \
//     NODE_PATH=$(npm root -g) node tests/fail2ban-browser-test.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const net = require('net');
const path = require('path');

const REMOTE = process.env.REMOTE, HOST = process.env.HOST;
const SSH = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-i', process.env.REMOTE_KEY.replace(/^~/, process.env.HOME)];
const PORT = 25000 + Math.floor(Math.random() * 1000);
const BASE = 'https://' + HOST + ':' + PORT;
const F2B = '/usr/local/bin/fail2ban-client';
const FILES = '/usr/local/etc/fail2ban/jail.local /usr/local/etc/fail2ban/jail.d/*';
// Without the comments: installed again, the jails of an earlier version get today's words
const SETTINGS = 'for f in ' + FILES + '; do echo "$(grep -v "^#" "$f" | sha256 -q) $f"; done';
// Documentation addresses (RFC 5737): nobody's, never routed. The two banned are ones fail2ban's own log does not
// hold: the recidive jail reads that log and bans an address banned three times in a day. Three runs of this test
// did that (14/12/2026); so did two runs whose random pick among fifty addresses was the same (14/12/2026, later).
const NEVER_BANNED = '192.0.2.77';
let BANNED = '', BANNED_IT = '';
// The panel's texts, by key, with their {placeholders} filled: what an answer must say in each language.
const LANG = { en: require(path.join(__dirname, '..', 'src/main/resources/lang/en.json')),
               it: require(path.join(__dirname, '..', 'src/main/resources/lang/it.json')) };
function tr(lang, key, vars) { return (LANG[lang][key] || '?' + key).replace(/\{(\w+)\}/g, (m, k) => vars && k in vars ? vars[k] : m); }
let failures = 0;
function check(what, ok) { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; }
function remote(cmd) { return execFileSync('ssh', SSH.concat([REMOTE, cmd]), { encoding: 'utf8' }); }
function code(out) { const m = out.match(/: (\d{4} \d{4} \d{4})/); return m ? m[1] : ''; }
function portOpen(port) {
    return new Promise(resolve => { const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });
}
function f2b(args) { return remote(F2B + ' ' + args + ' 2>&1').trim(); }
// Two documentation addresses that fail2ban's log and its copies do not name, in a random order. The copies the panel's
// newsyslog line compresses (Fail2banLog) are read with bzcat: grep finds nothing in them.
function unseenAddresses() {
    const seen = new Set(remote("{ cat /var/log/fail2ban.log /var/log/fail2ban.log.[0-9];"
        + " bzcat /var/log/fail2ban.log.*.bz2; } 2>/dev/null"
        + " | grep -oE '(192\\.0\\.2|198\\.51\\.100|203\\.0\\.113)\\.[0-9]+' | sort -u || true")
        .split('\n').map(l => l.trim()).filter(Boolean));
    const free = [];
    for (const net of ['192.0.2.', '198.51.100.', '203.0.113.'])
        for (let i = 1; i < 255; i++) if (net + i !== NEVER_BANNED && !seen.has(net + i)) free.push(net + i);
    if (free.length < 2) throw new Error('fail2ban\'s log names every documentation address: nothing left to ban');
    for (let i = free.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [free[i], free[j]] = [free[j], free[i]]; }
    return free.slice(0, 2);
}
// "|- a\n`- b" (fail2ban-client's lists) or "a b" (the status's banned list) -> [a, b]
function listed(out) { return out.split('\n').map(l => l.replace(/^[|`]-\s*/, '').trim()).filter(l => /^[0-9a-f.:\/]+$/i.test(l)); }
function bannedIn(jail) {
    const line = f2b('status ' + jail).split('\n').find(l => /Banned IP list:/.test(l)) || '';
    return line.replace(/.*Banned IP list:/, '').trim().split(/\s+/).filter(Boolean);
}
function same(a, b) { return JSON.stringify([...a].sort()) === JSON.stringify([...b].sort()); }

(async () => {
    const tunnel = spawn('ssh', SSH.concat(['-N', '-o', 'ExitOnForwardFailure=yes', '-L', PORT + ':127.0.0.1:2096', REMOTE]), { stdio: 'ignore' });
    let up = false;
    for (let i = 0; i < 40 && !up; i++) { await new Promise(r => setTimeout(r, 250)); up = await portOpen(PORT); }
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const errors = [];
    // The address this test comes from, as the machine sees it (the tunnel's own end is 127.0.0.1): never banned.
    const me = (process.env.SSH_FROM || remote('echo $SSH_CLIENT').split(' ')[0]).trim();
    const filesBefore = remote(SETTINGS);
    // What the repairs could change: pf.conf, loader.conf, fail2ban's and pf's start at boot.
    const SYSTEM = 'sha256 -q /etc/pf.conf /boot/loader.conf; sysrc -n fail2ban_enable pf_enable';
    const systemBefore = remote(SYSTEM);
    const LIST = 'cat /var/db/daemoxcp-mail/permaban.list', listBefore = remote(LIST);
    [BANNED, BANNED_IT] = unseenAddresses();
    let page, putBack = '';
    // Part 8 turns fail2ban and pf off at boot and stops fail2ban: whatever happened, the start at boot is put back as
    // it was and fail2ban runs again, at the end of part 8 (part 9 needs it) and, if the test stopped there, at the
    // end.
    function putBootBack() {
        if (!putBack) return;
        try {
            remote('sysrc -q ' + putBack + ' >/dev/null; service fail2ban status >/dev/null 2>&1'
                + ' || service fail2ban start >/dev/null 2>&1; true');
        } catch (e) { check('the start at boot put back, fail2ban running: ' + e.message, false); }
        putBack = '';
    }
    const get = q => page.evaluate(u => fetch(u).then(r => r.json()), '/api/fail2ban' + q);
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
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB' });
        page = await context.newPage();
        page.on('pageerror', e => errors.push(e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);

        // The answers of the parts before the ninth are read in English, whatever the administrator had chosen.
        const savedLanguage = await page.evaluate(() => document.documentElement.lang);
        await post('/api/language', { language: 'en' });
        console.log('== 1. The page and the status ==');
        await page.goto(BASE + '/security');
        // The Security page's opening asks fail2ban about every jail from several cards, one Python each: with the
        // panel just started, as every live test starts, it takes up to 30 s on the VM's four processors.
        await page.waitForLoadState('networkidle', { timeout: 90000 });
        const status = await get('?action=status');
        check('fail2ban installed and running', status.success === true && status.installed === true && status.running === true);
        const jails = (f2b('status').split('\n').find(l => /Jail list:/.test(l)) || '').replace(/.*Jail list:/, '').split(',').map(s => s.trim()).filter(Boolean);
        check('fail2ban-client lists jails (' + jails.join(', ') + ')', jails.length > 0);
        check('the machine this test runs from (' + me + ') is known', /^\d+\.\d+\.\d+\.\d+$/.test(me));
        const jail = jails.includes('dovecot') ? 'dovecot' : jails[0];

        console.log('\n== 2. Each jail\'s live state ==');
        const all = await get('?action=live_state_all');
        const liveNames = (all.jails || []).map(j => j.name);
        check('every active jail has its live state (' + liveNames.length + ')', all.success === true && same(liveNames, jails));
        const one = await get('?action=live_state&name=' + jail);
        check('one jail\'s live state: max retry ' + one.maxretry + ', ban time ' + one.bantime + ', as fail2ban-client says',
            one.success === true && String(one.maxretry).trim() === f2b('get ' + jail + ' maxretry')
            && String(one.bantime).trim() === f2b('get ' + jail + ' bantime'));
        const ignoreBefore = {}, configBefore = {};
        for (const j of jails) ignoreBefore[j] = listed(f2b('get ' + j + ' ignoreip'));

        console.log('\n== 3. A jail\'s settings ==');
        const cfg = await post('/api/fail2ban', { action: 'get_jail_config', jail: jail });
        configBefore[jail] = cfg;
        check('get_jail_config: max retry ' + cfg.max_retry + ', find time ' + cfg.find_time + ', ban time ' + cfg.ban_time
                + ', as fail2ban-client says', cfg.success === true && String(cfg.max_retry) === f2b('get ' + jail + ' maxretry')
            && String(cfg.find_time) === f2b('get ' + jail + ' findtime') && String(cfg.ban_time) === f2b('get ' + jail + ' bantime'));
        check('its never-banned list is fail2ban-client\'s', same(cfg.ignoreip || [], ignoreBefore[jail]));
        const changed = cfg.max_retry + 1;
        let r = await post('/api/fail2ban', { action: 'update_jail_config', jail: jail, max_retry: changed, find_time: cfg.find_time, ban_time: cfg.ban_time });
        check('max retry changed to ' + changed + ' (' + r.message + ')', r.success === true && f2b('get ' + jail + ' maxretry') === String(changed));
        check('the jail\'s file says it too', new RegExp('maxretry\\s*=\\s*' + changed + '\\b').test(remote('cat ' + FILES)));
        r = await post('/api/fail2ban', { action: 'update_jail_config', jail: jail, max_retry: cfg.max_retry, find_time: cfg.find_time, ban_time: cfg.ban_time });
        check('max retry put back to ' + cfg.max_retry, r.success === true && f2b('get ' + jail + ' maxretry') === String(cfg.max_retry));
        if (cfg.filter) {
            r = await post('/api/fail2ban', { action: 'set_jail_filter', jail: jail, filter: cfg.filter });
            const again = await post('/api/fail2ban', { action: 'get_jail_config', jail: jail });
            check('the filter set to the one it has (' + cfg.filter + '): answered, nothing changed (' + r.message + ')',
                typeof r.success === 'boolean' && again.filter === cfg.filter && again.max_retry === cfg.max_retry);
        }

        console.log('\n== 4. An address never banned ==');
        r = await post('/api/fail2ban', { action: 'add_jail_ignoreip', jail: jail, ip: NEVER_BANNED });
        check(NEVER_BANNED + ' added (' + r.message + ')', r.success === true && listed(f2b('get ' + jail + ' ignoreip')).includes(NEVER_BANNED));
        const withIt = await post('/api/fail2ban', { action: 'get_jail_config', jail: jail });
        check('the page\'s list has it', (withIt.ignoreip || []).includes(NEVER_BANNED));
        r = await post('/api/fail2ban', { action: 'remove_jail_ignoreip', jail: jail, ip: NEVER_BANNED });
        check(NEVER_BANNED + ' removed (' + r.message + ')', r.success === true && !listed(f2b('get ' + jail + ' ignoreip')).includes(NEVER_BANNED));

        console.log('\n== 5. Bans, fail2ban\'s and by hand ==');
        const bans = async () => (await get('?action=banned'));
        const byHand = async a => ((await bans()).bans || []).find(b => b.address === a && b.jail === '');
        const inTable = () => remote('pfctl -t permaban -T show 2>/dev/null || true').split(/\s+/).filter(Boolean);
        f2b('set ' + jail + ' banip ' + BANNED);
        let list = await bans();
        const its = (list.bans || []).find(b => b.address === BANNED && b.jail === jail);
        const lasts = its ? (new Date(its.until) - new Date(its.since)) / 1000 : 0;
        check(BANNED + ' banned by ' + jail + ': the page has it, for the jail\'s ' + cfg.ban_time + ' s (' + lasts + ')', !!its && (list.notRead || []).length === 0 && lasts === Number(cfg.ban_time)
            && Math.abs(new Date(list.now) - new Date(its.since)) < 60000);
        let cmp = await post('/api/fail2ban', { action: 'pf_comparison' });
        const row = (cmp.jails || []).find(j => j.jail === jail) || {};
        const table = row.anchor && row.table ? remote('pfctl -a ' + row.anchor + ' -t ' + row.table + ' -T show 2>/dev/null || true') : '';
        check('pf\'s table has it (' + row.anchor + ', ' + row.table + '), and the comparison says so',
            cmp.success === true && table.split(/\s+/).includes(BANNED) && (row.in_firewall || []).includes(BANNED)
            && (row.believed_banned || []).includes(BANNED));
        r = await post('/api/fail2ban', { action: 'ban_add', address: BANNED, seconds: 60, note: 'live test' });
        let mine = await byHand(BANNED);
        check('given another time by hand: one minute, and the jail\'s ban gives way', r.success === true && r.address === BANNED && !!mine && mine.note === 'live test'
            && new Date(mine.until) - new Date(mine.since) === 60000 && !bannedIn(jail).includes(BANNED));
        check('  in pf\'s table that closes every port', inTable().includes(BANNED));
        r = await post('/api/fail2ban', { action: 'ban_add', address: BANNED_IT, seconds: 0, note: '' });
        check(BANNED_IT + ' for ever', r.success === true && ((await byHand(BANNED_IT)) || {}).until === null && inTable().includes(BANNED_IT));
        r = await post('/api/fail2ban', { action: 'ban_add', address: '2001:db8:77:1::9', seconds: 3600, note: '' });
        check('an IPv6 address: its whole /64 (' + r.address + ')', r.address === '2001:db8:77:1::/64' && inTable().includes('2001:db8:77:1::/64'));
        const seen = await get('?action=ip_info&ip=' + BANNED);
        for (const [what, address] of [['this server\'s own address', '127.0.0.1'], ['one of Cloudflare\'s', '104.16.0.1'], ['a network too wide', '10.0.0.0/8'], ['a name', 'example.net']]) {
            r = await post('/api/fail2ban', { action: 'ban_add', address: address, seconds: 60, note: '' });
            check(what + ': refused (' + r.error + ')', r.success !== true && !!r.error && !inTable().includes(address));
        }
        check('the address lookup of a banned one answers', seen.ip === BANNED);
        r = await post('/api/fail2ban', { action: 'ban_remove', address: BANNED_IT });
        check(BANNED_IT + ' ended: gone from the page and from pf', r.success === true && !r.still && !await byHand(BANNED_IT) && !inTable().includes(BANNED_IT));
        r = await post('/api/fail2ban', { action: 'ban_remove', address: BANNED_IT });
        check('  ended twice: refused (' + r.error + ')', r.success === false && r.error === tr('en', 'server.guard.notBanned'));
        await post('/api/fail2ban', { action: 'ban_remove', address: '2001:db8:77:1::/64' });
        // The minute ends by itself: the panel looks every 20 seconds.
        let gone = false;
        for (let i = 0; i < 50 && !gone; i++) { await new Promise(res => setTimeout(res, 2000)); gone = !inTable().includes(BANNED); }
        check('the minute ends by itself: out of pf, of the page and of the file', gone && !await byHand(BANNED) && !remote('cat /var/db/daemoxcp-mail/permaban.list').includes(BANNED));

        console.log('\n== 6. The checks ==');
        for (const j of jails) {
            const v = await post('/api/fail2ban', { action: 'verify_filter', jail: j });
            check('the filter tried on ' + j + '\'s log (' + (v.log || 'no log') + '): ' + (v.verified ? 'verified' : 'not verified') + ', '
                + v.hooks + ' lines matched', v.success === true && v.jail === j && typeof v.verified === 'boolean');
        }
        const info = await get('?action=ip_info&ip=' + BANNED);
        check('the address lookup answers for ' + BANNED, info.ip === BANNED && typeof info.success === 'boolean');
        // Refused before the handler, by the check of the request's shape (an error, no "success"), or by the handler.
        const wrong = await get('?action=ip_info&ip=192.0.2');
        check('a wrong address is refused (' + wrong.error + ')', wrong.success !== true && !!wrong.error && wrong.ip === undefined);
        const health = await page.evaluate(() => fetch('/api/fail2ban_health').then(r => r.json()));
        const byId = Object.fromEntries((health.checks || []).map(c => [c.id, c]));
        for (const id of ['mail-jails-logpath', 'bans-applied-in-pf', 'mail-services-jails']) {
            const c = byId[id] || {};
            check('health report, ' + id + ': ' + (c.status || 'missing').slice(0, 110), c.ok === true);
        }

        console.log('\n== 7. The mail jails installed again ==');
        r = await post('/api/fail2ban', { action: 'install_mail_jails' });
        check('installed (' + String(r.message || r.error).slice(0, 110) + ')', r.success === true
            && String(r.message).startsWith(tr('en', 'server.f2bm.jailsInstalled')));
        let back = [];
        for (let i = 0; i < 30; i++) {
            back = (f2b('status').split('\n').find(l => /Jail list:/.test(l)) || '').replace(/.*Jail list:/, '').split(',').map(s => s.trim()).filter(Boolean);
            if (same(back, jails)) break;
            await new Promise(res => setTimeout(res, 1000));
        }
        check('fail2ban running with the same jails', same(back, jails) && (await get('?action=status')).running === true);

        console.log('\n== 8. The repairs the health page offers ==');
        const repair = action => post('/api/fail2ban_health', { action: action });
        // Read without failing: a repair that does not work can leave fail2ban stopped, and the test goes on.
        const jailsNow = () => (remote(F2B + ' status 2>&1 || true').split('\n').find(l => /Jail list:/.test(l)) || '')
            .replace(/.*Jail list:/, '').split(',').map(x => x.trim()).filter(Boolean);
        async function sameJailsAgain(what) {
            let now = [];
            for (let i = 0; i < 30 && !same(now = jailsNow(), jails); i++)
                await new Promise(res => setTimeout(res, 1000));
            check(what + ': fail2ban running with the same jails', same(now, jails));
        }
        const atBoot = () => remote('sysrc -n fail2ban_enable pf_enable').trim().split('\n');
        check('fail2ban and pf start at boot on this machine (' + atBoot().join(', ') + ')',
            same(atBoot(), ['YES', 'YES']));
        const bootBefore = atBoot();
        if (bootBefore.every(v => /^(YES|NO)$/i.test(v)))
            putBack = 'fail2ban_enable=' + bootBefore[0] + ' pf_enable=' + bootBefore[1];
        const steps = x => (x.steps || []).map(st => st.id + ':' + st.status + (st.success ? '' : ':failed'));
        // "All in place" as the health page says it first, for the three things fix_all looks at before it installs the
        // mail jails again: right after part 7's reload fail2ban may still be bringing its jails and bans back, and
        // fix_all then rightly installs them again (seen once on 15/12/2026)
        const inPlace = ['mail-jails-logpath', 'bans-applied-in-pf', 'mail-services-jails'];
        let notYet = inPlace;
        for (let i = 0; i < 20 && notYet.length; i++) {
            const h = await page.evaluate(() => fetch('/api/fail2ban_health').then(r => r.json()));
            const ok = Object.fromEntries((h.checks || []).map(c => [c.id, c.ok === true]));
            notYet = inPlace.filter(id => !ok[id]);
            if (notYet.length) await new Promise(res => setTimeout(res, 2000));
        }
        check('the health report says the mail jails, their logs and their bans in pf are in place'
            + (notYet.length ? ' (not: ' + notYet.join(', ') + ')' : ''), notYet.length === 0);
        r = await repair('fix_all');
        check('fix_all where all is in place: ' + steps(r).join(' '), r.success === true
            && r.message === tr('en', 'server.f2bfix.allDone') && (r.steps || []).length >= 9
            && r.steps.every(st => st.success === true
                && (st.status === 'skipped' || st.id === 'setup_panel_jail')));
        check('  nothing changed', remote(SYSTEM) === systemBefore);
        remote('sysrc fail2ban_enable=NO pf_enable=NO');
        r = await repair('fix_all');
        const did = id => (r.steps || []).some(st => st.id === id && st.status === 'executed' && st.success === true);
        check('fix_all with fail2ban and pf off at boot: ' + steps(r).join(' '), r.success === true
            && did('enable_fail2ban_at_boot') && did('enable_pf_at_boot'));
        check('  both start at boot again', same(atBoot(), ['YES', 'YES']));
        remote('sysrc fail2ban_enable=NO');
        r = await repair('enable_at_boot');
        check('enable_at_boot: "' + r.message + '"', r.success === true && r.message === tr('en', 'server.bootEnabled')
            && atBoot()[0] === 'YES');
        remote('sysrc pf_enable=NO');
        r = await repair('enable_pf_at_boot');
        check('enable_pf_at_boot: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.pf.bootEnabled') && atBoot()[1] === 'YES');
        remote('service fail2ban stop >/dev/null 2>&1 || true');
        check('fail2ban stopped for the test', (await get('?action=status')).running === false);
        // Until 15/12/2026 "Reload exit=N" (and "TIMEOUT: Reload"), not the command nor the panel's language
        r = await repair('reload_fail2ban');
        check('reload_fail2ban with fail2ban stopped: refused, "' + r.message + '"', r.success === false
            && /^fail2ban-client reload exit=\d+$/.test(r.message));
        r = await repair('start_service');
        check('start_service: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.f2bfix.serviceStarted'));
        await sameJailsAgain('  started');
        // A restart is a new fail2ban-server, a reload the same one: the pid tells them apart.
        const pid = () => remote('cat /var/run/fail2ban/fail2ban.pid 2>/dev/null || true').trim();
        const pidStarted = pid();
        r = await repair('restart_service');
        check('restart_service: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.f2bfix.restarted'));
        await sameJailsAgain('  restarted');
        const pidRestarted = pid();
        check('  a new fail2ban-server (pid ' + pidStarted + ' -> ' + pidRestarted + ')', /^\d+$/.test(pidStarted)
            && /^\d+$/.test(pidRestarted) && pidRestarted !== pidStarted);
        r = await repair('reload_fail2ban');
        check('reload_fail2ban: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.f2bm.reloaded'));
        await sameJailsAgain('  reloaded');
        const pidReloaded = pid();
        check('  the same fail2ban-server (pid ' + pidReloaded + ')',
            /^\d+$/.test(pidReloaded) && pidReloaded === pidRestarted);
        r = await repair('add_pf_anchor');
        check('add_pf_anchor with the anchor there: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.f2bfix.anchorAlready'));
        r = await repair('create_pf_conf_minimal');
        check('create_pf_conf_minimal with a pf.conf there: refused, "' + r.message + '"', r.success === false
            && r.message === tr('en', 'server.pf.confExistsUseAnchor'));
        r = await repair('load_pf_module');
        check('load_pf_module with the module loaded: "' + r.message + '"', r.success === true
            && r.message === tr('en', 'server.pf.alreadyLoaded'));
        r = await repair('no_such_repair');
        check('an action that does not exist: refused', r.success !== true);
        check('pf.conf, loader.conf and the start at boot as at the start', remote(SYSTEM) === systemBefore);
        putBootBack();
        await sameJailsAgain('after part 8');

        console.log('\n== 9. The answers in Italian ==');
        // The language of an answer is the request's (the language cookie, then the browser's): a second browser in
        // Italian, signed in on its own. The language the administrator saved comes before both on every page: it is
        // Italian for this part, and what it was at the end.
        const itContext = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'it-IT' });
        await itContext.addCookies([{ name: '__Host-lang', value: 'it', url: BASE + '/', secure: true }]);
        page = await itContext.newPage();
        page.on('pageerror', e => errors.push('(it) ' + e.message));
        await page.goto(BASE + '/index');
        await page.click('#linkConsole');
        await page.fill('#consoleCode', code(remote('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')));
        await Promise.all([page.waitForURL(u => !u.pathname.endsWith('/index'), { timeout: 30000 }), page.click('#btnConsole')]);
        const inItalian = await post('/api/language', { language: 'it' });
        check('the administrator\'s language set to Italian (it was ' + savedLanguage + ')', inItalian.success === true);
        await page.goto(BASE + '/security');
        // The Security page's opening asks fail2ban about every jail from several cards, one Python each: with the
        // panel just started, as every live test starts, it takes up to 30 s on the VM's four processors.
        await page.waitForLoadState('networkidle', { timeout: 90000 });
        const said = (what, answer, want) => check(what + ': "' + answer.message + '"', answer.message === want && !want.startsWith('?'));
        r = await post('/api/fail2ban', { action: 'ban_remove', address: BANNED_IT });
        check('the end of a ban that is not there: "' + r.error + '"', r.error === tr('it', 'server.guard.notBanned'));
        r = await post('/api/fail2ban', { action: 'ban_add', address: 'example.net', seconds: 60, note: '' });
        check('a name in place of an address: "' + r.error + '"', r.error === tr('it', 'server.guard.address.address'));
        r = await post('/api/fail2ban', { action: 'update_jail_config', jail: jail, max_retry: cfg.max_retry, find_time: cfg.find_time, ban_time: cfg.ban_time });
        said('a jail\'s settings saved', r, tr('it', 'server.f2bm.configSaved', { j: jail }));
        r = await post('/api/fail2ban', { action: 'reload' });
        said('a reload', r, tr('it', 'server.f2bm.reloaded'));
        r = await post('/api/fail2ban_health', { action: 'reload_fail2ban' });
        said('the health page\'s reload', r, tr('it', 'server.f2bm.reloaded'));
        check('the Italian and English texts differ', tr('it', 'server.f2bm.reloaded') !== tr('en', 'server.f2bm.reloaded'));
        for (let i = 0; i < 30 && !same(back = (f2b('status').split('\n').find(l => /Jail list:/.test(l)) || '').replace(/.*Jail list:/, '').split(',').map(x => x.trim()).filter(Boolean), jails); i++)
            await new Promise(res => setTimeout(res, 1000));
        check('after the reload the same jails', same(back, jails));
        check('the administrator\'s language back to ' + savedLanguage, (await post('/api/language', { language: savedLanguage })).success === true);

        console.log('\n== The machine as it was ==');
        check('pf.conf, loader.conf and the start at boot of fail2ban and pf the same as at the start',
            remote(SYSTEM) === systemBefore);
        const cfgAfter = await post('/api/fail2ban', { action: 'get_jail_config', jail: jail });
        check(jail + '\'s settings the same as at the start', ['max_retry', 'find_time', 'ban_time', 'filter', 'logpath']
            .every(k => cfgAfter[k] === configBefore[jail][k]));
        check('every jail\'s never-banned list the same as at the start', jails.every(j => same(listed(f2b('get ' + j + ' ignoreip')), ignoreBefore[j])));
        check('this machine (' + me + ') banned in no jail', jails.every(j => !bannedIn(j).includes(me)));
        check('the list of the bans by hand the same as at the start', remote(LIST) === listBefore);
        check('the test\'s addresses banned in no jail', jails.every(j => [BANNED, BANNED_IT, NEVER_BANNED].every(a => !bannedIn(j).includes(a))));
        const filesAfter = remote(SETTINGS);
        check('the settings of jail.local and jail.d the same as at the start', filesAfter === filesBefore);
        if (filesAfter !== filesBefore) {
            const was = new Set(filesBefore.split('\n'));
            console.log('         changed: ' + filesAfter.split('\n').filter(l => l && !was.has(l)).map(l => l.split(' ')[1]).join(', '));
        }
        check('no script error on the page' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    } catch (e) {
        check('the test ran to its end: ' + e.message, false);
    } finally {
        putBootBack();
        await browser.close();
        tunnel.kill();
    }
    console.log(failures ? '\n' + failures + ' FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
