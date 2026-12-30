// The Security page's banned addresses in Chromium, in English and in Italian, with /api/fail2ban simulated: who is
// banned, by whom and until when; a ban by hand for minutes, hours, days or for ever; the time of a ban changed; a ban
// ended. Every mistake said before anything is asked of the server, every refusal said with the server's words, a list
// not read never "nobody", nothing the server says taken as markup, no redraw under the hands of whoever is on a button
// of the list, no sideways scroll at 320 px. The page is served with the panel's strict policy.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/bans-browser-test.js $D [folder for the pictures]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2], pictures = process.argv[3];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
const TEXTS = { en: JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'en.json'), 'utf8')), it: JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'it.json'), 'utf8')) };
const BASE = 'http://panel.test';
let failures = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failures++; };

let lang = 'en', state, reply, reads = 0;
const HAND = { address: '203.0.113.9', jail: '', note: 'tries <b>every</b> night', since: '2026-12-28T10:00:00Z', until: '2026-12-30T11:30:00Z' };
const FOR_EVER = { address: '2001:db8:1:2::/64', jail: '', note: '', since: '2026-12-28T10:00:00Z', until: null };
const BY_JAIL = { address: '198.51.100.66', jail: 'postfix-auth', note: '', since: '2026-12-28T09:30:00Z', until: '2026-12-28T10:30:00Z' };
const FILE = '/var/db/daemoxcp-mail/permaban.list';
const JAIL = '/usr/local/etc/fail2ban/jail.local';
const guard = (ssh, more) => ({ file: JAIL, jail: true, action: 'pf[name=daemoxcp-mail-auth, port="1:21,23:65535"]', ssh, sshPorts: [22], leftOpen: ssh === 'open' ? [22] : [], ...more });
const whole = () => ({ success: true, installed: true, running: true, bans: [HAND, FOR_EVER, BY_JAIL], notRead: [], now: '2026-12-28T10:00:00Z', strange: [], file: FILE, table: 'permaban', pf: true, rule: true, guard: guard('open') });
const calls = [];

async function serve(route) {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    const json = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    if (p === '/security') {
        const html = fs.readFileSync(path.join(pages, lang === 'en' ? 'security.en.html' : 'security.html'), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light');
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html, headers: csp.headers(pages) });
    }
    if (p.startsWith('/assets/')) return csp.asset(route, pages, p);
    if (p.startsWith('/i18n/')) return route.fulfill({ status: 200, contentType: 'application/javascript', body: fs.readFileSync(path.join(pages, p)) });
    if (p.startsWith('/vendor/') || p.startsWith('/fa/')) {
        const f = path.join(resources, p);
        if (!fs.existsSync(f)) return route.fulfill({ status: 404, body: '' });
        const type = p.endsWith('.css') ? 'text/css' : p.endsWith('.js') ? 'application/javascript' : p.endsWith('.woff2') ? 'font/woff2' : 'application/octet-stream';
        return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(f) });
    }
    if (p === '/api/fail2ban' && req.method() === 'POST') {
        const body = JSON.parse(req.postData() || '{}');
        if (!/^ban_/.test(body.action)) return json({ success: false, error: 'not simulated' });
        calls.push({ body, token: req.headers()['x-csrf-token'] });
        const answer = reply ? reply(body) : { success: true, address: body.address };
        return answer ? json(answer) : route.abort();
    }
    if (p === '/api/fail2ban' && url.searchParams.get('action') === 'banned') { reads++; return json(state); }
    if (p === '/api/fail2ban' && url.searchParams.get('action') === 'status') return json({ success: true, installed: true, running: true, jails: [], recent_bans: [] });
    if (p === '/api/fail2ban' && url.searchParams.get('action') === 'ip_info') return json({ success: true, ip: url.searchParams.get('ip'), country: 'Nowhere' });
    return json({ success: false, error: 'not simulated' });
}

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    for (lang of ['en', 'it']) {
        const T = TEXTS[lang], say = (k, v) => Object.entries(v || {}).reduce((s, [a, b]) => s.split('{' + a + '}').join(String(b)), T[k]);
        const span = (unit, n) => say('securityPage.span.' + unit + (n === 1 ? '.one' : '.other'), { n });
        console.log('== ' + lang + ' ==');
        const ctx = await browser.newContext({ viewport: { width: 1366, height: 1000 }, locale: lang === 'en' ? 'en-GB' : 'it-IT', timezoneId: 'Europe/Rome' });
        await ctx.route('**/*', serve);
        const page = await ctx.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(String(e)));
        csp.watch(page, errors);
        const text = id => page.locator('#' + id).innerText();
        const visible = id => page.locator('#' + id).isVisible();
        const last = () => calls.length ? calls[calls.length - 1].body : null;
        const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
        const until = async f => { for (let i = 0; i < 100; i++) { if (await f()) return true; await page.waitForTimeout(50); } return false; };
        const notices = () => page.evaluate(() => [...document.querySelectorAll('#panelNotices .alert')].map(n => ({ kind: (n.className.match(/alert-(success|danger|warning|info)/) || [])[1], text: n.textContent })));
        const noticed = async t => until(async () => (await notices()).some(n => n.text.includes(t)));
        // The panel's own question: its words, answered yes or no.
        const asked = async yes => {
            await page.waitForSelector('#panelAskModal.show');
            await page.waitForFunction(() => getComputedStyle(document.getElementById('panelAskModal')).opacity === '1');
            const words = await page.locator('#panelAskModal .modal-body').innerText();
            await page.click(yes ? '#panelAskGo' : '#panelAskModal .modal-footer [data-bs-dismiss="modal"]');
            await page.waitForSelector('#panelAskModal', { state: 'hidden' });
            return words;
        };
        const picture = async name => { if (pictures) await page.screenshot({ path: path.join(pictures, 'bans-' + name + '-' + lang + '.png'), fullPage: true }); };
        const open = async () => { calls.length = 0; await page.goto(BASE + '/security'); };
        const rows = page.locator('#bansBody tr');

        state = whole(); reply = null;
        await open();
        await until(async () => await rows.count() === 3);
        check('three banned, and the count says so', await rows.count() === 3 && (await text('bansCount')) === '3');
        const first = await rows.nth(0).innerText();
        check('by hand: who, why, since when, until when and how long is left', first.includes(T['securityPage.byHand']) && first.includes(HAND.note) && first.includes('2026') && first.includes(span('days', 2) + ' ' + span('hours', 1)));
        check('  the note as text, never as markup', await rows.nth(0).locator('b').count() === 0);
        check('for ever, in words', (await rows.nth(1).innerText()).includes(T['securityPage.forEver']));
        check('by fail2ban: its jail, the end in the reader\'s own time', (await rows.nth(2).innerText()).includes(say('securityPage.byJail', { jail: BY_JAIL.jail })) && /11[:.]30/.test(await rows.nth(2).innerText()) && (await rows.nth(2).innerText()).includes(span('minutes', 30)));
        check('no warning when everything is in place', (await text('bansWarnings')).trim() === '');
        const about = await page.locator('.bans-about').innerText();
        check('the same things from the terminal', about.includes('banip --with-time') && about.includes('pfctl -t permaban -T show') && about.includes('cat ' + FILE));
        check('every button of a ban says whose it is', await page.evaluate(() => [...document.querySelectorAll('#bansBody button')].every(b => /203\.0\.113\.9|2001:db8:1:2::|198\.51\.100\.66/.test(b.textContent))));
        await picture('all');

        console.log(' -- a ban by hand');
        await page.click('#banGo');
        check('no address: said, nothing asked', (await text('banError')) === T['server.guard.address.address'] && calls.length === 0 && !await page.locator('#panelAskModal.show').count());
        await page.fill('#banAddress', 'example.net');
        await page.click('#banGo');
        check('a name is not an address', (await text('banError')) === T['server.guard.address.address'] && calls.length === 0);
        await page.fill('#banAddress', '198.51.100.7');
        await page.fill('#banNote', 'perch\u00e9');
        await page.click('#banGo');
        check('a note with an accent: what is allowed', (await text('banError')) === T['server.guard.note'] && calls.length === 0);
        await page.fill('#banNote', 'loud one');
        for (const bad of ['', '0', '-1', '1.5']) {
            await page.fill('#banNumber', bad);
            await page.click('#banGo');
            check('for "' + bad + '" days: said, nothing asked', (await text('banError')) === T['server.guard.lasts'] && calls.length === 0);
        }
        await page.fill('#banNumber', '3');
        await page.click('#banGo');
        let words = await asked(false);
        check('the question says the address, the time and that SSH is closed too', words.includes('198.51.100.7') && words.includes(span('days', 3)) && words.includes('SSH'));
        await page.waitForTimeout(300);
        check('  no: nothing asked of the server', calls.length === 0);
        reply = () => ({ success: false, error: 'Refused <i>here</i>' });
        await page.click('#banGo');
        await asked(true);
        await until(() => visible('banError'));
        check('a refusal: the server\'s words, as text, and what was written stays', (await text('banError')) === 'Refused <i>here</i>' && await page.inputValue('#banAddress') === '198.51.100.7');
        reply = () => null;
        await page.click('#banGo');
        await asked(true);
        check('no answer: said, and what was written stays', await until(async () => (await text('banError')) !== '' && !(await text('banError')).includes('Refused')) && await page.inputValue('#banAddress') === '198.51.100.7' && await page.isEnabled('#banGo'));
        reply = null;
        await page.click('#banGo');
        await asked(true);
        check('banned for three days: 259200 seconds, with the note, the token in the header', await noticed(say('securityPage.banned', { address: '198.51.100.7' }))
            && same(last(), { action: 'ban_add', address: '198.51.100.7', seconds: 259200, note: 'loud one' }) && calls[calls.length - 1].token === 'csrf-test');
        check('  the form is empty again', await until(async () => await page.inputValue('#banAddress') === ''));
        for (const [unit, seconds] of [['60', 120], ['3600', 7200], ['86400', 172800]]) {
            await page.fill('#banAddress', '198.51.100.8');
            await page.fill('#banNumber', '2');
            await page.selectOption('#banUnit', unit);
            const before = calls.length;
            await page.click('#banGo');
            await asked(true);
            await until(() => calls.length > before);
            check('two of ' + unit + ' seconds each: ' + seconds, last().seconds === seconds);
            await until(async () => await page.inputValue('#banAddress') === '');
        }
        await page.fill('#banAddress', '198.51.100.8');
        await page.selectOption('#banUnit', '0');
        check('for ever: the number is not asked', await page.isDisabled('#banNumber'));
        let before = calls.length;
        await page.click('#banGo');
        words = await asked(true);
        await until(() => calls.length > before);
        check('  0 seconds, after a question that says for ever', last().seconds === 0 && words.includes(say('securityPage.confirmBanForEver', { address: '198.51.100.8' }).split('\n')[0]));
        check('  and the number is back for the next one', await until(async () => !await page.isDisabled('#banNumber')));
        reply = () => ({ success: true, address: '2001:db8:9::/64' });
        await page.fill('#banAddress', '2001:db8:9::5');
        await page.click('#banGo');
        await asked(true);
        check('an IPv6 address: the notice says the network that was banned', await noticed(say('securityPage.banned', { address: '2001:db8:9::/64' })));
        reply = null;

        console.log(' -- its time changed, and its end');
        const button = (row, call) => rows.nth(row).locator('[data-on-click^="' + call + '("]');
        await button(0, 'banAgain').click();
        check('another time: the form with the address and the note, the number ready', await page.inputValue('#banAddress') === HAND.address && await page.inputValue('#banNote') === HAND.note && await page.evaluate(() => document.activeElement.id) === 'banNumber');
        before = calls.length;
        await button(2, 'banEnd').click();
        words = await asked(false);
        await page.waitForTimeout(200);
        check('ended only after a yes', words.includes(say('securityPage.confirmUnban', { address: BY_JAIL.address }).split('\n')[0]) && calls.length === before);
        await button(2, 'banEnd').click();
        await asked(true);
        check('ended', await noticed(say('securityPage.unbanned', { address: BY_JAIL.address })) && same(last(), { action: 'ban_remove', address: BY_JAIL.address }));
        check('  the focus on the card\'s title, not lost with the line', await until(async () => await page.evaluate(() => /^H[1-6]$/.test(document.activeElement.tagName) && document.activeElement.closest('.card')?.querySelector('#bansBody') !== null && document.activeElement.closest('.card') !== null)));
        reply = () => ({ success: true, still: 'STILL INSIDE' });
        await button(0, 'banEnd').click();
        await asked(true);
        check('still kept out by a network: a warning, not "no longer banned"', await noticed('STILL INSIDE') && (await notices()).find(n => n.text.includes('STILL INSIDE')).kind === 'warning' && !(await notices()).some(n => n.text.includes(say('securityPage.unbanned', { address: HAND.address }))));
        reply = () => ({ success: false, error: 'NOT ENDED' });
        await button(0, 'banEnd').click();
        await asked(true);
        check('a refusal of the end: red, with the server\'s words', await noticed('NOT ENDED') && (await notices()).find(n => n.text.includes('NOT ENDED')).kind === 'danger');
        reply = null;

        console.log(' -- SSH and the bans');
        state = whole();
        await open();
        await until(() => visible('banSshGo'));
        check('left out: said, and the button closes it', (await text('banSsh')) === say('securityPage.ssh.open', { ports: '22' }) && (await text('banSshGo')).trim() === T['securityPage.ssh.close']);
        await page.click('#banSshGo');
        words = await asked(false);
        check('  asked first, with what it costs', words.trim() === T['securityPage.ssh.confirmClose'].trim() && calls.length === 0);
        state.guard = guard('closed');
        await page.click('#banSshGo');
        await asked(true);
        check('  closed', await noticed(T['securityPage.ssh.saved']) && same(last(), { action: 'ban_ssh', closed: true }) && await until(async () => (await text('banSsh')) === say('securityPage.ssh.closed', { ports: '22' })));
        check('  the button now leaves it out', (await text('banSshGo')).trim() === T['securityPage.ssh.leave']);
        reply = () => ({ success: false, error: 'pf SAYS <b>no</b>' });
        await page.click('#banSshGo');
        words = await asked(true);
        check('refused: the server\'s words, and the choice stays', await noticed('pf SAYS <b>no</b>') && words.trim() === T['securityPage.ssh.confirmLeave'].trim() && (await text('banSsh')) === say('securityPage.ssh.closed', { ports: '22' }) && same(last(), { action: 'ban_ssh', closed: false }));
        reply = null;
        state.guard = guard('open', { sshPorts: [2222] });
        await open();
        await until(() => visible('banSshGo'));
        check('sshd moved: said, and the button follows it', (await text('banSsh')) === say('securityPage.ssh.moved', { open: '22', now: '2222' }) && (await text('banSshGo')).trim() === T['securityPage.ssh.follow']);
        await page.click('#banSshGo');
        await asked(true);
        check('  left out again, on the port of now', await until(() => same(last(), { action: 'ban_ssh', closed: false })));
        state.guard = guard('other', { action: 'pf[name=x, port="<b>2096</b>"]' });
        await open();
        await until(async () => (await text('banSsh')).includes('2096'));
        check('written by hand: shown as text, no button', (await text('banSsh')) === say('securityPage.ssh.handmade', { file: JAIL, line: 'pf[name=x, port="<b>2096</b>"]' }) && !await visible('banSshGo'));
        state.guard = guard('other', { jail: false, action: '' });
        await open();
        await until(async () => (await text('banSsh')).includes(JAIL));
        check('no jail: said where the choice would be, no button', (await text('banSsh')) === say('securityPage.ssh.noJail', { file: JAIL }) && !await visible('banSshGo'));
        state = whole();
        await open();

        console.log(' -- read again by itself');
        await until(async () => await rows.count() === 3);
        await button(1, 'banEnd').focus();
        state.bans = [HAND];
        let now = reads;
        await page.evaluate(() => bansLoad());
        await until(() => reads > now);
        await page.waitForTimeout(200);
        check('with the focus on a button of the list, the list stays', await rows.count() === 3);
        await page.focus('#banNote');
        await page.evaluate(() => bansLoad());
        check('  and follows as soon as it is elsewhere', await until(async () => await rows.count() === 1));

        console.log(' -- what stands in the way');
        state = whole(); state.bans = [];
        await open();
        check('nobody banned: said', await until(async () => (await text('bansBody')).includes(T['securityPage.bans.nobody'])));
        state.notRead = ['dovecot', 'sshd'];
        await open();
        await until(() => visible('bansNotRead'));
        check('a list not read: said, never "nobody"', (await text('bansNotRead')) === say('securityPage.bans.notRead', { jails: 'dovecot, sshd' }) && !(await text('bansBody')).includes(T['securityPage.bans.nobody']) && (await text('bansBody')).includes(T['securityPage.bans.unknown']));
        state = { ...whole(), installed: false, running: false, bans: [HAND], pf: false, rule: false };
        await open();
        await until(async () => (await text('bansWarnings')) !== '');
        check('no fail2ban and pf off: both said, a ban by hand still possible', (await text('bansWarnings')).includes(T['securityPage.warn.notInstalled']) && (await text('bansWarnings')).includes(T['securityPage.warn.pfOff']) && await page.isEnabled('#banGo') && await rows.count() === 1);
        state = { ...whole(), pf: false, ipfw: true, rule: false };
        await page.reload();
        check('ipfw is the firewall: said, and no button that turns pf on is named', await page.waitForFunction(w => document.getElementById('bansWarnings').textContent.includes(w), T['securityPage.warn.ipfw'], { timeout: 5000 }).then(() => true, () => false) && !(await text('bansWarnings')).includes(T['securityPage.warn.pfOff']));
        state = { ...whole(), rule: false, theirFile: '/usr/local/etc/pf.conf' };
        await page.reload();
        check('pf reads a file of theirs: it is named, and no "Fix" is promised', await page.waitForFunction(w => document.getElementById('bansWarnings').textContent.includes(w), say('securityPage.warn.theirFile', { file: '/usr/local/etc/pf.conf', table: 'permaban' }), { timeout: 5000 }).then(() => true, () => false) && !(await text('bansWarnings')).includes(say('securityPage.warn.noRule', { table: 'permaban' })));
        const said = "While reading from '/usr/local/etc/fail2ban/jail.local' [line 12]: section '<i>x</i>' already exists";
        state = { ...whole(), running: false, refused: said };
        await page.reload();
        check('fail2ban refuses its configuration: the file and the line, as text', await page.waitForFunction(w => document.getElementById('bansWarnings').textContent.includes(w), say('securityPage.warn.refused', { said: said }), { timeout: 5000 }).then(() => true, () => false));
        state = { ...whole(), running: false, rule: false, strange: ['203.0.113.300', '<b>x</b>'] };
        await open();
        await until(async () => (await text('bansWarnings')) !== '');
        words = await text('bansWarnings');
        check('pf without the rule, fail2ban stopped, a line written wrong by hand', words.includes(say('securityPage.warn.noRule', { table: 'permaban' })) && words.includes(T['securityPage.warn.stopped']) && words.includes('203.0.113.300 / <b>x</b>') && words.includes(FILE));
        await picture('warnings');
        state = { success: false, error: 'Out of <b>order</b>' };
        await open();
        check('the list refused: the server\'s words, never "nobody"', await until(async () => (await text('bansNotRead')).includes('Out of <b>order</b>')) && (await text('bansCount')) === '-' && !(await text('bansBody')).includes(T['securityPage.bans.nobody']));

        console.log(' -- narrow');
        state = whole();
        for (const width of [320, 375, 768]) {
            await page.setViewportSize({ width, height: 800 });
            await open();
            await until(async () => await rows.count() === 3);
            check('at ' + width + ' px: nothing beyond the side', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
            if (width === 320) await picture('narrow');
        }
        check('no text without its translation, no error, nothing against the policy', !(await page.content()).match(/>(securityPage|server\.guard|sec)\.[a-zA-Z.]+</) && errors.length === 0);
        if (errors.length) console.log(errors);
        await ctx.close();
    }
    await browser.close();
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
