// The Sending limits and Statistics pages in Chromium, in Italian and in English, with a simulated
// server that answers like the panel and records every POST.
//
// Sending limits: the notice that hourly and daily limits are saved but not applied; the global
// limits read and saved with the recipients and the CSRF token, and the warning when they are not
// saved; a mailbox's three choices (20/12/2026): a limit of its own created with the action and
// fields the server knows (save_mailbox, mailbox_id, mode, hourly, daily, recipients), edited
// without changing mailbox; no limit at all, sent first without the confirmation, the server's
// risk shown in the same window and sent again with it only when the button is pressed again with
// nothing changed; the global one; the column
// that says in words which limit applies (a limit switched off before is "the global one"),
// deleted after the confirmation; a mailbox address with HTML in it shown as text.
// Statistics: the notice that sent/received counts are not collected; the cards from "totals" and
// the per-domain table from "domains" (the page used to read fields the server never sent); the
// Rspamd numbers read from the top level of the answer (they used to be looked for under "stats":
// always "-"); the period sent as days; numbers and dates in the page language.
//
// Usage (from the project root, after mvn package):
//   D=$(mktemp -d) && javac -cp target/daemoxcp-mail.jar -d tests tests/org/daemoxcp/mail/content/PageGenerator.java \
//     && java -cp "tests:target/daemoxcp-mail.jar" org.daemoxcp.mail.content.PageGenerator $D >/dev/null
//   NODE_PATH=$(npm root -g) node tests/limits-statistics-browser-test.js $D [screenshot-folder]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const csp = require('./browser-csp');

const pages = process.argv[2];
const shots = process.argv[3];
const resources = path.join(__dirname, '..', 'src', 'main', 'resources');
// The Italian page is checked against the texts of it.json, never written here.
const IT = JSON.parse(fs.readFileSync(path.join(resources, 'lang', 'it.json'), 'utf8'));
const BASE = 'http://panel.test';
let failed = 0;
function check(what, ok) {
    console.log((ok ? '  OK   ' : '  FAILED ') + what);
    if (!ok) failed++;
}

let language = 'it';
const posts = [];
const statsQueries = [];
const XSS = '<img src=x onerror="window.__xss=1">';
let limits = [{ id: 4, email: 'info@example.com', target_id: 11, hourly_limit: 20, daily_limit: 200, max_recipients: 50, enabled: true,
    mode: 'own', tell_above: 0 },
    { id: 5, email: 'old@example.com', target_id: 13, hourly_limit: 3, daily_limit: 30, max_recipients: 50, enabled: false, mode: 'off', tell_above: 0 }];
let globalLimits = { hourly: 30, daily: 300, max_recipients: 50, max_size_mb: 25 };
const RISK = 'NO sending limit: the risk, as the server says it.';

// Whether Postfix asks the panel before each message (SendingLimits, since 0.9.0): applied in the Italian part, not
// applied with its reason in the English one.
let enforcement = { applied: true, usage: { 'info@example.com': { hour: 2, day: 7 } } };

async function serve(route) {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    const json = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    if (p === '/ratelimits' || p === '/statistics') {
        const f = path.join(pages, p.slice(1) + (language === 'it' ? '' : '.' + language) + '.html');
        const html = fs.readFileSync(f, 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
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
    if (p === '/api/ratelimits' && req.method() === 'GET') {
        return json({ success: true, limits, enforcement, global: globalLimits });
    }
    if (p === '/api/ratelimits' && req.method() === 'POST') {
        const body = JSON.parse(req.postData() || '{}');
        posts.push(body);
        if (body.csrf_token !== 'csrf-test') return route.fulfill({ status: 403, contentType: 'application/json', body: '{"success":false,"error":"csrf"}' });
        if (body.action === 'save_global') return json({ success: true, message: 'Global limits saved: ' + body.hourly + ' per hour, ' + body.daily + ' per day.' });
        if (body.action === 'save_mailbox') {
            // As MailRuleHandlers: "global" removes the row, "none" wants the confirmation first, "own" saves its numbers.
            if (body.mode === 'global') {
                limits = limits.filter(x => x.target_id !== body.mailbox_id);
                return json({ success: true, message: 'The global limit applies to this mailbox.' });
            }
            if (body.mode === 'none' && !body.confirmed) return json({ success: false, confirm: RISK });
            const values = body.mode === 'none'
                ? { hourly_limit: body.tell_above, daily_limit: 0, max_recipients: 0, enabled: true, mode: 'none', tell_above: body.tell_above }
                : { hourly_limit: body.hourly, daily_limit: body.daily, max_recipients: body.recipients, enabled: true, mode: 'own', tell_above: 0 };
            const l = limits.find(x => x.target_id === body.mailbox_id);
            if (l) Object.assign(l, values);
            else limits.push(Object.assign({ id: 9, email: XSS + '@example.com', target_id: body.mailbox_id }, values));
            return json({ success: true, message: body.mode === 'none' ? 'No limit saved.' : 'Mailbox limit saved.' });
        }
        if (body.action === 'delete') {
            limits = limits.filter(x => x.id !== body.id);
            return json({ success: true });
        }
        return json({ success: false, error: 'Unknown action.' });
    }
    if (p === '/api/mailboxes') {
        return json({ success: true, mailboxes: [{ id: 11, email: 'info@example.com' }, { id: 12, email: XSS + '@example.com' }] });
    }
    if (p === '/api/statistics') {
        statsQueries.push(url.searchParams.get('days'));
        return json({ success: true, days: 7, totals: { sent: 1234, received: 5678, spam: 90, virus: 0, bounced: 12 },
                      daily: [{ date: '2025-10-09', sent: 600, received: 3000 }, { date: '2025-10-10', sent: 634, received: 2678 }],
                      domains: [{ domain: XSS + '.example', sent: 1234, received: 5678, spam: 90, bounced: 12 }],
                      spam_trained: 3, ham_trained: 5 });
    }
    if (p === '/api/rspamd') {
        return json({ success: true, scanned: 2000, spam_count: 150, ham_count: 1850, spam_percent: 7.5, uptime: 3600, version: '3.10' });
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: '{"success":false}' });
}

async function text(page, sel) { return (await page.textContent(sel)).replace(/\s+/g, ' ').trim(); }

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
    await ctx.route('**/*', serve);
    const page = await ctx.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    csp.watch(page, errors);
    // Confirmations are the panel's window (finding 198): a browser dialog is a fault, counted and closed.
    const dialogs = [];
    page.on('dialog', async d => { dialogs.push(d.message()); await d.dismiss(); });
    const answer = async (accept) => {
        await page.waitForSelector('#panelAskModal.show', { timeout: 5000 });
        const asked = await page.innerText('#panelAskModal .modal-body');
        await page.click(accept ? '#panelAskGo' : '#panelAskModal .modal-footer [data-bs-dismiss="modal"]');
        await page.waitForFunction(() => !document.getElementById('panelAskModal').classList.contains('show'), null, { timeout: 5000 });
        return asked;
    };

    console.log('\n== Sending limits, in Italian ==');
    await page.goto(BASE + '/ratelimits');
    await page.waitForSelector('#limitsBody [data-limit-edit]');
    check('title, and the limits applied, in green', (await text(page, 'h1')) === IT['nav.rateLimits']
        && (await text(page, '#rlEnforcement')) === IT['rl.applied']
        && await page.evaluate(() => document.getElementById('rlEnforcement').classList.contains('alert-success')));
    check('who sent the most in the last 24 hours, and the global limits apply',
        (await text(page, '#rlTopSenders')) === IT['rl.topSenders'].replace('{list}', 'info@example.com (7)')
        && (await text(page, '#rlGlobalState')) === IT['rl.globalSet']);
    check('global limits read: 30, 300, 50 recipients, 25 MB', await page.inputValue('#globalHourly') === '30'
        && await page.inputValue('#globalDaily') === '300' && await page.inputValue('#globalRecipients') === '50'
        && await page.inputValue('#globalMaxSize') === '25');
    check('the global limits saved: no warning', await page.isHidden('#rlGlobalWarning'));
    check('the column says which limit applies: its own with its numbers; the one switched off, the global one',
        (await text(page, '#limitsBody tr:first-child td:nth-child(2)')) === IT['rl.appliesOwn'].replace('{hour}', '20')
            .replace('{day}', '200').replace('{recipients}', '50')
        && (await text(page, '#limitsBody tr:nth-child(2) td:nth-child(2)')) === IT['rl.appliesOff'].replace('{hour}', '3').replace('{day}', '30'));
    await page.fill('#globalHourly', '40');
    await page.fill('#globalRecipients', '20');
    await page.click('text=' + IT['rl.saveGlobal']);
    await page.waitForSelector('#rlMsg .alert-success');
    check('save_global with the values, the recipients and the CSRF token', posts.length === 1 && posts[0].action === 'save_global'
        && posts[0].hourly === 40 && posts[0].daily === 300 && posts[0].recipients === 20 && posts[0].max_size_mb === 25
        && posts[0].csrf_token === 'csrf-test');
    check('the answer shown', (await text(page, '#rlMsg')).startsWith('Global limits saved: 40'));

    await page.click('text=' + IT['rl.new']);
    await page.waitForSelector('#addLimitModal.show');
    await page.waitForFunction(() => document.querySelectorAll('#limitMailbox option').length === 3);
    check('the mailbox list: the address with HTML is an option text, not an element', await page.locator('#limitMailbox img').count() === 0
        && (await page.$$eval('#limitMailbox option', o => o.map(x => x.textContent))).includes(XSS + '@example.com'));
    check('a new limit: "A limit of its own" chosen, its numbers shown, the risk hidden',
        await page.isChecked('#limitModeOwn') && await page.isVisible('#limitHourly') && await page.isVisible('#limitRecipients')
        && await page.isHidden('#limitNoneFields'));
    check('the three choices are one group with its legend, each with its own label', (await text(page, '#addLimitModal legend')) === IT['rl.which']
        && (await text(page, 'label[for="limitModeGlobal"]')) === IT['rl.modeGlobal'] && (await text(page, 'label[for="limitModeNone"]')) === IT['rl.modeNone']);
    await page.click('#limitSave');
    check('no mailbox chosen: said in the window, nothing sent', (await text(page, '#limitErr')) === IT['rl.chooseMailboxFirst'] && posts.length === 1);
    await page.selectOption('#limitMailbox', '12');
    await page.fill('#limitHourly', '5');
    await page.fill('#limitDaily', '50');
    await page.fill('#limitRecipients', '7');
    await page.click('#limitSave');
    await page.waitForFunction(() => document.querySelectorAll('#limitsBody tr').length === 3);
    const created = posts[posts.length - 1];
    check('save_mailbox with mailbox_id, mode own, hourly, daily, recipients and the token', created.action === 'save_mailbox'
        && created.mailbox_id === 12 && created.mode === 'own' && created.hourly === 5 && created.daily === 50 && created.recipients === 7
        && created.confirmed === false && created.csrf_token === 'csrf-test');
    check('the new row: the address shown as text, nothing run', (await page.textContent('#limitsBody')).includes('<img src=x')
        && await page.locator('#limitsBody img').count() === 0 && await page.evaluate(() => window.__xss === undefined));
    await page.waitForSelector('#addLimitModal', { state: 'hidden' });

    await page.click('[data-limit-edit="4"]');
    await page.waitForSelector('#addLimitModal.show');
    check('edit: the mailbox fixed, its own limit chosen, the values filled in', await page.isDisabled('#limitMailbox')
        && await page.inputValue('#limitMailbox') === '11' && await page.isChecked('#limitModeOwn') && await page.inputValue('#limitHourly') === '20');
    await page.fill('#limitDaily', '250');
    await page.click('#limitSave');
    await page.waitForSelector('#addLimitModal', { state: 'hidden' });
    check('saved for the same mailbox', posts[posts.length - 1].mailbox_id === 11 && posts[posts.length - 1].daily === 250);

    // No limit at all: the risk said in the window, then by the server, sent again only after a yes
    await page.click('[data-limit-edit="4"]');
    await page.waitForSelector('#addLimitModal.show');
    await page.check('#limitModeNone');
    check('"No limit": the warning and the count shown, the numbers of its own hidden; the report off: nobody told, said', await page.isVisible('#limitNoneFields')
        && await page.isHidden('#limitOwnFields') && (await text(page, '#limitNoneFields .alert-warning')) === IT['rl.noLimitWarn']
        && await page.inputValue('#limitTellAbove') === '500'
        && (await text(page, '#limitTellAboveHint')) === IT['rl.tellAboveNoReport']);
    await page.fill('#limitTellAbove', '250');
    let before = posts.length;
    await page.click('#limitSave');
    await page.waitForSelector('#limitRisk:not([hidden])');
    check('first sent without the confirmation; the server\'s risk said in the same window, the button now red "leave it without a limit"; nothing changed',
        posts.length === before + 1 && posts[before].mode === 'none' && posts[before].tell_above === 250 && posts[before].confirmed === false
        && (await text(page, '#limitRisk')) === RISK && (await text(page, '#limitSave')) === IT['rl.confirmNoLimit']
        && await page.evaluate(() => document.getElementById('limitSave').classList.contains('btn-danger'))
        && await page.evaluate(() => document.getElementById('limitRisk').getAttribute('role') === 'alert')
        && limits.find(x => x.id === 4).mode === 'own' && await page.locator('#panelAskModal.show').count() === 0);
    await page.fill('#limitTellAbove', '300');
    check('the count changed: the risk taken back, the button "Save" again', await page.isHidden('#limitRisk')
        && (await text(page, '#limitSave')) === IT['common.save']);
    before = posts.length;
    await page.click('#limitSave');
    await page.waitForSelector('#limitRisk:not([hidden])');
    check('so asked again for 300, not saved', posts.length === before + 1 && posts[before].confirmed === false && posts[before].tell_above === 300
        && limits.find(x => x.id === 4).mode === 'own');
    await page.click('#limitSave');
    await page.waitForSelector('#addLimitModal', { state: 'hidden' });
    check('pressed again with nothing changed: sent with confirmed, and saved', posts.length === before + 2 && posts[before + 1].confirmed === true
        && posts[before + 1].tell_above === 300 && limits.find(x => x.id === 4).mode === 'none');
    await page.waitForFunction(t => document.querySelector('#limitsBody tr:first-child td:nth-child(2)').textContent.includes(t),
        IT['rl.badgeNone']);
    check('the column: "No limit" in words, and above how many you are told', (await text(page, '#limitsBody tr:first-child td:nth-child(2)'))
        === IT['rl.badgeNone'] + ': ' + IT['rl.appliesNone'].replace('{n}', '300'));
    await page.click('[data-limit-edit="4"]');
    await page.waitForSelector('#addLimitModal.show');
    check('edit again: "No limit" chosen, its count filled in', await page.isChecked('#limitModeNone') && await page.inputValue('#limitTellAbove') === '300');
    await page.check('#limitModeGlobal');
    check('"The global limit": no numbers to fill in', await page.isHidden('#limitOwnFields') && await page.isHidden('#limitNoneFields'));
    await page.click('#limitSave');
    await page.waitForSelector('#addLimitModal', { state: 'hidden' });
    await page.waitForFunction(() => !document.querySelector('[data-limit-edit="4"]'));
    check('saved as the global one: mode global, and the row gone', posts[posts.length - 1].mode === 'global'
        && posts[posts.length - 1].mailbox_id === 11 && posts[posts.length - 1].hourly === undefined);

    await page.click('[data-limit-edit="5"]');
    await page.waitForSelector('#addLimitModal.show');
    check('a limit switched off: "The global limit" chosen (what applies), its numbers ready under its own', await page.isChecked('#limitModeGlobal')
        && await page.inputValue('#limitHourly') === '3' && await page.inputValue('#limitDaily') === '30');
    await page.click('#addLimitModal [data-bs-dismiss="modal"]');
    await page.waitForSelector('#addLimitModal', { state: 'hidden' });

    await page.click('[data-limit-delete="9"]');
    const asked = await answer(false);
    check('delete cancelled: nothing sent', posts[posts.length - 1].action === 'save_mailbox' && asked.includes('@example.com'));
    await page.click('[data-limit-delete="9"]');
    await answer(true);
    await page.waitForFunction(() => !document.querySelector('[data-limit-delete="9"]'));
    check('delete confirmed: id and token', posts[posts.length - 1].action === 'delete' && posts[posts.length - 1].id === 9
        && posts[posts.length - 1].csrf_token === 'csrf-test');
    check('every POST had the token', posts.every(b => b.csrf_token === 'csrf-test'));

    console.log('\n== Sending limits, in English ==');
    language = 'en';
    enforcement = { applied: false, reason: 'Postfix does not ask the panel yet', usage: {} };
    globalLimits = { hourly: 50, daily: 500, max_recipients: 50, max_size_mb: 25, notSet: true };
    await page.goto(BASE + '/ratelimits');
    await page.waitForSelector('#limitsBody tr td');
    await page.waitForSelector('#rlEnforcement:not([hidden])');
    check('title, the reason they are not applied (in amber) and headers in English', (await text(page, 'h1')) === 'Sending limits'
        && (await text(page, '#rlEnforcement')).startsWith('Saved but not applied: Postfix does not ask the panel yet.')
        && await page.evaluate(() => document.getElementById('rlEnforcement').classList.contains('alert-warning'))
        && (await text(page, '#rlTopSenders')) === 'No mailbox has sent anything in the last 24 hours.'
        && (await page.$$eval('thead th', e => e.map(x => x.textContent.trim()))).join('|') === 'Mailbox|Limit that applies|Sent (hour / 24 h)|Actions');
    check('the global limits not saved: the warning says that no mailbox has a limit now', await page.isVisible('#rlGlobalWarning')
        && (await text(page, '#rlGlobalWarning')).startsWith('No mailbox has a sending limit now')
        && (await text(page, '#limitsBody tr:first-child td:nth-child(2)')) === 'None at all: its own is switched off and the global limits are not saved');
    if (shots) await page.screenshot({ path: path.join(shots, 'ratelimits-english.png') });

    console.log('\n== Statistics, in English ==');
    await page.goto(BASE + '/statistics');
    await page.waitForFunction(() => document.getElementById('rspamdScanned').textContent !== '-' && document.getElementById('totalSent').textContent !== '-');
    check('the period sent as days (7)', statsQueries[0] === '7');
    check('the note says what the numbers count, and nothing warns', (await text(page, '.alert-info[role="note"]')).includes("Postfix's log")
        && await page.locator('main .alert-warning').count() === 0);
    check('cards from "totals": 1.2K, 5.7K, 90, 12', await text(page, '#totalSent') === '1.2K' && await text(page, '#totalReceived') === '5.7K'
        && await text(page, '#totalSpam') === '90' && await text(page, '#totalBounced') === '12');
    check('Rspamd from the top level: 1.9K ham, 150 spam, 2K scanned, 7.5%', await text(page, '#rspamdHam') === '1.9K'
        && await text(page, '#rspamdSpam') === '150' && await text(page, '#rspamdScanned') === '2K' && await text(page, '#rspamdShare') === '7.5%');
    check('training: 3 and 5', await text(page, '#trainedSpam') === '3' && await text(page, '#trainedHam') === '5');
    check('per-domain row, the domain with HTML shown as text', (await page.textContent('#domainStatsBody')).includes('<img src=x')
        && await page.locator('#domainStatsBody img').count() === 0 && await page.evaluate(() => window.__xss === undefined));
    check('the top senders section, which nothing filled, is gone', await page.locator('#topSendersBody').count() === 0);
    await page.selectOption('#periodSelect', '30');
    await page.waitForFunction(() => true);
    await page.waitForTimeout(200);
    check('another period: days=30', statsQueries[statsQueries.length - 1] === '30');
    if (shots) await page.screenshot({ path: path.join(shots, 'statistics-english.png'), fullPage: true });

    console.log('\n== Statistics, in Italian ==');
    language = 'it';
    await page.goto(BASE + '/statistics');
    await page.waitForFunction(() => document.getElementById('totalSent').textContent !== '-');
    const itNumber = await page.evaluate(() => (5678).toLocaleString('it', { notation: 'compact', maximumFractionDigits: 1 }));
    check('title in Italian, numbers formatted the Italian way (' + itNumber + ')',
        (await text(page, 'h1')) === IT['nav.statistics'] && (await text(page, '#totalReceived')) === itNumber
        && (await text(page, '#rspamdShare')) === '7,5%');

    console.log('\n== On a phone ==');
    await page.setViewportSize({ width: 390, height: 844 });
    for (const p of ['/ratelimits', '/statistics']) {
        await page.goto(BASE + p);
        await page.waitForTimeout(500);
        const wide = await page.evaluate(() => document.documentElement.scrollWidth);
        check(p + ': no sideways scrolling (' + wide + 'px)', wide <= 390);
    }

    check('no page errors' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
    check('no browser dialog (confirmations are the panel\'s window)' + (dialogs.length ? ': ' + dialogs.join(' | ') : ''), dialogs.length === 0);
    await browser.close();
    console.log('\n' + (failed === 0 ? 'ALL GREEN' : failed + ' CHECKS FAILED'));
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
