// The choice of keeping a readable copy of the mailboxes' passwords, in Chromium, in English and in Italian, with the
// panel's answers simulated: the card in the settings (what is true now, what the button does, a refusal, no answer);
// with no copy kept, every page that spoke of one says the truth, "Reveal" is nowhere, and a password just set is shown
// once more, with its button to copy it, until whoever set it closes the notice; with the copies kept, none of that.
//
// Usage (from the project root, with the pages of PageGenerator in $D, see csp-browser-test.js):
//   NODE_PATH=$(npm root -g) node tests/password-copies-browser-test.js $D [folder for the pictures]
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

let lang = 'en', copies = 'on', adminsReply = null;
const calls = [];
const BOX = { id: 7, email: 'anna@example.net', name: 'Anna', domain: 'example.net', quota_mb: 1024, active: true, receive_enabled: true, junk_expunge_days: 0, trash_expunge_days: 0, last_login: '' };
const PROPOSED = 'Proposed-Password-26', TYPED = 'Typed-Password-2026';

async function serve(route) {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    const json = body => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    if (['/settings', '/mailboxes'].includes(p)) {
        const html = fs.readFileSync(path.join(pages, p.slice(1) + (lang === 'en' ? '.en.html' : '.html')), 'utf8').replace(/\{\{CSRF_TOKEN\}\}/g, 'csrf-test')
            .replace(/\{\{THEME\}\}/g, 'light').replace(/\{\{COLOR_SCHEME\}\}/g, 'light').replace(/\{\{PASSWORD_COPIES\}\}/g, copies).replace(/\{\{[A-Z_]+\}\}/g, 'x');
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
    if (req.method() !== 'GET') {
        const body = JSON.parse(req.postData() || '{}');
        if (body.action === 'generate_password') return json({ success: true, password: PROPOSED });
        calls.push({ path: p, method: req.method(), body });
        if (p === '/api/admins') return adminsReply ? json(adminsReply) : route.abort();
        if (p === '/api/mailboxes') return json({ success: true });
        return json({ success: false, error: 'not simulated' });
    }
    if (p === '/api/mailboxes') return json(url.searchParams.get('id') ? { success: true, mailbox: { ...BOX, has_encrypted_password: copies === 'on' } } : { success: true, mailboxes: [BOX] });
    if (p === '/api/domains') return json({ success: true, domains: [{ id: 1, domain: 'example.net', active: true }] });
    if (p === '/api/mailconfig') return json({ success: true, server: 'mail.example.net', pop3: false });
    return json({ success: false, error: 'not simulated' });
}

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium' }).catch(() => chromium.launch());
    for (lang of ['en', 'it']) {
        const T = TEXTS[lang], say = (k, v) => Object.entries(v || {}).reduce((s, [a, b]) => s.split('{' + a + '}').join(String(b)), T[k]);
        console.log('== ' + lang + ' ==');
        const ctx = await browser.newContext({ viewport: { width: 1366, height: 1000 }, locale: lang === 'en' ? 'en-GB' : 'it-IT', timezoneId: 'Europe/Rome' });
        // The test's address is not https, where the browser gives no clipboard: one that remembers what was copied
        await ctx.addInitScript(() => Object.defineProperty(navigator, 'clipboard', { value: { writeText: async s => { window.copied = s; } } }));
        await ctx.route('**/*', serve);
        const page = await ctx.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(String(e)));
        csp.watch(page, errors);
        const until = async f => { for (let i = 0; i < 100; i++) { if (await f()) return true; await page.waitForTimeout(50); } return false; };
        const asked = async yes => {
            await page.waitForSelector('#panelAskModal.show');
            await page.waitForFunction(() => getComputedStyle(document.getElementById('panelAskModal')).opacity === '1');
            const words = await page.locator('#panelAskModal .modal-body').innerText();
            await page.click(yes ? '#panelAskGo' : '#panelAskModal .modal-footer [data-bs-dismiss="modal"]');
            await page.waitForSelector('#panelAskModal', { state: 'hidden' });
            return words;
        };
        const picture = async (name, what) => {
            await page.waitForFunction(() => !document.querySelector('.modal-backdrop:not(.show)')); if (pictures) await (what ? page.locator(what) : page).screenshot({ path: path.join(pictures, 'copies-' + name + '-' + lang + '.png') }); };
        // Open and still: a window closed while it is still opening stays open
        const shown = id => page.waitForFunction(i => { const m = document.getElementById(i); return m.classList.contains('show') && getComputedStyle(m).opacity === '1'
            && getComputedStyle(m.querySelector('.modal-dialog')).transform === 'none'; }, id);
        const card = page.locator('#passwordCopies');
        const plain = s => s.replace(/<[^>]+>/g, '');

        console.log(' -- the choice, in the settings');
        copies = 'on';
        await page.goto(BASE + '/settings');
        let words = await card.innerText();
        check('kept: said, with who can read them and where it is written', words.includes(T['set.copiesOn']) && words.includes(T['set.copiesWho']) && words.includes('/usr/local/etc/daemoxcp-mail/mailbox-password-copies'));
        check('  the keys\' backup and change are there', words.includes(T['set.vaultExport']) && words.includes(T['set.vaultRotate']) && !words.includes(T['set.copiesOff']));
        await picture('kept', '#passwordCopies');
        calls.length = 0;
        await page.click('#copiesTurnOff');
        const question = await asked(false);
        check('before deleting it asks, naming the backups of before and that it cannot be undone', T['set.confirmCopiesOff'].split('\n').filter(Boolean).every(l => question.includes(l)));
        check('  answered no: nothing asked of the server', calls.length === 0 && (await card.innerText()).includes(T['set.copiesOn']));
        adminsReply = null;
        await page.click('#copiesTurnOff');
        await asked(true);
        check('no answer: said, the page still says what was true', await until(async () => await card.locator('.alert-danger').count() === 1) && (await card.innerText()).includes(T['set.copiesOn']));
        adminsReply = { success: false, error: 'refused <b>so</b>' };
        await page.click('#copiesTurnOff');
        await asked(true);
        check('a refusal: the server\'s words, as text', await until(async () => (await card.innerText()).includes('refused <b>so</b>')) && (await card.innerText()).includes(T['set.copiesOn']));
        adminsReply = { success: true, deleted: 12, message: say('server.copies.notKept', { n: 12 }) };
        await page.click('#copiesTurnOff');
        await asked(true);
        await until(async () => (await card.innerText()).includes(adminsReply.message));
        words = await card.innerText();
        check('deleted: how many, and the card says what is true now', words.includes(adminsReply.message) && words.includes(T['set.copiesOff']) && !words.includes(T['set.copiesOn']));
        check('  nothing about the keys any more', !words.includes(T['set.vaultExport']) && !words.includes(T['set.vaultRotate']));
        check('  asked of the server: keep, false', JSON.stringify(calls[calls.length - 1].body) === JSON.stringify({ action: 'vault_copies', keep: false }));
        await picture('not-kept', '#passwordCopies');
        adminsReply = { success: true, deleted: 0, message: T['server.copies.kept'] };
        await page.click('#copiesTurnOn');
        const back = await asked(true);
        await until(async () => (await card.innerText()).includes(T['server.copies.kept']));
        check('on again: who will be able to read them is said first, then the outcome', T['set.confirmCopiesOn'].split('\n').filter(Boolean).every(l => back.includes(l))
            && (await card.innerText()).includes(T['set.copiesOn']) && calls[calls.length - 1].body.keep === true);
        await page.setViewportSize({ width: 320, height: 900 });
        check('no sideways scroll at 320 px', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
        await page.setViewportSize({ width: 1366, height: 1000 });

        for (copies of ['off', 'on']) {
            const off = copies === 'off';
            console.log(' -- the mailboxes, copies ' + copies);
            await page.goto(BASE + '/mailboxes');
            await page.waitForSelector('text=' + BOX.email);
            await page.evaluate(() => new bootstrap.Modal(document.getElementById('addMailboxModal')).show());
            await shown('addMailboxModal');
            await until(async () => await page.inputValue('#mbPass') === PROPOSED);
            words = await page.locator('#addMailboxModal').innerText();
            check('a new mailbox: ' + (off ? 'copy it, nobody keeps it' : 'it can be seen again'), words.includes(T[off ? 'mbx.passHintOnce' : 'mbx.passHint']) && !words.includes(T[off ? 'mbx.passHint' : 'mbx.passHintOnce']));
            await page.selectOption('#mbDomain', { index: await page.locator('#mbDomain option').count() - 1 });
            await page.fill('#mbUser', 'new');
            calls.length = 0;
            await page.click('#addMailboxModal .btn-primary');
            await page.waitForSelector('#addMailboxModal', { state: 'hidden' });
            const notice = page.locator('#panelNotices .alert');
            if (off) {
                await until(async () => await notice.count() === 1);
                check('  saved: the password once more, whose it is, and that it is the last time', (await notice.innerText()).includes(say('pw.once', { address: 'new@example.net' }))
                    && await notice.locator('input').inputValue() === PROPOSED && await notice.locator('input').getAttribute('aria-label') === say('pw.onceOf', { address: 'new@example.net' }));
                await notice.locator('button', { hasText: T['common.copy'] }).click();
                check('  copied', await until(async () => await page.evaluate(() => window.copied) === PROPOSED));
                await picture('once');
                await page.waitForTimeout(1200);
                check('  it stays until it is closed', await notice.count() === 1);
                await notice.locator('.btn-close').click();
                check('  closed: gone from the page', await notice.count() === 0 && !(await page.content()).includes(PROPOSED));
            } else {
                await page.waitForTimeout(300);
                check('  saved: no notice, it can be seen again', await notice.count() === 0);
            }

            await page.evaluate(id => editMailbox(id), BOX.id);
            await shown('editMailboxModal');
            words = await page.locator('#editMailboxModal').innerText();
            check('a mailbox changed: ' + (off ? 'no «Reveal», and why' : '«Reveal» is there'), words.includes(T['mbx.reveal']) === !off && words.includes(T['mbx.noCopies']) === off && !words.includes(T['mbx.noCopy']));
            if (off) await picture('edit', '#editMailboxModal .modal-content');
            await page.fill('#editMbPass', TYPED);
            await page.evaluate(() => saveMailbox());
            await page.waitForSelector('#editMailboxModal', { state: 'hidden' });
            check('  a new password set: ' + (off ? 'shown once' : 'no notice'), off ? await until(async () => await notice.count() === 1) && await notice.locator('input').inputValue() === TYPED : await notice.count() === 0);
            if (off) await notice.locator('.btn-close').click();
            await page.evaluate(id => editMailbox(id), BOX.id);
            await shown('editMailboxModal');
            await page.evaluate(() => saveMailbox());
            await page.waitForSelector('#editMailboxModal', { state: 'hidden' });
            await page.waitForTimeout(200);
            check('  the password left alone: nothing to show', await notice.count() === 0);

            await page.evaluate(b => showMailConfig(b.email, b.id), BOX);
            await shown('mailConfigModal');
            words = await page.locator('#mailConfigModal').innerText();
            check('the settings for a mail program: ' + (off ? 'where the password comes from, no empty field' : 'the password from the copy'), words.includes(T['cfg.passNoCopy']) === off
                && await page.locator('#cfgPasswordField').isVisible() === !off && await page.locator('#cfgPasswordRevealBtn').isVisible() === !off);
            await page.evaluate(() => bootstrap.Modal.getInstance(document.getElementById('mailConfigModal')).hide());
            await page.waitForSelector('#mailConfigModal', { state: 'hidden' });

            words = await page.evaluate(() => { const m = document.getElementById('bulkRotateModal'); m.style.display = 'block'; const s = m.innerText; m.style.display = ''; return s; });
            check('many passwords at once: ' + (off ? 'only on that screen' : 'they stay in the vault'), words.includes(plain(T[off ? 'bulk.introOnce.html' : 'bulk.intro.html'])) && !words.includes(plain(T[off ? 'bulk.intro.html' : 'bulk.introOnce.html'])));
        }
        check('no page errors' + (errors.length ? ': ' + errors.join(' | ') : ''), errors.length === 0);
        await ctx.close();
    }
    await browser.close();
    console.log(failures ? '\n' + failures + ' CHECKS FAILED' : '\nALL OK');
    process.exit(failures ? 1 : 0);
})();
