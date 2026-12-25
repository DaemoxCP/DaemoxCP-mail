// The provider firewall card and the two new Diagnostics checks (findings 245, 246), on the real panel of the TEST
// VM, from the page:
//
//  0. Firewall, with the names leading straight to the VM (lines of its /etc/hosts, removed at the end): the panel's port
//     for the administrator's addresses, the webmail's for everyone, no list to copy and no button; Diagnostics' own
//     line fine; and what the page writes for each way a name can be.
//  1. With the names leading to an address of Cloudflare's: one row for the two ports, Cloudflare's official list ready
//     to paste, not confirmed yet; "I have put this list..." asks once in the panel's window, then the card says the
//     list is the current one and the button is off.
//  1b. "My provider has no firewall": asked once, nothing left to create, remembered; taken back, the rules again.
//  2. Diagnostics, "Check everything": the provider firewall fine after the confirmation, and outgoing port 25 with a
//     verdict (on this VM the Mac's network closes port 25, so: closed).
//
// It writes /var/db/daemoxcp-mail/provider-firewall.json on the VM (removed before and after).
// Through an SSH tunnel to the VM's port 2096 (self-signed certificate: errors ignored, for this test machine only).
// Sign-in with a console code; the fresh confirmation with the "confirm" mode of tests/signed-jobs-setup.sh, copied to
// /root/signed on the VM.
//
// Usage:
//   ssh -i ~/.ssh/freebsd_test_vm -N -L 127.0.0.1:2096:127.0.0.1:2096 root@192.168.1.20 &
//   NODE_PATH=<playwright node_modules> node tests/provider-firewall-browser-test.js [screenshot-folder]
const { chromium } = require('playwright');
const { execSync } = require('child_process');
// The panel's name (HOST=panel.rehearsal.test on the test VM): once the panel has a name it refuses any other Host
// (HostCheck), so the browser resolves that name to the tunnel. Without HOST, 127.0.0.1 as before.
const HOST = process.env.HOST || '127.0.0.1';
const BASE = 'https://' + HOST + ':2096';
const OUT = process.argv[2];
const VM = 'ssh -i ' + process.env.HOME + '/.ssh/freebsd_test_vm -o IdentitiesOnly=yes -o ConnectTimeout=10 root@192.168.1.20';
let failed = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; };

const MARK = '# provider-firewall-test';
const ADDRESS = /root@([0-9.]+)/.exec(VM)[1];
const noHosts = () => execSync(VM + " 'sed -i \"\" \"/" + MARK + "/d\" /etc/hosts' </dev/null");
/** The two names lead to this address, as the VM sees them. Java remembers an answer for 30 seconds. */
const leadTo = async (address, names, page) => {
    noHosts();
    execSync(VM + " 'echo \"" + address + ' ' + names.join(' ') + ' ' + MARK + "\" >> /etc/hosts' </dev/null");
    await page.waitForTimeout(31000);
};

(async () => {
    execSync(VM + " 'rm -f /var/db/daemoxcp-mail/provider-firewall.json' </dev/null");
    const browser = await chromium.launch({ headless: true, channel: 'chrome', args: HOST === '127.0.0.1' ? [] : ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 }, locale: 'en-US' });
    const page = await context.newPage();
    const errors = [], dialogs = [];
    page.on('pageerror', e => errors.push(String(e)));
    page.on('dialog', async d => { dialogs.push(d.message()); await d.dismiss(); });
    const code = execSync(VM + " 'cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null' </dev/null")
        .toString().match(/([0-9]{4} [0-9]{4} [0-9]{4})/)[1];
    await page.goto(BASE + '/index');
    await page.click('#linkConsole');
    await page.fill('#consoleCode', code);
    await page.click('#btnConsole');
    await page.waitForURL(u => !String(u).includes('/index'), { timeout: 30000 });
    check('signed in with a console code', !page.url().includes('/index'));
    console.log('  ' + execSync(VM + " 'sh /root/signed/signed-jobs-setup.sh confirm' </dev/null").toString().trim());

    console.log('\n== 0. Firewall: names that lead straight to the server ==');
    await page.goto(BASE + '/firewall');
    const settled = () => page.waitForFunction(() => /Not confirmed yet|current list|changed its list|could not be downloaded|Neither name/
        .test(document.getElementById('pfw-state').innerText), null, { timeout: 120000 });
    const table = () => page.$$eval('#pfw-rules tr', trs => trs.map(tr => [...tr.children].map(c => c.innerText.trim())));
    await settled();
    const web = (await page.evaluate(() => updApi('provider_firewall'))).rules.web;
    const names = [web.panel.name, web.webmail.name].filter(n => /[a-z]/.test(n));
    console.log('    ' + JSON.stringify(web));
    check('the panel and the webmail have a name', names.length === 2);
    await leadTo(ADDRESS, names, page);
    await page.reload();
    await settled();
    const straight = await table();
    console.log('    ' + JSON.stringify(straight));
    check('the panel for your addresses only, the webmail for everyone', straight.length === 5
        && straight[2][0] === 'Panel' && straight[2][1] === '2096' && /Only your addresses, as for SSH/.test(straight[2][2])
        && straight[3][0] === 'Webmail' && straight[3][1] === '8443' && /Any IPv4, any IPv6/.test(straight[3][2]));
    check('no list to copy, no button to confirm it, and it says why', /Neither name goes through Cloudflare's proxy/.test(await page.innerText('#pfw-state'))
        && !(await page.isVisible('#pfw-list')) && !(await page.isVisible('#pfw-ack')));
    if (OUT) await page.locator('#provider-firewall').screenshot({ path: OUT + '/provider-firewall-direct.png' });
    const rowsOf = (panel, webmail) => page.evaluate(([p, w]) => pfwWebRows({ panel: { port: 2096, name: 'mail1.example.net', from: p },
        webmail: { port: 8443, name: 'webmail.example.org', from: w } }), [panel, webmail]);
    const mixed = await rowsOf('yours', 'cloudflare'), unknown = await rowsOf('cloudflare', 'unknown');
    check('one of the two through Cloudflare: a row each, with its own addresses', mixed.length === 2 && /as for SSH/.test(mixed[0][2]) && /the list below/.test(mixed[1][2]));
    check('a name not in the DNS: said with the name', unknown.length === 2 && /list below/.test(unknown[0][2]) && /^webmail\.example\.org is not in the DNS yet/.test(unknown[1][2]));

    console.log('\n== 1. Firewall: names that go through Cloudflare ==');
    await leadTo('104.16.1.1', names, page);
    await page.goto(BASE + '/firewall');
    await page.waitForFunction(() => /Not confirmed yet|current list|changed its list|could not be downloaded/
        .test(document.getElementById('pfw-state').innerText), null, { timeout: 120000 });
    const rows = await page.$$eval('#pfw-rules tr', trs => trs.map(tr => [...tr.children].map(c => c.innerText.trim())));
    console.log('    ' + JSON.stringify(rows));
    // SSH: only the administrator's IPv4. Their IPv6 changes every day on computers and phones (temporary addresses):
    // a /128 rule stops working the next day (seen on the real server).
    check('four rules: SSH from your IPv4 only, mail from anyone, panel and webmail from Cloudflare, ICMP from anyone', rows.length === 4
        && /SSH/.test(rows[0][0]) && /22/.test(rows[0][1]) && /your IPv4, as \/32/.test(rows[0][2]) && !/\/128/.test(rows[0][2])
        && rows[1][1] === '25, 80, 143, 443, 465, 587, 993' && /Any IPv4, any IPv6/.test(rows[1][2])
        && rows[2][1] === '2096, 8443' && /Cloudflare/.test(rows[2][2])
        && /ICMP/.test(rows[3][0]) && /No port/.test(rows[3][1]) && /Any IPv4, any IPv6/.test(rows[3][2]));
    const list = await page.inputValue('#pfw-list');
    check('Cloudflare\'s official list, comma separated, ready to paste (' + list.split(', ').length + ' ranges)',
        list.split(', ').length >= 22 && list.includes('173.245.48.0/20') && list.includes('2400:cb00::/32'));
    check('not confirmed yet, and the button is on', /Not confirmed yet/.test(await page.innerText('#pfw-state'))
        && !(await page.isDisabled('#pfw-ack')));
    check('the list is there to see', await page.isVisible('#pfw-list'));
    check('it says why by hand (Hetzner tokens cover the whole project)', /whole project/.test(await page.innerText('#provider-firewall')));
    if (OUT) await page.locator('#provider-firewall').screenshot({ path: OUT + '/provider-firewall-before.png' });
    await page.click('#pfw-ack');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    check('one confirmation in the panel\'s window', /exactly this list/.test(await page.innerText('#panelAskModal')));
    await page.click('#panelAskGo');
    await page.waitForFunction(() => /current list/.test(document.getElementById('pfw-state').innerText), null, { timeout: 60000 });
    check('then: the current list, the button off', /current list/.test(await page.innerText('#pfw-state'))
        && await page.isDisabled('#pfw-ack'));
    const state = execSync(VM + " 'stat -f %Sp /var/db/daemoxcp-mail/provider-firewall.json' </dev/null").toString().trim();
    check('the confirmation on disk, root only (' + state + ')', state === '-rw-------');
    if (OUT) await page.locator('#provider-firewall').screenshot({ path: OUT + '/provider-firewall-after.png' });

    console.log('\n== 1b. A provider without a firewall ==');
    check('the button is there, and says it', (await page.innerText('#pfw-none')) === 'My provider has no firewall');
    await page.click('#pfw-none');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    check('it asks once, and says what does the work then', /Not every provider has a firewall/.test(await page.innerText('#panelAskModal'))
        && /pf, this server's own firewall/.test(await page.innerText('#panelAskModal')));
    await page.click('#panelAskGo');
    await page.waitForFunction(() => /has no firewall \(/.test(document.getElementById('pfw-state').innerText), null, { timeout: 60000 });
    check('nothing to create any more: no rules, no list; the button takes it back', !(await page.isVisible('#pfw-rules')) && !(await page.isVisible('#pfw-list'))
        && (await page.innerText('#pfw-none')) === 'My provider has a firewall');
    if (OUT) await page.locator('#provider-firewall').screenshot({ path: OUT + '/provider-firewall-none.png' });
    await page.reload();
    await page.waitForFunction(() => /has no firewall \(/.test(document.getElementById('pfw-state').innerText), null, { timeout: 60000 });
    const without = await page.evaluate(() => updApi('provider_firewall'));
    check('it is remembered', without.state === 'none' && !!without.at);
    await page.click('#pfw-none');
    await page.waitForFunction(() => /Not confirmed yet/.test(document.getElementById('pfw-state').innerText), null, { timeout: 60000 });
    check('taken back: the rules and the list again, to confirm', await page.isVisible('#pfw-rules') && await page.isVisible('#pfw-list')
        && !(await page.isDisabled('#pfw-ack')));
    await page.click('#pfw-ack');
    await page.waitForSelector('#panelAskModal.show', { timeout: 10000 });
    await page.click('#panelAskGo');
    await page.waitForFunction(() => /current list/.test(document.getElementById('pfw-state').innerText), null, { timeout: 60000 });

    console.log('\n== 2. Diagnostics: Check everything ==');
    await page.goto(BASE + '/diagnostics');
    await page.click('#diagAllGo');
    await page.waitForFunction(() => /things? to look at|checks are fine/.test(document.getElementById('diagAllState').textContent), null, { timeout: 900000 });
    const all = await page.$$eval('#diagAllList > li, #diagAllOk > li', lis => lis.map(li => ({ key: li.dataset.diag,
        level: li.closest('#diagAllOk') ? 'ok' : li.dataset.level, text: li.textContent.replace(/\s+/g, ' ').trim() })));
    const pfw = all.find(x => x.key === 'pfw') || {}, so = all.find(x => x.key === 'smtpout') || {};
    console.log('    pfw: ' + pfw.level + ': ' + (pfw.text || '').slice(0, 200));
    console.log('    smtpout: ' + so.level + ': ' + (so.text || '').slice(0, 300));
    check('the provider firewall: fine after the confirmation', pfw.level === 'ok' && /current one/.test(pfw.text));
    check('outgoing port 25: a verdict (closed on this VM, with what to ask the provider)', so.level === 'problem'
        && /closed/.test(so.text) && /Hetzner/.test(so.text));
    if (OUT) await page.locator('#diagAllList').first().screenshot({ path: OUT + '/diagnostics-new-checks.png' }).catch(() => {});

    check('no browser dialog, no page error' + (errors.length + dialogs.length ? ': ' + errors.concat(dialogs).join(' | ') : ''), !errors.length && !dialogs.length);
    await leadTo(ADDRESS, names, page);
    const direct = await page.evaluate(async () => { const c = DIAG_CHECKS.find(x => x.key === 'pfw'); return c.verdict(await updApi('provider_firewall')); });
    check('Diagnostics, with names that lead straight here: fine, no list to keep (' + direct[1] + ')', direct[0] === 'ok' && /no list to keep/.test(direct[1]));
    const none = await page.evaluate(() => DIAG_CHECKS.find(x => x.key === 'pfw').verdict({ success: true, state: 'none' }));
    check('  and with a provider that has no firewall (' + none[1] + ')', none[0] === 'ok' && /has no firewall/.test(none[1]));
    await browser.close();
    noHosts();
    execSync(VM + " 'sh /root/signed/signed-jobs-setup.sh confirm-stop || true; rm -f /var/db/daemoxcp-mail/provider-firewall.json' </dev/null");
    console.log('\n' + (failed === 0 ? 'ALL OK' : failed + ' CHECKS FAILED'));
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
