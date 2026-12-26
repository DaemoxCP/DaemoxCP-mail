// Every text of the panel readable, in the light theme and in the dark one: the contrast of each text with what is
// behind it, measured in the browser on the real panel of the TEST VM, at least 4.5:1 (3:1 for large text), the
// minimum of WCAG 1.4.3 that the panel's template promises.
//
// The pages: the first-start page (the one shown while the panel has no administrator: read from the file the panel
// writes, with its stylesheets from the panel; it has no dark theme), the sign-in page, then every page of the sidebar,
// each in both themes (the admin's choice is left as it is: the theme follows the system, played by the browser). On
// each page what is hidden until a click is shown too: the collapsed sections, the tabs, every dialog (shown one at a
// time, measured inside), and the tables that only a read-only check fills (the services' users); everything that
// lights up under the pointer (buttons, links, list and menu items, the first rows of a table) is measured again there.
// The account page, reached from the header, too.
//
// A text is measured on its own colour against the colours behind it, composed up to the first opaque one; a
// background image or gradient behind it is said, not guessed. Disabled controls are left out (WCAG leaves them
// out), and so are texts hidden to the eye (visually-hidden) and the options of a select (drawn by the system).
//
// Through an SSH tunnel to the VM's port 2096 (self-signed certificate: errors ignored, for this test machine only);
// the panel's name resolved to the tunnel. Sign-in with a console code. It changes nothing on the panel.
//
// Usage:
//   ssh -i ~/.ssh/freebsd_test_vm -N -L 127.0.0.1:2096:127.0.0.1:2096 root@192.168.1.20 &
//   HOST=panel.rehearsal.test NODE_PATH=<playwright node_modules> node tests/contrast-browser-test.js
const { chromium } = require('playwright');
const { execSync } = require('child_process');
const HOST = process.env.HOST || '127.0.0.1';
// THEMES=light or THEMES=dark: one theme by itself, so that the two can run side by side
const BASE = 'https://' + HOST + ':2096';
const VM = 'ssh -i ' + process.env.HOME + '/.ssh/freebsd_test_vm -o IdentitiesOnly=yes -o ConnectTimeout=10 root@192.168.1.20';
let failed = 0;
const check = (what, ok) => { console.log((ok ? '  OK     ' : '  FAILED ') + what); if (!ok) failed++; };
const vm = cmd => execSync(VM + " '" + cmd + "'").toString().trim();

// Measures the texts under root (a selector; the whole page when null). Runs in the page.
function measure(rootSelector) {
    const root = rootSelector ? document.querySelector(rootSelector) : document.body;
    const parse = c => {
        const m = /^rgba?\(([^)]+)\)$/.exec(c.trim());
        if (!m) return null;
        const p = m[1].split(/[\s,\/]+/).filter(Boolean).map(Number);
        return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
    };
    const over = (top, below) => ({
        r: top.r * top.a + below.r * (1 - top.a), g: top.g * top.a + below.g * (1 - top.a),
        b: top.b * top.a + below.b * (1 - top.a), a: 1 });
    const lum = c => {
        const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
        return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
    };
    const hex = c => '#' + [c.r, c.g, c.b].map(v => Math.round(v).toString(16).padStart(2, '0')).join('');
    const name = el => el.tagName.toLowerCase() + (el.id ? '#' + el.id : '')
        + [...el.classList].slice(0, 3).map(c => '.' + c).join('');
    // What is behind el: the backgrounds from el up to the first opaque one, composed. A gradient gives one
    // background per colour it passes through (the text must read on each); a picture cannot be measured.
    function behind(el) {
        let stacks = [[]];
        for (let e = el; e; e = e.parentElement) {
            const s = getComputedStyle(e);
            const c = parse(s.backgroundColor);
            const img = s.backgroundImage;
            if (img && img !== 'none') {
                const stops = /url\(/.test(img) ? [] : (img.match(/rgba?\([^)]+\)/g) || []).map(parse).filter(Boolean);
                if (!stops.length) return { image: name(e) };
                stacks = stacks.flatMap(layers => stops.map(stop => [...layers, stop]));
                if (stops.every(stop => stop.a >= 1)) break;
            }
            if (c && c.a > 0) { stacks.forEach(layers => layers.push(c)); if (c.a >= 1) break; }
        }
        return { bgs: stacks.map(layers => {
            let bg = { r: 255, g: 255, b: 255, a: 1 };
            for (let i = layers.length - 1; i >= 0; i--) bg = over(layers[i], bg);
            return bg;
        }) };
    }
    function hiddenToTheEye(el) {
        for (let e = el; e; e = e.parentElement) {
            if (e.classList.contains('visually-hidden') || e.classList.contains('sr-only')) return true;
            const s = getComputedStyle(e);
            if (s.visibility === 'hidden' || s.display === 'none' || parseFloat(s.opacity) === 0) return true;
        }
        return false;
    }
    function disabled(el) {
        for (let e = el; e; e = e.parentElement) {
            if (e.matches(':disabled, [aria-disabled="true"], .disabled')) return true;
        }
        return false;
    }
    const seen = new Set(), bad = [], images = [];
    let measured = 0;
    // An element the page drew again meanwhile (a list refreshed by its script) is gone: nothing of it to measure
    if (!root) return { measured: 0, bad: [], images: [] };
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        if (!n.nodeValue.trim()) continue;
        const el = n.parentElement;
        if (!el || seen.has(el)) continue;
        seen.add(el);
        if (el.closest('option, script, style, noscript, template')) continue;
        const rects = el.getClientRects();
        if (!rects.length || ![...rects].some(r => r.width >= 2 && r.height >= 2)) continue;
        if (hiddenToTheEye(el) || disabled(el)) continue;
        const s = getComputedStyle(el);
        const fg = parse(s.color);
        let alpha = 1;
        for (let e = el; e; e = e.parentElement) alpha *= parseFloat(getComputedStyle(e).opacity);
        const b = behind(el);
        const text = n.nodeValue.trim().replace(/\s+/g, ' ').slice(0, 60);
        if (b.image) { images.push(name(el) + ' "' + text + '" on ' + b.image); continue; }
        if (!fg) { images.push(name(el) + ' "' + text + '": colour ' + s.color); continue; }
        let ratio = Infinity, shown = null, bg = null;
        for (const candidate of b.bgs) {
            const seenColour = over({ ...fg, a: fg.a * alpha }, candidate);
            const l1 = lum(seenColour), l2 = lum(candidate);
            const r = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
            if (r < ratio) { ratio = r; shown = seenColour; bg = candidate; }
        }
        const size = parseFloat(s.fontSize), bold = parseInt(s.fontWeight, 10) >= 700;
        const large = size >= 24 || (size >= 18.66 && bold);
        measured++;
        if (ratio < (large ? 3 : 4.5)) {
            bad.push({ where: name(el) + (el.parentElement ? ' in ' + name(el.parentElement) : ''), text,
                ratio: Math.round(ratio * 100) / 100, fg: hex(shown), bg: hex(bg), need: large ? 3 : 4.5 });
        }
    }
    return { measured, bad, images };
}

// Every visible button, link, list or menu item of the page (dialogs aside), and the first rows of each table that
// lights its rows (table-hover), under the pointer one at a time: their colours on hover measured as the others. The
// transitions (0.15 s) are waited out.
async function measureHover(page) {
    const n = await page.evaluate(() => {
        let i = 0;
        const mark = b => {
            const r = b.getBoundingClientRect();
            if (!b.dataset.contrastHover && r.width && r.height && !b.closest('.modal') && !b.disabled
                && getComputedStyle(b).visibility !== 'hidden') b.dataset.contrastHover = String(i++);
        };
        document.querySelectorAll('.btn, button, a[href], [role="button"], .list-group-item-action, .dropdown-item').forEach(mark);
        document.querySelectorAll('.table-hover > tbody').forEach(tb => [...tb.rows].slice(0, 3).forEach(mark));
        return i;
    });
    const all = { measured: 0, bad: [], images: [] };
    for (let i = 0; i < n; i++) {
        const sel = '[data-contrast-hover="' + i + '"]';
        try { await page.hover(sel, { timeout: 2000, force: true }); } catch (e) { continue; }
        await page.waitForTimeout(200);
        const r = await page.evaluate(measure, sel);
        all.measured += r.measured; all.bad.push(...r.bad); all.images.push(...r.images);
    }
    await page.mouse.move(0, 0);
    return all;
}

(async () => {
    const browser = await chromium.launch({ headless: true, channel: 'chrome', args: HOST === '127.0.0.1' ? [] : ['--host-resolver-rules=MAP ' + HOST + ' 127.0.0.1'] });
    let total = 0;
    const report = (label, r) => {
        total += r.measured;
        const sameColours = new Map();
        for (const b of r.bad) {
            const k = b.fg + ' on ' + b.bg + ' (' + b.ratio + ':1, needs ' + b.need + ')';
            if (!sameColours.has(k)) sameColours.set(k, []);
            sameColours.get(k).push(b.where + ' "' + b.text + '"');
        }
        check(label + ': ' + r.measured + ' texts, all readable', r.bad.length === 0);
        for (const [k, list] of sameColours) {
            console.log('           ' + k + ', ' + list.length + 'x:');
            for (const w of list.slice(0, 4)) console.log('             ' + w);
        }
        for (const i of r.images.slice(0, 3)) console.log('           (not measured: ' + i + ')');
    };
    try {
        for (const theme of (process.env.THEMES || 'light,dark').split(',')) {
            console.log('\n== The ' + theme + ' theme');
            const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 },
                locale: 'en-US', colorScheme: theme });
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', e => errors.push(String(e)));
            page.on('dialog', d => d.dismiss());
            // Whatever the admin chose, the theme measured is this one; nothing saved.
            const settle = async () => {
                await page.waitForLoadState('networkidle', { timeout: 30000 }).catch(() => {});
                await page.evaluate(t => document.documentElement.setAttribute('data-theme', t), theme);
                await page.waitForTimeout(400);
                return page.evaluate(() => document.documentElement.getAttribute('data-theme'));
            };

            if (theme === 'light') {
                const setup = vm('cat /home/panel/admin/setup.html');
                await page.goto(BASE + '/index');
                await page.setContent(setup.replace('<head>', '<head><base href="' + BASE + '/">'), { waitUntil: 'networkidle' });
                check('the first-start page with its stylesheets', await page.evaluate(() =>
                    [...document.styleSheets].filter(s => { try { return s.cssRules.length > 0; } catch (e) { return false; } }).length >= 3));
                report('  the first-start page', await page.evaluate(measure, null));
            }
            await page.goto(BASE + '/index');
            check('the sign-in page in the ' + theme + ' theme', await settle() === theme);
            report('  the sign-in page', await page.evaluate(measure, null));
            report('  the sign-in page, what lights up under the pointer', await measureHover(page));

            const code = vm('cd /home/panel && /usr/local/openjdk25/bin/java -jar daemoxcp-mail.jar --lang en --access-code 2>/dev/null')
                .match(/([0-9]{4} [0-9]{4} [0-9]{4})/)[1];
            await page.click('#linkConsole');
            await page.fill('#consoleCode', code);
            await page.click('#btnConsole');
            await page.waitForURL(u => !String(u).includes('/index'), { timeout: 30000 });
            await settle();
            const pages = await page.evaluate(() => [...new Set([...document.querySelectorAll('nav a[href^="/"], .sidebar a[href^="/"], aside a[href^="/"]')]
                .map(a => a.getAttribute('href').split('#')[0]).filter(h => h && h !== '/logout'))]);
            check('the sidebar\'s pages found (' + pages.length + ')', pages.length >= 10);
            // The pages reached from the header rather than the sidebar
            for (const extra of ['/account']) if (!pages.includes(extra)) pages.push(extra);

            for (const p of pages) {
                await page.goto(BASE + p);
                await settle();
                // The tables that only a read-only check fills.
                for (const b of await page.$$('[data-on-click="svcUsersLoad()"]')) {
                    if (await b.isVisible()) { await b.click(); await page.waitForTimeout(3000); }
                }
                // What a click would show: collapsed sections and tabs opened.
                await page.evaluate(() => {
                    document.querySelectorAll('.collapse:not(.show)').forEach(e => e.classList.add('show'));
                    document.querySelectorAll('.tab-pane:not(.active)').forEach(e => e.classList.add('show', 'active'));
                });
                report('  ' + p, await page.evaluate(measure, null));
                report('  ' + p + ', what lights up under the pointer', await measureHover(page));
                const modals = await page.evaluate(() => [...document.querySelectorAll('.modal[id]')].map(m => m.id));
                for (const id of modals) {
                    await page.evaluate(i => { const m = document.getElementById(i); m.classList.add('show'); m.style.display = 'block'; }, id);
                    report('  ' + p + ' #' + id, await page.evaluate(measure, '#' + id));
                    await page.evaluate(i => { const m = document.getElementById(i); m.classList.remove('show'); m.style.display = 'none'; }, id);
                }
            }
            check('no script error (' + errors.slice(0, 3).join(' | ') + ')', errors.length === 0);
            await context.close();
        }
    } finally {
        await browser.close();
    }
    console.log('\n' + total + ' texts measured');
    console.log(failed ? failed + ' FAILED' : 'ALL OK');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
