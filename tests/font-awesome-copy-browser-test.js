// The panel's Font Awesome copy in Chromium (18/12/2026): no class of its style sheet gives the brand icon of U+E861,
// the one icon the panel leaves out. The fonts are the stock ones, byte for byte (FontAwesomeCopyTest checks them: the
// fonts are under the SIL OFL with the Reserved Font Name "Font Awesome", which a modified font may not carry), so the
// drawing is still inside fa-brands-400.woff2: what matters is that nothing in the panel can show it.
// The style sheet and the fonts are loaded from src/main/resources/fa as the panel serves them, every rule's --fa is
// read through the browser's own CSSOM, and GitHub's class must still draw its icon with the brands font (the check
// would mean nothing if the sheet or the font were not loaded). With the stock all.min.css the test fails.
//
// Usage (from the project root): NODE_PATH=$(npm root -g) node tests/font-awesome-copy-browser-test.js
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const fa = path.join(__dirname, '..', 'src', 'main', 'resources', 'fa');
let failures = 0;
function check(what, ok) {
    console.log((ok ? '  OK     ' : '  FAILED ') + what);
    if (!ok) failures++;
}

(async () => {
    const browser = await chromium.launch({ executablePath: '/opt/pw-browsers/chromium-1194/chrome-linux/chrome' }).catch(() => chromium.launch());
    const page = await browser.newPage();
    await page.route('http://panel.test/**', route => {
        const p = new URL(route.request().url()).pathname;
        if (p.startsWith('/fa/')) {
            const file = path.join(fa, p.slice('/fa/'.length));
            if (!file.startsWith(fa + path.sep) || !fs.existsSync(file)) return route.fulfill({ status: 404, body: '' });
            const type = file.endsWith('.css') ? 'text/css; charset=utf-8' : file.endsWith('.woff2') ? 'font/woff2' : 'application/octet-stream';
            return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(file) });
        }
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8',
            body: '<!doctype html><title>icons</title><link rel="stylesheet" href="/fa/css/all.min.css"><i class="fab fa-github" id="github"></i>' });
    });
    await page.goto('http://panel.test/');
    // Arrays, not objects: the browser tests' object keys are the server's names (MockKeysTest).
    const [withFa, giving, githubContent, fontLoaded, drawnDiffers] = await page.evaluate(async () => {
        await document.fonts.load('64px "Font Awesome 7 Brands"', '\uf09b');
        await document.fonts.ready;
        let withFa = 0;
        const giving = [];
        const walk = rules => {
            for (const r of rules) {
                if (r.cssRules) walk(r.cssRules);
                if (!r.style) continue;
                const v = r.style.getPropertyValue('--fa').trim();
                if (!v) continue;
                withFa++;
                if (v.toLowerCase().includes('\\e861') || v.includes('\ue861')) giving.push(r.selectorText);
            }
        };
        for (const sheet of document.styleSheets) walk(sheet.cssRules);
        const githubContent = getComputedStyle(document.getElementById('github'), '::before').content;
        const draw = ch => {
            const c = document.createElement('canvas');
            c.width = 96; c.height = 96;
            const g = c.getContext('2d');
            g.fillStyle = '#fff'; g.fillRect(0, 0, 96, 96);
            g.fillStyle = '#000'; g.font = '64px "Font Awesome 7 Brands"'; g.textBaseline = 'middle';
            g.fillText(ch, 8, 48);
            return c.toDataURL();
        };
        return [withFa, giving, githubContent, document.fonts.check('64px "Font Awesome 7 Brands"', '\uf09b'), draw('\uf09b') !== draw('\ue862')];
    });
    check('the style sheet loaded: ' + withFa + ' rules give an icon (--fa)', withFa > 1000);
    check('the brands font loaded in Chromium, and it draws GitHub unlike a code without an icon', fontLoaded && drawnDiffers);
    check('GitHub\'s class still gives its icon (U+F09B)', githubContent.includes('\uf09b'));
    check('no class gives U+E861' + (giving.length ? ': ' + giving.join(', ') : ''), giving.length === 0);
    await browser.close();
    console.log(failures === 0 ? '\nAll checks passed.' : '\n' + failures + ' CHECKS FAILED');
    process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
