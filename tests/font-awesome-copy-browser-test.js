// The panel's Font Awesome brands font in Chromium (18/12/2026): it no longer draws the brand icon of U+E861.
// The font is loaded from src/main/resources/fa/webfonts, and three characters are drawn with it alone: U+E861, U+E862
// (a code with no icon in Font Awesome 7.3.1) and U+F09B (GitHub). A code the font has no drawing for falls back to
// the same box as any other such code, so U+E861 must come out exactly as U+E862, and GitHub must not (the check
// would mean nothing if the font were not loaded). With the stock font U+E861 draws its icon and the test fails.
//
// Usage (from the project root): NODE_PATH=$(npm root -g) node tests/font-awesome-copy-browser-test.js
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const font = path.join(__dirname, '..', 'src', 'main', 'resources', 'fa', 'webfonts', 'fa-brands-400.woff2');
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
        if (p === '/brands.woff2') return route.fulfill({ status: 200, contentType: 'font/woff2', body: fs.readFileSync(font) });
        return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><title>font</title>' });
    });
    await page.goto('http://panel.test/');
    // Arrays, not objects: the browser tests' object keys are the server's names (MockKeysTest).
    const [loaded, pictures] = await page.evaluate(async () => {
        const face = new FontFace('PanelBrands', 'url(/brands.woff2)');
        document.fonts.add(await face.load());
        const draw = ch => {
            const c = document.createElement('canvas');
            c.width = 96; c.height = 96;
            const g = c.getContext('2d');
            g.fillStyle = '#fff'; g.fillRect(0, 0, 96, 96);
            g.fillStyle = '#000'; g.font = '64px PanelBrands'; g.textBaseline = 'middle';
            g.fillText(ch, 8, 48);
            return [g.measureText(ch).width, c.toDataURL()];
        };
        return [face.status, ['\ue861', '\ue862', '\uf09b'].map(draw)];
    });
    const [e861, e862, github] = pictures;
    check('the font loaded in Chromium (' + loaded + ')', loaded === 'loaded');
    check('GitHub drawn by the font, unlike a code without an icon', github[1] !== e862[1]);
    check('U+E861 drawn exactly as a code without an icon: the font has no drawing for it (widths ' + e861[0].toFixed(1)
        + ' and ' + e862[0].toFixed(1) + ')', e861[1] === e862[1] && e861[0] === e862[0]);
    await browser.close();
    console.log(failures === 0 ? '\nAll checks passed.' : '\n' + failures + ' CHECKS FAILED');
    process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
