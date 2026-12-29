// A text that sends to a button or a card calls it by its name of today: every name between quotes, in the texts of both
// languages, must be the text of something that the panel shows now. A button renamed, moved or removed leaves behind
// the sentences that send to it, and who reads them looks for a button that is not there.
// The README of each language too: there a name of the panel is in *italics*.
// The names that are not the panel's (another program's, an example) are in named-buttons.txt, one per line.
// It reads the sources, so it needs neither a browser nor the panel. THE SAME FILE in DaemoxCP Web and DaemoxCP Mail.
//
// Usage: node tests/named-buttons.js
const fs = require('fs');
const path = require('path');
const main = path.join(__dirname, '..', 'src', 'main');
let sources = '';
(function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const f = path.join(d, e.name);
        if (e.isDirectory()) { if (!/^(vendor|cm|fa|lang)$/.test(e.name)) walk(f); } else if (/\.(js|html|java|sh)$/.test(e.name)) sources += '\n' + fs.readFileSync(f, 'utf8');
    }
})(main);
const words = new Set(sources.match(/[A-Za-z]\w*(?:\.[\w-]+)+/g));
// Keys put together while running: t('uc.kind.' + kind).
const beginnings = [...new Set([...sources.matchAll(/['"`]([A-Za-z]\w*(?:\.[\w-]+)*\.[\w-]*)(?:['"]\s*\+|\$\{)/g)].map(m => m[1]))];
const live = k => words.has(k) || words.has(k.replace(/\.(one|other|few|many|html)$/, '')) || beginnings.some(b => k.startsWith(b));

const plain = s => s.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim().replace(/[.:…]+$/, '').trim();
const QUOTED = /«([^»]+)»|“([^”]+)”|"([^"]+)"|(?<![\w’'])'([^']+)'(?![\w’'])/g;
const others = new Set(fs.readFileSync(path.join(__dirname, 'named-buttons.txt'), 'utf8').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(plain));
let looked = 0, wrong = 0;
for (const lang of fs.readdirSync(path.join(main, 'resources', 'lang')).filter(f => f.endsWith('.json')).sort()) {
    const texts = Object.entries(JSON.parse(fs.readFileSync(path.join(main, 'resources', 'lang', lang), 'utf8')))
        .filter(([k, v]) => typeof v === 'string' && live(k));
    const names = new Set(texts.map(([, v]) => plain(v)));
    // "Remove {pkg}" is called "Remove openssl": but the text around the value must be a name by itself.
    const filled = [...names].filter(n => /\{\w+\}/.test(n) && n.length < 60 && /^\p{Lu}\p{L}{3}/u.test(n)).map(n => new RegExp('^' + n.split(/\{\w+\}/)
        .map(p => p.replace(/[.*+?^$()|[\]\\{}]/g, '\\$&')).join('.+') + '$'));
    const known = n => names.has(n) || others.has(n) || filled.some(f => f.test(n)) || [...names].some(x => x.startsWith(n + ' {') || x.startsWith(n + ' (') || x.startsWith(n + ':') || x.startsWith(n + ','));
    const file = lang === 'en.json' ? 'README.md' : 'README.' + lang.replace('.json', '.md');
    const readme = !fs.existsSync(path.join(__dirname, '..', file)) ? '' : fs.readFileSync(path.join(__dirname, '..', file), 'utf8').replace(/```[\s\S]*?```/g, m => m.replace(/[^\n]/g, ''));
    // The parts of the README itself: a heading, or the bold words a paragraph begins with.
    const headings = [...readme.matchAll(/^#+ (.*)$|\*\*([^*]+)\*\*/gm)].map(m => plain(m[1] || m[2]));
    const part = name => headings.some(h => h === name || h.startsWith(name + ':') || h.startsWith(name + ','));
    for (const [key, value] of texts)
        for (const m of value.replace(/<[^>]+>/g, '').matchAll(QUOTED)) {
            const name = plain(m.slice(1).find(Boolean));
            // The name of a button begins with a capital letter and is short; the rest are commands, values, quotations.
            if (!/^\p{Lu}[\p{L}’']+/u.test(name) || name.length > 60 || /[{}=<>/_]/.test(name)) continue;
            looked++;
            // A text of the panel may send to a part of the README, by its name there.
            if (known(name) || (value.includes('README') && part(name))) continue;
            wrong++;
            console.log('  ERROR    ' + lang + ' ' + key + ' names "' + name + '": nothing on the pages is called so');
        }
    for (const m of readme.replace(/`[^`\n]*`/g, '').matchAll(/(?<![*\w])\*([^*\s](?:[^*]{0,58}[^*\s])?)\*(?![*\w])/g)) {
        const name = plain(m[1]);
        if (!/^\p{Lu}[\p{L}’']+/u.test(name)) continue;
        looked++;
        if (known(name) || part(name)) continue;
        wrong++;
        console.log('  ERROR    ' + file + ' names "' + name + '": nothing on the pages is called so');
    }
}
console.log(wrong ? wrong + ' NAMES OF BUTTONS OR CARDS THAT ARE NOT THERE' : '  OK       every button and card is called by its name (' + looked + ' names)');
process.exit(wrong ? 1 : 0);
