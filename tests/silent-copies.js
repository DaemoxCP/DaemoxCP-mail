// A copy the browser does not let the panel make must be said: whoever pastes afterwards would paste what was copied before,
// a password or a key perhaps. Looks, in the scripts of every page, for each writeText and for what is done when it fails:
// a catch with something in it, or the second function of then. It reads the sources: neither a browser nor the panel.
// THE SAME FILE in DaemoxCP Web and DaemoxCP Mail.
//
// Usage: node tests/silent-copies.js [folder of the sources]
const fs = require('fs');
const path = require('path');
const root = process.argv[2] || path.join(__dirname, '..', 'src', 'main', 'resources');
const files = [];
(function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const f = path.join(d, e.name);
        if (e.isDirectory()) { if (!/^(vendor|cm|fa|lang)$/.test(e.name)) walk(f); } else if (/\.(js|html)$/.test(e.name)) files.push(f);
    }
})(root);

/** What follows the opening bracket at i, up to the one that closes it. */
function within(text, i) {
    let depth = 1, j = i;
    for (; j < text.length && depth; j++) if ('([{'.includes(text[j])) depth++; else if (')]}'.includes(text[j])) depth--;
    return { text: text.slice(i, j - 1), end: j };
}

/** Is the failure of the copy at i (just after "writeText(") seen to? */
function seenTo(text, i) {
    const waited = /await\s+navigator\.clipboard\.writeText\($/.test(text.slice(0, i));
    let at = within(text, i).end;
    if (waited) {
        // In a try: its catch comes before the next function.
        const rest = text.slice(at, at + 1500), next = rest.search(/\n\s*(async )?function /), here = next < 0 ? rest : rest.slice(0, next);
        const m = /\}\s*catch\s*(\([^)]*\))?\s*\{/.exec(here);
        return !!m && within(here, m.index + m[0].length).text.trim() !== '';
    }
    for (let m = /^\s*\.(then|catch)\(/.exec(text.slice(at)); m; m = /^\s*\.(then|catch)\(/.exec(text.slice(at))) {
        const inside = within(text, at + m[0].length);
        if (m[1] === 'catch' && !/^\s*(\(\w*\)|\w+)\s*=>\s*\{\s*\}\s*$/.test(inside.text)) return true;
        if (m[1] === 'then' && /[})\w]\s*,\s*[\w(]/.test(inside.text.slice(inside.text.lastIndexOf('}')))) return true;
        at = inside.end;
    }
    return false;
}

let looked = 0, wrong = 0;
for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    for (let i = text.indexOf('clipboard.writeText('); i >= 0; i = text.indexOf('clipboard.writeText(', i + 1)) {
        looked++;
        if (seenTo(text, i + 'clipboard.writeText('.length)) continue;
        wrong++;
        console.log('  ERROR    ' + path.relative(root, f) + ':' + text.slice(0, i).split('\n').length + ' a copy that fails and says nothing (panelCopy says it)');
    }
}
if (!looked) { wrong++; console.log('  ERROR    no copy found: this check looks for the wrong thing'); }
console.log(wrong ? wrong + ' ERRORS' : 'silent copies: none, of ' + looked);
process.exit(wrong ? 1 : 0);
