// Every notice says what it is: looks, in the scripts of every page, for the calls of panelSay that fix the kind of
// words that depend on how it went ("Done" in red, a refusal in blue). The kind must come from the answer: panelSayAnswer
// or panelSayResult, a branch taken after looking at the answer, or the mark the words begin with, which panelSay reads.
// It reads the sources, so it needs neither a browser nor the panel. THE SAME FILE in DaemoxCP Web and DaemoxCP Mail.
//
// Usage: node tests/notice-kinds.js [folder of the sources]
const fs = require('fs');
const path = require('path');
const root = process.argv[2] || path.join(__dirname, '..', 'src', 'main', 'resources');
const KINDS = /^\s*'(success|danger|warning|info)'\s*,([\s\S]*)$/;
const files = [];
(function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const f = path.join(d, e.name);
        if (e.isDirectory()) { if (!/^(vendor|cm|fa|lang)$/.test(e.name)) walk(f); } else if (/\.(js|html)$/.test(e.name)) files.push(f);
    }
})(root);

// The arguments of each call of name, up to its closing bracket: quotes and nested brackets are followed.
function* calls(text, name) {
    const find = new RegExp('(?<![\\w.$])' + name + '\\(', 'g');
    for (let m = find.exec(text); m; m = find.exec(text)) {
        let depth = 1, quote = null, i = m.index + m[0].length;
        const start = i;
        for (; i < text.length && depth; i++) {
            const c = text[i];
            if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; }
            else if (c === "'" || c === '"' || c === '`') quote = c;
            else if (c === '(' || c === '[' || c === '{') depth++;
            else if (c === ')' || c === ']' || c === '}') depth--;
        }
        yield { at: m.index, args: text.slice(start, i - 1) };
    }
}

// What the script does between the answer (the last .then or await before it) and the notice.
function sinceAnswer(text, at) {
    const before = text.slice(0, at);
    return before.slice(Math.max(before.lastIndexOf('.then('), before.lastIndexOf('await '), 0));
}

let looked = 0, wrong = 0;
for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    for (const { at, args } of calls(text, 'panelSay')) {
        const m = KINDS.exec(args);
        if (!m) continue;
        looked++;
        const [, kind, words] = m;
        if (/\\u2713|\\u2717|[\u2713\u2717]/.test(words)) continue;               // the mark says the kind
        let why = '';
        if (/\.(success|ok)\s*\?/.test(words)) why = 'the words depend on the outcome, the kind does not';
        else if (/\b\w+\.message\b/.test(words) && !/\b(e|err|ex|error)\.message\b/.test(words)
                && !/success|error|\bok\b|catch|else|failed|status|done|panelRefused/.test(sinceAnswer(text, at)))
            why = 'the answer\'s words said without looking at how it went';
        if (!why) continue;
        wrong++;
        console.log('  ERROR    ' + path.relative(root, f) + ':' + text.slice(0, at).split('\n').length + ' ' + kind + ': ' + why);
    }
}
if (!looked) { console.log('  ERROR    no notice found under ' + root + ': I looked at nothing'); process.exit(1); }
if (!wrong) console.log('  OK       the ' + looked + ' notices of a fixed kind say words of that kind');
process.exit(wrong ? 1 : 0);
