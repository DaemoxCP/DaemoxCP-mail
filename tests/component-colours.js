// Every component of Bootstrap in the panel's colours: each, in every state that has a colour, is put in the page's
// content, given the focus, and its computed styles read. It must have no blue of Bootstrap's own, its text must be readable
// (4.5 to 1), the edge of a field and its marks must be seen (3 to 1), and the chosen one of a list must not look like the
// others. Until 25/12/2026 a half-ticked box, a filling bar and a slider kept Bootstrap's blue, and in the dark theme the
// chosen entry of a menu was white on white, the chosen one of a list like the others, the arrow of a select dark on dark.
// The same file in DaemoxCP Web and DaemoxCP Mail.
// Created by Pietro Giuseppe D'Amico.
const PARTS = `<div id="stockColours">
<input type="checkbox" class="form-check-input" checked><input type="checkbox" class="form-check-input" data-half="1"><input type="radio" class="form-check-input" checked>
<div class="form-check form-switch"><input type="checkbox" class="form-check-input" data-off="1"></div><div class="form-check form-switch"><input type="checkbox" class="form-check-input" checked></div>
<input class="form-control"><select class="form-select"><option>1</option></select><input type="range" class="form-range">
<button class="btn btn-primary">a</button><button class="btn btn-primary active">a</button><button class="btn btn-outline-primary">a</button><button class="btn btn-outline-primary active">a</button><button class="btn btn-link">a</button><button class="btn-close"></button>
<div class="progress"><div class="progress-bar w-50">a</div></div>
<ul class="pagination"><li class="page-item active"><a class="page-link" href="#">1</a></li><li class="page-item"><a class="page-link" href="#">2</a></li></ul>
<div class="list-group"><button class="list-group-item list-group-item-action active">a</button><button class="list-group-item list-group-item-action">a</button></div>
<ul class="nav nav-pills"><li><a class="nav-link active" href="#">a</a></li><li><a class="nav-link" href="#">a</a></li></ul><ul class="nav nav-tabs"><li><a class="nav-link active" href="#">a</a></li></ul>
<div class="dropdown-menu show position-static"><a class="dropdown-item active" href="#">a</a><a class="dropdown-item" href="#">a</a></div>
<div class="accordion"><div class="accordion-item"><button class="accordion-button">a</button></div><div class="accordion-item"><button class="accordion-button collapsed">a</button></div></div>
<span class="text-bg-primary">a</span><span class="badge bg-primary">a</span><span class="text-primary">a</span><span class="border border-primary">a</span><div class="spinner-border text-primary"></div><a href="#">a</a>
<div class="alert alert-primary">a <a class="alert-link" href="#">a</a></div></div>`;

/** What is wrong with the components' colours on this page, a sentence each. Empty when nothing is. */
module.exports.componentFaults = page => page.evaluate(async html => {
    const main = document.querySelector('.main-content') || document.body;
    main.insertAdjacentHTML('beforeend', html);
    const box = document.getElementById('stockColours');
    box.querySelector('[data-half]').indeterminate = true;
    const BLUE = /(?:rgba?\()?\b(?:13, ?110, ?253|11, ?94, ?215|10, ?88, ?202|10, ?83, ?190|134, ?183, ?254|182, ?212, ?254|110, ?168, ?254|158, ?197, ?254|49, ?132, ?253)\b|(?:#|%23)(?:0d6efd|0b5ed7|0a58ca|0a53be|86b7fe|b6d4fe|6ea8fe|9ec5fe)/i;
    const found = new Set();
    const read = (el, part) => {
        const s = getComputedStyle(el, part);
        for (const p of s) if (!p.startsWith('--') && BLUE.test(s.getPropertyValue(p))) found.add((el.className || el.localName) + (part || '') + ': ' + p + ' ' + s.getPropertyValue(p).slice(0, 60));
    };
    for (const el of box.querySelectorAll('*')) {
        el.style.transition = 'none';
        for (const focus of [false, true]) {
            if (focus) el.focus({ preventScroll: true });
            for (const part of [null, '::before', '::after'].concat(el.type === 'range' ? ['::-webkit-slider-thumb'] : [])) read(el, part);
        }
    }
    document.activeElement.blur();
    // Colours as numbers, the ones laid over what is behind them, and how far apart two are (WCAG's contrast)
    const rgb = c => { const m = String(c).match(/[\d.]+/g).map(Number); return m.length < 4 ? [...m, 1] : m; };
    const behind = el => {
        const layers = [];
        for (let e = el; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c[3] > 0) layers.push(c); if (c[3] === 1) break; }
        return layers.reverse().reduce((under, c) => under.map((v, i) => v * (1 - c[3]) + c[i] * c[3]), [255, 255, 255]);
    };
    const light = c => c.slice(0, 3).map(v => v / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4).reduce((s, v, i) => s + v * [.2126, .7152, .0722][i], 0);
    const apart = (a, b) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + .05) / (y + .05); };
    const mark = (el, name) => { const m = getComputedStyle(el).backgroundImage.match(new RegExp(name + "='%23([0-9a-f]{6})'", 'i')); return m ? m[1].match(/../g).map(h => parseInt(h, 16)) : [128, 128, 128]; };
    const need = (el, what, a, b, least) => { const r = apart(a, b); if (r < least) found.add((el.className || el.localName) + ': ' + what + ' ' + r.toFixed(1) + ' to 1'); };
    for (const el of box.querySelectorAll('*')) {
        if ([...el.childNodes].some(n => n.nodeType === 3 && n.data.trim())) need(el, 'its text', rgb(getComputedStyle(el).color), behind(el), 4.5);
        if (el.matches('.form-control, .form-select, .form-check-input')) need(el, 'its edge', rgb(getComputedStyle(el).borderTopColor), behind(el.parentElement), 3);
        if (el.matches('.form-select')) need(el, 'its arrow', mark(el, 'stroke'), behind(el), 3);
        if (el.matches('[data-off]')) need(el, 'its knob', mark(el, 'fill'), behind(el), 3);
        const other = el.matches('.active:not(.btn, .page-item)') && (el.nextElementSibling || (el.parentElement.nextElementSibling || el).firstElementChild);
        if (other && other !== el && String(behind(el)) === String(behind(other))) found.add(el.className + ': the chosen one looks like the others');
    }
    box.remove();
    return [...found];
}, PARTS);
