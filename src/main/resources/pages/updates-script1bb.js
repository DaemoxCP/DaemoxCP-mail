
// ---------- Python migration ----------
// ---------- leftovers of the old Python family ----------
async function pyLeftovers() {
    const el = document.getElementById('py-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.lookingLeftovers')) + '';
    const r = await updApi('python_leftovers');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    if (r.nothing) { el.innerHTML = '<div class="alert alert-success py-2 mb-0">' + updEsc(r.note) + '</div>'; return; }
    let h = '<p class="small text-muted mb-2">' + t('up.pyLeftIntro.html') + '</p>'
          + '<div class="table-responsive"><table class="table table-sm align-middle mb-2"><thead><tr>'
          + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colVersion')) + '</th><th scope="col" class="text-end">KB</th><th scope="col">' + escHtml(t('set.colState')) + '</th></tr></thead><tbody>';
    let free = 0;
    (r.detail || []).forEach(d => {
        if (d.free) free++;
        h += '<tr class="upd-cell"><td><code>' + updEsc(d.name) + '</code></td><td>' + updEsc(d.version) + '</td>'
           + '<td class="text-end">' + updEsc(d.kb) + '</td><td>'
           + (d.free ? '<span class="badge upd-badge-ok">' + escHtml(t('up.canRemove')) + '</span>'
                       : '<span class="badge upd-badge-warn">' + escHtml(t('up.requiredBy', { list: (d.heldBackBy || []).join(', ') })) + '</span>')
           + '</td></tr>';
    });
    h += '</tbody></table></div>';
    // Who names the old interpreter among what REMAINS: it is what pkg does not know.
    const refEl = r.references || {};
    const prob = refEl.issues || [];
    h += '<h6 class="mt-3 mb-1">' + escHtml(t('up.whoRefsOld')) + '</h6>'
       + '<p class="small text-muted mb-2">' + t('up.refsExamined.html', { n: updEsc(refEl.reviewed || 0), gone: updEsc((refEl.harmless || []).length) }) + '</p>';
    const quoteList = refEl.quotes || [];
    if (quoteList.length) {
        h += '<div class="alert alert-secondary py-2 small mb-2">' + t('up.citations.html', { n: quoteList.length }) + ' '
           + quoteList.map(x => '<code>' + updEsc(x.file) + '</code>').join(' ') + '</div>';
    }
    if (prob.length === 0) {
        h += '<div class="alert alert-success py-2">' + t('up.noOldRefs.html') + '</div>';
    } else {
        h += '<div class="alert alert-danger py-2"><strong>' + escHtml(tn('up.oldRefs', prob.length)) + '</strong> '
           + escHtml(t('up.oldRefsBlock')) + '</div>'
           + '<div class="table-responsive"><table class="table table-sm mb-2"><thead><tr>'
           + '<th scope="col">' + escHtml(t('up.colFileLine')) + '</th><th scope="col">' + escHtml(t('up.colBelongs')) + '</th></tr></thead><tbody>';
        prob.forEach(x => { h += '<tr class="upd-cell"><td><code>' + updEsc(x.file) + '</code>'
           + (x.line ? '<br><span class="small text-muted">' + updEsc(x.line) + '</span>' : '')
           + '</td><td>' + updEsc(x.owner) + '</td></tr>'; });
        h += '</tbody></table></div>';
    }
    h += (free > 0 && prob.length === 0)
       ? '<button class="btn btn-warning" data-on-click="pyLeftoversGo()"><i class="fas fa-broom me-1" aria-hidden="true"></i>' + escHtml(tn('up.removeFree', free)) + '</button>'
       : (free === 0
          ? '<div class="alert alert-info py-2 mb-0">' + escHtml(t('up.noneFree')) + '</div>'
          : '');
    el.innerHTML = h;
}
