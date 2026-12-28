// ================= the packages overview =================
// A single table: installed and catalogue version, vulnerabilities with the verdict
// on the fix, lock, and on every row the buttons to act. It loads by itself.

/* The verdict on the vulnerability, in one word and a color. */
function pkVulnBadge(v) {
    if (!v) return '<span class="text-muted small">' + escHtml(t('pkgs.noVuln')) + '</span>';
    const m = { 'fixed-by-upgrade': ['bg-warning text-dark', 'pkgs.v.fixable'],
                'upgrade-not-enough': ['bg-danger', 'pkgs.v.notEnough'],
                'fix-outside-branch': ['bg-danger', 'pkgs.v.outOfBranch'],
                'fix-not-stated': ['bg-danger', 'pkgs.v.unknown'],
                'no-fix': ['bg-danger', 'pkgs.v.noFix'] }[v.verdict] || ['bg-secondary', 'pkgs.v.unknown'];
    return '<span class="badge ' + m[0] + '"><i class="fas fa-bug me-1" aria-hidden="true"></i>' + escHtml(t(m[1])) + '</span>';
}

/* The details of a row: the reason for the vulnerability, the CVEs, the warning. */
function pkDetails(p) {
    let h = '';
    if (p.vuln) {
        h += '<div class="small mb-1">' + escHtml(p.vuln.explanation || '') + '</div>';
        (p.vuln.issues || []).forEach(x => {
            const url = String(x.url || '');
            const cves = (x.cve || []).join(', ') || 'VuXML';
            h += '<div class="small">' + (url.indexOf('https://') === 0
                    ? '<a href="' + escHtml(url) + '" target="_blank" rel="noopener noreferrer">' + escHtml(cves) + '</a>'
                    : '<code>' + escHtml(cves) + '</code>') + ' &mdash; ' + escHtml(x.description || '') + '</div>';
        });
    }
    if (p.advisory && p.advisory.text) h += '<div class="small mt-1"><i class="fas fa-circle-info me-1" aria-hidden="true"></i>' + escHtml(p.advisory.text) + '</div>';
    if (p.whyNot) h += '<div class="small mt-1 text-danger"><i class="fas fa-hand me-1" aria-hidden="true"></i>' + escHtml(p.whyNot) + '</div>';
    if (p.panelRestart) h += '<div class="small mt-1 text-warning"><i class="fas fa-rotate me-1" aria-hidden="true"></i>' + escHtml(p.panelRestart) + '</div>';
    return h;
}

// By default only the packages that ask for something are shown: an update, a vulnerability, a
// mail server package without protection (finding 193). The others, on request.
let pkShowAll = false, pkLast = null;

function pkNeedsAttention(p) { return p.update || !!p.vuln || (p.stack && !p.locked); }

function pkToggleAll() {
    pkShowAll = !pkShowAll;
    const b = document.getElementById('pk-all'), label = document.getElementById('pk-all-label');
    if (b) b.setAttribute('aria-pressed', String(pkShowAll));
    if (label) label.textContent = pkShowAll ? t('pkgs.showAttention') : t('pkgs.showAllShort');
    if (pkLast) pkRender(pkLast);
}

async function pkOverview() {
    const el = document.getElementById('pk-body');
    if (!el) return;
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.loading'));
    // The retry below is whoever asked this read: the page's own when the page asked it (head.html).
    const again = panelKeepMark(pkOverview);
    let r;
    try { r = await updApi('packages_overview'); }
    catch (e) { r = { success: false, error: t('common.networkError', { message: e.message }) }; }
    // Another read of the page is in progress: we retry shortly instead of showing an error.
    if (!r.success && r.error === t('up.busy')) { setTimeout(again, 1500); return; }
    // "Update the server" uses this read instead of redoing it (finding 186): it is the heaviest.
    document.dispatchEvent(new CustomEvent('upd:packages', { detail: r }));
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 small mb-0">' + escHtml(r.error || t('common.unknownError')) + '</div>'; return; }
    pkLast = r;
    pkRender(r);
}

function pkRender(r) {
    const el = document.getElementById('pk-body');
    const s = r.summary || {};
    const proc = r.procedures || {};
    const shown = (r.packages || []).filter(p => pkShowAll || pkNeedsAttention(p));
    let h = '<div class="d-flex flex-wrap gap-1 mb-2">'
          + '<span class="badge ' + (s.updates ? 'bg-primary' : 'bg-success') + '">' + escHtml(tn('pkgs.sum.updates', s.updates || 0)) + '</span>'
          + (typeof s.vulnerable !== 'number' ? ''   // not read: the notice below says it, never 0 in green
              : '<span class="badge ' + (s.vulnerable ? 'bg-danger' : 'bg-success') + '">' + escHtml(tn('pkgs.sum.vulnerable', s.vulnerable)) + '</span>')
          + (s.fixable ? '<span class="badge bg-warning text-dark">' + escHtml(tn('pkgs.sum.fixable', s.fixable)) + '</span>' : '')
          + '<span class="badge bg-secondary"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(tn('pkgs.sum.locked', s.locked || 0)) + '</span></div>';
    if (s.panelRestart) h += '<div class="alert alert-warning py-2 small"><i class="fas fa-rotate me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.panelRestart')) + '</div>';
    if (r.catalogError) h += '<div class="alert alert-danger py-2 small">' + escHtml(t('pkgs.catalogError', { error: r.catalogError })) + '</div>';
    if (r.vulnError) h += '<div class="alert alert-secondary py-2 small">' + escHtml(t('pkgs.vulnError', { error: r.vulnError })) + '</div>';
    if (s.stackUnlocked > 0) {
        h += '<div class="alert alert-warning py-2 small d-flex flex-wrap align-items-center gap-2"><span><i class="fas fa-lock-open me-1" aria-hidden="true"></i>'
           + escHtml(tn('pkgs.stackUnlocked', s.stackUnlocked)) + '</span>'
           + '<button type="button" class="btn btn-sm btn-success" data-on-click="updLockAll(true)"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.bulk.lockAll')) + '</button></div>';
    }
    h += '<div class="table-responsive"><table class="table table-cards table-sm align-middle mb-2 pk-table"><caption class="visually-hidden">' + escHtml(t('pkgs.tablePackages')) + '</caption><thead class="table-light"><tr>'
       + '<th scope="col">' + escHtml(t('pkgs.colPackage')) + '</th><th scope="col">' + escHtml(t('pkgs.colInstalled')) + '</th><th scope="col">' + escHtml(t('pkgs.colAvailable')) + '</th>'
       + '<th scope="col">' + escHtml(t('pkgs.colSecurity')) + '</th><th scope="col">' + escHtml(t('pkgs.colLock')) + '</th><th scope="col"><span class="visually-hidden">' + escHtml(t('up.colAction')) + '</span></th></tr></thead><tbody>';
    shown.forEach((p, i) => {
        const detailInfo = pkDetails(p);
        let actionItems = '';
        // Updates are done from the "Packages" row above, one step at a time (finding 202): here
        // no button that repeats it. We only say so when a package has its own procedure (the panel's
        // Java, Roundcube: their row in "Update the server") or is held back, with the reason in the details.
        const own = p.javaFlow || (proc.roundcube && p.name === proc.roundcubePackage);
        if (p.update && own) {
            actionItems += '<span class="badge bg-info text-dark me-1 mb-1">' + escHtml(t('pkgs.ownProcedure')) + '</span>';
        } else if (p.update && !p.canUpdate) {
            actionItems += '<span class="badge bg-secondary me-1 mb-1">' + escHtml(t('pkgs.heldBack')) + '</span>';
        }
        actionItems += '<button type="button" class="btn btn-sm btn-outline-secondary mb-1 text-nowrap" data-pkg="' + escHtml(p.name) + '" data-lock="' + (p.locked ? '0' : '1') + '" data-on-click="pkLock(this.dataset.pkg, this.dataset.lock === \'1\')">'
                + '<i class="fas ' + (p.locked ? 'fa-lock-open' : 'fa-lock') + ' me-1" aria-hidden="true"></i>' + escHtml(p.locked ? t('pkgs.unlock') : t('pkgs.lock')) + '</button>';
        h += '<tr class="upd-cell' + (p.vuln ? ' table-danger' : '') + '">'
           + '<td data-label="' + escHtml(t('pkgs.colPackage')) + '"><code>' + escHtml(p.name) + '</code>'
           + (p.role ? '<div class="small text-muted">' + escHtml(p.role) + '</div>' : '')
           + (p.inUse ? '<span class="badge bg-info text-dark">' + escHtml(p.inUse) + '</span>' : '') + '</td>'
           + '<td data-label="' + escHtml(t('pkgs.colInstalled')) + '" class="small">' + escHtml(p.installed) + '</td>'
           + '<td data-label="' + escHtml(t('pkgs.colAvailable')) + '" class="small">' + (p.update ? '<strong>' + escHtml(p.available) + '</strong>'
                + (p.majorJump ? ' <span class="badge bg-danger">' + escHtml(t('pkgs.majorJump')) + '</span>' : '')
                : '<span class="text-muted">' + escHtml(t('pkgs.upToDate')) + '</span>') + '</td>'
           + '<td data-label="' + escHtml(t('pkgs.colSecurity')) + '">' + pkVulnBadge(p.vuln)
           + (detailInfo ? ' <button type="button" class="btn btn-link btn-sm p-0 ms-1 align-baseline" aria-expanded="false" aria-controls="pk-det-' + i + '" data-on-click="pkDetail(this, ' + i + ')"><i class="fas fa-circle-info me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.details')) + '</button>' : '') + '</td>'
           + '<td data-label="' + escHtml(t('pkgs.colLock')) + '"><span class="badge ' + (p.locked ? 'bg-success' : 'bg-warning text-dark') + '"><i class="fas '
           + (p.locked ? 'fa-lock' : 'fa-lock-open') + ' me-1" aria-hidden="true"></i>' + escHtml(p.locked ? t('pkgs.locked') : t('pkgs.unlocked')) + '</span></td>'
           + '<td data-label="' + escHtml(t('up.colAction')) + '" class="text-end">' + actionItems + '</td></tr>';
        if (detailInfo) h += '<tr id="pk-det-' + i + '" hidden><td colspan="6" class="small">' + detailInfo + '</td></tr>';
    });
    h += '</tbody></table></div>';
    if (!shown.length) {
        // Nothing to do: the empty table would say nothing, the sentence does.
        h = h.substring(0, h.indexOf('<div class="table-responsive">'));
        h += '<p class="small mb-2"><i class="fas fa-circle-check text-success me-1" aria-hidden="true"></i>'
           + escHtml(tn('pkgs.allQuiet', (r.packages || []).length)) + '</p>';
    }
    if ((r.others || []).length) {
        h += '<details class="small"><summary>' + escHtml(tn('pkgs.others', r.others.length)) + '</summary>'
           + '<p class="text-muted mt-2 mb-1">' + escHtml(t('pkgs.othersHint')) + '</p><ul class="mb-0">'
           + r.others.map(o => '<li><code>' + escHtml(o.name) + '</code> ' + escHtml(o.installed) + ' &rarr; ' + escHtml(o.available) + '</li>').join('')
           + '</ul></details>';
    }
    el.innerHTML = h;
}

function pkDetail(btn, i) {
    const row = document.getElementById('pk-det-' + i);
    if (!row) return;
    row.hidden = !row.hidden;
    btn.setAttribute('aria-expanded', String(!row.hidden));
}


async function pkLock(name, lock) {
    const el = document.getElementById('pk-result');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(lock ? t('up.locking') : t('up.unlocking'));
    const r = await updApi('packages_lock', { lock: lock, package: name });
    el.innerHTML = r.success
        ? '<div class="small text-success">' + escHtml((r.output || '').trim()) + '</div>'
        : '<div class="small text-danger">' + escHtml(r.error || t('common.unknownError')) + '</div>';
    pkOverview();
}

// ---------- updating a package, in a dialog ----------
let pkUpd = { name: '', signature: '', job: '' };

function pkUpdModal() { return bootstrap.Modal.getOrCreateInstance(document.getElementById('pkUpdModal')); }

async function pkUpdOpen(name) {
    pkUpd = { name: name, signature: '', job: '' };
    panelIconText(document.getElementById('pkUpdTitle'), 'fa-box', t('pkgs.m.title', { name: name }));
    const body = document.getElementById('pkUpdBody');
    body.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.planning'));
    ['pkUpdConfirm', 'pkUpdProgress', 'pkUpdLog'].forEach(id => document.getElementById(id).hidden = true);
    document.getElementById('pkUpdResult').innerHTML = '';
    const go = document.getElementById('pkUpdGo');
    go.hidden = true; go.disabled = true;
    pkUpdModal().show();
    const r = await updApi('package_preflight', { package: name });
    if (!r.success) { body.innerHTML = '<div class="alert alert-danger py-2 small mb-0">' + escHtml(r.error || t('common.unknownError')) + '</div>'; return; }
    pkUpd.signature = r.signature || '';
    const blocks = (r.checks || []).filter(c => c.level === 'block');
    const warnings = (r.checks || []).filter(c => c.level === 'review' || c.level === 'warn' || c.level === 'wait');
    const services = (r.services || []).map(x => typeof x === 'string' ? x : x.name);
    let h = '<p class="mb-2"><code>' + escHtml(r.name) + '</code> ' + escHtml(r.current) + ' &rarr; <strong>' + escHtml(r.available || '?') + '</strong></p>';
    if ((r.cve || []).length) h += '<div class="small mb-2"><strong>' + escHtml(t('up.closes')) + '</strong> ' + r.cve.map(c => '<span class="badge bg-dark me-1">' + escHtml(c) + '</span>').join('') + '</div>';
    if (blocks.length) {
        h += '<div class="alert alert-danger py-2 small"><strong>' + escHtml(t('pkgs.m.blocked')) + '</strong><ul class="mb-0">'
           + blocks.map(c => '<li><strong>' + escHtml(c.label) + ':</strong> ' + escHtml(c.detail) + '</li>').join('') + '</ul></div>';
    }
    const unlockedList = (r.plan && r.plan.unlockedPackages) || [];
    h += '<h3 class="h6 mt-3"><i class="fas fa-list-ol me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.steps')) + '</h3><ol class="small">'
       + '<li>' + escHtml(unlockedList.length ? t('pkgs.m.stepUnlock', { list: unlockedList.join(', ') }) : t('pkgs.m.stepNoUnlock')) + '</li>'
       + '<li>' + escHtml(t('pkgs.m.stepUpgrade')) + '</li>'
       + '<li>' + escHtml(services.length ? t('pkgs.m.stepRestart', { list: services.join(', ') }) : t('pkgs.m.stepNoRestart')) + '</li>'
       + '<li>' + escHtml(unlockedList.length ? t('pkgs.m.stepRelock') : t('pkgs.m.stepCheck')) + '</li></ol>'
       + updPlanHtml(r.plan, r.signature);
    if (warnings.length) {
        h += '<h3 class="h6 mt-3"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.warnings')) + '</h3><ul class="small">'
           + warnings.map(c => '<li><strong>' + escHtml(c.label) + ':</strong> ' + escHtml(c.detail) + '</li>').join('') + '</ul>';
    }
    body.innerHTML = h;
    if (!blocks.length && !r.blocked) {
        const inp = document.getElementById('pkUpdName');
        document.getElementById('pkUpdNameLabel').textContent = t('pkgs.m.confirm', { name: name });
        inp.value = '';
        inp.oninput = () => { go.disabled = inp.value !== name; };
        document.getElementById('pkUpdConfirm').hidden = false; go.hidden = false; go.disabled = true;
        inp.focus();
    }
}

async function pkUpdRun() {
    const go = document.getElementById('pkUpdGo');
    go.disabled = true;
    const res = document.getElementById('pkUpdResult');
    const r = await updApi('package_update', { package: pkUpd.name, confirm: document.getElementById('pkUpdName').value, signature: pkUpd.signature });
    if (!r.success) { res.innerHTML = '<div class="alert alert-danger py-2 small mb-0">' + escHtml(r.error || t('common.unknownError')) + '</div>'; go.disabled = false; return; }
    pkUpd.job = r.jobId;
    go.hidden = true;
    document.getElementById('pkUpdConfirm').hidden = true;
    document.getElementById('pkUpdProgress').hidden = false;
    document.getElementById('pkUpdLog').hidden = false;
    res.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.running')) + '</span>';
    pkUpdPoll(r.jobId);
}

async function pkUpdPoll(id) {
    if (pkUpd.job !== id) return;
    const s = await updApi('job_status', { jobId: id });
    const res = document.getElementById('pkUpdResult');
    if (s.success && s.job) {
        const log = document.getElementById('pkUpdLog');
        log.textContent = s.job.consoleLog || '';
        log.scrollTop = log.scrollHeight;
        const bar = document.querySelector('#pkUpdProgress .progress-bar');
        const pct = s.job.percent || 0;
        bar.style.width = pct + '%';
        document.getElementById('pkUpdProgress').setAttribute('aria-valuenow', String(pct));
        if (s.job.status === 'completed') {
            bar.classList.remove('progress-bar-animated'); bar.classList.add('bg-success'); bar.style.width = '100%';
            res.innerHTML = '<div class="alert alert-success py-2 small mb-0"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.done', { name: pkUpd.name })) + '</div>';
            pkOverview();
            return;
        }
        if (s.job.status === 'error') {
            bar.classList.remove('progress-bar-animated'); bar.classList.add('bg-danger');
            res.innerHTML = '<div class="alert alert-danger py-2 small mb-0"><i class="fas fa-times me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.m.failed', { error: s.job.errorMessage || '' })) + '</div>';
            pkOverview();
            return;
        }
    }
    panelLater(() => pkUpdPoll(id), 3000);
}

document.addEventListener('DOMContentLoaded', () => { if (document.getElementById('pk-body')) pkOverview(); });

// A package job that did not get to the end (panel killed, restart, power
// outage): the notice stays at the top until an administrator says they have checked.
async function updInterrupted() {
    const el = document.getElementById('upd-interrupted');
    if (!el) return;
    const r = await updApi('interruption_status');
    if (!r || !r.success) { el.innerHTML = ''; return; }
    let h = '';
    if (r.stillUnprotected && r.stillUnprotected.length) {
        h += '<div class="alert alert-danger" role="alert"><strong>' + escHtml(t('up.stillUnprotectedTitle')) + '</strong><br>'
           + escHtml(t('up.stillUnprotected', { list: r.stillUnprotected.join(' ') }))
           + (r.retrying ? ' ' + escHtml(t('up.retrying')) : '') + '</div>';
    }
    if (r.notice) {
        // Completed and verified by the panel: to be read, not an alarm. Otherwise the yellow notice stays.
        h += '<div class="alert ' + (r.notice.completed ? 'alert-success' : 'alert-warning') + '" role="alert"><strong>'
           + escHtml(t(r.notice.completed ? 'up.interruptedCompletedTitle' : 'up.interruptedTitle')) + '</strong>'
           + '<p class="mb-2">' + escHtml(r.notice.text) + '</p>';
        // The interrupted reinstallation: back to the previous server with a button, not with bectl in a shell.
        if (r.notice.reinstall && r.notice.wayBack) {
            h += '<button type="button" class="btn btn-sm btn-danger me-2" id="upd-way-back-btn" data-on-click="updWayBack(this.dataset.name)" data-name="'
               + escHtml(r.notice.wayBack) + '">'
               + '<i class="fas fa-rotate-left me-1" aria-hidden="true"></i>' + escHtml(t('up.wayBackButton', { name: r.notice.wayBack })) + '</button>';
        }
        h += '<button type="button" class="btn btn-sm btn-outline-dark" data-on-click="updInterruptedDismiss()">'
           + '<i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.interruptedDismiss')) + '</button></div>';
    }
    el.innerHTML = h;
}

async function updWayBack(name) {
    // The panel's dialog, not the browser's (finding 197).
    if (!await panelAsk({ title: t('gd.wayBackTitle'), text: t('up.wayBackConfirm', { name: name }), confirm: t('gd.wayBackGo') })) return;
    const el = document.getElementById('upd-interrupted');
    const r = await updApi('reinstall_way_back', { name: name, confirm: 'GO BACK' });
    if (!r || !r.success) {
        el.insertAdjacentHTML('beforeend', '<div class="alert alert-danger py-2 small" role="alert">' + escHtml((r && r.error) || '') + '</div>');
        return;
    }
    const lines = (r.log || []).map(l => '<li>' + escHtml(l) + '</li>').join('');
    const reboot = r.reboot && r.reboot.success ? t('up.wayBackRebooting') : t('up.wayBackRebootByHand');
    el.innerHTML = '<div class="alert alert-success" role="status"><p class="mb-1">' + escHtml(r.note || '') + '</p>'
        + (lines ? '<ul class="small mb-1">' + lines + '</ul>' : '') + '<p class="mb-0"><strong>' + escHtml(reboot) + '</strong></p></div>';
}

async function updInterruptedDismiss() {
    const el = document.getElementById('upd-interrupted');
    const r = await updApi('interruption_dismiss');
    if (!r.success) {
        el.insertAdjacentHTML('beforeend', '<div class="alert alert-danger py-2 small" role="alert">' + escHtml(r.error || '') + '</div>');
        return;
    }
    el.innerHTML = '<div class="alert alert-success py-2 small" role="status">' + escHtml(r.note || '') + '</div>';
}

document.addEventListener('DOMContentLoaded', updInterrupted);
