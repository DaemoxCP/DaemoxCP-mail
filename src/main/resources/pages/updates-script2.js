
async function pyLeftoversGo() {
    if (!await panelAsk({ title: t('gd.pyCleanTitle'), text: t('gd.pyCleanText'), confirm: t('gd.pyCleanGo') })) return;
    const el = document.getElementById('py-pre'), pre = document.getElementById('py-log');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.removing')) + '';
    const r = await updApi('python_leftovers_clean', { confirm: 'CLEAN PYTHON' });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    pre.style.display = 'block';
    pre.textContent = t('up.removedList', { list: (r.removed || []).join(', ') || t('fw.none') })
        + '\n' + t('up.failedList', { list: (r.failed || []).join(', ') || t('fw.none') })
        + '\n' + t('up.stillPresent', { n: r.stillPresent });
    el.innerHTML = '<div class="alert alert-' + ((r.failed || []).length ? 'warning' : 'success')
        + ' py-2 mb-0">' + escHtml(tn('up.removedN', (r.removed || []).length)) + ' ' + escHtml(t('up.pressLeftoversAgain')) + '</div>';
}

// The fingerprint of the plan read in the card: the job starts only if the recomputed plan is the same.
let pySignature = '';

async function pyPre() {
    const el = document.getElementById('py-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.pyChecks')) + '';
    const r = await updApi('python_preflight');
    pySignature = '';
    pyPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    pySignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.nothingToMove'),
        go: { label: t('up.moveTo', { to: 'py' + r.newVersion }), action: 'pyRun()' } });
}

let pyPlan = null;

async function pyRun() {
    const to = 'py' + ((pyPlan && pyPlan.newVersion) || '');
    if (!await panelAsk({ title: t('gd.pyAskTitle', { to: to }), text: t('gd.pyAskText') + '\n' + gdPlanLines(pyPlan),
        confirm: t('up.moveTo', { to: to }) })) return;
    const el = document.getElementById('py-pre');
    const r = await updApi('python_move', { confirm: 'MOVE PYTHON', signature: pySignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('python', 'py-pre', 'py-log-box', 'py-log', r.jobId, t('up.runningKeepOpen'));
}

// ---------- JVM update ----------
// The fingerprint of the plan read in the card: the update starts only if the recomputed plan is the same
// (finding 195: before, pkg also updated libraries that the page did not show).
let jvSignature = '';

async function jvPre() {
    const el = document.getElementById('jv-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.jvmChecks')) + '';
    const r = await updApi('java_preflight');
    jvSignature = '';
    jvPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    jvSignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.latestAlready'),
        note: t('up.pageWillStopShort') + ' ' + t('up.jvmStopNote'), go: { label: t('up.jvmRun'), action: 'jvRun()' } });
}

let jvPlan = null;

async function jvRun() {
    if (!await panelAsk({ title: t('gd.jvAskTitle'), text: t('up.javaStops') + ' ' + t('up.jvmStopNote') + '\n' + gdPlanLines(jvPlan),
        confirm: t('up.jvmRun') })) return;
    const el = document.getElementById('jv-pre');
    const r = await updApi('java_update', { confirm: 'UPGRADE JAVA', signature: jvSignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.failed')) + '</div>'; return; }
    el.innerHTML = '<div class="alert alert-warning mb-0"><strong>' + escHtml(t('up.started')) + '</strong> ' + escHtml(t('up.panelStopping')) + ' '
        + updEsc(r.note || '') + '<br>' + t('up.reportWrittenIn.html', { path: updEsc(r.log || '') }) + '</div>';
}

async function jvState() {
    const pre = document.getElementById('jv-log');
    pre.style.display = 'block';
    pre.textContent = t('up.reading');
    const r = await updApi('java_status');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    if (!r.present) { pre.textContent = t('up.noJvmRun'); return; }
    pre.textContent = r.text + (r.finished ? '' : '\n\n' + t('up.stillRunning'));
}

// ---------- Roundcube update ----------
// ---------- nginx: the 1.7 assets go through static.php ----------
async function rcNginx() {
    const pre = document.getElementById('rc-log');
    const el = document.getElementById('rc-pre');
    pre.style.display = 'block';
    pre.textContent = t('up.readingNginx');
    const r = await updApi('roundcube_nginx_preview');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    if (r.alreadyOk) { pre.textContent = r.note; return; }
    pre.textContent =
        t('up.fileLines', { file: r.file, from: r.from, to: r.to }) + '\n'
      + 'use_secure_urls in Roundcube: ' + (r.safeUrls ? t('up.running') : t('adm.notActive')) + '\n\n'
      + '=== ' + t('up.nowIs') + ' ===\n' + r.current + '\n\n'
      + '=== ' + t('up.wouldBe') + ' ===\n' + r.proposed;
    el.innerHTML = '<div class="alert alert-info py-2">' + t('up.nginxChange.html') + '</div>'
      + '<button class="btn btn-warning" data-on-click="rcNginxGo()"><i class="fas fa-wrench me-1" aria-hidden="true"></i>' + escHtml(t('up.apply')) + '</button>';
}

async function rcNginxGo() {
    if (!await updConfirm(t('up.confirmFixNginx'), t('up.wFixNginx'))) return;
    const pre = document.getElementById('rc-log');
    const el = document.getElementById('rc-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('sj.inProgress')) + '';
    const r = await updApi('roundcube_nginx_fix', { confirm: 'FIX NGINX' });
    if (!r.success) {
        el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>';
        return;
    }
    const css = r.css || {};
    el.innerHTML = css.ok
      ? '<div class="alert alert-success py-2 mb-0"><strong>' + escHtml(t('up.doneShort')) + '</strong> ' + escHtml(t('up.cssOk')) + ' '
        + updEsc(css.answer) + '<br>' + escHtml(t('up.prevConfigCopy')) + ' <code>' + updEsc(r.backup) + '</code>'
        + '<br>' + escHtml(t('up.reloadWebmail')) + '</div>'
      : '<div class="alert alert-warning py-2 mb-0">' + updEsc(r.caution || t('up.cssNotOk'))
        + '</div>';
}

async function rcDiag() {
    const pre = document.getElementById('rc-log');
    pre.style.display = 'block';
    pre.textContent = t('up.rcDiagRunning');
    const r = await updApi('roundcube_diag');
    if (!r.success) { pre.textContent = r.error || t('common.errorShort'); return; }
    pre.textContent = (r.entries || []).map(v => '=== ' + v.title + ' ===\n' + v.text).join('\n\n');
}

let rcSignature = '';

async function rcPre() {
    const el = document.getElementById('rc-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.rcChecks')) + '';
    const r = await updApi('roundcube_preflight');
    rcSignature = '';
    rcPlan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    rcSignature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.already, alreadyText: t('up.nothingToDoTitle') + ' ' + t('up.rcLatest'),
        unknownText: r.unknown ? t('up.repoUnknown') : '', note: t('up.rcDowntime'), go: { label: t('up.rcRun'), action: 'rcRun()' } });
}

let rcPlan = null;

async function rcRun() {
    if (!await panelAsk({ title: t('gd.rcAskTitle'), text: t('up.rcDowntime') + '\n' + gdPlanLines(rcPlan), confirm: t('up.rcRun') })) return;
    const el = document.getElementById('rc-pre');
    const r = await updApi('roundcube_update', { confirm: 'UPGRADE ROUNDCUBE', signature: rcSignature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('roundcube', 'rc-pre', 'rc-log-box', 'rc-log', r.jobId, t('up.upgradingKeepOpen'));
}

// ---------- MySQL 8.4 migration: check only ----------
let my84Signature = '';

async function my84Pre() {
    const el = document.getElementById('my84-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.my84Checks')) + '';
    const r = await updApi('mysql84_preflight');
    my84Signature = '';
    my84Plan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    my84Signature = r.signature || '';
    let extra = '';
    if ((r.dependents || []).length) {
        extra = '<div class="small mb-2"><strong>' + escHtml(t('up.linkedPkgs')) + '</strong><ul class="mb-0">';
        r.dependents.forEach(d => {
            extra += '<li>' + t('up.requires.html', { pkg: updEsc(d.name), lib: updEsc(d.requires) }) + ' '
               + (d.compatible ? '<span class="text-success">' + escHtml(t('up.compatible')) + '</span>'
                                : '<span class="text-danger">' + escHtml(t('up.notCompatible84')) + '</span>') + '</li>';
        });
        extra += '</ul></div>';
    }
    el.innerHTML = gdReady(r, { already: r.alreadyDone, alreadyText: t('up.already84'), extra: extra,
        note: t('up.migrationNote'), go: { label: t('up.migrate84'), action: 'my84Run()' } });
}

let my84Plan = null;

async function my84Run() {
    if (!await panelAsk({ title: t('gd.myAskTitle'), text: t('up.migrationNote') + '\n' + gdPlanLines(my84Plan), confirm: t('up.migrate84') })) return;
    const el = document.getElementById('my84-pre');
    // The log in the box OF THIS card, collapsed below: before it ended up in the plan's one, in another
    // part of the page. A log that exists but is not where you look for it is a lost log.
    const r = await updApi('mysql84_migrate', { confirm: 'MIGRATE TO 8.4', signature: my84Signature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('mysql', 'my84-pre', 'my84-log-box', 'my84-log', r.jobId, t('up.migrating'));
}

// ---------- switch to Dovecot 2.4 (finding 213) ----------
let dc24Signature = '', dc24Plan = null;

async function dc24Pre() {
    const el = document.getElementById('dc24-pre');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.dc24Checks'));
    const r = await updApi('dovecot24_preflight');
    dc24Signature = '';
    dc24Plan = r;
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error) + '</div>'; return; }
    dc24Signature = r.signature || '';
    el.innerHTML = gdReady(r, { already: r.alreadyDone, alreadyText: t('up.dc24Already'),
        note: t('up.dc24Note'), go: { label: t('up.dc24Run'), action: 'dc24Run()' } });
}

async function dc24Run() {
    if (!await panelAsk({ title: t('gd.dcAskTitle'), text: t('up.dc24Note') + '\n' + gdPlanLines(dc24Plan), confirm: t('up.dc24Run') })) return;
    const el = document.getElementById('dc24-pre');
    const r = await updApi('dovecot24_move', { confirm: 'MOVE TO DOVECOT 2.4', signature: dc24Signature });
    if (!r.success) { el.innerHTML = '<div class="alert alert-danger py-2 mb-0">' + updEsc(r.error || t('common.failed')) + '</div>'; return; }
    gdFollow('dovecot', 'dc24-pre', 'dc24-log-box', 'dc24-log', r.jobId, t('up.dc24Running'));
}

// ---------- guided update ----------

/*
 * The checks on every package the plan removes: a harmless replacement, or a removal
 * that the panel does not carry out (there is no way to confirm it).
 */
function updReplacementsHtml(pn) {
    const rs = (pn && pn.replacements) || [];
    if (!rs.length) return '';
    let h = '<div class="small fw-bold mt-2 mb-1">' + escHtml(t('up.replTitle')) + '</div>';
    rs.forEach(v => {
        const key = v.name + ' ' + v.version;
        h += '<div class="small border rounded p-2 mb-2"><code>' + updEsc(key) + '</code> '
           + (v.safe ? '<span class="badge bg-success">' + escHtml(t('up.replSafe')) + '</span>'
                     : '<span class="badge bg-danger">' + escHtml(t('up.replRefused')) + '</span>')
           + '<ul class="mb-1 mt-1">'
           + (v.evidence || []).map(e => '<li><i class="fas fa-check text-success me-1" aria-hidden="true"></i>' + updEsc(e) + '</li>').join('')
           + (v.problems || []).map(e => '<li><i class="fas fa-triangle-exclamation text-danger me-1" aria-hidden="true"></i>' + updEsc(e) + '</li>').join('')
           + '</ul>'
           + (!v.safe
                ? '<div class="text-danger fw-bold"><i class="fas fa-ban me-1" aria-hidden="true"></i>' + escHtml(t('up.replNever')) + '</div>'
                : '')
           + '</div>';
    });
    return h;
}

/* The exact pkg plan: every package that changes, from which version to which. */
function updPlanHtml(pn, signature) {
    if (!pn) return '';
    if (!pn.measured) {
        return '<div class="alert alert-danger py-2 small mb-2">' + escHtml(t('up.planUnavailable')) + ' '
             + updEsc(pn.error || pn.error || '?') + '</div>';
    }
    const kindName = { upgrade: t('up.tUpgrade'), install: t('up.tInstall'), reinstall: t('up.tReinstall'),
                       remove: t('up.tRemove'), downgrade: t('up.tDowngrade') };
    const kindCls = { upgrade: 'bg-primary', install: 'bg-info text-dark', reinstall: 'bg-secondary',
                      remove: 'bg-danger', downgrade: 'bg-danger' };
    let h = '';
    if ((pn.changes || []).length) {
        h += '<div class="small fw-bold mb-1">' + escHtml(tn('up.exactPlanN', pn.changes.length)) + '</div>'
           + '<div class="table-responsive" data-style="max-height:24rem;overflow:auto"><table class="table table-sm align-middle mb-1"><thead><tr>'
           + '<th scope="col" data-style="width:8rem"><span class="visually-hidden">' + escHtml(t('up.colAction')) + '</span></th><th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colFrom')) + '</th><th scope="col">' + escHtml(t('up.colTo')) + '</th><th scope="col">' + escHtml(t('up.colNote')) + '</th></tr></thead><tbody>';
        pn.changes.forEach(c => {
            h += '<tr class="upd-cell"><td><span class="badge ' + (kindCls[c.type] || 'bg-secondary') + '">'
               + updEsc(kindName[c.type] || c.type) + '</span></td>'
               + '<td><code>' + updEsc(c.name) + '</code></td>'
               + '<td class="small">' + updEsc(c.from || '-') + '</td>'
               + '<td class="small">' + updEsc(c.to || '-') + '</td>'
               + '<td class="small">' + updEsc(c.reason || '')
               + (c.stillVulnerable ? ' <span class="badge bg-danger">' + escHtml(t('up.stillVulnerable')) + '</span>' : '')
               + (c.repo ? ' <span class="text-muted">[' + updEsc(c.repo) + ']</span>' : '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
    } else {
        h += '<div class="small text-muted mb-1">' + escHtml(t('up.planNoChange')) + '</div>';
    }
    h += updReplacementsHtml(pn);
    (pn.blockers || []).forEach(x => {
        h += '<div class="small text-warning-emphasis"><i class="fas fa-lock me-1" aria-hidden="true"></i><code>' + updEsc(x.name)
           + '</code>: ' + updEsc(x.reason) + '</div>';
    });
    h += '<div class="small text-muted mb-2">' + t('up.computedWith.html', { cmd: updEsc(pn.command || '') })
       + (pn.onBackup ? ' ' + escHtml(t('up.onCopy', { list: (pn.unlockedPackages || []).join(', ') })) : '.')
       + (signature ? ' ' + t('up.fingerprint.html', { sig: updEsc(signature) }) : '') + '</div>';
    return h;
}

// ---------- package protection ----------
// There is a single packages table, in the list under the "Packages" row of "Update the server"
// (finding 202): whoever asked to re-read the protections re-reads that one.
function updPackages() { pkOverview(); }

async function updLockOne(entryName, doLock) {
    const r = await updApi('packages_lock', { lock: doLock, package: entryName });
    if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
    updPackages();
}

async function updLockAll(doLock) {
    if (!doLock && !await panelConfirm(t('up.confirmUnlockAll'))) return;
    // In the outcome box of the packages card: 'upd-packages' no longer existed, and the button
    // stopped at the first line without saying anything (found with the id check, finding 193).
    const el = document.getElementById('pk-result');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(doLock ? t('up.locking') : t('up.unlocking'));
    const r = await updApi('packages_lock', { lock: doLock, package: '' });
    // The button is also in the "Packages" row, with the list collapsed (finding 202): the error is also
    // reported outside the list, where it can be seen.
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; panelSay('danger', r.error || t('common.failed')); return; }
    el.textContent = '';
    updPackages();
}

// ---------- updates and vulnerabilities ----------
/*
 * The signature of the plan read in the card: it is sent at the start, and the server runs that
 * or nothing. Without it, the update of the unprotected ones was the only one that started
 * blindly. Empty until the card has been read: the button says so.
 */
let updUnprotectedSignature = '';
async function updStatus() {
    const el = document.getElementById('upd-status');
    el.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.simulating')) + '';
    const r = await updApi('updates_status');
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    updUnprotectedSignature = r.signature || '';
    let h = '';
    if (r.blockedReason) {
        h += '<div class="alert alert-danger py-2 small"><strong>'
           + escHtml(t('up.notRunnableUpdate')) + '</strong> ' + updEsc(r.blockedReason) + '</div>';
    }

    if (r.rebootPending) {
        h += '<div class="alert alert-warning py-2 small"><strong>' + escHtml(t('up.rebootMissing')) + '</strong> '
           + escHtml(t('up.kernelDiffers', { kernel: r.kernel, running: r.running })) + '</div>';
    }

    const vuln = r.vulnerable || [];
    if (vuln.length) {
        h += '<div class="alert alert-danger py-2 small"><strong>' + escHtml(tn('up.vulnPkgs', vuln.length)) + '</strong><ul class="mb-0 mt-1">';
        vuln.forEach(v => {
            // The header states the same verdict as the details: when there is the comparison
            // with VuXML, it knows whether the update is enough or not. The lock is a separate
            // piece of information, not a verdict: the button also updates a locked package.
            const vc0 = v.fix;
            const updatable = vc0 && (vc0.verdict === 'fixed-by-upgrade' || vc0.verdict === 'upgrade-not-enough');
            h += '<li class="mb-2"><div class="d-flex flex-wrap align-items-center gap-1"><code>' + updEsc(v.name) + '</code>'
               + (v.role ? ' <span class="text-muted">(' + updEsc(v.role) + ')</span>' : '')
               + (vc0 && vc0.verdict
                    ? ' ' + pkVulnBadge(vc0)
                    : (v.locked
                        ? (v.updateAvailable
                            ? ' &mdash; ' + t('up.lockedHasUpdate.html')
                            : ' &mdash; ' + t('up.lockedNoUpdate.html'))
                        : ' &mdash; ' + escHtml(v.fixedByUpgrade ? t('up.fixedByUpgrade') : t('up.noUpdateInCatalog'))))
               + (v.locked && vc0 && vc0.verdict ? ' <span class="badge bg-secondary"><i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.locked')) + '</span>' : '')
               + (updatable ? '<button type="button" class="btn btn-sm btn-warning ms-auto" data-pkg="' + escHtml(v.name) + '" data-on-click="pkUpdOpen(this.dataset.pkg)">'
                    + '<i class="fas fa-arrow-up me-1" aria-hidden="true"></i>' + escHtml(t('pkgs.update', { v: vc0.catalog || '' })) + '</button>' : '')
               + '</div>';
            if ((v.cve || []).length) {
                h += '<br><span class="badge bg-dark me-1">'
                   + v.cve.map(c => updEsc(c)).join('</span><span class="badge bg-dark me-1">')
                   + '</span>';
            }
            if (v.description) {
                h += '<br><span class="text-muted">' + updEsc(v.description) + '</span>';
            }
            // The real question: is the fix there? The VuXML ranges say it,
            // placed next to the version the catalogue offers.
            if (v.fix) h += '<br><span>' + updEsc(v.fix.explanation || '') + '</span>';
            (v.references || []).forEach(u => {
                h += '<br><a href="' + updEsc(u) + '" target="_blank" rel="noopener noreferrer" class="small">'
                   + updEsc(u) + '</a>';
            });
            h += '</li>';
        });
        h += '</ul>';
        if (r.fixesError) {
            h += '<div class="small text-muted">' + escHtml(t('up.fixUnknown')) + ' '
               + updEsc(r.fixesError) + '</div>';
        }
        if (r.restartNote) {
            h += '<div class="mt-2 pt-2 border-top small"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>'
               + '<strong>' + updEsc(r.restartNote) + '</strong></div>';
        }
        h += '</div>';
    } else {
        h += '<div class="alert alert-success py-2 small"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('up.noVulns')) + '</div>';
    }

    const locked = r.lockedUpdates || [];
    if (locked.length) {
        h += '<h6 class="mt-3">' + escHtml(t('up.lockedUpdates')) + '</h6>'
           + '<div class="small text-muted mb-2">' + escHtml(t('up.lockedUpdatesNote')) + '</div>'
           + '<div class="table-responsive"><table class="table table-sm"><thead><tr>'
           + '<th scope="col">' + escHtml(t('up.colPackage')) + '</th><th scope="col">' + escHtml(t('up.colFrom')) + '</th><th scope="col">' + escHtml(t('up.colTo')) + '</th><th scope="col">' + escHtml(t('up.colResult')) + '</th><th scope="col">' + escHtml(t('up.colWhy')) + '</th></tr></thead><tbody>';
        locked.forEach(p => {
            const a = p.advisory;
            h += '<tr class="upd-cell"><td><code>' + updEsc(p.name) + '</code><br><span class="small text-muted">'
               + updEsc(p.role) + '</span></td>'
               + '<td class="small">' + updEsc(p.current) + '</td>'
               + '<td class="small">' + updEsc(p.available)
               + (p.majorJump ? ' <span class="badge bg-secondary">' + escHtml(t('up.major')) + '</span>' : '') + '</td>'
               + '<td>' + (a ? updBadge(a.level) : '<span class="badge bg-secondary">-</span>') + '</td>'
               + '<td class="small">' + (a ? updEsc(a.text) : '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
    }

    const aff = r.affectedMailPackages || [];
    if (aff.length) {
        h += '<div class="small mb-2"><strong>' + escHtml(t('up.affected')) + '</strong> '
           + aff.map(p => updEsc(p.name) + (p.locked ? ' (' + escHtml(t('up.locked')) + ')' : '')).join(', ') + '</div>';
    }

    /*
     * The exact plan with its signature, as in the other two cards. The raw output
     * of pkg stays below, folded: it is the detail, not the decision.
     */
    if (r.plan) h += updPlanHtml(r.plan, r.signature);
    h += '<details class="mt-2"><summary class="small text-muted">' + escHtml(t('up.fullSim')) + '</summary>'
       + '<pre class="upd-log mt-2">' + updEsc(r.dryRun) + '</pre></details>';
    if (r.audit) {
        h += '<details class="mt-1"><summary class="small text-muted">' + escHtml(t('up.fullAudit')) + '</summary>'
           + '<pre class="upd-log mt-2">' + updEsc(r.audit) + '</pre></details>';
    }
    el.innerHTML = h;
}

async function updApply() {
    /*
     * Without the signature nothing starts: it means the card has not been read, that is
     * that nobody has seen the plan about to be executed.
     */
    if (!updUnprotectedSignature) { panelSay('warning', t('up.readFirst')); return; }
    if (!await panelConfirm(t('up.confirmApply'))) return;
    const el = document.getElementById('upd-status');
    const pre = document.getElementById('upd-log');
    const r = await updApi('updates_apply', { confirm: 'UPDATE', signature: updUnprotectedSignature });
    if (!r.success) { el.innerHTML = '<span class="text-danger">' + updEsc(r.error) + '</span>'; return; }
    el.innerHTML = '<span class="text-info"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('up.upgradingKeepOpen')) + '</span>';
    pre.style.display = 'block';
    updPoll(r.jobId, el, pre);
}

async function updPoll(id, el, pre) {
    const s = await updApi('job_status', { jobId: id });
    if (s.success && s.job) {
        pre.textContent = s.job.consoleLog || '';
        pre.scrollTop = pre.scrollHeight;
        if (s.job.status === 'completed') {
            el.innerHTML = '<span class="text-success"><i class="fas fa-check me-1" aria-hidden="true"></i>'
                         + escHtml(t('up.opDone', { s: s.job.elapsedSeconds })) + '</span>';
            updPackages();
            return;
        }
        if (s.job.status === 'error') {
            el.innerHTML = '<div class="alert alert-danger py-2 mb-0"><strong>' + escHtml(t('up.opFailed')) + '</strong> '
                         + updEsc(s.job.errorMessage) + '<br>' + escHtml(t('up.readLogWhere')) + '</div>';
            updPackages();
            return;
        }
    }
    setTimeout(() => updPoll(id, el, pre), 3000);
}
