        // ===== Bulk rotate passwords =====
        // Local HTML escaping helper (we cannot depend on escapeHtmlBl
        // which is defined only in the /dns page).
        if (typeof escapeHtmlBl === 'undefined') {
            window.escapeHtmlBl = function(s) {
                const d = document.createElement('div');
                d.textContent = s == null ? '' : String(s);
                return d.innerHTML;
            };
        }

        let bulkRotateResults = [];
        let bulkRotatePasswordsVisible = false;

        function openBulkRotateModal() {
            // Reset stato
            document.getElementById('bulkRotateStep1').classList.remove('d-none');
            document.getElementById('bulkRotateStep2').classList.add('d-none');
            document.getElementById('bulkRotateRunBtn').classList.remove('d-none');
            document.getElementById('bulkRotateChkAll').checked = false;
            updateBulkRotateCount();
            // Load the mailbox list
            const tbody = document.getElementById('bulkRotateMboxList');
            tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escapeHtmlBl(t('common.loading')) + '</td></tr>';
            fetch('/api/mailboxes').then(r => r.json()).then(data => {
                const list = (data.mailboxes || []).sort((a, b) => a.email.localeCompare(b.email));
                if (list.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">' + escapeHtmlBl(t('bulk.none')) + '</td></tr>';
                    return;
                }
                let html = '';
                list.forEach(m => {
                    html += '<tr>';
                    html += '<td><input type="checkbox" class="form-check-input bulk-rotate-chk" value="' + m.id + '" data-on-change="updateBulkRotateCount()" aria-label="' + escapeHtmlBl(m.email) + '"></td>';
                    html += '<td><code>' + escapeHtmlBl(m.email) + '</code></td>';
                    html += '<td>' + escapeHtmlBl(m.name || '') + '</td>';
                    // Vault status: NOT available on the /api/mailboxes list, we show a placeholder
                    html += '<td><small class="text-muted">—</small></td>';
                    html += '</tr>';
                });
                tbody.innerHTML = html;
            }).catch(e => {
                tbody.innerHTML = '<tr><td colspan="4" class="text-danger">' + escapeHtmlBl(t('bulk.loadError', { message: e.message })) + '</td></tr>';
            });
            new bootstrap.Modal(document.getElementById('bulkRotateModal')).show();
        }

        function bulkRotateToggleAll(chk) {
            document.querySelectorAll('.bulk-rotate-chk').forEach(c => c.checked = chk.checked);
            updateBulkRotateCount();
        }
        function bulkRotateSelectAll() {
            document.querySelectorAll('.bulk-rotate-chk').forEach(c => c.checked = true);
            document.getElementById('bulkRotateChkAll').checked = true;
            updateBulkRotateCount();
        }
        function bulkRotateSelectNone() {
            document.querySelectorAll('.bulk-rotate-chk').forEach(c => c.checked = false);
            document.getElementById('bulkRotateChkAll').checked = false;
            updateBulkRotateCount();
        }
        function updateBulkRotateCount() {
            const n = document.querySelectorAll('.bulk-rotate-chk:checked').length;
            document.getElementById('bulkRotateSelectedCount').textContent = tn('bulk.selected', n);
            document.getElementById('bulkRotateRunBtn').disabled = (n === 0);
        }

        function bulkRotateGetGeneratorOpts() {
            return {
                length: parseInt(document.getElementById('bulkRotateLength').value) || 20,
                type: document.getElementById('bulkRotateType').value,
                include_lowercase: document.getElementById('bulkRotateInclLower').checked,
                include_uppercase: document.getElementById('bulkRotateInclUpper').checked,
                include_numbers:   document.getElementById('bulkRotateInclNumbers').checked,
                include_symbols:   document.getElementById('bulkRotateInclSymbols').checked
            };
        }

        function bulkRotateOnTypeChange() {
            // Easy to say -> disable numbers/symbols (by definition)
            const type = document.getElementById('bulkRotateType').value;
            const nums = document.getElementById('bulkRotateInclNumbers');
            const syms = document.getElementById('bulkRotateInclSymbols');
            if (type === 'easy_to_say') {
                nums.disabled = true; nums.checked = false;
                syms.disabled = true; syms.checked = false;
            } else {
                nums.disabled = false;
                syms.disabled = false;
            }
        }

        function bulkRotatePreviewSample() {
            const opts = bulkRotateGetGeneratorOpts();
            if (!opts.include_lowercase && !opts.include_uppercase && !opts.include_numbers && !opts.include_symbols) {
                panelSay('warning', t('bulk.pickCategory'));
                return;
            }
            const box = document.getElementById('bulkRotatePreviewBox');
            box.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escapeHtmlBl(t('bulk.generatingPreview'));
            fetch('/api/mailboxes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(Object.assign({ action: 'generate_password', csrf_token: csrfToken }, opts))
            })
            .then(r => r.json())
            .then(data => {
                if (!data.success) {
                    box.innerHTML = '<span class="text-danger">' + escapeHtmlBl(t('common.error', { message: data.error || '' })) + '</span>';
                    return;
                }
                const ent = data.entropy_bits || 0;
                const levelValue = data.strength || '';
                const label = ({ weak: t('pw.strength.weak'), fair: t('pw.strength.fair'), strong: t('pw.strength.strong'), very_strong: t('pw.strength.very_strong') })[levelValue] || '—';
                let badgeClass = 'bg-secondary';
                if (levelValue === 'very_strong' || levelValue === 'strong') badgeClass = 'bg-success';
                else if (levelValue === 'fair') badgeClass = 'bg-warning text-dark';
                else if (levelValue === 'weak') badgeClass = 'bg-danger';
                box.innerHTML = '<strong>' + escapeHtmlBl(t('bulk.example')) + '</strong> <code class="font-monospace">' + escapeHtmlBl(data.password) +
                    '</code>  <span class="badge ' + badgeClass + ' ms-1">' + escapeHtmlBl(label) + '</span>' +
                    ' <span class="text-muted">' + escapeHtmlBl(t('bulk.bits', { bits: ent })) + '</span>';
            })
            .catch(e => { box.innerHTML = '<span class="text-danger">' + escapeHtmlBl(t('common.networkError', { message: e.message })) + '</span>'; });
        }

        async function bulkRotateRun() {
            const ids = Array.from(document.querySelectorAll('.bulk-rotate-chk:checked')).map(c => parseInt(c.value));
            if (ids.length === 0) { panelSay('warning', t('bulk.pickMailbox')); return; }
            const opts = bulkRotateGetGeneratorOpts();
            if (!opts.include_lowercase && !opts.include_uppercase && !opts.include_numbers && !opts.include_symbols) {
                panelSay('warning', t('bulk.pickCategory'));
                return;
            }
            if (!await panelConfirm(t('bulk.confirm', { n: ids.length, type: opts.type, length: opts.length }))) return;

            const btn = document.getElementById('bulkRotateRunBtn');
            const origBtn = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>' + escapeHtmlBl(t('bulk.generating'));

            fetch('/api/mailboxes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(Object.assign({
                    action: 'bulk_rotate_passwords',
                    mailbox_ids: ids,
                    csrf_token: csrfToken
                }, opts))
            })
            .then(r => r.json())
            .then(data => {
                btn.disabled = false;
                btn.innerHTML = origBtn;
                if (!data.success) {
                    panelSay('danger', t('common.error', { message: data.error || t('common.unknown') }));
                    return;
                }
                bulkRotateResults = data.results || [];
                bulkRotatePasswordsVisible = true;

                // Results view
                document.getElementById('bulkRotateStep1').classList.add('d-none');
                document.getElementById('bulkRotateStep2').classList.remove('d-none');
                document.getElementById('bulkRotateRunBtn').classList.add('d-none');

                const summary = data.summary || {};
                document.getElementById('bulkRotateSummary').innerHTML =
                    t('bulk.done.html', { ok: escapeHtmlBl(summary.succeeded || 0), failed: escapeHtmlBl(summary.failed || 0), total: escapeHtmlBl(summary.total || 0) });

                bulkRotateRenderResults();
            })
            .catch(e => {
                btn.disabled = false;
                btn.innerHTML = origBtn;
                panelSay('danger', t('common.networkError', { message: e.message }));
            });
        }

        function bulkRotateRenderResults() {
            const tbody = document.getElementById('bulkRotateResultsList');
            let html = '';
            bulkRotateResults.forEach(r => {
                html += '<tr>';
                html += '<td><code>' + escapeHtmlBl(r.email || ('id ' + r.id)) + '</code></td>';
                if (r.success && r.password) {
                    const display = bulkRotatePasswordsVisible ? r.password : ('•').repeat(r.password.length);
                    html += '<td><div class="input-group input-group-sm">';
                    html += '<input type="text" class="form-control font-monospace" value="' + escapeHtmlBl(display) + '" readonly>';
                    html += '<button class="btn btn-outline-secondary" type="button" data-on-click="bulkRotateCopyOne(\'' + escapeHtmlBl((r.password || '').replace(/\\/g, "\\\\").replace(/'/g, "\\'")) + '\')" title="' + escapeHtmlBl(t('common.copy')) + '" aria-label="' + escapeHtmlBl(t('common.copy')) + '"><i class="fas fa-copy" aria-hidden="true"></i></button>';
                    html += '</div></td>';
                    html += '<td><span class="badge bg-success">OK</span></td>';
                } else {
                    html += '<td><span class="text-danger">—</span></td>';
                    html += '<td><span class="badge bg-danger" title="' + escapeHtmlBl(r.error || '') + '">' + escapeHtmlBl(t('common.errorShort')) + '</span></td>';
                }
                html += '</tr>';
            });
            tbody.innerHTML = html;
        }

        function bulkRotateShowHide() {
            bulkRotatePasswordsVisible = !bulkRotatePasswordsVisible;
            bulkRotateRenderResults();
            document.getElementById('bulkRotateToggleVis').innerHTML = bulkRotatePasswordsVisible
                ? '<i class="fas fa-eye-slash me-1" aria-hidden="true"></i>' + escapeHtmlBl(t('bulk.hidePasswords'))
                : '<i class="fas fa-eye me-1" aria-hidden="true"></i>' + escapeHtmlBl(t('bulk.showPasswords'));
        }

        function bulkRotateCopyOne(pw) {
            navigator.clipboard.writeText(pw).catch(() => {});
        }

        function bulkRotateCopyAll() {
            // Plain CSV output: email,password
            const lines = ['email,password'];
            bulkRotateResults.forEach(r => {
                if (r.success && r.password) {
                    // Quote-escape per CSV
                    const email = '"' + (r.email || '').replace(/"/g, '""') + '"';
                    const pw = '"' + r.password.replace(/"/g, '""') + '"';
                    lines.push(email + ',' + pw);
                }
            });
            const csv = lines.join('\n');
            navigator.clipboard.writeText(csv).then(() => {
                panelSay('success', tn('bulk.copiedCsv', lines.length - 1));
            }).catch(() => {
                // The browser did not copy: the text in the box below, already selected, to copy by hand.
                const box = document.getElementById('bulkRotateCsvBox'), area = document.getElementById('bulkRotateCsv');
                area.value = csv;
                box.hidden = false;
                area.focus();
                area.select();
            });
        }

