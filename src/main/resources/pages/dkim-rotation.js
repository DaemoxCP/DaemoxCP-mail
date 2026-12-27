        // ===== DKIM rotation =====
        function loadDkimRotationStatus(domainId) {
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_status', domain_id: parseInt(domainId) })
            }).then(r => r.json()).then(data => {
                const panel = document.getElementById('dkimRotationPanel');
                const stepper = document.getElementById('dkimRotationStepper');
                const body = document.getElementById('dkimRotationBody');
                const badge = document.getElementById('dkimRotationBadge');
                const rotateBtn = document.getElementById('rotateDkimBtn');
                const cfInfo = document.getElementById('dkimDomainCfInfo');
                const state = data.rotation_state || '';

                // Update the flag and the CF info shown above the buttons
                cloudflareConfigured = !!data.cloudflare_configured;
                if (cfInfo) {
                    if (data.cloudflare_configured) {
                        const lbl = data.cloudflare_account_label || '?';
                        const em = data.cloudflare_account_email ? ' (' + escHtml(data.cloudflare_account_email) + ')' : '';
                        cfInfo.innerHTML = '<div class="alert alert-info py-2 mb-0 small"><i class="fas fa-cloud me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.autoViaCf')) + '</strong> ' + escHtml(t('dns.autoViaCfHint', { account: lbl + (data.cloudflare_account_email ? ' (' + data.cloudflare_account_email + ')' : '') })) + '</div>';
                    } else if (data.has_dkim) {
                        cfInfo.innerHTML = '<div class="alert alert-secondary py-2 mb-0 small"><i class="fas fa-edit me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.manualRotation')) + '</strong> ' + escHtml(t('dns.manualRotationHint')) + ' <a href="/cloudflare" class="alert-link">' + escHtml(t('dns.assignCf')) + '</a>.</div>';
                    } else {
                        cfInfo.innerHTML = '';
                    }
                }

                if (!data.success || !state) {
                    panel.classList.add('d-none');
                    badge.innerHTML = '';
                    if (rotateBtn && data.has_dkim) rotateBtn.disabled = false;
                    return;
                }

                // Rotation in progress: hide the "Start rotation" button
                if (rotateBtn) rotateBtn.disabled = true;
                panel.classList.remove('d-none');

                // Badge sull'header
                if (state === 'pending_dns')      badge.innerHTML = '<span class="badge bg-warning text-dark">' + escHtml(t('dns.badgePending')) + '</span>';
                else if (state === 'propagated')  badge.innerHTML = '<span class="badge bg-info text-dark">' + escHtml(t('dns.badgePropagated')) + '</span>';
                else if (state === 'active_grace') badge.innerHTML = '<span class="badge bg-success">' + escHtml(t('dns.badgeGrace')) + '</span>';

                // Stepper
                const stepDef = [
                    { key: 'pending_dns',   label: t('dns.step1') },
                    { key: 'propagated',    label: t('dns.step2') },
                    { key: 'active_grace',  label: t('dns.step3') },
                    { key: 'completed',     label: t('dns.step4') }
                ];
                let stepperHtml = '<div class="d-flex justify-content-between flex-wrap gap-2">';
                let activeIdx = 0;
                if (state === 'pending_dns')      activeIdx = 0;
                else if (state === 'propagated')  activeIdx = 1;
                else if (state === 'active_grace') activeIdx = 2;
                stepDef.forEach((s, i) => {
                    let cls = 'badge bg-secondary';
                    if (i < activeIdx) cls = 'badge bg-success';
                    else if (i === activeIdx) cls = 'badge bg-primary';
                    stepperHtml += '<span class="' + cls + '" data-style="padding:8px 12px;font-size:0.85rem"' + (i === activeIdx ? ' aria-current="step"' : '') + '>' + escHtml(s.label) + '</span>';
                });
                stepperHtml += '</div>';
                stepper.innerHTML = stepperHtml;

                // Body for each state
                let html = '';

                if (state === 'pending_dns' || state === 'propagated') {
                    // When the panel published the record, asking to add it by hand is an invented task. The
                    // values stay on screen, but as a reference, not as an instruction. An account on Cloudflare
                    // is not enough to say so: with the manual way, or when Cloudflare refused, nobody published
                    // it, and until 27/12/2026 the card said "already published" all the same.
                    const published = !!data.pending_published;
                    html += '<div class="alert alert-' + (published ? 'info' : 'warning') + '">';
                    html += published
                        ? '<strong><i class="fas fa-cloud me-1" aria-hidden="true"></i>' + escHtml(t('dns.recPublishedByPanel')) + '</strong>'
                        : '<strong><i class="fas fa-edit me-1" aria-hidden="true"></i>' + escHtml(t('dns.recAddYourself')) + '</strong>';
                    html += '<div class="mt-2"><strong>' + escHtml(t('dns.recName')) + '</strong> <code>' + escHtml(data.pending_dns_name || '') + '</code></div>';
                    html += '<div class="mt-1"><strong>' + escHtml(t('dns.recType')) + '</strong> <code>TXT</code></div>';
                    html += '<div class="mt-1"><strong>' + escHtml(t('dns.recValueShort')) + '</strong> <code data-style="word-break:break-all">' + escHtml(data.pending_dns_value || '') + '</code> ';
                    html += '<button class="btn btn-sm btn-outline-secondary ms-2" data-on-click="copyDkimRotateValue(this)" data-val="' + escHtml(data.pending_dns_value || '') + '" aria-label="' + escHtml(t('common.copy')) + '" title="' + escHtml(t('common.copy')) + '"><i class="fas fa-copy" aria-hidden="true"></i></button></div>';
                    // "Until you activate" takes for granted that you are the one activating.
                    // With a Cloudflare account that is not so: the scheduler calls activatePending
                    // by itself once the propagation hours have passed, and later completeRotation
                    // by itself when the grace period is over. Telling someone they must do a thing
                    // that happens on its own keeps them waiting for a task that does not exist.
                    const autoHours = data.auto_activate_after_hours || 24;
                    html += '<div class="mt-2 small text-muted">' + escHtml(t('dns.newSelectorIs')) + ' <code>' + escHtml(data.pending_selector || '') + '</code>. '
                        + escHtml(t('dns.oldKeyIs')) + ' <code>' + escHtml(data.current_selector || '') + '</code> '
                        + escHtml(!cloudflareConfigured ? t('dns.oldSignsUntilYou')
                            : t(published || state === 'propagated' ? 'dns.oldSignsUntilAuto' : 'dns.oldSignsUntilRecord', { hours: autoHours })) + '</div>';
                    html += '</div>';

                    if (state === 'pending_dns') {
                        html += '<div class="d-flex gap-2 flex-wrap">';
                        html += '<button class="btn btn-primary" data-on-click="rotateDkimCheck()"><i class="fas fa-search me-1" aria-hidden="true"></i>' + escHtml(t('dns.checkPropagation')) + '</button>';
                        html += '<button class="btn btn-outline-danger" data-on-click="rotateDkimCancel()"><i class="fas fa-times me-1" aria-hidden="true"></i>' + escHtml(t('dns.cancelRotation')) + '</button>';
                        html += '</div>';
                        html += '<div class="small text-muted mt-2">' + escHtml(published
                            ? t('dns.propagationCf')
                            : t('dns.propagationManual')) + '</div>';
                    } else {
                        // propagated
                        html += '<div class="alert alert-info"><i class="fas fa-check-circle me-1" aria-hidden="true"></i>' + escHtml(t('dns.recPublishedOk')) + ' ' + (cloudflareConfigured
                            ? escHtml(t('dns.activationAuto', { hours: data.auto_activate_after_hours || 24, days: data.grace_period_days || 7 })) + ' ' + autoStartSentence(data)
                            : escHtml(t('dns.activationYou'))) + '</div>';
                        html += '<div class="d-flex gap-2 flex-wrap">';
                        html += '<button class="btn btn-success" data-on-click="rotateDkimActivate(false)"><i class="fas fa-bolt me-1" aria-hidden="true"></i>' + escHtml(t('dns.activateNew')) + '</button>';
                        html += '<button class="btn btn-outline-primary" data-on-click="rotateDkimCheck()"><i class="fas fa-sync me-1" aria-hidden="true"></i>' + escHtml(t('dns.recheckDns')) + '</button>';
                        html += '<button class="btn btn-outline-danger" data-on-click="rotateDkimCancel()"><i class="fas fa-times me-1" aria-hidden="true"></i>' + escHtml(t('dns.cancelRotation')) + '</button>';
                        html += '</div>';
                    }
                } else if (state === 'active_grace') {
                    const graceDays = data.grace_period_days || 7;
                    const isOver = !!data.grace_period_over;
                    html += '<div class="alert ' + (isOver ? 'alert-success' : 'alert-info') + '">';
                    html += '<strong><i class="fas fa-check-circle me-1" aria-hidden="true"></i>' + escHtml(t('dns.newKeyActive')) + '</strong> ' + escHtml(t('dns.nowSignedWith')) + ' <code>' + escHtml(data.current_selector || '') + '</code>.';
                    if (data.previous_selector) {
                        if (data.previous_in_dns === false) {
                            // The grace period serves to protect a record that exists. If
                            // that record is not there, there is nothing to protect -- and the
                            // thing to say is a different one: that key was not published, so
                            // the signatures made with it could not be verified by anyone.
                            html += '<div class="mt-2 small">' + escHtml(t('dns.oldKey')) + ' <code>' + escHtml(data.previous_selector) + '</code> ' + escHtml(t('dns.oldNotInDns')) + '</div>';
                        } else {
                            html += '<div class="mt-2 small">' + escHtml(t('dns.oldKey')) + ' <code>' + escHtml(data.previous_selector) + '</code> ' + escHtml(tn('dns.oldStays', graceDays)) + (data.previous_in_dns === true ? ' <span class="text-muted">' + escHtml(t('dns.oldVerified')) + '</span>' : '') + '</div>';
                        }
                    }
                    if (data.activated_at) {
                        html += '<div class="mt-1 small text-muted">' + escHtml(t('dns.activatedAt', { date: pickTs(data, 'activated_at') ? formatPanelDate(pickTs(data, 'activated_at')) : data.activated_at })) + '</div>';
                    }
                    html += '</div>';

                    // Compute the expected completion date (activated_at + grace_days)
                    let expectedCompletionStr = '';
                    const actMs = (typeof pickTs === 'function')
                        ? (pickTs(data, 'activated_at') ? pickTs(data, 'activated_at').getTime() : null)
                        : null;
                    if (actMs) {
                        const completionDate = new Date(actMs + graceDays * 24 * 60 * 60 * 1000);
                        expectedCompletionStr = (typeof formatPanelDate === 'function')
                            ? formatPanelDate(completionDate)
                            : completionDate.toLocaleString(window.I18N_LANG);
                    }

                    if (isOver) {
                        if (data.cloudflare_configured) {
                            html += '<div class="alert alert-success"><i class="fas fa-robot me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.graceOver')) + '</strong> ' + escHtml(t('dns.graceOverCf')) + '</div>';
                        } else {
                            html += '<div class="alert alert-warning"><i class="fas fa-clock me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.graceOver')) + '</strong> ' + escHtml(t('dns.graceOverManual')) + ' <a href="/cloudflare" class="alert-link">' + escHtml(t('dns.setUpCf')) + '</a>.</div>';
                        }
                        html += '<button class="btn btn-success" data-on-click="rotateDkimComplete()"><i class="fas fa-flag-checkered me-1" aria-hidden="true"></i>' + escHtml(t('dns.completeRotation')) + '</button>';
                    } else {
                        // BEFORE the grace period: the "Complete" button is ALWAYS disabled.
                        // No way to force it: the server side would refuse the call anyway
                        // (see DkimRotation.completeRotation), so we do not even offer the button.
                        if (data.cloudflare_configured) {
                            html += '<div class="alert alert-info"><i class="fas fa-robot me-1" aria-hidden="true"></i><strong>' + escHtml(t('dns.autoCompleteAt')) + '</strong> ' + escHtml(expectedCompletionStr || tn('dns.daysAfterActivation', graceDays)) + '.<br>' + escHtml(t('dns.autoCompleteHow')) + '</div>';
                        } else {
                            html += '<div class="alert alert-light"><i class="fas fa-hourglass-half me-1" aria-hidden="true"></i>' + escHtml(expectedCompletionStr ? t('dns.waitGraceUntil', { date: expectedCompletionStr }) : tn('dns.waitGrace', graceDays)) + '<br><small class="text-muted">' + escHtml(t('dns.waitGraceManual')) + '</small></div>';
                        }
                        html += '<button class="btn btn-success" disabled title="' + escHtml(t('dns.completeLockedHint')) + '">';
                        html += '<i class="fas fa-lock me-1" aria-hidden="true"></i>' + escHtml(expectedCompletionStr ? t('dns.completeLockedUntil', { date: expectedCompletionStr }) : t('dns.completeLocked'));
                        html += '</button>';
                    }
                }

                body.innerHTML = html;
            }).catch(e => {
                console.error('rotate_status error', e);
            });
        }

        function copyDkimRotateValue(btn) {
            const v = btn.getAttribute('data-val') || '';
            navigator.clipboard.writeText(v).then(() => {
                const old = btn.innerHTML;
                btn.innerHTML = '<i class="fas fa-check" aria-hidden="true"></i> ' + escHtml(t('dns.copied'));
                setTimeout(() => btn.innerHTML = old, 1500);
            });
        }

        // Performs the POST /api/dkim rotate_start with the auto flag chosen by the user.
        function rotateDkimStartExec(useAuto) {
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_start', domain_id: parseInt(currentDomainId), auto: useAuto })
            }).then(r => r.json()).then(data => {
                if (!data.success) { panelSay('danger', t('common.error', { message: data.error || t('common.unknownError') })); return; }
                if (data.warning) {
                    panelSay('warning', '⚠ ' + data.warning);
                } else if (data.message && useAuto) {
                    panelSay('success', '✓ ' + data.message);
                }
                loadDkimRotationStatus(currentDomainId);
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        async function rotateDkimStart() {
            if (!currentDomainId) { panelSay('warning', t('dns.chooseDomainFirst')); return; }
            // Identify the linked CF account (if there is one)
            const domInfo = cfDomainsCf.find(d => d.id === parseInt(currentDomainId));
            const linkedAccount = domInfo && domInfo.cloudflare_account_id
                ? cfAccounts.find(a => a.id === domInfo.cloudflare_account_id)
                : null;
            const acctLabel = linkedAccount
                ? linkedAccount.label + (linkedAccount.email ? ' (' + linkedAccount.email + ')' : '')
                : '';

            // If NO CF is assigned -> manual only
            if (!cloudflareConfigured) {
                if (!await panelConfirm(t('dns.confirmManualStart'))) return;
                rotateDkimStartExec(false);
                return;
            }

            // CF available -> show the modal to choose between Cloudflare and manual DNS
            const modalEl = document.getElementById('rotateModeChooserModal');
            document.getElementById('rotateModeAccountLabel').textContent = acctLabel || t('dns.noneParen');
            // Bootstrap modal (Bootstrap 5)
            const modal = new bootstrap.Modal(modalEl);
            modal.show();
        }

        // Callback invoked by the buttons inside the choice modal
        function rotateDkimStartChooseCloudflare() {
            const modalEl = document.getElementById('rotateModeChooserModal');
            const modal = bootstrap.Modal.getInstance(modalEl);
            if (modal) modal.hide();
            rotateDkimStartExec(true);
        }

        async function rotateDkimStartChooseManual() {
            const modalEl = document.getElementById('rotateModeChooserModal');
            const modal = bootstrap.Modal.getInstance(modalEl);
            if (modal) modal.hide();
            if (!await panelConfirm(t('dns.confirmManual'))) return;
            rotateDkimStartExec(false);
        }

        function rotateDkimCheck() {
            if (!currentDomainId) return;
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_check', domain_id: parseInt(currentDomainId) })
            }).then(r => r.json()).then(data => {
                if (!data.success) { panelSay('danger', t('common.error', { message: data.message || t('common.unknownError') })); return; }
                if (data.propagated) {
                    panelSay('success', '✓ ' + t('dns.propagatedNow'));
                } else {
                    panelSay('warning', '⚠ ' + (data.message || t('dns.notPropagatedYet')));
                }
                loadDkimRotationStatus(currentDomainId);
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        async function rotateDkimActivate(force) {
            if (!currentDomainId) return;
            const msg = force
                ? t('dns.confirmForce')
                : t('dns.confirmActivate');
            if (!await panelConfirm(msg)) return;
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_activate', domain_id: parseInt(currentDomainId), force: !!force })
            }).then(r => r.json()).then(data => {
                panelSay('success', (data.success ? '✓ ' : '✗ ') + (data.message || ''));
                if (data.success) {
                    loadDkimStatus(currentDomainId);
                    loadDnsRecords();
                }
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        async function rotateDkimComplete() {
            if (!currentDomainId) return;
            if (!await panelConfirm(t('dns.confirmComplete'))) return;
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_complete', domain_id: parseInt(currentDomainId) })
            }).then(r => r.json()).then(data => {
                panelSay('success', (data.success ? '✓ ' : '✗ ') + (data.message || ''));
                if (data.success) {
                    loadDkimStatus(currentDomainId);
                    loadDnsRecords();
                }
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        async function rotateDkimCancel() {
            if (!currentDomainId) return;
            if (!await panelConfirm(t('dns.confirmCancel'))) return;
            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'rotate_cancel', domain_id: parseInt(currentDomainId) })
            }).then(r => r.json()).then(data => {
                panelSay('success', (data.success ? '✓ ' : '✗ ') + (data.message || ''));
                loadDkimRotationStatus(currentDomainId);
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        // ===== Blacklist Check =====
        function runBlacklistCheck() {
            const btn = document.getElementById('btnBlCheck');
            const container = document.getElementById('blContainer');
            const overall = document.getElementById('blOverallStatus');
            const originalHtml = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>' + escHtml(t('dns.blChecking'));
            container.innerHTML = '<p class="text-muted"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('dns.blAsking')) + '</p>';
            fetch('/api/blacklist_check').then(r => r.json()).then(data => {
                btn.disabled = false;
                btn.innerHTML = originalHtml;
                if (!data.success) {
                    container.innerHTML = '<div class="alert alert-danger mb-0">' + escHtml(t('common.error', { message: data.error || t('common.unknownError') })) + '</div>';
                    return;
                }
                let totalListed = 0;
                let totalClean = 0, totalErrors = 0;
                let html = '';
                (data.reports || []).forEach(report => {
                    totalListed += report.listed_count;
                    totalClean += report.clean_count;
                    totalErrors += report.error_count;

                    const labelType = report.type === 'IP' ? t('dns.blIp') : t('st.colDomain');
                    let headerClass, badge;
                    if (report.listed_count > 0) {
                        headerClass = 'bg-danger text-white';
                        badge = '<span class="badge bg-light text-danger ms-2"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(tn('dns.blListedN', report.listed_count)) + '</span>';
                    } else if (report.error_count > 0) {
                        headerClass = 'bg-warning text-dark';
                        badge = '<span class="badge bg-secondary ms-2">' + escHtml(tn('dns.blClean', report.clean_count) + ', ' + tn('dns.blErrors', report.error_count)) + '</span>';
                    } else {
                        headerClass = 'bg-success text-white';
                        const txt = tn('dns.blClean', report.clean_count);
                        badge = '<span class="badge bg-light text-success ms-2"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>' + escHtml(txt) + '</span>';
                    }

                    html += '<div class="card mb-3">';
                    html += '<div class="card-header ' + headerClass + ' d-flex justify-content-between align-items-center">';
                    html += '<h3 class="card-heading"><i class="fas fa-key me-1" aria-hidden="true"></i><strong>' + escHtml(labelType) + ':</strong> <code class="ms-1" data-style="background:rgba(255,255,255,0.2);padding:2px 6px;border-radius:3px;color:inherit">' + escHtml(report.target) + '</code>' + badge + '</h3>';
                    html += '<small class="opacity-75">' + escHtml(report.elapsed_ms) + ' ms</small>';
                    html += '</div>';
                    html += '<div class="card-body p-2"><div class="table-responsive"><table class="table table-sm mb-0"><caption class="visually-hidden">' + escHtml(t('dns.tableBlacklists')) + '</caption>';
                    html += '<thead class="table-light"><tr><th scope="col">Blacklist</th><th scope="col">' + escHtml(t('que.colState')) + '</th><th scope="col">' + escHtml(t('dns.blDetails')) + '</th><th scope="col">' + escHtml(t('dns.blLookup')) + '</th></tr></thead><tbody>';
                    (report.results || []).forEach(res => {
                        let stateBadge;
                        if (res.listed) {
                            stateBadge = '<span class="badge bg-danger"><i class="fas fa-ban me-1" aria-hidden="true"></i>' + escHtml(t('dns.blListed')) + '</span>';
                        } else if (res.error) {
                            stateBadge = '<span class="badge bg-secondary"><i class="fas fa-question-circle me-1" aria-hidden="true"></i>' + escHtml(t('common.errorShort')) + '</span>';
                        } else {
                            stateBadge = '<span class="badge bg-success"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('dns.blCleanOne')) + '</span>';
                        }
                        html += '<tr>';
                        html += '<td><strong>' + escHtml(res.blacklist) + '</strong><br><small class="text-muted">' + escHtml(res.zone) + '</small></td>';
                        html += '<td>' + stateBadge + '</td>';
                        html += '<td><small>' + escHtml(res.message || '') + '</small></td>';
                        html += '<td>' + (res.lookup_url ? '<a href="' + escHtml(res.lookup_url) + '" target="_blank" rel="noopener" class="btn btn-sm btn-outline-primary" title="' + escHtml(t('dns.blOpenLookup')) + '" aria-label="' + escHtml(t('dns.blOpenLookup')) + ' ' + escHtml(res.blacklist) + '"><i class="fas fa-external-link-alt" aria-hidden="true"></i></a>' : '') + '</td>';
                        html += '</tr>';
                    });
                    html += '</tbody></table></div></div>';
                    html += '</div>';
                });

                // Overall status badge
                // "All clean" only when every list answered
                if (totalListed === 0 && totalErrors > 0) {
                    overall.innerHTML = '<span class="badge bg-secondary">' + escHtml(tn('dns.blClean', totalClean) + ', ' + tn('dns.blErrors', totalErrors)) + '</span>';
                } else if (totalListed === 0) {
                    overall.innerHTML = totalClean ? '<span class="badge bg-success">' + escHtml(tn('dns.blAllClean', totalClean)) + '</span>' : '';
                } else {
                    overall.innerHTML = '<span class="badge bg-danger">' + escHtml(tn('dns.blYouAreListed', totalListed)) + '</span>';
                }

                if (html === '') {
                    html = '<p class="text-muted">' + escHtml(t('dns.blNoReport')) + '</p>';
                }
                if (data.note) html = '<div class="alert alert-info">' + escHtml(data.note) + '</div>' + html;
                container.innerHTML = html;
            }).catch(e => {
                btn.disabled = false;
                btn.innerHTML = originalHtml;
                container.innerHTML = '<div class="alert alert-danger mb-0">' + escHtml(t('common.networkError', { message: e.message })) + '</div>';
            });
        }


        async function generateDkim() {
            if (!currentDomainId) return;
            if (!await panelConfirm(t('dns.confirmGenerate'))) return;

            fetch('/api/dkim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'generate', domain_id: parseInt(currentDomainId), selector: 'mail' })
            }).then(r => r.json()).then(data => {
                if (data.success) {
                    panelSay('success', t('dns.generated'));
                    loadDnsRecords();
                } else {
                    panelSay('danger', t('common.error', { message: data.error }));
                }
            });
        }

        function verifyDns() {
            const domain = document.getElementById('domainSelect').value;
            if (!domain) { panelSay('warning', t('dns.chooseDomainFirst')); return; }

            fetch('/api/dns', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'verify', domain: domain })
            }).then(r => r.json()).then(data => {
                if (panelRefused(data)) return;
                const container = document.getElementById('verificationResults');
                const body = document.getElementById('verificationBody');
                container.classList.remove('d-none');

                let html = '<div class="d-flex justify-content-between align-items-center mb-3">';
                html += '<h3 class="h5"><i class="fas fa-globe me-1" aria-hidden="true"></i>' + escHtml(t('dns.domainIs', { domain: data.domain })) + '</h3>';
                html += '<span class="score-badge badge ' + (data.all_passed ? 'bg-success' : 'bg-warning') + '">' + escHtml(data.score) + '%</span>';
                html += '</div>';

                html += '<table class="table table-sm table-bordered"><caption class="visually-hidden">' + escHtml(t('dns.tableDomainRecords')) + '</caption><thead class="table-light"><tr><th scope="col" width="80">Record</th><th scope="col" width="50">' + escHtml(t('que.colState')) + '</th><th scope="col">' + escHtml(t('dns.colCheck')) + '</th></tr></thead><tbody>';
                data.checks.forEach(c => {
                    const icon = c.passed ? '<i class="fas fa-check-circle text-success" title="' + escHtml(t('dns.succeeded')) + '" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('dns.succeeded')) + '</span>' : '<i class="fas fa-times-circle text-danger" title="' + escHtml(t('dns.failed')) + '" aria-hidden="true"></i><span class="visually-hidden">' + escHtml(t('dns.failed')) + '</span>';
                    const rowClass = c.passed ? '' : 'table-danger';
                    html += '<tr class="' + rowClass + '">';
                    html += '<td><strong>' + escHtml(c.type) + '</strong></td>';
                    html += '<td class="text-center">' + icon + '</td>';
                    html += '<td>';
                    html += '<div><strong>' + escHtml(c.message) + '</strong></div>';
                    if (c.current_value) {
                        const shortVal = c.current_value.length > 80 ? c.current_value.substring(0, 80) + '...' : c.current_value;
                        html += '<div class="mt-1"><small class="text-muted">' + escHtml(t('dns.found')) + ' </small><code class="small">' + escHtml(shortVal) + '</code></div>';
                    }
                    html += '</td>';
                    html += '</tr>';
                });
                html += '</tbody></table>';

                if (data.all_passed) {
                    html += '<div class="alert alert-success mb-0"><i class="fas fa-check-circle me-2" aria-hidden="true"></i>' + escHtml(t('dns.allRight')) + '</div>';
                } else {
                    html += '<div class="alert alert-warning mb-0"><i class="fas fa-exclamation-triangle me-2" aria-hidden="true"></i>' + escHtml(t('dns.someNeedAttention')) + '</div>';
                }

                body.innerHTML = html;
            }).catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        function copyToClipboard(el) {
            const name = el.querySelector('.record-name').textContent;
            const value = el.querySelector('.record-value').textContent;
            navigator.clipboard.writeText(value).then(() => {
                panelSay('success', t('dns.copiedClipboard'));
            });
        }

        let csrfToken = document.getElementById('csrf_token').value;
