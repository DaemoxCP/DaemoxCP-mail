        // ===== Jail Configuration =====
        // Helper for the preset buttons: sets the value of the input
        function setCfg(id, value) {
            const el = document.getElementById(id);
            if (el) { el.value = value; el.dispatchEvent(new Event('input')); }
        }

        // The live state of every jail. shared: the request already under way, if there is one. At the page's
        // opening the jail selector and the live state card ask together, and each request runs seven
        // fail2ban-client for every jail (measured on 17/12/2026: two at once took 26 and 45 seconds). After a change
        // or the Refresh button a new one, so that it shows the change. The answer is shared: read it, never change it.
        let jailLiveStateRequest = null;
        function jailLiveStateAll(shared) {
            if (!shared || !jailLiveStateRequest) {
                const request = fetch('/api/fail2ban?action=live_state_all').then(r => r.json());
                const done = () => { if (jailLiveStateRequest === request) jailLiveStateRequest = null; };
                request.then(done, done);
                jailLiveStateRequest = request;
            }
            return jailLiveStateRequest;
        }

        // Fills the select with all the currently active jails (called at startup)
        function populateJailSelect(onDone) {
            const sel = document.getElementById('cfgJailSelect');
            const prev = sel.value;
            jailLiveStateAll(true).then(data => {
                if (!data || !Array.isArray(data.jails)) { if (onDone) onDone(); return; }
                const names = data.jails.map(j => j.name).filter(Boolean);
                if (names.length === 0) { if (onDone) onDone(); return; }
                // Keeps the previous selection if still valid
                sel.innerHTML = names.map(n => '<option value="' + escHtml(n) + '">' + escHtml(n) + '</option>').join('');
                if (names.indexOf(prev) >= 0) sel.value = prev;
                if (onDone) onDone();
            }).catch(() => { if (onDone) onDone(); });
        }

        // Available filter options, grouped by jail "family".
        // For each jail we show ONLY the options of its family (e.g. dovecot
        // does not see the postfix presets). A "custom" option is always available. Every one of Postfix's counts the
        // wrong passwords: until 27/12/2026 "Medium" was mode=more and there was a mode=ddos, which leave them out.
        const FILTER_PRESETS = {
            postfix: [
                { value: 'postfix-sasl', label: t('jc.fSafe'), badge: t('jc.bNoScanner'), catches: t('jc.pfSaslCatches'), misses: t('jc.pfSaslMisses') },
                { value: 'postfix[mode=extra]', label: t('jc.fMedium'), badge: '', catches: t('jc.pfMoreCatches'), misses: t('jc.pfMoreMisses') },
                { value: 'postfix[mode=aggressive]', label: t('jc.fAggressive'), badge: t('jc.bAntiBot'), catches: t('jc.pfAggCatches'), misses: t('jc.pfAggMisses') }
            ],
            dovecot: [
                { value: 'dovecot', label: t('jc.fSafe'), badge: t('jc.bNoScanner'), catches: t('jc.dvCatches'), misses: t('jc.dvMisses') },
                { value: 'dovecot[mode=aggressive]', label: t('jc.fAggressive'), badge: t('jc.bAntiBot'), catches: t('jc.dvAggCatches'), misses: t('jc.dvAggMisses') }
            ],
            rspamd: [
                { value: 'rspamd', label: t('jc.fStandard'), badge: '', catches: t('jc.rsCatches'), misses: t('jc.rsMisses') }
            ],
            other: [
                { value: '__custom__', label: t('jc.fCustom'), badge: '', catches: t('jc.customCatches'), misses: '' }
            ]
        };

        // Determines the family of a jail from its name.
        function jailFamily(jailName) {
            const n = (jailName || '').toLowerCase();
            if (n.includes('postfix')) return 'postfix';
            if (n.includes('dovecot')) return 'dovecot';
            if (n.includes('rspamd')) return 'rspamd';
            return 'other';
        }

        // fail2ban's own postfix filter counts a wrong password only in these modes (measured with fail2ban-regex).
        function leavesPasswordsOut(filter) {
            const m = /^postfix(?:\[(.*)\])?$/.exec((filter || '').trim());
            return !!m && !/(^|,)\s*mode\s*=\s*(auth|extra|aggressive)\s*(,|$)/.test(m[1] || '');
        }

        function renderFilterOptions(jail, currentFilter) {
            const family = jailFamily(jail);
            const container = document.getElementById('cfgFilterOptions');
            const customWrap = document.getElementById('cfgFilterCustom');
            const customInput = document.getElementById('cfgFilter');
            const currentEl = document.getElementById('cfgFilterCurrent');
            if (!container) return;

            currentEl.textContent = currentFilter || t('jc.notSet');

            // Jails without presets (daemoxcp-mail-auth, roundcube-auth, ...):
            // no card, only a simple input prefilled with the current value.
            if (family === 'other') {
                container.innerHTML =
                    '<div class="alert alert-info py-2 px-3 mb-0 small">'
                    + '<i class="fas fa-info-circle me-1" aria-hidden="true"></i>'
                    + escHtml(t('jc.customJail', { jail: jail }))
                    + '</div>';
                customWrap.classList.remove('d-none');
                if (customInput) customInput.value = currentFilter || '';
                window.__cfgSelectedFilter = '__custom__';
                return;
            }

            // The known families (postfix, dovecot, rspamd): cards to click, and "Custom"
            const presets = (FILTER_PRESETS[family] || []).concat(FILTER_PRESETS.other);

            // Work out which preset matches the current filter; if none, it is custom
            let activeValue = currentFilter;
            const knownValues = presets.map(p => p.value);
            if (currentFilter && !knownValues.includes(currentFilter)) {
                activeValue = '__custom__';
                customWrap.classList.remove('d-none');
                if (customInput) customInput.value = currentFilter;
            } else {
                customWrap.classList.add('d-none');
                if (customInput) customInput.value = '';
            }

            const warning = family === 'postfix' && leavesPasswordsOut(currentFilter)
                ? '<div class="alert alert-warning py-2 px-3 mb-0 small" id="cfgFilterNoPasswords">'
                    + '<i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>' + escHtml(t('jc.pfNoPasswords')) + '</div>'
                : '';
            container.innerHTML = warning + presets.map(p => {
                const isActive = (p.value === activeValue);
                const badgeHtml = p.badge
                    ? '<span class="badge bg-success ms-2" data-style="font-size:.65rem"><i class="fas fa-star me-1" aria-hidden="true"></i>' + escHtml(p.badge) + '</span>'
                    : '';
                const inUseBadge = isActive
                    ? '<span class="badge bg-primary ms-2" data-style="font-size:.65rem"><i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('jc.inUse')) + '</span>'
                    : '';
                // Colors that work on the light AND the dark theme:
                //  - border: solid blue if active, semi-transparent grey if inactive
                //  - background: transparent blue tint if active, no background if inactive
                //    (so the color of the parent container stays visible)
                const borderColor = isActive ? 'var(--kind-info)' : 'var(--field-border)';
                const bg = isActive ? 'rgba(13,110,253,0.15)' : 'transparent';
                return '<div class="filter-option" data-value="' + escHtml(p.value) + '" '
                     + 'data-style="cursor:pointer; padding:10px; border:2px solid ' + borderColor + '; border-radius:6px; background:' + bg + '" '
                     + 'data-on-click="selectFilterOption(this.dataset.value)">'
                     + '<div class="d-flex justify-content-between align-items-center mb-1 flex-wrap gap-1">'
                     + '  <div><strong>' + escHtml(p.label) + '</strong> <code class="small text-muted ms-2">' + escHtml(p.value === '__custom__' ? t('jc.otherFilter') : p.value) + '</code>' + badgeHtml + inUseBadge + '</div>'
                     + '</div>'
                     + (p.catches ? '<div class="small text-success mb-0"><i class="fas fa-check-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('jc.catches')) + '</strong> ' + escHtml(p.catches) + '</div>' : '')
                     + (p.misses ? '<div class="small text-muted mb-0"><i class="fas fa-times-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('jc.misses')) + '</strong> ' + escHtml(p.misses) + '</div>' : '')
                     + '</div>';
            }).join('');
        }

        // Click on a card -> select that filter
        function selectFilterOption(value) {
            const customWrap = document.getElementById('cfgFilterCustom');
            const customInput = document.getElementById('cfgFilter');
            if (value === '__custom__') {
                customWrap.classList.remove('d-none');
                if (customInput) customInput.focus();
            } else {
                customWrap.classList.add('d-none');
                if (customInput) customInput.value = value;
            }
            // Re-apply the active styles without reloading from the server
            const cards = document.querySelectorAll('.filter-option');
            cards.forEach(c => {
                const active = c.getAttribute('data-value') === value;
                c.style.borderColor = active ? 'var(--kind-info)' : 'var(--field-border)';
                c.style.background = active ? 'rgba(13,110,253,0.15)' : 'transparent';
            });
            // Store the selection (for the next save)
            window.__cfgSelectedFilter = value;
        }

        function loadJailConfig() {
            const jail = document.getElementById('cfgJailSelect').value;
            const status = document.getElementById('cfgJailStatus');
            status.textContent = t('common.loading');
            status.className = 'ms-2 small text-muted';
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'get_jail_config', jail: jail })
            }).then(r => r.json()).then(data => {
                if (data.success) {
                    document.getElementById('cfgMaxRetry').value = data.max_retry;
                    document.getElementById('cfgFindTime').value = data.find_time;
                    document.getElementById('cfgBanTime').value = data.ban_time;
                    // Filtro + ignoreip
                    renderFilterOptions(jail, data.filter || '');
                    window.__cfgSelectedFilter = data.filter || '';
                    renderIgnoreIpList(jail, data.ignoreip || []);
                    status.textContent = t('jc.readFrom');
                    status.className = 'ms-2 small text-success';
                } else {
                    status.textContent = t('common.error', { message: data.message || t('common.unknownError') });
                    status.className = 'ms-2 small text-danger';
                    renderIgnoreIpList(jail, []);
                    renderFilterOptions(jail, '');
                }
            }).catch(e => {
                status.textContent = t('common.error', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }

        function renderIgnoreIpList(jail, ips) {
            const el = document.getElementById('cfgIgnoreIpList');
            if (!el) return;
            if (!ips || ips.length === 0) {
                el.innerHTML = '<span class="text-muted small"><i class="fas fa-info-circle me-1" aria-hidden="true"></i>' + escHtml(t('jc.noIgnore', { jail: jail })) + '</span>';
                return;
            }
            el.innerHTML = ips.map(ip =>
                '<span class="badge bg-light text-dark border me-1 mb-1" data-style="font-size:.8rem">' +
                '<code>' + escHtml(ip) + '</code>' +
                ' <button class="btn btn-link btn-sm p-0 ms-1" data-style="font-size:.75rem;color:var(--kind-danger)" data-ip="' + escHtml(ip) + '" data-on-click="removeIgnoreIp(this.dataset.ip)" title="' + escHtml(t('jc.removeIgnore')) + '" aria-label="' + escHtml(t('jc.removeIgnore')) + ' ' + escHtml(ip) + '"><i class="fas fa-times" aria-hidden="true"></i></button>' +
                '</span>'
            ).join('');
        }

        async function saveJailFilter() {
            const jail = document.getElementById('cfgJailSelect').value;
            const status = document.getElementById('cfgJailStatus');
            // The selected filter is both the clicked preset and the custom text.
            // If the user clicked "Custom", it takes the value of the input.
            let filter = window.__cfgSelectedFilter || '';
            const customInput = document.getElementById('cfgFilter');
            if (filter === '__custom__') {
                filter = customInput ? customInput.value.trim() : '';
            }
            if (!filter || filter === '__custom__') {
                status.textContent = t('jc.chooseFilter');
                status.className = 'ms-2 small text-danger';
                return;
            }
            if (!await panelConfirm(t('jc.confirmFilter', { jail: jail, filter: filter }))) return;
            status.textContent = t('jc.savingFilter');
            status.className = 'ms-2 small text-muted';
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'set_jail_filter', jail: jail, filter: filter })
            }).then(r => r.json()).then(data => {
                status.textContent = data.success ? t('jc.ok', { message: data.message || '' }) : t('common.error', { message: data.message || '' });
                status.className = 'ms-2 small ' + (data.success ? 'text-success' : 'text-danger');
                if (data.success) {
                    setTimeout(() => loadJailConfig(), 500);
                    if (typeof loadJailLiveState === 'function') setTimeout(loadJailLiveState, 1000);
                }
            }).catch(e => {
                status.textContent = t('common.networkError', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }

        function addIgnoreIp() {
            const jail = document.getElementById('cfgJailSelect').value;
            const ip = document.getElementById('cfgIgnoreIpInput').value.trim();
            const status = document.getElementById('cfgJailStatus');
            if (!ip) { status.textContent = t('jc.needIp'); status.className = 'ms-2 small text-danger'; return; }
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'add_jail_ignoreip', jail: jail, ip: ip })
            }).then(r => r.json()).then(data => {
                status.textContent = data.success ? t('jc.ok', { message: data.message || '' }) : t('common.error', { message: data.message || '' });
                status.className = 'ms-2 small ' + (data.success ? 'text-success' : 'text-danger');
                if (data.success) {
                    document.getElementById('cfgIgnoreIpInput').value = '';
                    loadJailConfig();
                }
            }).catch(e => {
                status.textContent = t('common.networkError', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }

        async function removeIgnoreIp(ip) {
            const jail = document.getElementById('cfgJailSelect').value;
            const status = document.getElementById('cfgJailStatus');
            if (!await panelConfirmDanger(t('jc.confirmRemoveIgnore', { ip: ip, jail: jail }))) return;
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'remove_jail_ignoreip', jail: jail, ip: ip })
            }).then(r => r.json()).then(data => {
                status.textContent = data.success ? t('jc.ok', { message: data.message || '' }) : t('common.error', { message: data.message || '' });
                status.className = 'ms-2 small ' + (data.success ? 'text-success' : 'text-danger');
                if (data.success) loadJailConfig();
            }).catch(e => {
                status.textContent = t('common.networkError', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }

        function saveJailConfig() {
            const jail = document.getElementById('cfgJailSelect').value;
            const maxRetry = parseInt(document.getElementById('cfgMaxRetry').value, 10);
            const findTime = parseInt(document.getElementById('cfgFindTime').value, 10);
            const banTime = parseInt(document.getElementById('cfgBanTime').value, 10);
            const status = document.getElementById('cfgJailStatus');
            if (!Number.isFinite(maxRetry) || !Number.isFinite(findTime) || !Number.isFinite(banTime)) {
                status.textContent = t('jc.needNumbers');
                status.className = 'ms-2 small text-danger';
                return;
            }
            status.textContent = t('jc.saving');
            status.className = 'ms-2 small text-muted';
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'update_jail_config',
                    jail: jail,
                    max_retry: maxRetry,
                    find_time: findTime,
                    ban_time: banTime
                })
            }).then(r => r.json()).then(data => {
                if (data.success) {
                    status.textContent = data.message || t('ssl.savedShort');
                    status.className = 'ms-2 small text-success';
                    loadStatus();
                } else {
                    status.textContent = t('common.error', { message: data.message || data.error || t('common.unknownError') });
                    status.className = 'ms-2 small text-danger';
                }
            }).catch(e => {
                status.textContent = t('common.error', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }

        async function saveJailConfigAllJails() {
            const maxRetry = parseInt(document.getElementById('cfgMaxRetry').value, 10);
            const findTime = parseInt(document.getElementById('cfgFindTime').value, 10);
            const banTime = parseInt(document.getElementById('cfgBanTime').value, 10);
            const status = document.getElementById('cfgJailStatus');
            if (!Number.isFinite(maxRetry) || !Number.isFinite(findTime) || !Number.isFinite(banTime)) {
                status.textContent = t('jc.needNumbers');
                status.className = 'ms-2 small text-danger';
                return;
            }
            if (!await panelConfirm(t('jc.confirmAll', { maxretry: maxRetry, findtime: findTime, bantime: banTime }))) return;
            status.textContent = t('jc.applying');
            status.className = 'ms-2 small text-muted';
            fetch('/api/fail2ban', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'update_all_jails_config',
                    max_retry: maxRetry,
                    find_time: findTime,
                    ban_time: banTime
                })
            }).then(r => r.json()).then(data => {
                if (data.success) {
                    status.textContent = tn('jc.appliedTo', data.success_count || 0);
                    status.className = 'ms-2 small text-success';
                } else {
                    let msg = data.message || data.error || t('common.errorShort');
                    if (Array.isArray(data.results)) {
                        const failed = data.results.filter(r => !r.success).map(r => r.jail + ': ' + r.message).join('\n');
                        if (failed) msg += '\n' + failed;
                    }
                    status.textContent = t('common.error', { message: msg });
                    status.className = 'ms-2 small text-danger';
                }
                loadStatus();
                if (typeof loadJailLiveState === 'function') loadJailLiveState();
            }).catch(e => {
                status.textContent = t('common.error', { message: e.message });
                status.className = 'ms-2 small text-danger';
            });
        }
