        // ===== Account =====
        const acc = { passkeysAvailable: true, hasEmail: false, hasPasskeys: false };
        const ACC_EMAIL = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}$/;
        const ACC_PASSKEY_NAME = /^[A-Za-z0-9 ._()-]{1,40}$/;
        let pendingPasskey = null;

        // Dates arrive in UTC (ISO with the Z): they are shown in the browser's time zone.
        function accDate(iso) {
            if (!iso) return '-';
            const d = new Date(iso);
            return isNaN(d) ? iso : d.toLocaleString(window.I18N_LANG || undefined);
        }
        async function accPost(action, body) {
            const r = await fetch('/api/account', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(Object.assign({ action: action }, body || {})) });
            try { return await r.json(); } catch (e) { return {}; }
        }
        function accMsg(id, kind, text) {
            const box = document.getElementById(id);
            box.className = 'small mt-2' + (kind ? ' text-' + kind : '');
            box.textContent = text || '';
        }
        function accButton(cls, icon, label, onClick) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'btn btn-sm ' + cls;
            b.title = label;
            b.setAttribute('aria-label', label);
            const i = document.createElement('i');
            i.className = 'fas ' + icon;
            i.setAttribute('aria-hidden', 'true');
            b.append(i);
            b.addEventListener('click', onClick);
            return b;
        }
        function accRow(title, meta, actions, badge) {
            const row = document.createElement('div');
            row.className = 'd-flex justify-content-between align-items-center gap-2 p-2 bg-light rounded mb-2';
            const info = document.createElement('div');
            info.className = 'text-long';
            const strong = document.createElement('strong');
            strong.textContent = title;
            info.append(strong);
            if (badge) {
                const b = document.createElement('span');
                b.className = 'badge bg-info ms-2';
                panelIconText(b, 'fa-location-dot', badge);
                info.append(b);
            }
            const small = document.createElement('small');
            small.className = 'd-block text-muted';
            small.textContent = meta;
            info.append(small);
            const box = document.createElement('div');
            box.className = 'd-flex gap-1 flex-shrink-0';
            actions.forEach(a => box.append(a));
            row.append(info, box);
            return row;
        }
        function accEmpty(box, text) {
            const p = document.createElement('p');
            p.className = 'text-muted text-center py-2 mb-0';
            p.textContent = text;
            box.replaceChildren(p);
        }

        async function loadAccount() {
            let d = {};
            try { d = await (await fetch('/api/account')).json(); } catch (e) { d = {}; }
            if (!d.success) {
                for (const id of ['passkeysList', 'sessionsList']) if (document.getElementById(id)) accEmpty(document.getElementById(id), d.error || t('set.loadFailed'));
                return;
            }
            acc.passkeysAvailable = !!d.passkeysAvailable;
            acc.hasEmail = !!d.email;
            acc.hasPasskeys = d.passkeys.length > 0;
            document.getElementById('accEmailCurrent').textContent = d.email || t('acc.noEmail');
            renderPasskeys(d.passkeys);
            renderSessions(d.sessions);
            document.getElementById('addPasskeyBtn').disabled = !acc.passkeysAvailable;
            document.getElementById('passkeyDomainNote').classList.toggle('d-none', acc.passkeysAvailable);
            const notice = document.getElementById('passkeySetupNotice');
            notice.classList.toggle('d-none', acc.hasPasskeys || new URLSearchParams(location.search).get('setup') !== 'passkey');
        }

        function renderPasskeys(list) {
            const box = document.getElementById('passkeysList');
            if (!list.length) { accEmpty(box, t('set.noPasskeys')); return; }
            box.replaceChildren(...list.map(pk => accRow(pk.name,
                t('set.passkeyMeta', { created: accDate(pk.created_at), used: pk.last_used ? accDate(pk.last_used) : t('adm.never') }),
                [accButton('btn-outline-secondary', 'fa-edit', t('set.renameOne', { name: pk.name }), () => renamePasskey(pk.id, pk.name)),
                 accButton('btn-outline-danger', 'fa-trash', t('adm.deleteOne', { name: pk.name }), () => deletePasskey(pk.id, pk.name))])));
        }

        // The browser and the system, not the whole User-Agent string
        function accBrowser(ua) {
            if (!ua) return t('acc.unknownBrowser');
            const b = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
            const o = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS'
                : /Windows/.test(ua) ? 'Windows' : /FreeBSD/.test(ua) ? 'FreeBSD' : /Linux/.test(ua) ? 'Linux' : '';
            return b || o ? [b, o].filter(Boolean).join(' · ') : ua.slice(0, 60);
        }
        function renderSessions(list) {
            const box = document.getElementById('sessionsList');
            if (!list.length) { accEmpty(box, t('acc.noSessions')); }
            else box.replaceChildren(...list.map(s => accRow(accBrowser(s.user_agent),
                t('acc.sessionMeta', { ip: s.ip || '-', seen: accDate(s.last_seen), created: accDate(s.created_at) }),
                [accButton('btn-outline-danger', 'fa-right-from-bracket', s.current ? t('acc.revokeCurrent') : t('acc.revokeOne'), () => revokeSession(s.id, s.current))],
                s.current ? t('acc.thisSession') : '')));
            document.getElementById('btnRevokeOthers').disabled = !list.some(s => !s.current);
        }
        async function revokeSession(id, current) {
            if (!await panelConfirmDanger(current ? t('acc.confirmRevokeCurrent') : t('acc.confirmRevoke'))) return;
            const r = await accPost('revoke_session', { id: id });
            if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
            if (r.current) window.location.href = '/'; else loadAccount();
        }
        async function revokeOthers() {
            if (!await panelConfirmDanger(t('acc.confirmRevokeOthers'))) return;
            const r = await accPost('revoke_other_sessions');
            if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
            loadAccount();
        }

        // ----- login email: it changes only when the code sent to the new address comes back -----
        async function accEmailRequest() {
            const email = document.getElementById('accEmailNew').value.trim();
            if (!ACC_EMAIL.test(email) || email.length > 254) { accMsg('accEmailMsg', 'danger', t('login.emailInvalid')); return; }
            const r = await accPost('email_request', { email: email });
            if (!r.success) { accMsg('accEmailMsg', 'danger', r.error || t('common.failed')); return; }
            document.getElementById('accEmailCodeBox').classList.remove('d-none');
            accMsg('accEmailMsg', 'success', r.message);
            document.getElementById('accEmailCode').focus();
        }
        async function accEmailConfirm() {
            const code = document.getElementById('accEmailCode').value.trim();
            if (!/^[0-9]{6}$/.test(code)) { accMsg('accEmailMsg', 'danger', t('login.enterOtp')); return; }
            const r = await accPost('email_confirm', { code: code });
            if (!r.success) { accMsg('accEmailMsg', 'danger', r.error || t('common.failed')); return; }
            document.getElementById('accEmailCodeBox').classList.add('d-none');
            document.getElementById('accEmailNew').value = '';
            document.getElementById('accEmailCode').value = '';
            accMsg('accEmailMsg', 'success', t('acc.emailChanged'));
            loadAccount();
        }

        // ----- passkey -----
        async function addPasskey() {
            if (!window.PublicKeyCredential || !navigator.credentials) { panelSay('warning', t('login.passkeyUnsupported')); return; }
            const btn = document.getElementById('addPasskeyBtn');
            btn.disabled = true;
            try {
                const o = await accPost('passkey_register_options');
                if (!o.success) { panelSay('danger', o.error || t('common.failed')); return; }
                let cred;
                try { cred = await navigator.credentials.create(webauthnCreateOptions(o.options)); }
                catch (err) { panelSay('danger', err && err.name === 'NotAllowedError' ? t('set.regCancelled') : t('common.error', { message: err.message })); return; }
                pendingPasskey = { request: o.request, credential: webauthnCredentialJson(cred) };
                document.getElementById('passkeyName').value = '';
                bootstrap.Modal.getOrCreateInstance(document.getElementById('passkeyNameModal')).show();
            } catch (e) {
                panelSay('danger', t('common.networkError', { message: e.message }));
            } finally {
                btn.disabled = !acc.passkeysAvailable;
            }
        }
        async function confirmPasskeyName() {
            if (!pendingPasskey) return;
            const name = document.getElementById('passkeyName').value.trim() || 'Passkey';
            if (!ACC_PASSKEY_NAME.test(name)) { panelSay('warning', t('acc.passkeyNameHint')); return; }
            const r = await accPost('passkey_register', Object.assign({ name: name }, pendingPasskey));
            pendingPasskey = null;
            bootstrap.Modal.getOrCreateInstance(document.getElementById('passkeyNameModal')).hide();
            if (r.success) {
                panelSay('success', t('set.passkeyAdded'));
                history.replaceState(null, '', location.pathname);
            } else {
                panelSay('danger', r.error || t('common.failed'));
            }
            loadAccount();
        }
        function renamePasskey(id, currentName) {
            document.getElementById('renamePasskeyId').value = id;
            document.getElementById('renamePasskeyName').value = currentName;
            bootstrap.Modal.getOrCreateInstance(document.getElementById('renamePasskeyModal')).show();
        }
        async function confirmRenamePasskey() {
            const id = Number(document.getElementById('renamePasskeyId').value);
            const name = document.getElementById('renamePasskeyName').value.trim();
            if (!ACC_PASSKEY_NAME.test(name)) { panelSay('warning', t('acc.passkeyNameHint')); return; }
            const r = await accPost('passkey_rename', { id: id, name: name });
            if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
            bootstrap.Modal.getOrCreateInstance(document.getElementById('renamePasskeyModal')).hide();
            loadAccount();
        }
        async function deletePasskey(id, name) {
            if (!await panelConfirmDanger(t('set.confirmDeletePasskey', { name: name }))) return;
            const r = await accPost('passkey_delete', { id: id });
            if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
            loadAccount();
        }

        // ----- user name (you cannot log in with the name: it serves to recognise yourself in the list) -----
        async function changeUsername() {
            const newUsername = document.getElementById('newUsername').value.trim();
            if (!/^[A-Za-z0-9_-]{3,50}$/.test(newUsername)) { panelSay('danger', t('set.usernameInvalid')); return; }
            if (!await panelConfirm(t('set.confirmUsername', { name: newUsername }))) return;
            const r = await accPost('change_username', { username: newUsername });
            if (!r.success) { panelSay('danger', r.error || t('common.failed')); return; }
            panelSay('success', t('set.usernameChanged'));
            document.getElementById('newUsername').value = '';
        }

        // A request that may ask for confirmation (vault, SSH keys): the shared dialog asks for it and repeats the
        // request by itself (the fetch wrapper and panel-confirm.js); null if whoever was in front closed it.
        async function withIdentity(body, url) {
            const r = await fetch(url || '/api/admins', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body) });
            if (r.status === 403 && r.headers.get('X-Panel-Confirmation') === 'needed') return null;
            return r.json();
        }

        // ===== Root's SSH keys =====
        function sshMsg(kind, text) {
            document.getElementById('sshMsg').innerHTML = text ? '<div class="alert alert-' + kind + ' py-2 small mb-0">' + escHtml(text) + '</div>' : '';
        }
        async function sshLoad() {
            const box = document.getElementById('sshKeysList');
            if (!box) return;
            let d;
            try { d = await (await fetch('/api/ssh-keys')).json(); }
            catch (e) { box.textContent = t('common.networkError', { message: e.message }); return; }
            if (!d.success) { box.textContent = d.error || t('common.unknownError'); return; }
            if (!d.keys.length) { box.innerHTML = '<p class="small text-muted mb-0">' + escHtml(t('set.sshNone')) + '</p>'; return; }
            let html = '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><caption class="visually-hidden">'
                + escHtml(t('set.sshTitle')) + '</caption><thead class="table-light"><tr><th scope="col">' + escHtml(t('set.sshType')) + '</th><th scope="col">'
                + escHtml(t('set.sshComment')) + '</th><th scope="col">' + escHtml(t('set.sshFingerprint')) + '</th><th scope="col"><span class="visually-hidden">'
                + escHtml(t('set.sshActions')) + '</span></th></tr></thead><tbody>';
            for (const k of d.keys) {
                html += '<tr><td class="small">' + escHtml(k.type) + (k.has_options ? ' <span class="badge text-bg-secondary">' + escHtml(t('set.sshOptions')) + '</span>' : '')
                    + '</td><td class="small text-long">' + escHtml(k.comment || '—') + '</td><td class="small font-monospace text-long">' + escHtml(k.fingerprint)
                    + '</td><td class="text-end"><button class="btn btn-outline-danger btn-sm" data-fingerprint="' + escHtml(k.fingerprint) + '" data-on-click="sshRemove(this.dataset.fingerprint)" aria-label="'
                    + escHtml(t('set.sshRemoveOne', { fingerprint: k.fingerprint })) + '"><i class="fas fa-trash" aria-hidden="true"></i></button></td></tr>';
            }
            box.innerHTML = html + '</tbody></table></div>';
        }
        async function sshAdd() {
            const field = document.getElementById('sshNewKey');
            const key = field.value.trim();
            if (!key) { sshMsg('danger', t('set.sshEmpty')); field.focus(); return; }
            let d;
            try { d = await withIdentity({ action: 'add', key: key }, '/api/ssh-keys'); }
            catch (e) { sshMsg('danger', t('common.networkError', { message: e.message })); return; }
            if (d === null) { sshMsg('', ''); return; }
            if (!d.success) { sshMsg('danger', d.error || t('common.unknownError')); return; }
            field.value = '';
            sshMsg('success', t('set.sshAdded', { fingerprint: d.fingerprint }));
            sshLoad();
        }
        async function sshRemove(fingerprint) {
            if (!await panelConfirmDanger(t('set.sshConfirmRemove', { fingerprint: fingerprint }))) return;
            let d;
            try { d = await withIdentity({ action: 'remove', fingerprint: fingerprint }, '/api/ssh-keys'); }
            catch (e) { sshMsg('danger', t('common.networkError', { message: e.message })); return; }
            if (d === null) { sshMsg('', ''); return; }
            if (!d.success) { sshMsg('danger', d.error || t('common.unknownError')); return; }
            sshMsg('success', t('set.sshRemoved', { fingerprint: fingerprint }));
            sshLoad();
        }

        // ===== Vault management =====
        function vaultAlert(kind, icon, text) {
            return '<div class="alert alert-' + kind + ' py-2 small mb-0"><i class="fas ' + icon + ' me-1" aria-hidden="true"></i>' + escHtml(text) + '</div>';
        }
        // Whether a readable copy is kept. Every page says what is true for the choice, so this one follows at once.
        async function vaultCopies(keep) {
            if (!await (keep ? panelConfirm(t('set.confirmCopiesOn')) : panelConfirmDanger(t('set.confirmCopiesOff')))) return;
            const out = document.getElementById('vaultCopiesResult');
            out.innerHTML = '<div class="text-muted small"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('set.copiesChanging')) + '</div>';
            let data;
            try { data = await withIdentity({ action: 'vault_copies', keep: keep }); }
            catch (e) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', t('common.networkError', { message: e.message })); return; }
            if (data === null) { out.innerHTML = ''; return; }
            if (!data.success) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', data.error || t('common.unknownError')); return; }
            document.documentElement.dataset.passwordCopies = keep ? 'on' : 'off';
            // A key shown before is of no use any more, or is no longer the one in use
            document.getElementById('vaultBackupResult').innerHTML = '';
            document.getElementById('vaultRotateResult').innerHTML = '';
            out.innerHTML = vaultAlert('success', 'fa-check-circle', data.message);
        }
        async function vaultBackupKey() {
            const out = document.getElementById('vaultBackupResult');
            out.innerHTML = '<div class="text-muted small"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('set.exporting')) + '</div>';
            let data;
            try { data = await withIdentity({ action: 'vault_backup_key' }); }
            catch (e) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', t('common.networkError', { message: e.message })); return; }
            if (data === null) { out.innerHTML = ''; return; }
            if (!data.success) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', data.error || t('common.unknownError')); return; }
            let html = '<div class="alert alert-success py-2 mb-2 small">';
            html += '<i class="fas fa-check-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('set.exported')) + '</strong> ' + escHtml(t('set.exportedHint'));
            html += '</div>';
            html += '<div class="input-group input-group-sm mb-2">';
            html += '<span class="input-group-text" id="vaultKeyLabel">' + escHtml(t('set.keyBase64')) + '</span>';
            html += '<input type="text" class="form-control font-monospace" id="vaultBackupKeyValue" value="" readonly aria-labelledby="vaultKeyLabel">';
            html += '<button class="btn btn-outline-secondary" type="button" data-on-click="vaultCopyBackupKey()"><i class="fas fa-copy me-1" aria-hidden="true"></i>' + escHtml(t('common.copy')) + '</button>';
            html += '<button class="btn btn-outline-primary" type="button" data-on-click="vaultDownloadBackupKey()"><i class="fas fa-download me-1" aria-hidden="true"></i>' + escHtml(t('set.downloadTxt')) + '</button>';
            html += '</div>';
            html += '<div class="small text-muted">' + escHtml(t('set.fileOnServer')) + ' <code>' + escHtml(data.key_file_path || '') + '</code></div>';
            out.innerHTML = html;
            // The value goes in as a property, not inside the HTML
            document.getElementById('vaultBackupKeyValue').value = data.key_base64 || '';
        }
        function vaultCopyBackupKey() {
            const v = document.getElementById('vaultBackupKeyValue').value;
            if (!v) return;
            panelCopy(v, () => panelSay('success', t('set.keyCopied')));
        }
        function vaultDownloadBackupKey() {
            const field = document.getElementById('vaultBackupKeyValue');
            const v = field ? field.value : '';
            if (!v) return;
            const url = URL.createObjectURL(new Blob([v + '\n'], { type: 'text/plain' }));
            const a = document.createElement('a');
            a.href = url;
            a.download = 'daemoxcp-mail-vault-private-key-' + new Date().toISOString().replace(/[:.]/g, '-') + '.txt';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }
        async function vaultRotateKey() {
            if (!await panelConfirmDanger(t('set.confirmRotate'))) return;
            const out = document.getElementById('vaultRotateResult');
            out.innerHTML = '<div class="text-muted small"><i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>' + escHtml(t('set.rotating')) + '</div>';
            let data;
            try { data = await withIdentity({ action: 'vault_rotate_key' }); }
            catch (e) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', t('common.networkError', { message: e.message })); return; }
            if (data === null) { out.innerHTML = ''; return; }
            if (!data.success) { out.innerHTML = vaultAlert('danger', 'fa-times-circle', data.error || t('common.unknownError')); return; }
            const s = data.summary || {};
            let html = '<div class="alert ' + ((s.failed || 0) > 0 ? 'alert-warning' : 'alert-success') + ' py-2 mb-0 small">';
            html += '<i class="fas fa-check-circle me-1" aria-hidden="true"></i><strong>' + escHtml(t('set.rotated')) + '</strong><br>';
            html += escHtml(t('set.reencrypted', { n: s.reencrypted || 0, total: s.total || 0 }));
            if ((s.failed || 0) > 0) html += ' ' + escHtml(tn('set.rotateFailed', s.failed));
            html += '<br><small class="text-muted">' + escHtml(data.message || '') + '</small>';
            html += '</div>';
            out.innerHTML = html;
        }

