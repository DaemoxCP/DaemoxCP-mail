        // ===== Password field (shared component, see passwordField) =====
{{part:rule}}
        function pwShow(id, showIt) {
            const input = document.getElementById(id);
            const btn = document.getElementById(id + 'Show');
            const isVisible = showIt === undefined ? input.type === 'password' : showIt;
            input.type = isVisible ? 'text' : 'password';
            btn.innerHTML = isVisible ? '<i class="fas fa-eye-slash" aria-hidden="true"></i>' : '<i class="fas fa-eye" aria-hidden="true"></i>';
            btn.setAttribute('aria-label', isVisible ? t('pw.hide') : t('pw.show'));
        }

        // Empty is fine (in "Edit" it means "do not change"): whoever saves checks whether it is required.
        function pwCheck(id) {
            const input = document.getElementById(id);
            const v = input.value;
            let msg = '';
            if (v) {
                const forbidden = [...new Set([...v].filter(c => !PW_CHARACTER.test(c)))];
                if (forbidden.length) {
                    msg = t('pw.badChar', { chars: forbidden.map(c => c === ' ' ? t('pw.space') : c.trim() === '' ? t('pw.specialSpace') : c).join(' '),
                                            symbols: PW_SYMBOLS.split('').join(' ') });
                } else if (v.length < PW_MIN) {
                    msg = t('pw.min', { n: PW_MIN });
                } else if (v.length > PW_MAX) {
                    msg = t('pw.max', { n: PW_MAX });
                }
            }
            document.getElementById(id + 'Err').textContent = msg;
            input.classList.toggle('is-invalid', !!msg);
            return !msg;
        }

        function pwPutPassword(id, pw) {
            const input = document.getElementById(id);
            input.value = pw;
            pwShow(id, true);
            pwCheck(id);
        }

        // The full generator, with its options: the choice goes back into the field it started from.
        function pwGenerate(id) {
            window.__pwGenCallback = function (pw) {
                pwPutPassword(id, pw);
                const input = document.getElementById(id);
                input.focus();
                input.select();
            };
            openPasswordGeneratorModal();
        }

        // A password proposed right away, with the generator's default settings (on the server).
        // If meanwhile something has been typed or pasted into the field, the proposal is discarded.
        function pwPropose(id) {
            fetch('/api/mailboxes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'generate_password', csrf_token: csrfToken })
            }).then(r => r.json()).then(data => {
                if (data.success && data.password && !document.getElementById(id).value) pwPutPassword(id, data.password);
            }).catch(() => {});
        }

        function pwDoCopy(id) {
            const input = document.getElementById(id);
            if (!input.value) { document.getElementById(id + 'Err').textContent = t('pw.empty'); input.classList.add('is-invalid'); return; }
            const done = () => {
                const btn = document.getElementById(id + 'Copy');
                btn.innerHTML = '<i class="fas fa-check" aria-hidden="true"></i>';
                btn.setAttribute('aria-label', t('pw.copied'));
                setTimeout(() => { btn.innerHTML = '<i class="fas fa-copy" aria-hidden="true"></i>'; btn.setAttribute('aria-label', t('pw.copy')); }, 1500);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(input.value).then(done).catch(() => { if (pwCopyOldWay(input)) done(); });
            } else if (pwCopyOldWay(input)) {
                done();
            }
        }

        // execCommand('copy') does not copy from a password field: it is made readable for the instant of the copy.
        function pwCopyOldWay(input) {
            const kindValue = input.type;
            input.type = 'text';
            input.select();
            let ok = false;
            try { ok = document.execCommand('copy'); } catch (e) { }
            input.type = kindValue;
            return ok;
        }

        // Where the panel keeps no copy of the passwords (Settings), the one just saved is shown here, with its button to
        // copy it, until whoever set it closes the notice: afterwards nobody can read it again.
        function pwOnce(address, password) {
            if (pwKept() || !password) return;
            const notice = panelSay('warning', t('pw.once', { address: address }));
            const group = document.createElement('div');
            group.className = 'input-group input-group-sm my-1';
            const field = document.createElement('input');
            field.type = 'text';
            field.readOnly = true;
            field.className = 'form-control font-monospace';
            field.value = password;
            field.setAttribute('aria-label', t('pw.onceOf', { address: address }));
            const copy = document.createElement('button');
            copy.type = 'button';
            copy.className = 'btn btn-outline-secondary';
            copy.innerHTML = '<i class="fas fa-copy me-1" aria-hidden="true"></i>' + escHtml(t('common.copy'));
            copy.addEventListener('click', () => panelCopy(password, () => {
                copy.innerHTML = '<i class="fas fa-check me-1" aria-hidden="true"></i>' + escHtml(t('pw.copied'));
            }));
            group.append(field, copy);
            notice.append(group);
        }
