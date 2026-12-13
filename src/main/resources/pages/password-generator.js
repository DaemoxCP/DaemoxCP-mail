        // ===== Password Generator (modal riusabile) =====
        function openPasswordGeneratorModal() {
            // Reset preview
            document.getElementById('pwgenPreview').value = '';
            document.getElementById('pwgenStrengthBadge').textContent = '—';
            document.getElementById('pwgenStrengthBadge').className = 'badge bg-secondary';
            document.getElementById('pwgenEntropyText').textContent = t('pw.entropyNone');
            document.getElementById('pwgenUseBtn').disabled = true;
            // Update the Include note based on the selected type
            pwgenUpdateIncludeNote();
            new bootstrap.Modal(document.getElementById('passwordGeneratorModal')).show();
            // Generate a password right away with the defaults so the user sees an example
            setTimeout(pwgenGenerate, 100);
        }

        // The length slider writes the number into the field next to it. It was an assignment in the
        // inline handler; the handlers now only call functions (panel-actions.js, finding 178).
        function pwgenSetLength(value) {
            document.getElementById('pwgenLength').value = value;
        }

        function pwgenLengthDelta(delta) {
            const input = document.getElementById('pwgenLength');
            let v = parseInt(input.value) + delta;
            if (v < PW_MIN) v = PW_MIN;
            if (v > PW_MAX) v = PW_MAX;
            input.value = v;
            const range = document.getElementById('pwgenLengthRange');
            if (v <= 64) range.value = v;
        }

        function pwgenUpdateIncludeNote() {
            const type = document.querySelector('input.pwgen-type:checked').value;
            const numbersChk = document.getElementById('pwgenIncludeNumbers');
            const symbolsChk = document.getElementById('pwgenIncludeSymbols');
            const note = document.getElementById('pwgenIncludeNote');
            if (type === 'easy_to_say') {
                numbersChk.disabled = true; symbolsChk.disabled = true;
                numbersChk.checked = false; symbolsChk.checked = false;
                note.textContent = t('pw.sayNote');
            } else {
                numbersChk.disabled = false; symbolsChk.disabled = false;
                note.textContent = '';
            }
        }

        // Listener per radio type
        document.addEventListener('change', function(e) {
            if (e.target && e.target.classList && e.target.classList.contains('pwgen-type')) {
                pwgenUpdateIncludeNote();
            }
        });

        function pwgenGenerate() {
            // Within the inputs' limits even if something else is typed into the field (the server applies them anyway).
            const length = Math.min(PW_MAX, Math.max(PW_MIN, parseInt(document.getElementById('pwgenLength').value) || 20));
            document.getElementById('pwgenLength').value = length;
            const type = document.querySelector('input.pwgen-type:checked').value;
            const lo = document.getElementById('pwgenIncludeLower').checked;
            const up = document.getElementById('pwgenIncludeUpper').checked;
            const nu = document.getElementById('pwgenIncludeNumbers').checked;
            const sy = document.getElementById('pwgenIncludeSymbols').checked;

            if (!lo && !up && !nu && !sy) {
                panelSay('warning', t('pw.pickCategory'));
                return;
            }

            fetch('/api/mailboxes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'generate_password',
                    length: length,
                    type: type,
                    include_lowercase: lo,
                    include_uppercase: up,
                    include_numbers: nu,
                    include_symbols: sy,
                    csrf_token: csrfToken
                })
            })
            .then(r => r.json())
            .then(data => {
                if (!data.success) {
                    panelSay('danger', t('common.error', { message: data.error || '' }));
                    return;
                }
                document.getElementById('pwgenPreview').value = data.password;
                const ent = data.entropy_bits || 0;
                const levelValue = data.strength || '';
                document.getElementById('pwgenEntropyText').textContent = t('pw.entropy', { bits: ent });
                const badge = document.getElementById('pwgenStrengthBadge');
                badge.textContent = ({ weak: t('pw.strength.weak'), fair: t('pw.strength.fair'), strong: t('pw.strength.strong'), very_strong: t('pw.strength.very_strong') })[levelValue] || '—';
                if (levelValue === 'very_strong' || levelValue === 'strong') badge.className = 'badge bg-success';
                else if (levelValue === 'fair')      badge.className = 'badge bg-warning text-dark';
                else                              badge.className = 'badge bg-danger';
                document.getElementById('pwgenUseBtn').disabled = false;
            })
            .catch(e => panelSay('danger', t('common.networkError', { message: e.message })));
        }

        function pwgenCopy() {
            const v = document.getElementById('pwgenPreview').value;
            if (!v) return;
            navigator.clipboard.writeText(v).catch(() => {});
        }

        function pwgenUse() {
            const v = document.getElementById('pwgenPreview').value;
            if (!v) return;
            const cb = window.__pwGenCallback;
            // Close the modal and invoke the callback
            const modalEl = document.getElementById('passwordGeneratorModal');
            const modal = bootstrap.Modal.getInstance(modalEl);
            if (modal) modal.hide();
            if (typeof cb === 'function') cb(v);
            window.__pwGenCallback = null;
        }

