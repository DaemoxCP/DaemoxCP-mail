        // ===== Turn into a mailbox (the server decides: AddressTransform) =====
        let acInfo = null;
        function acShow(id, si) { document.getElementById(id).classList.toggle('d-none', !si); }
        function acData(iso) { return iso ? iso.substring(8, 10) + '/' + iso.substring(5, 7) + '/' + iso.substring(0, 4) : ''; }

        function openToMailbox(id) {
            const a = currentAliases.find(x => parseInt(x.id) === id);
            if (!a) return;
            acInfo = { address: a.source, fingerprint: '', mail: false };
            panelIconText(document.getElementById('aMailboxTitle'), 'fa-inbox', t('ac.titleFor', { address: a.source }));
            document.getElementById('acErr').textContent = '';
            acShow('acLoading', true);
            acShow('acNo', false);
            acShow('acSi', false);
            document.getElementById('acVia').disabled = true;
            document.getElementById('acKeep').checked = false;
            document.getElementById('acRecover').checked = false;
            document.getElementById('acArchive').checked = false;
            document.getElementById('acPass').value = '';
            pwShow('acPass', false);
            pwCheck('acPass');
            document.getElementById('acName').value = '';
            document.getElementById('acQuota').value = '1024';
            bootstrap.Modal.getOrCreateInstance(document.getElementById('aMailboxModal')).show();
            fetch('/api/aliases?transform=' + encodeURIComponent(a.source)).then(r => r.json()).then(d => {
                acShow('acLoading', false);
                if (!d.success || !d.possible) {
                    document.getElementById('acNo').textContent = d.reason || d.error || t('conv.notPossible');
                    acShow('acNo', true);
                    return;
                }
                acInfo.fingerprint = d.fingerprint;
                acInfo.mail = !!(d.mail && d.mail.present);
                document.getElementById('acAddress').textContent = d.address;
                const box = document.getElementById('acDestinations');
                box.textContent = '';
                if (d.destinations.length) {
                    box.appendChild(document.createTextNode(t('ac.nowGoesTo') + ' '));
                    d.destinations.forEach((x, k) => {
                        if (k) box.appendChild(document.createTextNode(', '));
                        const c = document.createElement('code');
                        c.textContent = x.destination;
                        box.appendChild(c);
                        if (!x.active) box.appendChild(document.createTextNode(' ' + t('ac.inactive')));
                    });
                    box.appendChild(document.createTextNode('. ' + t('ac.withoutTick')));
                }
                const vq = (d.towardsHere || []).filter(x => x.active).map(x => x.source);
                document.getElementById('acToHere').textContent = vq.length
                    ? t('ac.alsoFrom', { list: vq.join(', ') }) : '';
                if (acInfo.mail) {
                    const p = d.mail;
                    document.getElementById('acMailInfo').textContent = t('ac.oldMailInfo', {
                            messages: (p.atLeast ? t('ac.atLeast') + ' ' : '') + tn('conv.messages', p.messages), size: p.size })
                        + (p.last ? ' ' + t('ac.lastOne', { date: acData(p.last) }) : '')
                        + (p.filters ? ' ' + t('ac.oldFilters') : '');
                }
                acShow('acMailBlock', acInfo.mail);
                acShow('acSi', true);
                document.getElementById('acVia').disabled = false;
                pwPropose('acPass');
            }).catch(() => {
                acShow('acLoading', false);
                document.getElementById('acNo').textContent = t('common.noAnswer');
                acShow('acNo', true);
            });
        }

        function transformToMailbox() {
            const err = document.getElementById('acErr');
            err.textContent = '';
            const pass = document.getElementById('acPass');
            if (!pass.value) {
                document.getElementById('acPassErr').textContent = t('mbx.needPass');
                pass.classList.add('is-invalid');
                return;
            }
            if (!pwCheck('acPass')) return;
            let mail = '';
            if (acInfo.mail) {
                const choice = document.querySelector('input[name="acMail"]:checked');
                if (!choice) { err.textContent = t('ac.chooseMail'); return; }
                mail = choice.value;
            }
            const quota = parseInt(document.getElementById('acQuota').value);
            const btn = document.getElementById('acVia');
            btn.disabled = true;
            fetch('/api/aliases', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'transform_to_mailbox', source: acInfo.address, password: pass.value,
                    name: document.getElementById('acName').value.trim(), quota_mb: isNaN(quota) ? 1024 : quota,
                    keep_forwards: document.getElementById('acKeep').checked, old_mail: mail,
                    fingerprint: acInfo.fingerprint, csrf_token: csrfToken
                })
            }).then(r => r.json()).then(d => {
                btn.disabled = false;
                // saved: the mailbox exists, but the filters from when it was a mailbox still apply (finding 223).
                if (d.success || d.saved) {
                    bootstrap.Modal.getInstance(document.getElementById('aMailboxModal')).hide();
                    aliasMsg(d.success ? d.message : d.error, d.success ? 'success' : 'danger');
                    pwOnce(acInfo.address, pass.value);
                    loadAliases();
                } else {
                    err.textContent = d.error || t('conv.failed');
                }
            }).catch(() => {
                btn.disabled = false;
                err.textContent = t('conv.noAnswer');
            });
        }
        // Once the choice about the earlier mail is made, the notice that asked for it is no longer needed.
        document.querySelectorAll('input[name="acMail"]').forEach(x => x.addEventListener('change', () => {
            document.getElementById('acErr').textContent = '';
        }));
