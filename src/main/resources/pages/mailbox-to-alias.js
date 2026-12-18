        // ===== Turn into an alias (the server decides: AddressTransform) =====
        let aaInfo = null;
        function aaShow(id, si) { document.getElementById(id).classList.toggle('d-none', !si); }
        function aaEntry(itemList, textValue) {
            const li = document.createElement('li');
            li.textContent = textValue;
            document.getElementById(itemList).appendChild(li);
        }
        function aaData(iso) { return iso ? iso.substring(8, 10) + '/' + iso.substring(5, 7) + '/' + iso.substring(0, 4) : ''; }
        function mbMsg(textValue, kindValue) {
            const box = document.getElementById('mbMsg');
            box.textContent = '';
            if (!textValue) return;
            const div = document.createElement('div');
            div.className = 'alert alert-' + kindValue + ' py-2 small text-long';
            div.textContent = textValue;
            box.appendChild(div);
        }

        function openToAlias(id) {
            aaInfo = { id: id, address: '', fingerprint: '' };
            document.getElementById('aaErr').textContent = '';
            document.getElementById('aaDest').value = '';
            document.getElementById('aaConfirm').value = '';
            document.getElementById('aaLosses').textContent = '';
            document.getElementById('aaStays').textContent = '';
            aaShow('aaLoading', true);
            aaShow('aaNo', false);
            aaShow('aaSi', false);
            document.getElementById('aaVia').disabled = true;
            bootstrap.Modal.getOrCreateInstance(document.getElementById('aAliasModal')).show();
            fetch('/api/mailboxes?transform=' + id).then(r => r.json()).then(d => {
                aaShow('aaLoading', false);
                if (!d.success || !d.possible) {
                    document.getElementById('aaNo').textContent = d.reason || d.error || t('conv.notPossible');
                    aaShow('aaNo', true);
                    return;
                }
                aaInfo.address = d.address;
                aaInfo.fingerprint = d.fingerprint;
                panelIconText(document.getElementById('aAliasTitle'), 'fa-at', t('aa.titleFor', { address: d.address }));
                document.getElementById('aaAddress').textContent = d.address;
                document.getElementById('aaAddressConfirm').textContent = d.address;
                const p = d.losses;
                aaEntry('aaLosses', t('aa.lostLogin') + ' '
                    + (p.lastAccess ? t('aa.lastLogin', { date: aaData(p.lastAccess) }) : t('aa.neverUsed')));
                if (p.sendOnly) aaEntry('aaLosses', t('aa.lostSendOnly'));
                if (p.autoReply) aaEntry('aaLosses', t('aa.lostAutoReply'));
                if (p.filters) aaEntry('aaLosses', tn('aa.lostFilters', p.filters));
                if (p.forwards.length) aaEntry('aaLosses', t('aa.lostForwards', { list: p.forwards.join(', ') }));
                if (d.copy) aaEntry('aaLosses', t('aa.lostSelfAlias', { address: d.address }));
                const mail = d.mail;
                aaEntry('aaStays', mail.present
                    ? (mail.atLeast ? t('aa.keptMailAtLeast', { messages: tn('conv.messages', mail.messages), size: mail.size, folder: d.folder }) : t('aa.keptMail', { messages: tn('conv.messages', mail.messages), size: mail.size, folder: d.folder }))
                    : t('aa.noMail'));
                const already = (d.alreadyForwarded || []).filter(x => x.active).map(x => x.destination);
                if (already.length) aaEntry('aaStays', t('aa.keptAliases', { list: already.join(', ') }));
                const vq = (d.towardsHere || []).filter(x => x.active).map(x => x.source);
                if (vq.length) aaEntry('aaStays', t('aa.keptIncoming', { list: vq.join(', ') }));
                document.getElementById('aaDest').value = (d.proposals || []).join(String.fromCharCode(10));
                aaShow('aaSi', true);
                aaCheck();
            }).catch(() => {
                aaShow('aaLoading', false);
                document.getElementById('aaNo').textContent = t('common.noAnswer');
                aaShow('aaNo', true);
            });
        }

        function aaCheck() {
            document.getElementById('aaVia').disabled = !aaInfo || !aaInfo.fingerprint
                || document.getElementById('aaConfirm').value.trim().toLowerCase() !== aaInfo.address;
        }

        function transformToAlias() {
            const err = document.getElementById('aaErr');
            err.textContent = '';
            const dest = document.getElementById('aaDest').value.split(String.fromCharCode(10)).map(x => x.trim()).filter(x => x);
            if (!dest.length) { err.textContent = t('aa.needDest'); return; }
            const btn = document.getElementById('aaVia');
            btn.disabled = true;
            fetch('/api/mailboxes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'transform_to_alias', id: aaInfo.id, destinations: dest,
                    confirmation: document.getElementById('aaConfirm').value.trim(), fingerprint: aaInfo.fingerprint, csrf_token: csrfToken
                })
            }).then(r => r.json()).then(d => {
                if (d.success) {
                    bootstrap.Modal.getInstance(document.getElementById('aAliasModal')).hide();
                    mbMsg(d.message, 'success');
                    loadMailboxes();
                } else {
                    err.textContent = d.error || t('conv.failed');
                    aaCheck();
                }
            }).catch(() => {
                err.textContent = t('conv.noAnswer');
                aaCheck();
            });
        }
        document.getElementById('aaConfirm').addEventListener('input', aaCheck);
