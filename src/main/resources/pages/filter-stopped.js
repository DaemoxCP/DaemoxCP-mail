        // ========== WHAT THE MAIL DOES WHILE THE SPAM FILTER IS STOPPED ==========

        // The value in Postfix's configuration now, whoever wrote it: "tempfail", "accept", or one written by hand
        let fsAction = null;

        function fsShow(now) {
            const box = document.getElementById('fsNow'), lines = [];
            const waits = document.getElementById('fsWaits'), passes = document.getElementById('fsPasses');
            fsAction = now.installed ? now.action : null;
            waits.disabled = passes.disabled = !now.installed;
            waits.checked = fsAction === 'tempfail';
            passes.checked = fsAction === 'accept';
            if (!now.installed) lines.push(['info', t('set.fsNoPostfix')]);
            else {
                lines.push(fsAction === 'tempfail' ? ['success', t('set.fsNowWaits')] : fsAction === 'accept' ? ['warning', t('set.fsNowPasses')]
                    : ['info', t('set.fsNowOther', { a: fsAction })]);
                if (!now.asked) lines.push(['info', t('set.fsNotAsked')]);
                if (now.own !== 'accept') lines.push(['warning', t('set.fsOwnWaits')]);
                if (now.master.length) lines.push(['info', t('set.fsMaster', { l: now.master.join(' · ') })]);
                if (!now.running) lines.push(['danger', t('set.fsStopped')]);
            }
            box.replaceChildren(...lines.map(([kind, text]) => {
                const p = document.createElement('p');
                p.className = 'alert alert-' + kind + ' py-2 mb-2';
                p.textContent = text;
                return p;
            }));
            fsPicked();
        }

        function fsPicked() {
            const c = document.querySelector('input[name="fsChoice"]:checked');
            document.getElementById('fsApply').disabled = !c || (c.value === 'waits' ? 'tempfail' : 'accept') === fsAction;
        }

        function fsSay(text, kind) {
            const el = document.getElementById('fsResult');
            el.className = 'small mb-2 text-' + kind;
            el.textContent = text;
        }

        function fsLoad() {
            fetch('/api/filter-stopped').then(r => r.json()).then(d => {
                if (d.success) fsShow(d.now);
                else document.getElementById('fsNow').textContent = d.error || t('common.unknownErrorCap');
            }).catch(() => { document.getElementById('fsNow').textContent = t('common.noAnswer'); });
        }

        function fsApply() {
            const waits = document.getElementById('fsWaits').checked, button = document.getElementById('fsApply');
            button.disabled = true;
            fsSay(t('set.fsApplying'), 'muted');
            fetch('/api/filter-stopped', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ waits: waits, csrf_token: csrfToken })
            }).then(r => r.json()).then(d => {
                if (d.now) fsShow(d.now); else fsPicked();
                if (d.success) fsSay(t('set.fsDone'), 'success');
                else fsSay(d.error || t('common.unknownErrorCap'), 'danger');
            }).catch(() => { fsPicked(); fsSay(t('common.noAnswer'), 'danger'); });
        }

