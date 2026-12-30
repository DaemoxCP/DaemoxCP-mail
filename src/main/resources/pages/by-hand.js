
        // What is written in the server's files otherwise than the panel does (Diagnostics page): the panel leaves it as it is,
        // shows both, and writes its own only when asked to here. The same in DaemoxCP Web.

        const BY_HAND_LINES = 40;

        function byHandText(title, lines, none) {
            const side = panelRebootEl('div', 'col-md-6');
            side.append(panelRebootEl('p', 'small fw-semibold mb-1', title));
            if (!lines.length) side.append(panelRebootEl('p', 'small text-muted mb-0', none));
            else {
                const text = panelRebootEl('pre', 'small border rounded p-2 mb-0', lines.slice(0, BY_HAND_LINES).join('\n'));
                text.tabIndex = 0;
                text.setAttribute('aria-label', title);
                side.append(text);
                if (lines.length > BY_HAND_LINES) side.append(panelRebootEl('p', 'small text-muted mb-0', tn('byHand.more', lines.length - BY_HAND_LINES)));
            }
            return side;
        }

        function byHandItem(e) {
            const box = panelRebootEl('div', 'border rounded p-3 mb-3'), texts = panelRebootEl('div', 'row g-3 mb-3'), buttons = panelRebootEl('div', 'd-flex flex-wrap gap-2');
            box.append(panelRebootEl('p', 'mb-1', e.what));
            const where = panelRebootEl('p', 'small text-muted mb-2');
            where.append(t('byHand.where') + ' ', panelRebootEl('code', 'text-break', e.where));
            if (e.link) where.append(', ' + t('byHand.link') + ' ', panelRebootEl('code', 'text-break', e.link));
            texts.append(byHandText(t('byHand.yours'), e.yours, t(e.gone ? 'byHand.gone' : 'byHand.noLines')), byHandText(t('byHand.panels'), e.panels, t('byHand.takesAway')));
            const use = panelRebootEl('button', 'btn btn-sm btn-outline-primary');
            use.type = 'button';
            panelIconText(use, 'fa-rotate-left', t('byHand.use'));
            use.addEventListener('click', () => byHandChoose(e, 'panel', box));
            buttons.append(use);
            if (!e.kept) {
                const leave = panelRebootEl('button', 'btn btn-sm btn-outline-secondary');
                leave.type = 'button';
                panelIconText(leave, 'fa-check', t('byHand.leave'));
                leave.addEventListener('click', () => byHandChoose(e, 'mine', box));
                buttons.append(leave);
            }
            const said = panelRebootEl('div', 'small mt-2');
            said.setAttribute('role', 'status');
            box.append(where, texts, buttons, said);
            return box;
        }

        async function byHandLoad(done) {
            const state = document.getElementById('by-hand-state'), r = await updApi('hand_status');
            if (!r || !r.success) { state.textContent = (r && r.error) || t('common.errorShort'); return; }
            const open = r.items.filter(e => !e.kept), kept = r.items.filter(e => e.kept);
            state.textContent = (done ? done + ' ' : '') + (open.length ? tn('byHand.some', open.length) : t(kept.length ? 'byHand.noOther' : 'byHand.none'));
            document.getElementById('by-hand-list').replaceChildren(...open.map(byHandItem));
            document.getElementById('by-hand-kept').replaceChildren(...kept.map(byHandItem));
            document.getElementById('by-hand-kept-box').hidden = !kept.length;
            document.getElementById('by-hand-kept-title').textContent = tn('byHand.kept', kept.length);
        }

        async function byHandChoose(e, text, box) {
            if (text === 'panel' && !await panelAsk({ title: t('byHand.useTitle'), text: t('byHand.useText', { where: e.where }) + (e.link ? ' ' + t(e.folder ? 'byHand.useFolder' : 'byHand.useLink', { to: e.link }) : ''), confirm: t('byHand.use') })) return;
            const said = box.querySelector('[role="status"]'), buttons = [...box.querySelectorAll('button')];
            buttons.forEach(b => { b.disabled = true; });
            said.textContent = t('byHand.working');
            const r = await updApi('hand_choose', { id: e.id, text: text });
            if (!r || !r.success) {
                buttons.forEach(b => { b.disabled = false; });
                said.textContent = (r && r.error) || t('common.errorShort');
                return;
            }
            await byHandLoad(text === 'mine' ? t('byHand.left') : r.copy ? t('byHand.usedCopy', { copy: r.copy }) : t('byHand.used'));
            document.getElementById('by-hand-state').scrollIntoView({ block: 'center' });
        }

        document.addEventListener('DOMContentLoaded', () => { if (document.getElementById('by-hand-state')) byHandLoad(); });
