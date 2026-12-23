        // What a stranger gets, or one thing looked at: a notice with its text and what to do (also "Who can open this panel").
        function checkNotice(state, text, fix) {
            const kind = { ok: 'success', look: 'warning', wrong: 'danger' }[state] || 'secondary';
            const box = panelRebootEl('div', 'alert alert-' + kind + ' mb-3');
            const first = panelRebootEl('p', fix ? 'mb-1 fw-semibold' : 'mb-0 fw-semibold');
            panelIconText(first, { ok: 'fa-circle-check', look: 'fa-triangle-exclamation', wrong: 'fa-circle-xmark' }[state] || 'fa-circle-question', text);
            box.append(first);
            if (fix) box.append(panelRebootEl('p', 'mb-0', fix));
            return box;
        }
