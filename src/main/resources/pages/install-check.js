        // The installation looked at from beginning to end (Diagnostics page): the server's own list (InstallCheck), one line for each
        // thing, with what to do under what is not right. The same list the terminal gives with --check. The same in DaemoxCP Web.

        const CHECK_COLOURS = { ok: 'bg-success', look: 'bg-warning text-dark', wrong: 'bg-danger' };
        // Every text by its whole key: the language test reads the keys of the scripts as they are written.
        function checkStateName(state) {
            return ({ ok: t('installCheck.state.ok'), look: t('installCheck.state.look'), wrong: t('installCheck.state.wrong') })[state]
                || t('installCheck.state.unknown');
        }

        function checkItem(item) {
            const li = panelRebootEl('li', 'list-group-item d-flex flex-wrap flex-sm-nowrap gap-2');
            const mark = panelRebootEl('div', 'install-check-mark');
            mark.append(panelRebootEl('span', 'badge ' + (CHECK_COLOURS[item.state] || 'bg-secondary'), checkStateName(item.state)));
            const body = panelRebootEl('div', 'install-check-body flex-grow-1 text-break');
            const line = panelRebootEl('p', 'mb-0');
            line.append(panelRebootEl('strong', '', item.title), document.createTextNode(': ' + item.text));
            body.append(line);
            if (item.fix && item.state !== 'ok') {
                const fix = panelRebootEl('p', 'mb-0 mt-1 small');
                fix.append(panelRebootEl('strong', '', t('installCheck.fix')), document.createTextNode(' ' + item.fix));
                body.append(fix);
            }
            li.append(mark, body);
            return li;
        }

        async function installCheck() {
            const box = document.getElementById('install-check-summary'), under = document.getElementById('install-check-list');
            if (!box) return;
            const wait = panelRebootEl('p', 'mb-0');
            const spin = panelRebootEl('i', 'fas fa-spinner fa-spin me-1');
            spin.setAttribute('aria-hidden', 'true');
            wait.append(spin, document.createTextNode(t('installCheck.reading')));
            box.replaceChildren(wait);
            under.replaceChildren();
            const r = await updApi('install_check');
            box.replaceChildren();
            if (panelRefused(r)) return;
            const list = panelRebootEl('ul', 'list-group list-group-flush');
            list.setAttribute('aria-label', t('installCheck.title'));
            r.items.forEach(i => list.append(checkItem(i)));
            // Only the summary is read aloud by itself; the list is there to be gone through.
            box.replaceChildren(checkNotice(r.wrong ? 'wrong' : r.look ? 'look' : 'ok', r.summary, ''));
            under.replaceChildren(list);
        }
