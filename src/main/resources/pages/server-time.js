        // The server's time (Diagnostics page): what its clock says, and its time zone chosen from all there are, the area and then the
        // city, as in the terminal menu. ntpd can be turned on; the DNS has its own card. The same in DaemoxCP Web.

        let serverTimeAreas = [];

        function serverTimeCities(zone) {
            const area = document.getElementById('time-area'), city = document.getElementById('time-city');
            const zones = (serverTimeAreas[Number(area.value)] || { zones: [] }).zones;
            city.replaceChildren(...zones.map(z => {
                const o = panelRebootEl('option', '', z.city + ' (' + z.distance + ')');
                o.value = z.zone;
                o.selected = z.zone === zone;
                return o;
            }));
        }

        function serverTimeDraw(r) {
            serverTimeAreas = r.areas;
            const area = document.getElementById('time-area'), now = document.getElementById('time-now');
            area.replaceChildren(...r.areas.map((a, i) => {
                const o = panelRebootEl('option', '', a.area);
                o.value = String(i);
                o.selected = a.zones.some(z => z.zone === r.zone);
                return o;
            }));
            serverTimeCities(r.zone);
            now.textContent = t('serverTime.now', { time: r.now, zone: r.zone });
            document.getElementById('time-clock').textContent = t(r.clock ? 'serverTime.clock' : 'serverTime.clockNot');
            document.getElementById('time-keep').hidden = r.clock;
            ['time-area', 'time-city', 'time-change'].forEach(id => { document.getElementById(id).disabled = false; });
        }

        async function serverTimeLoad() {
            const now = document.getElementById('time-now');
            if (!now) return;
            const r = await updApi('time_status');
            if (r && r.success && r.areas) serverTimeDraw(r);
            else now.textContent = (r && r.error) || t('common.errorShort');
        }

        async function serverTimeChange() {
            const box = document.getElementById('time-result'), button = document.getElementById('time-change');
            box.replaceChildren();
            button.disabled = true;
            const r = await updApi('time_zone', { zone: document.getElementById('time-city').value });
            button.disabled = false;
            if (panelRefused(r)) return;
            serverTimeDraw(r);
            const done = panelRebootEl('div', 'alert mb-0 mt-3 ' + (r.off ? 'alert-warning' : 'alert-success')), text = panelRebootEl('p', 'mb-1');
            panelIconText(text, r.off ? 'fa-triangle-exclamation' : 'fa-circle-check', t('serverTime.done', { zone: r.zone }));
            done.append(text, panelRebootEl('p', 'mb-0', t('serverTime.after')));
            if (r.off) done.append(panelRebootEl('p', 'mb-0 mt-2', r.off));
            box.replaceChildren(done);
        }

        async function serverTimeKeep() {
            const box = document.getElementById('time-result'), button = document.getElementById('time-keep');
            box.replaceChildren();
            button.disabled = true;
            const r = await updApi('time_clock');
            button.disabled = false;
            if (panelRefused(r)) return;
            serverTimeDraw(r);
        }

        document.addEventListener('DOMContentLoaded', () => {
            const area = document.getElementById('time-area');
            if (!area) return;
            area.addEventListener('change', () => serverTimeCities(''));
            serverTimeLoad();
        });
