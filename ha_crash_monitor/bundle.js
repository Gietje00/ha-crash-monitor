'use strict';
(() => {
  const button = $('zip');
  const label = button.querySelector('span');
  const normal = label.textContent;
  const output = $('zipstate');
  const date = new Intl.DateTimeFormat('nl-NL', {
    day:'2-digit', month:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit',
    timeZone:'Europe/Amsterdam'
  });
  const stamp = time => date.format(new Date(time * 1000));
  const size = bytes => fmt(bytes / 1048576, ' MB');
  const sources = {host:'Host', kernel:'Kernel', core:'Core', supervisor:'Supervisor'};
  let building = false;
  let previousState = '';

  function drawSessions(logs) {
    const rows = $('sessions');
    rows.replaceChildren();
    let available = 0;
    for (const session of logs.sessions) {
      const row = el('div', undefined, 'session');
      row.append(el('strong', session.offset ? 'Sessie ' + session.offset : 'Huidige sessie'));
      for (const [source, state] of Object.entries(session.sources)) {
        const saved = state.lines > 0;
        if (saved) available++;
        const parts = [sources[source]];
        if (saved) parts.push(fmt(state.lines) + ' regels' + (state.clipped ? ' (begrensd)' : ''));
        if (state.state !== 'beschikbaar') parts.push(state.state);
        const item = el('span', parts.join(' · '), saved ? 'saved' : 'muted');
        if (state.saved) item.title = 'Bewaard op ' + stamp(state.saved) + ' via ' + state.origin;
        row.append(item);
      }
      rows.append(row);
    }
    const newest = logs.sessions[0].sources;
    const active = Object.values(newest).filter(s => s.state === 'beschikbaar').length;
    const sessions = logs.sessions.filter(s => Object.values(s.sources).some(t => t.lines)).length;
    const waiting = Object.values(newest).some(s => s.state === 'wachten');
    $('logstate').textContent = logs.issue || (waiting ? 'Logboeken ophalen…' :
      available ? active + '/4 actuele bronnen · ' + sessions + (sessions === 1 ? ' sessie' : ' sessies') +
      ' bewaard · ' + stamp(logs.updated) : 'Geen logs beschikbaar. De overige diagnostiek kan wel worden gedownload.');
  }

  function drawAnalysis(data) {
    const count = data.count_24h;
    $('diagnosistitle').textContent = count === 0 ? 'Geen afgeronde meetgaten' :
      count + (count === 1 ? ' onderbreking' : ' onderbrekingen');
    const target = $('incidents');
    target.replaceChildren();
    if (data.active_since) target.append(el('p', 'Geen nieuwe metingen sinds ' + stamp(data.active_since), 'notice'));
    if (!data.incidents.length) return;
    const rows = el('div', undefined, 'timeline');
    for (const gap of data.incidents.slice(0, 3)) {
      const item = el('div', undefined, 'incident');
      item.append(el('span', 'Laatste meting · ' + stamp(gap.last_ts), 'muted'));
      item.append(el('strong', gap.boot_ts ? 'Herstart rond ' + stamp(gap.boot_ts) : gap.label));
      const info = ['Meting hervat ' + stamp(gap.first_ts)];
      for (const [key, name] of [['ram_pct','RAM'], ['cpu_pct','CPU']]) {
        const value = gap.metrics[key]?.last;
        if (value != null) info.push(name + ' ' + fmt(value, '%'));
      }
      item.append(el('span', info.join(' · '), 'muted'));
      item.append(el('span', gap.observations.join(' · ') || 'Geen duidelijke aanwijzing in de metingen.'));
      if (gap.fast) {
        item.append(el('span',gap.fast.count+' secundemetingen · laatste '+stamp(gap.fast.last_ts),'muted'));
        if (gap.fast.max_stalled_s > 0) item.append(el('span','I/O zonder voortgang tot '+gap.fast.max_stalled_s+' s'));
      }
      if (gap.witness) {
        item.append(el('span',gap.witness.count+' onafhankelijke controles','comparison-title'));
        for (const [msg,info] of Object.entries(gap.witness.observations)) {
          item.append(el('span',stamp(info.first)+' · '+msg+' ('+info.count+'×)','muted'));
        }
      }
      if (gap.smart_notes?.length) {
        item.append(el('span','SMART vóór en na de onderbreking','comparison-title'));
        for (const note of gap.smart_notes) item.append(el('span',note,'muted'));
      }
      rows.append(item);
    }
    target.append(rows);
    for (const pattern of data.patterns) target.append(el('p', pattern, 'pattern'));
    target.append(el('p', 'Laatste meetgaten in de bewaarde periode, tot 7 dagen. ' + data.note, 'muted'));
  }

  async function update() {
    try {
      const state = await api('api/diagnosis');
      drawAnalysis(state.analysis);
      drawSessions(state.logs);
      if (!building && !output.textContent && state.last_export) {
        const last = state.last_export;
        output.textContent = 'Laatste export ' + stamp(last.ts) + ' · ' + size(last.bytes);
      }
      if (!building && state.exporting) {
        if (!button.disabled) previousState = output.textContent;
        output.textContent = 'Er wordt al een ZIP gemaakt.';
        button.disabled = true;
      } else if (!building && button.disabled) {
        button.disabled = false;
        output.textContent = previousState;
      }
    } catch {
      $('logstate').textContent = 'Bronstatus niet beschikbaar. De controle wordt opnieuw geprobeerd.';
    } finally {
      setTimeout(update, 15000);
    }
  }

  button.addEventListener('click', async () => {
    if (building) return;
    building = true;
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    label.textContent = 'ZIP maken…';
    output.textContent = 'Logboeken, metingen en rapporten samenvoegen…';
    try {
      const response = await fetch('api/export.zip', {cache:'no-store'});
      if (response.status === 409) throw Error('Er wordt al een rapport gemaakt.');
      if (!response.ok || !response.headers.get('Content-Type')?.startsWith('application/zip')) {
        throw Error('Geen ZIP ontvangen. Probeer het opnieuw.');
      }
      const blob = await response.blob();
      const file = (response.headers.get('Content-Disposition') || '').match(/HA-Crash-Diagnose-[0-9-]+\.zip/)?.[0]
                    || 'HA-Crash-Diagnose.zip';
      const link = el('a');
      link.href = URL.createObjectURL(blob);
      link.download = file;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 60000);
      const omitted = Number(response.headers.get('X-Omitted-Reports'));
      output.textContent = 'Download gestart · ' + file + ' · ' + size(blob.size) +
        (omitted ? ' · ' + omitted + ' detailrapport(en) overgeslagen. Zie manifest.json.' : '');
    } catch (error) {
      output.textContent = 'Download mislukt. ' + error.message;
    } finally {
      building = false;
      button.disabled = false;
      button.removeAttribute('aria-busy');
      label.textContent = normal;
    }
  });
  update();
})();
