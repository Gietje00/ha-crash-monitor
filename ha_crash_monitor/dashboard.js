'use strict';
const $=id=>document.getElementById(id);
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e};
const fmt=(n,s='')=>n===null||n===undefined?'—':Number(n).toLocaleString('nl-NL',{maximumFractionDigits:1})+s;
const gib=n=>n==null?'—':fmt(n/1073741824,' GiB');
const when=t=>new Date(t*1000).toLocaleString('nl-NL');
let busy=false, latestGraph=0, refreshEvery=10000;
async function api(path){const r=await fetch(path,{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);return r.json()}
function metrics(s){$('metrics').replaceChildren();for(const [label,value,detail] of [['Werkgeheugen',fmt(s.ram_pct,'%'),gib(s.ram_used)+' / '+gib(s.ram_total)],['CPU',fmt(s.cpu_pct,'%'),'Hostbelasting'],['Swap',fmt(s.swap_pct,'%'),gib(s.swap_used)+' / '+gib(s.swap_total)],['Opslag',fmt(s.disk_pct,'%'),gib(s.disk_free)+' vrij'],['Temperatuur',fmt(s.temperature_c,' °C'),'Hoogste zichtbare thermische zone'],['FFmpeg',s.host_pid_visible?fmt(s.ffmpeg_rss_mib,' MiB'):'Onbekend',s.host_pid_visible?fmt(s.ffmpeg_count)+' processen':'Host-PID ontbreekt']]){const card=el('div',undefined,'metric');card.append(el('div',label,'muted'),el('strong',value),el('div',detail,'muted'));$('metrics').append(card)}}
function rows(target,items,visible){const body=$(target);body.replaceChildren();if(!visible||!items.length){const tr=el('tr');const td=el('td',visible?'Geen processen gevonden':'Geen betrouwbare hostprocesgegevens');td.colSpan=5;tr.append(td);body.append(tr);return}for(const p of items){const tr=el('tr');for(const v of [p.pid,p.label,fmt(p.rss_mib),fmt(p.cpu_pct),p.container_id||'—'])tr.append(el('td',v));body.append(tr)}}
const svgNS='http://www.w3.org/2000/svg';
function svgEl(tag,attrs,text){const e=document.createElementNS(svgNS,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);if(text!==undefined)e.textContent=text;return e}
function chart(id,data,keys,max){const root=$(id);root.replaceChildren();if(!data.length){root.append(el('p','Nog geen historie beschikbaar.','muted'));return}const w=640,h=id==='ffgraph'?136:190,pad=40,right=12,top=10,bottom=28;const now=Date.now()/1000,begin=now-Number($('hours').value)*3600;const sx=t=>pad+(w-pad-right)*Math.max(0,Math.min(1,(t-begin)/(now-begin)));const sy=v=>h-bottom-(h-top-bottom)*v/max;const svg=svgEl('svg',{viewBox:`0 0 ${w} ${h}`,role:'img','aria-label':id==='ffgraph'?'Historisch FFmpeg-geheugen':'Historische RAM-, swap- en CPU-belasting'});for(let i=0;i<=4;i++){const value=max*i/4,y=sy(value);svg.append(svgEl('line',{x1:pad,y1:y,x2:w-right,y2:y,stroke:'var(--line)'}),svgEl('text',{x:pad-5,y:y+4,'text-anchor':'end',fill:'var(--muted)','font-size':10},Math.round(value)))}for(let i=0;i<=3;i++){const t=begin+(now-begin)*i/3;svg.append(svgEl('text',{x:sx(t),y:h-5,'text-anchor':i===0?'start':i===3?'end':'middle',fill:'var(--muted)','font-size':10},new Date(t*1000).toLocaleString('nl-NL',{day:'numeric',month:'numeric',hour:'2-digit',minute:'2-digit'})))}const gap=Math.max(refreshEvery/1000*3,(now-begin)/720*3,45);for(const [key,color] of keys){let path='',last=null;for(const p of data){if(p[key]==null){last=null;continue}const x=sx(p.ts),y=sy(p[key]);if(last===null||p.ts-last>gap){path+=`M ${x} ${y} l 0.1 0 `}else path+=`L ${x} ${y} `;last=p.ts}svg.append(svgEl('path',{d:path,stroke:`var(--${color})`,'stroke-width':2,fill:'none','stroke-linejoin':'round'}))}root.append(svg)}
async function history(){const data=await api('api/history?hours='+$('hours').value);chart('graph',data,[['ram_pct','ram'],['swap_pct','swap'],['cpu_pct','cpu']],100);const max=Math.max(128,...data.map(p=>p.ffmpeg_rss_mib||0));chart('ffgraph',data,[['ffmpeg_rss_mib','ff']],Math.ceil(max/128)*128);latestGraph=Date.now()}
const kinds={usb_power:'USB-overstroom',memory_pressure:'Hoge geheugendruk',swap_warning:'Swap-waarschuwing',disk_latency:'Aanhoudende schijflatentie',usb_disconnect:'USB losgekoppeld',usb_reset:'USB-reset',usb_timeout:'USB-timeout',uas_error:'UAS-fout',filesystem_error:'Bestandssysteemfout',disk_error:'Schijffout',usb_connect:'USB aangesloten',disk_missing:'Schijf verdwenen',disk_returned:'Schijf verschenen',usb_speed_drop:'USB-snelheid gedaald',disk_readonly:'Schijf alleen-lezen',smart_failure:'SMART-fout',smart_increase:'SMART-teller gestegen',memory_growth:'Geheugengroei (indicatie)',oom_counter:'OOM-teller gestegen',guard_attempt:'FFmpeg-bescherming',guard_result:'Resultaat bescherming',oom:'Geheugentekort / OOM',host_reboot:'Host opnieuw gestart',monitor_interrupted:'Monitor onderbroken',ram_warning:'RAM-waarschuwing',ffmpeg_warning:'FFmpeg-waarschuwing',kernel_warning:'Kernelwaarschuwing'};
async function events(){const data=await api('api/events');const root=$('events');root.replaceChildren();if(!data.length)root.append(el('p','Geen geregistreerde gebeurtenissen.','muted'));for(const e of data){const div=el('article',undefined,'event'),txt=el('div');txt.append(el('strong',kinds[e.kind]||e.kind),el('p',when(e.ts),'muted'),el('p',e.detail));const btn=el('button','Rapport JSON');btn.addEventListener('click',()=>download('api/report/'+e.id,'crashrapport-'+e.id+'.json',true));div.append(txt,btn);root.append(div)}}
async function download(path,name,allowText){const status=$('exportstatus');try{const r=await fetch(path,{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);const blob=await r.blob();const url=URL.createObjectURL(blob);const a=el('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);status.textContent='Rapport opgehaald. Controleer je downloads.';if(allowText){$('reporttext').value=await blob.text();$('reporttext').hidden=false;status.textContent+=' Je kunt de JSON hieronder ook kopiëren.'}}catch(e){status.textContent='Download mislukt: '+e.message}}
function diagnostics(d){const s=d.sample||{}, net=$('connectivity');net.replaceChildren();for(const [name,v] of Object.entries(d.connectivity||{})){const state={reachable:'Bereikbaar',failure:'Fout',disabled:'Uitgeschakeld',invalid_url:'Ongeldige URL'}[v.state]||'Onbekend';net.append(el('p',name+': '+state+(v.http_status?' · HTTP '+v.http_status:'')+(v.cloudflare_code?' · Cloudflare '+v.cloudflare_code:'')+(v.ray_id?' · Ray '+v.ray_id:'')+(v.error?' · '+v.error:'')+(v.latency_ms!=null?' · '+v.latency_ms+' ms':'')+(v.ts?' · '+when(v.ts):'')));}const st=d.storage||{};$('storage').textContent='Database + WAL: '+gib(st.physical_bytes)+' / '+gib(st.max_bytes)+' · Actief: '+gib(st.used_bytes)+' · Vrij: '+gib(st.free_bytes)+' · Archiefuren: '+fmt(st.archive_hours);const hw=$('hardware');hw.replaceChildren();for(const [label,k,unit] of [['I/O-wacht','iowait_pct','%'],['Swap in','swap_in_kib_s',' KiB/s'],['Swap uit','swap_out_kib_s',' KiB/s'],['Geheugendruk','memory_psi_avg10','%'],['I/O-druk','io_psi_avg10','%'],['SSD lezen','disk_read_kib_s',' KiB/s'],['SSD schrijven','disk_write_kib_s',' KiB/s'],['Leeslatentie','disk_read_await_ms',' ms'],['Schrijflatentie','disk_write_await_ms',' ms'],['Schijf bezig','disk_busy_pct','%']])hw.append(el('p',label+': '+fmt(s[k],unit)));const res=$('resources');res.replaceChildren();const info=d.resources||{};if(info.ts)res.append(el('p','Laatste controle '+when(info.ts)+(info.limited?' · beperkte lijst':''),'muted'));for(const a of info.items||[])res.append(el('p',a.name+' · '+(a.unavailable?'Niet beschikbaar':fmt(a.memory_mib,' MiB')+' · '+fmt(a.cpu_pct,'% CPU'))));if(!res.children.length)res.append(el('p','Nog geen Supervisor-statistieken.','muted'));const c=$('containers');c.replaceChildren();for(const v of (s.containers||[]))c.append(el('p',v.container_id+' · '+fmt(v.rss_mib,' MiB RSS')+' · '+fmt(v.cpu_pct,'% CPU')+' · '+v.processes+' PID'));if(!c.children.length)c.append(el('p','Geen zichtbare containergroepen.','muted'));}
$('archive').addEventListener('click',async()=>{const root=$('archiveview');try{const rows=await api('api/hourly');root.replaceChildren();if(!rows.length)root.append(el('p','Nog geen gearchiveerde uren.'));for(const r of rows.slice(-48).reverse()){const row=el('p',when(r.ts)+' · '+r.count+' metingen · RAM gem. '+fmt(r.ram_pct?.avg,'%')+' · CPU gem. '+fmt(r.cpu_pct?.avg,'%')+' ');const b=el('button','JSON.GZ');b.addEventListener('click',()=>download('api/archive/'+r.ts,'metingen-'+r.ts+'.json.gz',false));row.append(b);root.append(row)}}catch(e){root.textContent=e.message}});
const smartStatus = {
  ok:'Geen SMART-fout', failing:'SMART-fout', warning:'Waarschuwing', partial:'Deels uitgelezen',
  stale:'Verouderde meting', unavailable:'Geen SMART-uitslag', pending:'Controle loopt',
  invalid_device:'Ongeldige instelling', disabled:'Uitgeschakeld'
};
const counterNames = {
  5:'Vervangen sectoren', 187:'Onherstelbare fouten', 188:'Opdrachttime-outs',
  197:'Onstabiele sectoren', 198:'Onleesbare sectoren', 199:'CRC-fouten'
};

function driveCard(item, reading) {
  const state = reading?.state;
  const card = el('article',undefined,'drive');
  const top = el('div',undefined,'drive-head');
  const bus = {usb:'USB',sata:'SATA',nvme:'NVMe',mmc:'MMC'}[item.transport];
  const size = item.size_bytes ? fmt(item.size_bytes / 1e9,' GB') : null;
  top.append(el('strong',[item.device,bus,size].filter(Boolean).join(' · ')));
  if (state) top.append(el('span',smartStatus[state] || 'Onbekend','drive-status '+state));
  card.append(top);
  const model = item.model === 'Generic' && item.product ? item.product : item.model;
  const info = [model,item.port ? 'poort '+item.port : null,
    item.speed_mbps ? fmt(item.speed_mbps,' Mb/s') : null,item.driver,item.read_only ? 'alleen-lezen' : null];
  if (info.some(Boolean)) card.append(el('p',info.filter(Boolean).join(' · '),'muted'));
  if (!reading) return card;
  const values = [['Temperatuur',reading.temperature_c,' °C'],
    ['Slijtage',reading.percentage_used,'%'],['Mediafouten',reading.media_errors,''],
    ['Slechte sectoren',reading.bad_sectors,''],['Onveilige stops',reading.unsafe_shutdowns,''],
    ['Bedrijfsuren',reading.power_on_hours,''],['Foutenlog',reading.error_log_entries,''],
    ['Kritieke signalen',reading.critical_warnings,''],['Attributen onder grens',reading.attributes_failing,'']];
  const known = ['ok','warning','failing','partial'].includes(state);
  for (const [id,label] of Object.entries(counterNames)) {
    const value = reading.attributes?.[id];
    if (value != null || (known && item.device?.startsWith('sd') && ['188','199'].includes(id))) {
      values.push([label,value,'']);
    }
  }
  if (state !== 'ok') card.append(el('p',reading.message || 'Geen bruikbare SMART-meting.'));
  const stats = el('dl',undefined,'drive-stats');
  for (const [label,value,unit] of values) {
    if (value == null && !['Temperatuur','Slijtage','Opdrachttime-outs','CRC-fouten'].includes(label)) continue;
    if (value == null && !known) continue;
    const field = el('div');
    field.append(el('dt',label),el('dd',value == null ? 'Onbekend' : fmt(value,unit),
      value == null ? 'unknown' : ''));
    stats.append(field);
  }
  if (stats.children.length) card.append(stats);
  if (reading.percentage_used != null) card.append(el('p','Slijtage is de geschatte verbruikte levensduur.','muted'));
  const stamp = reading.measured_ts ? 'Meting '+when(reading.measured_ts) : reading.ts ? 'Controle '+when(reading.ts) : '';
  if (stamp) card.append(el('p',[stamp,reading.method].filter(Boolean).join(' · '),'muted'));
  if (reading.update_message) card.append(el('p',reading.update_message,'muted'));
  if (reading.attributes_error) card.append(el('p','Extra SMART-tellers ontbreken. '+(reading.attributes_message || ''),'muted'));
  if (reading.attempts?.length > 1) {
    for (const step of reading.attempts) {
      if (step.method !== reading.method) card.append(el('p',step.method+' · '+step.message,'muted'));
    }
  }
  return card;
}

function storagePanel(d) {
  const st = d.storage_health || {}, root = $('usbstatus');
  root.replaceChildren();
  const drives = st.devices || [];
  const readings = st.smart_drives || (st.smart?.device ? [st.smart] : []);
  const heading = el('div',undefined,'drive-head');
  heading.append(el('h3','Schijven en SMART'));
  if (st.smart_mode && st.smart_mode !== 'off') heading.append(el('span','Controle elke 15 minuten','muted'));
  root.append(heading);
  const cards = el('div',undefined,'drive-grid');
  for (const item of drives) cards.append(driveCard(item,readings.find(r=>r.device === item.device)));
  for (const row of readings) {
    if (!drives.some(item=>item.device === row.device)) cards.append(driveCard({device:row.device},row));
  }
  root.append(cards);
  if (!readings.length) root.append(el('p',st.smart?.message || 'Nog geen SMART-meting.','muted'));
  if (st.smart_mode === 'single' && drives.length > 1 && readings.length) {
    root.append(el('p','Eén schijf geselecteerd. Vul auto in bij smart_device om alle ondersteunde schijven te volgen.','muted'));
  }
  if (st.smart_omitted) root.append(el('p',fmt(st.smart_omitted)+' schijven buiten de SMART-limiet.','muted'));
  const visibility = st.state === 'ok' ? 'Schijven zichtbaar' : 'Schijfoverzicht ontbreekt';
  const journal = d.journal_ok === true ? 'Hostjournal leesbaar' : 'Hostjournal niet bevestigd';
  const data = st.data_read_only == null ? 'Schrijfstatus /data onbekend' : st.data_read_only ? '/data alleen-lezen' : '/data schrijfbaar';
  root.append(el('p',[visibility,journal,data].join(' · '),'muted'));
}

function databasePanel(db) {
  if (!db) return;
  const report = db.recovery;
  const checks = {ok:'Controle geslaagd',pending:'Controle gepland',incomplete:'Controle onvolledig',damaged:'Schade vastgesteld'};
  const title = {ok:'Database',recovered:'Nieuwe database actief',recovering:'Bezig met herstellen',paused:'Opslag gepauzeerd'};
  const message = [];
  if (db.state === 'paused') {
    message.push('Databaseopslag gepauzeerd. De live bewaking draait zonder nieuwe metingen te bewaren.',
      'Controleer de vrije ruimte en de opslag. Maak een externe back-up en herstart daarna de app.');
  } else if (db.state === 'recovering') {
    message.push('Database beschadigd. De monitor probeert de historie over te nemen in een nieuwe database.');
  } else if (report) {
    message.push('Database vervangen op '+when(report.ts)+'. Het origineel is bewaard.',
      fmt(report.copied?.samples || 0)+' metingen overgenomen. De historie kan onvolledig zijn.',
      'Controleer je externe back-up en de opslag van de host.');
    if (report.limit) message.push(report.limit === 'time' ? 'De hersteltijd is verstreken.' : 'De opslaggrens is bereikt.');
  }
  if (db.check === 'incomplete') message.push('De laatste databasecontrole kon niet worden afgerond.');
  const alert = $('db-alert');
  alert.hidden = !message.length;
  alert.textContent = message.join(' ');
  $('db-label').textContent = [title[db.state], checks[db.check],db.checked_at ? when(db.checked_at) : null].filter(Boolean).join(' · ');
  const info = $('db-info');
  info.replaceChildren();
  info.append(el('p','SQLite '+db.sqlite+' · '+(db.state === 'paused' ? 'Opslag niet beschikbaar' : 'Actief in /data/'+db.active)));
  if (db.error) info.append(el('p','Opslagfout · '+db.error));
  if (report) {
    info.append(el('p','Bewaard in /data/'+report.source+' · '+report.reason));
    info.append(el('p','Overgenomen · '+fmt(report.copied?.events || 0)+' gebeurtenissen · '+
      fmt(report.copied?.archive || 0)+' archiefuren · '+fmt(report.copied?.smart_points || 0)+' SMART-metingen'));
    if (report.unreadable?.length) info.append(el('p','Leesfouten in '+report.unreadable.join(', ')));
    if (report.skipped) info.append(el('p',fmt(report.skipped)+' ongeldige records overgeslagen.'));
  }
}

function memoryPanel(data) {
  const d = data || {}, root = $('ram-info'), cards = $('ram-modules');
  root.replaceChildren();
  cards.replaceChildren();
  const amount = n => n == null ? 'onbekend' : gib(n);
  const count = d.slots ? (d.populated == null ? d.slots+' sleuven · bezetting onbekend' :
      d.populated+' van '+d.slots+' sleuven bezet') : 'Aantal sleuven onbekend';
  root.append(el('strong',count), el('p','Capaciteit volgens modules · '+amount(d.module_bytes)+
    '  /  Bij opstarten · '+amount(d.boot_bytes)+'  /  Bruikbaar in Linux · '+amount(d.usable_bytes)));
  for (const note of d.warnings || []) root.append(el('p',note,'notice'));
  if (!d.modules?.length) root.append(el('p','Geen gegevens per module beschikbaar. Het aantal bezette sleuven zegt niets over de capaciteit.','muted'));
  for (const m of d.modules || []) {
    const card = el('article',undefined,'drive'), head = el('div',undefined,'drive-head');
    const size = m.present === false ? 'Leeg' : m.size_bytes ? gib(m.size_bytes) : 'Capaciteit onbekend';
    head.append(el('strong',m.locator || 'Sleuf '+(m.index+1)),el('span',size,'drive-status '+(m.size_bytes?'ok':'pending')));
    card.append(head);
    if (m.present !== false) {
      card.append(el('p',[m.manufacturer,m.part].filter(Boolean).join(' · ') || 'Fabrikant en typenummer onbekend'));
      const speed = m.configured_mts ? fmt(m.configured_mts,' MT/s ingesteld') : m.rated_mts ? fmt(m.rated_mts,' MT/s nominaal') : '';
      card.append(el('p',[m.type,speed].filter(Boolean).join(' · '),'muted'));
    }
    cards.append(card);
  }
  if (d.modules?.length) root.append(el('p','De firmware meldt de modulegegevens. Een deel van het RAM kan voor hardware gereserveerd zijn.','muted'));
}

function advanced(d) {
  const s = d.sample || {};
  storagePanel(d);
  memoryPanel(d.memory);
  databasePanel(d.database);
  const mem=$('advancedmem');mem.replaceChildren();for(const line of ['OOM-teller (hostboot): '+fmt(s.oom_kill),'Meetinterval: '+fmt(d.effective_interval,' s'),'Noodbeveiliging: '+d.guard,'Externe heartbeat: '+(d.external?.heartbeat||'onbekend'),'Externe foutregistratie: '+(d.external?.events||'onbekend')+' · wachtrij '+fmt(d.external?.queued)+' · vervallen '+fmt(d.external?.dropped)])mem.append(el('p',line));const growth=$('growth');growth.replaceChildren();if(!s.host_pid_visible){growth.append(el('p','Hostprocessen niet zichtbaar.'));return}for(const p of [...new Map([...(s.ffmpeg||[]),...(s.top||[])].map(p=>[p.pid,p])).values()])growth.append(el('p',p.label+' · PID '+p.pid+' · piek '+fmt(p.peak_mib,' MiB')+' · swap '+fmt(p.swap_mib,' MiB')+' · groei '+fmt(p.growth_window_mib,' MiB')+' / '+fmt(p.growth_window_s,' s')+' · leeftijd '+fmt(p.age_s,' s')+' · ouder '+(p.parent_name||'—')));}
for(const [id,other,view,hide] of [['usbtab','memtab','usbview','memview'],['memtab','usbtab','memview','usbview']])$(id).addEventListener('click',()=>{$(view).hidden=false;$(hide).hidden=true;$(id).setAttribute('aria-pressed','true');$(other).setAttribute('aria-pressed','false')});
async function storageEvents(){const data=await api('api/storage-events');smartAlerts(data.events);const usb=$('usbevents'), counts=$('usbcounts');usb.replaceChildren();counts.replaceChildren();for(const key of ['usb_reset','usb_power','usb_disconnect','usb_timeout','uas_error','disk_error','filesystem_error','disk_readonly','disk_latency','smart_failure','smart_increase','usb_speed_drop'])counts.append(el('p',(kinds[key]||key)+': '+(data.counts[key]||0)+' geregistreerd'));for(const e of data.events.slice(0,30)){const p=el('p',when(e.ts)+' · '+(kinds[e.kind]||e.kind)+' · '+e.detail+' ');const b=el('button','Rapport JSON');b.addEventListener('click',()=>download('api/report/'+e.id,'crashrapport-'+e.id+'.json',true));p.append(b);usb.append(p)}if(!usb.children.length)usb.append(el('p','Geen opgeslagen USB-/opslagmeldingen. Dit is geen bewijs dat er geen fouten waren.','muted'));}
async function refresh(){if(busy)return;busy=true;try{const d=await api('api/status');refreshEvery=d.interval*1000;diagnostics(d);advanced(d);refreshTrends(d.storage_health);const s=d.sample;$('status').textContent=d.stale?'Meting ontbreekt of verouderd':'Laatste meting '+when(s.ts);const warnings=[];if(d.stale)warnings.push('Geen recente metingen. Controleer het add-onlog.');if(s&&!s.host_pid_visible)warnings.push('Hostprocessen niet zichtbaar. Zet uitsluitend bij deze add-on de beveiligde modus uit en herstart de add-on.');if(d.journal_ok!==true)warnings.push('Hostjournal nog niet beschikbaar of niet leesbaar. Kernelcrashes kunnen ontbreken.');for(const [key,value] of Object.entries(d.errors))warnings.push(key+': '+value);$('notice').hidden=!warnings.length;$('notice').textContent=warnings.join('\n');if(s){metrics(s);rows('fftable',s.ffmpeg,s.host_pid_visible);rows('processes',s.top,s.host_pid_visible);$('ffsummary').textContent=s.host_pid_visible?`${s.ffmpeg_count} processen · totaal ${fmt(s.ffmpeg_rss_mib,' MiB RSS')}`:'Hostprocessen niet zichtbaar';$('processsummary').textContent=`${s.process_count} zichtbare PID's · ${s.unread_processes} niet gelezen of inmiddels gestopt`;}$('footer').textContent=`Meetinterval ${d.interval}s · Historie maximaal ${d.retention_days} dagen; ouder wordt gearchiveerd · Automatisch ingrijpen: ${d.guard}`;if(Date.now()-latestGraph>30000)await history();await events();await storageEvents()}catch(e){$('status').textContent='Dashboardverbinding onderbroken';$('notice').hidden=false;$('notice').textContent='Geen actuele gegevens: '+e.message}finally{busy=false;setTimeout(refresh,refreshEvery)}}
$('hours').addEventListener('change',()=>history().catch(e=>{$('notice').hidden=false;$('notice').textContent=e.message}));$('csv').addEventListener('click',()=>download('api/export.csv','ha-crash-monitor-24h.csv',false));

// Graphs use the source's measurement time. Changing the view never polls a disk.
let trendState = null, trendHealth = {}, trendStamp = '', trendRefresh = 0, trendRequest = 0;
const metricControl = $('smartmetric'), periodControl = $('smartwindow');
const unitFor = key => ({temperature_c:' °C', percentage_used:'%', power_on_hours:' u'}[key] || '');
const timeLabel = ts => new Date(ts*1000).toLocaleString('nl-NL',
  {day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});

function smartAlerts(events) {
  const box = $('smartalerts');
  const recent = events.filter(e=>e.kind === 'smart_increase' && e.ts >= Date.now()/1000-86400);
  box.hidden = !recent.length;
  const message = recent.slice(0,3).map(e=>when(e.ts)+' · '+e.detail).join('\n');
  const text = recent.length ? 'SMART-teller gestegen in de afgelopen 24 uur\n'+message : '';
  if (box.textContent !== text) box.textContent = text;
}

function trendChart(points,key,label,start,end) {
  const root = el('div',undefined,'smart-chart');
  const valid = points.filter(p=>Number.isFinite(p.values[key]));
  if (!valid.length) {
    root.append(el('p',label+' niet beschikbaar in deze periode.','muted'));
    return root;
  }
  const numbers = valid.map(p=>p.values[key]);
  const low = Math.min(...numbers), high = Math.max(...numbers);
  const x = t => 10 + 308 * (t-start)/Math.max(1,end-start);
  const y = n => low === high ? 46 : 78-64*(n-low)/(high-low);
  const unit = unitFor(key), last = valid[valid.length-1];
  const value = fmt(last.values[key],unit);
  const range = low === high ? 'constant' : fmt(low,unit)+' – '+fmt(high,unit);
  const desc = label+' · '+value+' op '+when(last.measured_ts);
  root.append(el('p',desc));
  if (valid.length === 1) {
    root.append(el('p','Eén meting. De grafiek verschijnt bij de volgende waarde.','muted'));
    return root;
  }
  const svg = svgEl('svg',{viewBox:'0 0 328 92',role:'img','aria-label':desc+' · '+range});
  for (const height of [14,46,78]) {
    svg.append(svgEl('line',{x1:10,x2:318,y1:height,y2:height,stroke:'var(--line)'}));
  }
  let path = '', previous, firstInSegment = false;
  const dots = [];
  function mark(point) {
    const circle = svgEl('circle',{cx:x(point.measured_ts),cy:y(point.values[key]),r:3.2,
      fill:point.delta?.[key]?.delta ? 'var(--warn)' : 'var(--accent)'});
    circle.append(svgEl('title',{},when(point.measured_ts)+' · '+fmt(point.values[key],unit)));
    dots.push(circle);
  }
  for (const point of points) {
    const value = point.values[key];
    const linked = previous && !point.break_before && !point.delta?.[key]?.reset &&
      point.measured_ts - previous.measured_ts < 1800;
    if (!Number.isFinite(value)) {
      if (previous && !firstInSegment) mark(previous);
      previous = null;
      continue;
    }
    if (!linked && previous && !firstInSegment) mark(previous);
    path += (linked ? 'L' : 'M')+x(point.measured_ts).toFixed(2)+' '+y(value).toFixed(2)+' ';
    firstInSegment = !linked;
    if (!linked || point.delta?.[key]?.delta || point === last) mark(point);
    previous = point;
  }
  svg.append(svgEl('path',{d:path,stroke:'var(--accent)','stroke-width':2,fill:'none'}),...dots);
  const axis = el('div',undefined,'trend-axis muted');
  axis.append(el('span',timeLabel(start)),el('span',timeLabel(end)));
  root.append(el('p',fmt(valid.length)+' metingen · '+range,'muted'),svg,axis);
  return root;
}

function drawTrends(data,key,health) {
  const root = $('smartgraphs');
  root.replaceChildren();
  $('smartperiod').textContent = 'Laatste '+fmt(data.hours)+' uur. Onderbrekingen en ontbrekende waarden blijven open.';
  if (!data.drives.length) {
    root.append(el('p','Geen bewaarde SMART-metingen in deze periode.','muted'));
    return;
  }
  const active = new Set((health.smart_drives || []).map(r=>r.drive_id).filter(Boolean));
  const start = Math.min(...data.drives.map(d=>d.points[0].measured_ts));
  const end = Math.max(data.ts,...data.drives.map(d=>d.points[d.points.length-1].measured_ts));
  for (const drive of data.drives) {
    const card = el('article',undefined,'drive');
    const latest = drive.points[drive.points.length-1];
    const title = drive.device+(active.has(drive.drive_id) ? '' : ' · historische reeks');
    card.append(el('strong',title));
    if (drive.scope === 'connection') card.append(el('p','Alleen herkenbaar binnen deze opstartsessie en aansluiting.','muted'));
    card.append(trendChart(drive.points,key,data.metrics[key],start,end));
    for (const [id,base] of Object.entries(drive.baseline)) {
      const current = latest.values[id], change = drive.delta[id];
      if (!['188','199',key].includes(id) && !change?.reset && !(current > base.value)) continue;
      let status = 'Eerste meting';
      if (current == null) status = 'Laatste waarde onbekend';
      else if (change?.reset) status = 'Lagere waarde · nieuwe beginstand';
      else if (change) status = 'Nu '+fmt(current)+' · '+(current > base.value ? '+'+fmt(current-base.value) : 'ongewijzigd');
      const row = el('div',undefined,'trend-counter');
      row.append(el('strong',data.metrics[id]),el('span',status,current > base.value ? 'increased' : ''));
      row.append(el('span','Beginstand '+fmt(base.value)+' op '+timeLabel(base.measured_ts),'muted'));
      card.append(row);
    }
    root.append(card);
  }
}

async function refreshTrends(health,force=false) {
  trendHealth = health || {};
  const stamp = JSON.stringify((trendHealth.smart_drives || []).map(r=>[r.drive_id,r.ts,r.state]));
  if (!force && stamp === trendStamp && Date.now()-trendRefresh < 60000) return;
  trendStamp = stamp;
  trendRefresh = Date.now();
  const request = ++trendRequest;
  try {
    const data = await api('api/smart-history?hours='+periodControl.value);
    if (request !== trendRequest) return;
    if (!trendState) {
      const selected = metricControl.value;
      metricControl.replaceChildren();
      for (const [id,title] of Object.entries(data.metrics)) {
        const option = el('option',title);
        option.value = id;
        metricControl.append(option);
      }
      metricControl.value = selected || 'temperature_c';
    }
    trendState = data;
    drawTrends(data,metricControl.value,trendHealth);
  } catch {
    if (request !== trendRequest) return;
    trendState = null;
    $('smartgraphs').replaceChildren();
    $('smartperiod').textContent = 'SMART-historie tijdelijk niet beschikbaar.';
  }
}
metricControl.addEventListener('change',()=>{if (trendState) drawTrends(trendState,metricControl.value,trendHealth);});
periodControl.addEventListener('change',()=>refreshTrends(trendHealth,true));

refresh();

// Independent status request. No database or report rendering in this path.
function drawWatch(data) {
  databasePanel(data.database);
  const clock = t => t ? new Date(t*1000).toLocaleTimeString('nl-NL',{timeZone:'Europe/Amsterdam'}) : '—';
  const latest = data.latest || {};
  const outside = data.witness;
  const late = Object.entries(data.workers).filter(([,v])=>v.state==='late');
  const write = data.write_state;
  const active = new Set(latest.flags || []);
  if (data.flags[write]) active.add(write);
  if (late.length) active.add('worker_late');
  const problems = [...active].map(k=>data.flags[k] || k);
  if (data.issue) problems.push('De secundemeting kon niet worden uitgelezen.');
  if (data.kernel_state === 'unavailable') problems.push('Live kernellog niet bereikbaar. Controleer ook de periodieke journalcontrole.');
  if (outside.state === 'invalid' || outside.state === 'unreachable' || outside.state === 'stale') {
    problems.push(outside.error==='pairing' ? 'Controleer de koppelcode, het hostadres en beide systeemklokken.' :
        'Geen actuele metingen van de buitenmonitor. Controleer de verbinding en de tweede computer.');
  }
  const alert = $('watch-alerts');
  alert.hidden = !problems.length;
  alert.textContent = problems.join('\n');
  const state = $('watch-state');
  const waiting = !latest.ts || write==='pending';
  state.textContent = problems.length ? 'Controle nodig' : waiting ? 'Starten…' : 'Actief · elke seconde';
  state.className = problems.length ? 'attention' : waiting ? '' : 'running';
  const root = $('pulse-grid');
  root.replaceChildren();
  const linked = {disabled:'Uit',invalid:'Ongeldige code',pending:'Koppelen…',linked:'Gekoppeld',
    unreachable:'Geen verbinding',stale:'Geen meting'};
  const description = outside.syncing ? 'Synchroniseren…' : linked[outside.state] || 'Onbekend';
  const cards = [
    ['Secundemeting',clock(latest.ts),fmt(data.pending)+' in de buffer'],
    ['Volledige meting',clock(data.measured_ts),'Laatste meetronde'],
    ['Opslag bevestigd',clock(data.committed_at),write==='ok' ? fmt(data.commit_ms,' ms') :
      write==='pending' ? 'Wacht op eerste opslag' : 'Geen actuele bevestiging'],
    ['Buitenmonitor',description,outside.last ? 'Contact om '+clock(outside.last) : 'Tweede apparaat']
  ];
  for (const [k,v,note] of cards) {
    const card = el('div',undefined,'pulse-card');
    card.append(el('span',k,'muted'),el('strong',v),el('span',note,'muted'));
    root.append(card);
  }
  const io = $('watch-io');
  io.replaceChildren();
  io.append(el('p','Laatste opgeslagen meetpunt om '+clock(data.committed_sample_ts)+
    ' · '+fmt(data.failed_writes)+' mislukte of overgeslagen opslagrondes · '+fmt(data.dropped)+' bufferpunten verloren'));
  if (data.last_failure) io.append(el('p','Laatste probleem om '+clock(data.last_failure.ts)+' · '+data.flags[data.last_failure.kind],'attention'));
  if (data.write_in_progress_s != null) io.append(el('p','Opslag bezig gedurende '+fmt(data.write_in_progress_s,' s')));
  for (const d of latest.disks || []) {
    io.append(el('p',d.device+' · '+d.pending+' openstaande opdrachten · '+fmt(d.stalled_s,' s')+' zonder gemeten voortgang',
      d.stalled_s>=10 ? 'attention' : ''));
  }
  if (!latest.disks?.length) io.append(el('p','Geen actuele schijfgegevens beschikbaar.','muted'));
  io.append(el('p','Taken die op I/O wachten · '+fmt(latest.blocked_tasks)));
  io.append(el('p',data.blocked_processes == null ? 'Geen zicht op hostprocessen.' :
    'Procescontrole om '+clock(data.processes_ts)+' · '+data.blocked_processes.length+' getoonde processen in wachtstand D','muted'));
  for (const task of data.blocked_processes || []) {
    io.append(el('p',task.name+' · PID '+task.pid+' · '+(task.wait || 'wachtpunt onbekend')+' · '+fmt(task.observed_s,' s')));
  }
  if (data.thread_scan) {
    const scan = data.thread_scan;
    io.append(el('p','Extra taakcontrole om '+clock(scan.ts)+(scan.limited?' · beperkt':'')+
      (scan.items == null?' · geen zicht op taken':''),'muted'));
    for (const task of scan.items || []) {
      io.append(el('p',task.name+' · TID '+task.pid+' · '+(task.wait || 'wachtpunt onbekend')+' · '+fmt(task.observed_s,' s')));
    }
  }
  for (const err of data.kernel.slice(-4)) io.append(el('p',clock(err.ts)+' · '+(kinds[err.kind] || err.kind)));
  const workers = $('watch-workers');
  workers.replaceChildren();
  for (const [name,value] of Object.entries(data.workers)) {
    const line = el('div',undefined,value.state==='late'?'attention':'');
    line.append(el('span',data.labels[name]),el('strong',value.state==='pending'?'Starten…':fmt(value.age_s,' s geleden')));
    workers.append(line);
  }
  $('outside-state').textContent = outside.state==='disabled' ? 'Buitenmonitor koppelen' : 'Buitenmonitor · '+description;
  const results = $('outside-results');
  results.replaceChildren();
  const r = outside.latest;
  if (r) {
    results.append(el('p','Controle om '+clock(r.ts)+' · signaal ontvangen om '+clock(r.received)+' · laatste opslag om '+clock(r.commit)));
    for (const [key,label] of [['router','Router'],['host','Host'],['observer','Observer'],['core','Home Assistant'],['public','Publiek']]) {
      const code = r[key];
      const text = code == null ? 'Onbekend of uit' : code===1 ? 'Ping ontvangen' :
        code===-1 ? 'Geen antwoord' : code===-2 ? 'Time-out' : 'HTTP '+code;
      results.append(el('p',label+' · '+text,code != null && (code<0 || code>=400)?'attention':''));
    }
  }
}

async function refreshWatch() {
  const abort = new AbortController();
  const timer = setTimeout(()=>abort.abort(),4000);
  try {
    const response = await fetch('api/watch',{cache:'no-store',signal:abort.signal});
    if (!response.ok) throw Error();
    drawWatch(await response.json());
  } catch {
    $('watch-state').textContent='Verbinding onderbroken · laatste waarden';
    $('watch-state').className='attention';
  } finally {
    clearTimeout(timer);
    setTimeout(refreshWatch,5000);
  }
}
if (typeof AbortController !== 'undefined') refreshWatch();
