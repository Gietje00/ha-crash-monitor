// Standalone controller tests. No browser, bundled dependencies or network required.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const elements = new Map();
const downloads = [];
function el(tag, text, cls) {
  return {
    tag, textContent: text || '', className: cls, children: [],
    append(...items) {this.children.push(...items);},
    replaceChildren() {this.children = [];},
    querySelector() {return this.children[0];},
    addEventListener(event, fn) {this[event] = fn;},
    setAttribute(k,v) {this[k]=v;},
    removeAttribute(k) {delete this[k];},
    click() {downloads.push(this.download);},
    remove() {}
  };
}
for (const name of ['zip', 'zipstate', 'sessions', 'logstate', 'diagnosistitle', 'incidents']) {
  elements.set(name, el('div'));
}
const $ = id => elements.get(id);
const title = 'Volledig diagnoserapport downloaden';
$('zip').append(el('span', title));
const zero = {state:'ontbreekt'};
const session = {offset:0, sources:{host:{state:'beschikbaar',lines:80},core:zero,kernel:zero,supervisor:zero}};
const fixture = {analysis:{incidents:[{last_ts:120, first_ts:360, boot_ts:300, metrics:{}, observations:[],
                            smart_notes:['sda · Opdrachttime-outs 39 → 40 (+1)']}],
                            count_24h:1,patterns:[],note:'test'},
                 logs:{sessions:[session],updated:450}};
let answer;
const requests = [];
const context = {
  $, el, api: async url => {assert.equal(url,'api/diagnosis'); return fixture;},
  fmt:(n,unit='')=>String(n)+unit, document:{body:el('body')},
  fetch: async url => {requests.push(url); return answer;},
  URL:{createObjectURL:()=>'blob:dummy',revokeObjectURL:()=>{}},
  setTimeout:()=>{}
};
const source=fs.readFileSync(path.join(__dirname,'../ha_crash_monitor/bundle.js'),'utf8');
vm.runInNewContext(source,context);

async function test(){
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal($('diagnosistitle').textContent,'1 onderbreking');
  assert.match(JSON.stringify($('incidents')),/39 → 40/);
  assert.match($('logstate').textContent,/1\/4/);
  const filename='HA-Crash-Diagnose-2026-01-03-1234.zip';
  answer={ok:true,headers:new Map([['Content-Type','application/zip'],
         ['Content-Disposition','attachment; filename="'+filename+'"']]),blob:async()=>({size:512})};
  const started=$('zip').click();
  assert.equal($('zip').disabled,true);
  await $('zip').click();
  await started;
  assert.deepEqual(requests,['api/export.zip']);
  assert.deepEqual(downloads,[filename]);
  assert.equal($('zip').disabled,false);
  assert.match($('zipstate').textContent,/Download gestart/);
  answer={ok:false,status:409};
  await $('zip').click();
  assert.match($('zipstate').textContent,/al een rapport/);
  answer={ok:true,headers:new Map([['Content-Type','text/html']])};
  await $('zip').click();
  assert.match($('zipstate').textContent,/Geen ZIP/);
  assert.equal($('zip').disabled,false);
  assert.equal($('zip').children[0].textContent,title);
  assert.equal(downloads.length,1);
}
test().catch(error=>{console.error(error);process.exitCode=1;});


// The main dashboard can render real storage cards without fetching hardware.
function testDiskCards() {
  const nodes = new Map();
  const document = {
    createElement: tag => el(tag),
    createElementNS: (namespace,tag) => el(tag),
    getElementById: name => {
      if (!nodes.has(name)) nodes.set(name,el('div'));
      return nodes.get(name);
    }
  };
  const ctx = {document,fetch:()=>new Promise(()=>{}),setTimeout:()=>{}};
  const source = fs.readFileSync(path.join(__dirname,'../ha_crash_monitor/dashboard.js'),'utf8');
  vm.runInNewContext(source,ctx);
  const text = node => [String(node.textContent),...node.children.map(text)].join(' ');
  ctx.memoryPanel({slots:2,populated:2,boot_bytes:3598724*1024,usable_bytes:3.3*2**30,modules:[]});
  assert.match(text(nodes.get('ram-info')),/2 van 2 sleuven bezet/);
  assert.match(text(nodes.get('ram-info')),/volgens modules · onbekend/);
  assert.match(text(nodes.get('ram-info')),/Geen gegevens per module/);
  ctx.memoryPanel({slots:2,populated:2,modules:[{index:0,locator:'DIMM1',present:false},
    {index:1,locator:'DIMM2',part:'TestRAM',size_bytes:8*2**30,configured_mts:1333}]});
  assert.match(text(nodes.get('ram-modules')),/DIMM1.*Leeg.*DIMM2.*8 GiB.*TestRAM.*MT\/s/);
  ctx.databasePanel({state:'paused',check:'damaged',error:'SQLITE_IOERR'});
  assert.equal(nodes.get('db-alert').hidden,false);
  assert.match(text(nodes.get('db-alert')),/gepauzeerd/);
  ctx.databasePanel({state:'recovered',check:'ok',recovery:{
    ts:1700000000,source:'monitor.sqlite3',reason:'SQLITE_CORRUPT',copied:{samples:117},unreadable:['samples']}});
  assert.match(text(nodes.get('db-alert')),/origineel is bewaard.*117 metingen/);
  assert.match(text(nodes.get('db-info')),/Leesfouten in samples/);
  ctx.databasePanel({state:'ok',check:'ok'});
  assert.equal(nodes.get('db-alert').hidden,true);
  const device = {device:'sdb',model:'Generic',transport:'usb',port:'6-2',product:'USB-SATA',speed_mbps:5000};
  const state = {state:'ok',devices:[{device:'sda',model:'Disk A',transport:'sata'},device],
    smart_mode:'auto',data_read_only:false,smart_drives:[
      {device:'sda',state:'ok',temperature_c:34,percentage_used:0,bad_sectors:0,measured_ts:1700000000},
      {device:'sdb',state:'unavailable',message:'Toegang geweigerd.',method:'smartctl sat',
       attempts:[{method:'UDisks2',message:'Geen SMART-interface.'},{method:'smartctl sat',message:'Toegang geweigerd.'}]}]};
  ctx.storagePanel({storage_health:state,journal_ok:true});
  const root = nodes.get('usbstatus');
  const content = text(root);
  for (const fragment of ['sda · SATA','sdb · USB','USB-SATA','34 °C','Slijtage','0%', 'Toegang geweigerd.',
                          'UDisks2','Geen SMART-interface.','Geen SMART-uitslag','Hostjournal leesbaar']) {
    assert.ok(content.includes(fragment),fragment);
  }
  assert.equal((content.match(/Geen SMART-fout/g)||[]).length,1);
  assert.match(content,/CRC-fouten\s+Onbekend/);
  assert.match(content,/Slechte sectoren\s+0/);
  ctx.storagePanel({storage_health:{...state, smart_mode:'single',smart_drives:[
    {device:'sdb',state:'failing',message:'SMART meldt een fout.',attributes:{199:2}}]}});
  assert.match(text(root),/CRC-fouten/);
  assert.match(text(root),/SMART meldt een fout/);
  assert.match(text(root),/Vul auto in/);
  assert.ok(!text(root).includes('34 °C'));
  ctx.storagePanel({storage_health:{devices:[],smart:{message:'SMART is uitgeschakeld.'}}});
  assert.match(text(root),/SMART is uitgeschakeld/);
  assert.ok(!text(root).includes('sdb'));
  ctx.storagePanel({storage_health:{devices:[],smart_drives:[{device:'sdb',state:'unavailable',message:'Schijf ontbreekt.'}]}});
  assert.match(text(root),/Schijf ontbreekt/);
  const points = [0,1,2,3,4,5].map(i=>({measured_ts:1700000000+i*900, values:{188:i ? 40 : 39,199:0}}));
  points[1].delta = {188:{delta:1}};
  points[2].values = {199:0};
  points[5].break_before = true;
  const disk = {device:'sda',drive_id:'first',scope:'disk',baseline:{188:{value:39,measured_ts:1700000000}},
    points, delta:{188:{delta:0}}};
  const chart = {ts:1700005600,hours:6,metrics:{188:'Opdrachttime-outs',199:'CRC-fouten'},drives:[disk]};
  ctx.drawTrends(chart,'188',{smart_drives:[{drive_id:'first'}]});
  const graphs = document.getElementById('smartgraphs');
  assert.match(text(graphs),/Beginstand 39/);
  assert.match(text(graphs),/Nu 40 · \+1/);
  assert.ok(!text(graphs).includes('historische reeks'));
  const pathData = graphs.children[0].children[1].children.find(n=>n.tag==='svg').children.find(n=>n.tag==='path').d;
  assert.equal((pathData.match(/M/g)||[]).length,3); // missing value and boot change
  assert.ok(!pathData.includes('NaN'));
  ctx.drawTrends(chart,'199',{smart_drives:[]});
  assert.match(text(graphs),/historische reeks/);
  assert.match(text(graphs),/CRC-fouten · 0/);
  assert.match(text(graphs),/constant/);
  ctx.drawTrends({...chart,drives:[]},'188',{});
  assert.match(text(graphs),/Geen bewaarde SMART/);
  assert.match(text(ctx.trendChart([points[0]],'188','Time-outs',0,1)),/Eén meting/);
  assert.match(text(ctx.trendChart([points[2]],'188','Time-outs',0,1)),/niet beschikbaar/);
  const current = {kind:'smart_increase',detail:'sda · CRC-fouten 1 → 2',ts:Date.now()/1000};
  ctx.smartAlerts([current]);
  const banner = document.getElementById('smartalerts');
  assert.match(banner.textContent,/CRC-fouten 1 → 2/);
  assert.equal(banner.hidden,false);
  ctx.smartAlerts([{...current,ts:current.ts-90000}]);
  assert.equal(banner.hidden,true);
  const pulse={measured_ts:120,committed_at:121,committed_sample_ts:120,write_state:'ok',
    pending:2,failed_writes:0,dropped:0,kernel:[],commit_ms:10.4,
    latest:{ts:124,flags:[],disks:[{device:'sda',pending:0,stalled_s:0}]},
    flags:{write_error:'Schrijffout',disk_stall:'I/O vertraagd',worker_late:'Taak loopt achter'},
    workers:{fast:{state:'ok',age_s:1}},labels:{fast:'Secundemeting'},witness:{state:'disabled'}};
  ctx.drawWatch(pulse);
  assert.match(text(nodes.get('pulse-grid')),/Opslag bevestigd/);
  assert.match(text(nodes.get('watch-state')),/Actief/);
  assert.equal(nodes.get('watch-alerts').hidden,true);
  assert.match(text(nodes.get('outside-state')),/koppelen/);
  ctx.drawWatch({...pulse,write_state:'write_error',workers:{fast:{state:'late',age_s:30}},
    latest:{ts:122,flags:['disk_stall']},thread_scan:{ts:121,items:[{pid:45,name:'worker',observed_s:17}]},
    witness:{state:'linked',latest:{ts:123,router:1,host:1,observer:200,core:502,public:-2}}});
  assert.equal(nodes.get('watch-alerts').hidden,false);
  assert.match(text(nodes.get('watch-alerts')),/Schrijffout/);
  assert.match(text(nodes.get('watch-alerts')),/I.O vertraagd/);
  assert.match(text(nodes.get('watch-alerts')),/Taak loopt achter/);
  assert.match(text(nodes.get('watch-io')),/TID 45/);
  assert.match(text(nodes.get('outside-results')),/HTTP 502/);
  assert.match(text(nodes.get('outside-results')),/Time-out/);
  ctx.drawWatch({...pulse,latest:null,write_state:'pending'});
  assert.match(text(nodes.get('watch-state')),/Starten/);

}
testDiskCards();
