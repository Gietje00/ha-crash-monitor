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
const fixture = {analysis:{incidents:[{last_ts:120, first_ts:360, boot_ts:300, metrics:{}, observations:[]}],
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
