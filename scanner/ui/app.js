'use strict';
const $ = id => document.getElementById(id);
const key = location.hash.slice(1) || sessionStorage.dcv;
history.replaceState(null, '', '/');
if (key) sessionStorage.dcv = key;
let en = !navigator.language.startsWith('es'), snapshot, ticket, busy = false;
const t = (es, english) => en ? english : es;
function report() {
  $('report').textContent = snapshot ? (en ? snapshot.EN || snapshot.ES : snapshot.ES || snapshot.EN) : t('Sin informes','No reports');
}
function translate() {
  document.documentElement.lang = en ? 'en' : 'es';
  document.querySelectorAll('[data-t]').forEach(el => el.textContent = el.dataset.t.split('|')[Number(en)]);
  $('lang').textContent = t('English','Español');
  report();
}
function reset() {
  ticket = null;
  $('review').hidden = true;
  $('phrase').value = '';
  $('apply').disabled = true;
}
function page(id) {
  reset();
  document.querySelectorAll('section').forEach(s => s.hidden = s.id !== id);
  document.querySelectorAll('[data-page]').forEach(b => b.classList.toggle('active', b.dataset.page === id));
  window.scrollTo(0,0);
}
function message(text, bad=false) {
  $('message').textContent = text;
  $('message').classList.toggle('bad',bad);
}
async function api(Action, fields={}) {
  const r = await fetch('/api',{method:'POST',headers:{'X-DCV':key,'Content-Type':'application/json'},body:JSON.stringify({Action,...fields})});
  if(!r.ok) throw Error(t('Sesión no disponible','Session unavailable'));
  const o = await r.json();
  $('version').textContent = 'v'+o.Version+' · '+o.OS;
  $('network').hidden = o.OS !== 'windows';
  $('domains').textContent = o.Domains.split(' ').join('\n');
  const info = [...(o.Done||[]), o.Zip, o.Recovery, o.Error].filter(Boolean).join('\n');
  if(o.Error) throw Error(info);
  message(info);
  return o;
}
async function task(job) {
  if(busy) return;
  busy = true;
  document.querySelectorAll('section,aside').forEach(s => s.inert=true);
  message(t('Procesando en este equipo…','Working locally…'));
  try {await job()} catch(e) {message(e.message,true)}
  finally {busy=false;document.querySelectorAll('section,aside').forEach(s => s.inert=false)}
}
async function list(current) {
  snapshot=null;report();
  const {IDs}=await api('list');
  $('runs').replaceChildren(...IDs.map(id=>new Option(id,id)));
  $('all').disabled=$('one').disabled=!IDs.length;
  if(current) $('runs').value=current.ID;
  if(IDs.length) snapshot=current||await api('read',{ID:$('runs').value});
  report();
}
document.querySelectorAll('[data-page]').forEach(b=>b.onclick=()=>{
  page(b.dataset.page);message('');
  if(b.dataset.page==='reports') task(()=>list());
});
$('lang').onclick=()=>{en=!en;translate()};
$('deep').onchange=()=>{$('projects').disabled=$('observe').disabled=$('browsers').disabled=!$('deep').checked};
$('offline').onclick=()=>task(async()=>{
  const o=await api('scan',{Offline:true});
  page('reports');await list(o);
});
$('run').onclick=()=>task(async()=>{
  const Deep=$('deep').checked;
  const o=await api('scan',{Deep,Projects:Deep&&$('projects').checked,Browsers:Deep&&$('browsers').checked,Observe:Deep?Number($('observe').value):0});
  page('reports');await list(o);
});
$('refresh').onclick=()=>task(()=>list());
$('runs').onchange=()=>task(async()=>{snapshot=null;report();snapshot=await api('read',{ID:$('runs').value});report()});
$('one').onclick=()=>task(()=>api('export',{ID:$('runs').value}));
$('all').onclick=()=>task(()=>api('export'));
$('purge').onchange=$('backup').onchange=$('block').onchange=reset;
const choices=()=>({Purge:$('purge').checked,Backup:$('backup').checked,Block:$('block').checked});
$('preview').onclick=()=>task(async()=>{
  reset();
  const {Plan:p}=await api('preview',choices());
  const lines=(p.Items||[]).map(i=>(i.Kind==='Quarantine' ? (p.Purge?t('BORRAR','DELETE'):t('Aislar','Quarantine')):t('Desinstalar','Uninstall'))+'  ·  '+i.Path);
  if(p.Block) lines.push('Firewall  ·  '+$('domains').textContent.replaceAll('\n',', '));
  const canRun=lines.length>0;
  if(!canRun) lines.push(t('Sin cambios aplicables','No applicable changes'));
  if(p.Warnings) lines.push(t('\nRevisión manual, sin cambios','\nManual review, unchanged'),...p.Warnings);
  $('items').textContent=lines.join('\n');
  ticket=canRun?p.Token:null;
  $('review').hidden=false;
  $('phrase').disabled=!canRun;
  $('review').scrollIntoView();
});
$('phrase').oninput=()=>{$('apply').disabled=!ticket||$('phrase').value!=='FIRE CLAUDE'};
$('apply').onclick=()=>task(async()=>{
  const data={Token:ticket,Confirm:$('phrase').value,...choices()};
  reset();await api('fire',data);
});
$('undo').onclick=()=>task(()=>{reset();return api('undo')});
$('exit').onclick=()=>task(async()=>{
  await api('exit');sessionStorage.removeItem('dcv');
  document.body.textContent=t('Sesión cerrada. Puedes cerrar esta pestaña.','Session ended. You can close this tab.');
});
translate();page('scan');task(()=>api('list'));
