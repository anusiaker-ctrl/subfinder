'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="subfinder-token"]').content;
const kinds = {profile:'Profil', account:'Konto', newsletter:'Newsletter', subscription:'Subskrypcja', breach:'Wyciek', mention:'Wzmianka'};
const statuses = {review:'Do weryfikacji', confirmed:'Potwierdzone', rejected:'Odrzucone', closed:'Zamknięte'};
const sources = {manual:'Ręcznie', metadata:'Import CSV', mail:'Import poczty', brave:'Brave Search', hibp:'Have I Been Pwned'};
let state = {identifiers:[], findings:[], scans:[], job:{}, keys:{}};
let poll = null;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function link(url, label) {
  try {
    const parsed = new URL(url);
    if (!['https:','http:'].includes(parsed.protocol) || parsed.username || parsed.password) return el('span', label);
    const node = el('a', label); node.href = parsed.href; node.target = '_blank'; node.rel = 'noopener noreferrer'; return node;
  } catch { return el('span', label); }
}
function option(value, label) { const opt = el('option',label); opt.value = value; return opt; }
function button(label, fn, cls='secondary compact') { const b=el('button',label,cls); b.type='button'; b.addEventListener('click',fn); return b; }
function empty(container, label) { container.replaceChildren(el('div',label,'empty')); }
function announce(message, error=false) {
  $('notice').textContent=message; $('notice').className=error?'notice error':'notice'; $('notice').hidden=false;
}
async function api(path, body) {
  const headers={'X-Subfinder-Token':token};
  const opts={headers, cache:'no-store'};
  if (body !== undefined) { opts.method='POST'; headers['Content-Type']='application/json'; opts.body=JSON.stringify(body); }
  const response=await fetch(path,opts);
  if(!response.ok) { let message='Błąd połączenia z aplikacją.'; try { message=(await response.json()).error || message; } catch {} throw new Error(message); }
  return response;
}
async function mutate(path, body, message) {
  await api(path,body); await refresh(); if(message) announce(message);
}
function run(fn) { return async event => { if(event) event.preventDefault(); try { await fn(); } catch(error) { announce(error.message,true); } }; }
function date(value) { if(!value) return '—'; const parsed=new Date(value); return isNaN(parsed)?value:parsed.toLocaleString('pl-PL',{dateStyle:'short',timeStyle:'short'}); }
function refill(select, items) {
  const previous=select.value;
  select.replaceChildren();
  if(!items.length) { select.append(option('','Dodaj identyfikator')); select.disabled=true; return; }
  select.disabled=false; items.forEach(item=>select.append(option(item.id,item.value)));
  if(items.some(item=>String(item.id)===previous)) select.value=previous;
}
function renderIdentities() {
  const list=$('identifiers'); list.replaceChildren();
  if(!state.identifiers.length) list.append(el('li','Brak identyfikatorów.','small muted'));
  for(const item of state.identifiers) {
    const row=el('li',undefined,'id-row'), body=el('div'); body.append(el('strong',item.value),el('span',item.kind==='email'?'E-mail':'Username'));
    const remove=button('Usuń',run(async()=>{if(confirm(`Usunąć identyfikator ${item.value} i wszystkie jego wpisy?`)) await mutate('/api/identifiers/delete',{id:item.id},'Identyfikator usunięty.');}),'delete');
    remove.disabled=!!state.job.running; remove.setAttribute('aria-label',`Usuń ${item.value}`);
    row.append(body,remove); list.append(row);
  }
  refill($('manual-id'),state.identifiers); refill($('quick-id'),state.identifiers); renderQuick();
}
function renderQuick() {
  const container=$('quick-links'); container.replaceChildren();
  const item=state.identifiers.find(item=>String(item.id)===$('quick-id').value);
  if(!item) return;
  const query=encodeURIComponent(`"${item.value}"`);
  container.append(link(`https://www.google.com/search?q=${query}`,'Google'),link(`https://search.brave.com/search?q=${query}`,'Brave Search'),link(`https://www.bing.com/search?q=${query}`,'Bing'));
  if(item.kind==='email') container.append(link('https://haveibeenpwned.com/','Sprawdź adres w Have I Been Pwned'));
  container.append(link('https://www.google.com/alerts','Google Alerts'));
}
function renderSettings() {
  for(const provider of ['brave','hibp']) {
    const available=!!state.keys[provider], badge=$(provider+'-key'); badge.textContent=available?'Klucz aktywny':'Brak klucza'; badge.className=`tag ${available?'ok':'warn'}`;
    $(provider).disabled=!available || !!state.job.running;
    if(!available) $(provider).checked=false;
  }
  $('scan-button').disabled=!!state.job.running || !state.identifiers.length || !['brave','hibp'].some(p=>state.keys[p]);
  $('scan-button').textContent=state.job.running?'Skan w toku…':'Skanuj';
  $('scan-progress').textContent=state.job.running?`Zapytania: ${state.job.requests || 0} · Zapisane nowe: ${state.job.added || 0}`:state.job.scan_id?`Ostatni skan: ${state.job.requests} zapytań · ${state.job.added} nowych wpisów · ${(state.job.errors||[]).length} błędów`:'';
  const emails=state.identifiers.filter(i=>i.kind==='email').length;
  const requests=($('brave').checked?state.identifiers.length*3*Number($('pages').value):0)+($('hibp').checked?emails:0);
  $('estimate').textContent=`Maks. ${requests} zapytań API w tym skanie.`;
}
function renderLive() {
  const rows=state.job.live||[], panel=$('live-panel'), list=$('live-list'); panel.hidden=!rows.length; list.replaceChildren();
  for(const row of rows) {
    const card=el('article',undefined,'live-row'); card.append(el('div',row.service,'service'),el('div',`${row.identifier} · Do weryfikacji`,'source'),link(row.url,row.detail || row.url)); list.append(card);
  }
}
function renderFindings() {
  const container=$('findings'), query=$('filter-text').value.trim().toLocaleLowerCase(), status=$('filter-status').value, kind=$('filter-kind').value;
  const rows=state.findings.filter(r=>(status==='all'||r.status===status)&&(kind==='all'||r.kind===kind)&&(!query||[r.service,r.identifier,r.detail,r.note,r.url].join(' ').toLocaleLowerCase().includes(query)));
  container.replaceChildren();
  if(!rows.length) { empty(container,state.findings.length?'Brak wpisów pasujących do filtrów.':'Twój rejestr jest pusty. Dodaj identyfikatory i uruchom skan lub dodaj własny wpis.'); return; }
  for(const row of rows) {
    const article=el('article',undefined,'finding'), headline=el('div',undefined,'headline');
    const title=el('div',undefined,'service'); title.append(row.url?link(row.url,row.service):el('span',row.service));
    headline.append(title,el('span',kinds[row.kind]||row.kind,'tag')); article.append(headline,el('div',`${row.identifier} · ${sources[row.source]||row.source} · ${date(row.last_seen)}`,'source'));
    if(row.detail) article.append(el('p',row.detail,'small muted'));
    const actions=el('form',undefined,'review-form'); const select=el('select'); select.setAttribute('aria-label',`Status ${row.service}`);
    Object.entries(statuses).forEach(([value,label])=>select.append(option(value,label))); select.value=row.status;
    const note=el('input'); note.placeholder='Notatka'; note.value=row.note; note.maxLength=2000; note.setAttribute('aria-label',`Notatka ${row.service}`);
    const save=el('button','Zapisz'); save.type='submit'; actions.append(select,note,save); actions.addEventListener('submit',run(()=>mutate('/api/review',{id:row.id,status:select.value,note:note.value},'Zmiany zapisane.')));
    const remove=button('Usuń wpis',run(async()=>{if(confirm('Usunąć ten wpis z rejestru?')) await mutate('/api/findings/delete',{id:row.id},'Wpis usunięty.');}),'delete');
    article.append(actions); const footer=el('div',undefined,'actions'); footer.append(remove); article.append(footer); container.append(article);
  }
}
function renderHistory() {
  const history=$('history'); history.replaceChildren();
  if(!state.scans.length) { history.append(el('p','Brak skanów.','small muted')); return; }
  for(const scan of state.scans) {
    const row=el('div',undefined,'history-row'); row.append(el('strong',`${date(scan.started)} · ${scan.providers}`),el('span',scan.finished?`${scan.requests} zapytań · ${scan.added} nowych wpisów`:'Brak zakończenia skanu','muted'));
    if(scan.errors.length) { const list=el('ul'); scan.errors.forEach(e=>list.append(el('li',e))); row.append(list); } history.append(row);
  }
}
function metrics() {
  $('metric-identifiers').textContent=state.identifiers.length;
  $('metric-review').textContent=state.findings.filter(r=>r.status==='review').length;
  $('metric-confirmed').textContent=state.findings.filter(r=>r.status==='confirmed').length;
  $('metric-newsletters').textContent=state.findings.filter(r=>r.kind==='newsletter'&& !['closed','rejected'].includes(r.status)).length;
}
async function refresh(onlyProgress=false) {
  const old=state.job.running; state=await (await api('/api/state')).json(); renderSettings();
  if(!onlyProgress || !state.job.running) { metrics(); renderIdentities(); renderLive(); renderFindings(); renderHistory(); }
  if(state.job.running && !poll) poll=setInterval(()=>refresh(true).catch(error=>{clearInterval(poll);poll=null;announce(error.message,true);}),1500);
  if(!state.job.running && poll) { clearInterval(poll); poll=null; }
  if(old && !state.job.running) announce((state.job.errors||[]).length?'Skan zakończony z błędami. Sprawdź historię.':`Skan zakończony. Nowe zapisane wpisy: ${state.job.added||0}. Wyniki tymczasowe: ${(state.job.live||[]).length}.`,!!(state.job.errors||[]).length);
}
$('identity-form').addEventListener('submit',run(async()=>{await mutate('/api/identifiers',{kind:$('identity-kind').value,value:$('identity-value').value,own:$('own').checked},'Identyfikator zapisany.');$('identity-value').value='';$('own').checked=false;}));
$('scan-form').addEventListener('submit',run(async()=>{const providers=['brave','hibp'].filter(p=>$(p).checked); if(!providers.length) throw new Error('Wybierz źródło wyszukiwania.'); await api('/api/scan',{providers,pages:Number($('pages').value),consent:$('consent').checked,storage_rights:$('rights').checked});$('scan-button').disabled=true; await refresh();}));
$('clear-live').addEventListener('click',run(()=>mutate('/api/clear-live',{},'Wyniki tymczasowe usunięte.')));
$('quick-id').addEventListener('change',renderQuick);
['brave','hibp','pages'].forEach(id=>$(id).addEventListener('change',renderSettings));
$('filter-text').addEventListener('input',renderFindings); ['filter-status','filter-kind'].forEach(id=>$(id).addEventListener('change',renderFindings));
$('show-manual').addEventListener('click',()=>{$('manual-form').hidden=false; $('manual-service').focus();});$('hide-manual').addEventListener('click',()=>{$('manual-form').hidden=true;});
$('manual-form').addEventListener('submit',run(async()=>{if(!$('manual-id').value) throw new Error('Dodaj identyfikator.');await mutate('/api/manual',{identity_id:Number($('manual-id').value),kind:$('manual-kind').value,service:$('manual-service').value,url:$('manual-url').value,note:$('manual-note').value},'Wpis zapisany.');$('manual-form').reset();$('manual-form').hidden=true;}));
$('export').addEventListener('click',run(async()=>{const response=await api('/api/export');const url=URL.createObjectURL(await response.blob());const a=document.createElement('a');a.href=url;a.download='subfinder.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}));
refresh().catch(error=>announce(error.message,true));
