'use strict';
const $=s=>document.querySelector(s), app=$('#app'), modal=$('#modal'), mc=$('#modal-content');
const SCOPES=['privat','versammlung'], LABEL={privat:'PRIVAT',versammlung:'VERSAMMLUNG'};
const DEFAULTS={privat:['Kontakte','Notfallkontakte','Briefe','Formulare','Versicherungen','Verträge','Dokumente'],versammlung:['Kontaktlisten','Notfallkontakte','Gruppenlisten','Briefe','Formulare','Dokumente']};
const MAX_FILE=15*1024*1024,MAX_TOTAL=60*1024*1024,MAX_BACKUP=90*1024*1024,ITER=600000,IDLE=5*60*1000;
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
let db, session=null, scope=null, folder=null, view='home', search='', searchOpen=false, selected=null, previewUrl=null, busy=false, activity=Date.now(), toastTimer, epoch=0, confirmResolve=null;
let credentialKey=null, pdfPreview=null, lanController=null;
let stored=false;const fsize=n=>n<1024?n+' B':n<1024*1024?(n/1024).toFixed(0)+' KB':(n/1024/1024).toFixed(1)+' MB';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid=()=>crypto.randomUUID(), time=()=>Date.now(), fmt=n=>new Date(n).toLocaleString('de-DE',{dateStyle:'short',timeStyle:'short'});
const ICONS={home:'<path d="M3 10 12 3l9 7v11h-7v-7h-4v7H3z"/>',users:'<circle cx="9" cy="8" r="3"/><path d="M2 21v-3a7 7 0 0 1 14 0v3M16 5a3 3 0 0 1 0 6m2 3a5 5 0 0 1 4 5v2"/>',folder:'<path d="M3 6h7l2 3h9v12H3z"/>',file:'<path d="M5 3h9l5 5v13H5zM14 3v6h5M8 13h8m-8 4h8"/>',mail:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 7 9-7"/>',print:'<path d="M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v8H6z"/>',download:'<path d="M12 3v13m-5-5 5 5 5-5M4 17v4h16v-4"/>',share:'<path d="M12 16V3m-5 5 5-5 5 5M5 10H3v11h18V10h-2"/>',move:'<path d="M3 6h7l2 3h9v12H3zM8 15h8m-3-3 3 3-3 3"/>',rename:'<path d="m4 15 11-11 5 5L9 20H4zM13 6l5 5"/>',trash:'<path d="M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7"/>',backup:'<rect x="3" y="5" width="18" height="14" rx="3"/><path d="M6 15h1m3 0h8M9 8h6"/>',sync:'<path d="M4 8a8 8 0 0 1 14-2l3 3m0-5v5h-5M20 16a8 8 0 0 1-14 2l-3-3m0 5v-5h5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 4v3"/>'};
ICONS.notebook='<rect x="5" y="3" width="15" height="18" rx="2"/><path d="M9 3v18M3 7h4M3 12h4M3 17h4M12 8h5m-5 4h5m-5 4h4"/>';
ICONS.check='<path d="m5 12 4 4L19 6"/>';
ICONS.emergency='<rect x="3" y="5" width="18" height="16" rx="3"/><path d="M8 5V3h8v2M12 9v8m-4-4h8"/>';
const EMERGENCY_PEOPLE=Object.freeze({
  sebastian:Object.freeze({name:'Sebastian',directory:'notfall-freigaben'}),
  lena:Object.freeze({name:'Lena',directory:'notfall-freigaben-lena'})
});
const EMERGENCY_TYPES=Object.freeze({
  vollmacht:Object.freeze({label:'Patientenverfügung und Vollmacht in Gesundheitsangelegenheiten',filename:'gesundheitsvollmacht.pdf'}),
  verfuegung:Object.freeze({label:'Patientenverfügung',filename:'patientenverfuegung.pdf'})
});
const EMERGENCY_ADMIN='https://server7.rainbow-web.com/';

const icon=k=>'<svg class="svg-icon" aria-hidden="true" viewBox="0 0 24 24">'+(ICONS[k]||ICONS.file)+'</svg>';
const btn=(a,t,i='',cls='',id='')=>'<button type="button" class="'+cls+'" data-act="'+a+'"'+(id?' data-id="'+esc(id)+'"':'')+'>'+(i?icon(i):'')+'<span>'+esc(t)+'</span></button>';
function notify(msg){const el=$('#toast');el.textContent=msg;el.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.hidden=true,4500);}
function err(e){notify(e?.message||'Vorgang fehlgeschlagen.');}
function validName(s){s=String(s).trim();if(!s||s.length>180||/[\u0000-\u001f\u007f/\\]/.test(s))throw Error('Bitte einen gültigen Namen eingeben (max. 180 Zeichen).');return s;}
function b64(bytes){let chunks=[];for(let i=0;i<bytes.length;i+=0x8000)chunks.push(String.fromCharCode(...bytes.subarray(i,i+0x8000)));return btoa(chunks.join(''));}
function unb64(s){if(typeof s!=='string')throw Error('Ungültige Sicherungsdatei.');const bin=atob(s);const arr=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)arr[i]=bin.charCodeAt(i);return arr;}
const NOTE_LIMIT=10000;
function isNotebookRecord(f){return f.kind==='lockbox-note'||f.kind==='lockbox-task';}
function notebookText(f){return dec.decode(unb64(f.data));}
function validateNotebookRecord(f){
  if(f.mime!=='text/plain'||f.size>NOTE_LIMIT*4||typeof f.done!=='boolean'||(f.kind==='lockbox-note'&&f.done))throw Error('Beschädigter Notizbucheintrag.');
  const bytes=unb64(f.data),body=dec.decode(bytes);
  if(bytes.length!==f.size||!body.trim()||body.length>NOTE_LIMIT)throw Error('Beschädigter Notizbucheintrag.');
}
function makeNotebookRecord(kind,body,done=false,previous=null){
  if(kind!=='lockbox-note'&&kind!=='lockbox-task')throw Error('Ungültiger Eintrag.');
  body=String(body).trim();
  if(!body||body.length>NOTE_LIMIT)throw Error('Bitte Text eingeben (max. 10.000 Zeichen).');
  const bytes=enc.encode(body),id=uid(),now=time();
  return {id,name:(kind==='lockbox-task'?'Aufgabe-':'Notiz-')+id+'.txt',folder:null,size:bytes.length,mime:'text/plain',data:b64(bytes),created:previous?.created??now,updated:now,kind,done:kind==='lockbox-task'&&done===true};
}
function changeNotebook(state,oldId,record){
  const next=structuredClone(state);
  if(oldId){
    if(!next.files.some(f=>f.id===oldId&&isNotebookRecord(f)))throw Error('Eintrag nicht mehr verfügbar.');
    next.files=next.files.filter(f=>f.id!==oldId);
    next.deleted.push(oldId);
  }
  if(record)next.files.push(record);
  return validateState(next);
}
function random(n){return crypto.getRandomValues(new Uint8Array(n));}
async function passwordKey(password){
  const bytes=enc.encode(password);
  try{return await crypto.subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey']);}
  finally{bytes.fill(0);}
}
async function deriveVaultKey(base,salt){
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:unb64(salt),iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function keyFor(password,salt){return deriveVaultKey(await passwordKey(password),salt);}
function aad(e){return enc.encode('LOCKBOX/v1/'+e.scope+'/'+e.salt+'/'+e.rev);}
function envelopeCheck(e,which){if(!e||e.version!==1||e.scope!==which||e.kdf!=='PBKDF2-SHA256'||e.iterations!==ITER||typeof e.rev!=='string'||e.rev.length>100||typeof e.salt!=='string'||e.salt.length>64||typeof e.iv!=='string'||e.iv.length>32||typeof e.data!=='string'||e.data.length>MAX_BACKUP*1.35||unb64(e.salt).length!==16||unb64(e.iv).length!==12)throw Error('Sicherung ist ungültig oder gehört zum anderen Bereich.');}
async function seal(which,state,key,salt){const e={version:1,scope:which,kdf:'PBKDF2-SHA256',iterations:ITER,salt,iv:b64(random(12)),rev:uid()};const raw=enc.encode(JSON.stringify(state));try{e.data=b64(new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:unb64(e.iv),additionalData:aad(e),tagLength:128},key,raw)));return e;}finally{raw.fill(0);}}
function validateState(s){if(!s||s.schema!==1||!Array.isArray(s.files)||!Array.isArray(s.folders)||!Array.isArray(s.deleted)||s.files.length>10000||s.folders.length>2000||s.deleted.length>50000)throw Error('Unbekannter oder beschädigter Tresor.');let total=0;const ids=new Set(),folders=new Set();for(const f of s.folders){if(typeof f.id!=='string'||ids.has(f.id)||typeof f.name!=='string'||f.name.length>180||typeof f.updated!=='number'||!(f.parent===null||typeof f.parent==='string'))throw Error('Beschädigte Ordnerdaten.');ids.add(f.id);folders.add(f.id);}for(const f of s.folders){let p=f.parent,seen=new Set([f.id]);while(p!==null){if(seen.has(p)||!folders.has(p))throw Error('Ungültige Ordnerstruktur.');seen.add(p);p=s.folders.find(x=>x.id===p).parent;}}for(const f of s.files){if(typeof f.id!=='string'||ids.has(f.id)||typeof f.name!=='string'||f.name.length>180||typeof f.data!=='string'||!Number.isSafeInteger(f.size)||f.size<0||f.size>MAX_FILE||f.data.length!==4*Math.ceil(f.size/3)||!(f.folder===null||folders.has(f.folder))||typeof f.updated!=='number'||typeof f.created!=='number'||typeof f.mime!=='string'||f.mime.length>100)throw Error('Beschädigte Dateidaten.');if(isNotebookRecord(f))validateNotebookRecord(f);ids.add(f.id);total+=f.size;}if(total>MAX_TOTAL||s.deleted.some(id=>typeof id!=='string'||id.length>100||ids.has(id)))throw Error('Tresor überschreitet das Limit oder enthält widersprüchliche Daten.');return s;}
async function openEnvelope(e,key,which){envelopeCheck(e,which);let raw;try{raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(e.iv),additionalData:aad(e),tagLength:128},key,unb64(e.data)));return validateState(JSON.parse(dec.decode(raw)));}catch{throw Error('Passwort falsch oder Sicherungsdatei beschädigt.');}finally{raw?.fill(0);}}
function initial(which){return {schema:1,files:[],folders:DEFAULTS[which].map((name,i)=>({id:which+'-default-'+i,name,parent:null,updated:0})),deleted:[],lastBackup:null};}
function getDb(){return new Promise((resolve,reject)=>{const r=indexedDB.open('LOCKBOX-v1',1);r.onupgradeneeded=()=>r.result.createObjectStore('vaults');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(Error('Lokaler Speicher nicht verfügbar.'));r.onblocked=()=>reject(Error('Bitte alle anderen LOCKBOX-Fenster schließen.'));});}
function readAll(){return new Promise((resolve,reject)=>{const tx=db.transaction('vaults','readonly'),store=tx.objectStore('vaults'),out={};for(const k of SCOPES){const r=store.get(k);r.onsuccess=()=>out[k]=r.result;}tx.oncomplete=()=>resolve(out);tx.onerror=()=>reject(Error('Tresor konnte nicht gelesen werden.'));});}
function persist(entries,expected){return new Promise((resolve,reject)=>{const tx=db.transaction('vaults','readwrite'),os=tx.objectStore('vaults');let conflict=false;for(const k of Object.keys(entries)){const r=os.get(k);r.onsuccess=()=>{if((r.result?.rev??null)!==(expected[k]??null)){conflict=true;tx.abort();return;}os.put(entries[k],k);};}tx.oncomplete=resolve;tx.onabort=()=>reject(Error(conflict?'Der Tresor wurde in einem anderen Fenster geändert. Bitte sperren und neu anmelden.':'Speichern fehlgeschlagen. Nicht gespeicherte Änderungen verworfen.'));tx.onerror=()=>{};});}
async function save(which,next){if(!session)throw Error('Bitte erneut anmelden.');validateState(next);const ref=session,old=ref[which];const encrypted=await seal(which,next,old.key,old.e.salt);await persist({[which]:encrypted},{[which]:old.e.rev});if(session===ref)ref[which]={key:old.key,e:encrypted,state:next};}
const st=()=>session[scope].state;
function clearPreview(){if(pdfPreview){pdfPreview.dispose();pdfPreview=null;}if(previewUrl)URL.revokeObjectURL(previewUrl);previewUrl=null;$('#print-area').replaceChildren();}
function closeModal(){if(lanController)stopLan();if(modal.open)modal.close();mc.replaceChildren();}
function lock(){epoch++;clearPreview();stopLan();closeModal();credentialKey=null;session=null;scope=null;folder=null;selected=null;search='';searchOpen=false;view='login';app.classList.remove('locked-cover');render();notify('LOCKBOX gesperrt.');}
function enter(which){clearPreview();scope=which;folder=null;search='';searchOpen=false;selected=null;view='files';render();window.scrollTo(0,0);}
function home(){if(!session)return;clearPreview();scope=null;folder=null;search='';searchOpen=false;selected=null;view='home';render();window.scrollTo(0,0);}
function goFolder(id){folder=id||null;search='';searchOpen=false;selected=null;clearPreview();view='files';render();window.scrollTo(0,0);}
function topButtons(){const show=!!session;$('#settings').hidden=!show;$('#lock').hidden=!show;$('#switch-scope').hidden=!(show&&scope);$('#overview-nav').hidden=!(show&&scope&&(view==='doc'||view==='notebook'||view==='emergency'||(view==='files'&&(folder||searchOpen))));}
function render(){topButtons();clearPreview();app.classList.remove('pdf-document');document.body.classList.remove('pdf-view');if(!session){renderLogin();return;}if(view==='home'){app.innerHTML='<section class="hero"><img src="icon-192.png" alt=""><h1>LOCK<span class="accent">BOX</span></h1><p>Persönlich. Sicher. Lokal.</p></section><div class="scope-grid">'+SCOPES.map(k=>'<button class="scope-tile" data-act="enter" data-id="'+k+'">'+icon(k==='privat'?'home':'users')+'<span>'+LABEL[k]+'</span><small>'+session[k].state.files.filter(f=>!isNotebookRecord(f)).length+' Dateien</small></button>').join('')+'</div><div class="actions centered">'+btn('backup','Datensicherung','backup')+btn('sync','Synchronisieren','','primary')+'</div>';return;}if(view==='files')return renderFiles();if(view==='notebook')return renderNotebook();if(view==='emergency')return renderEmergency();if(view==='doc')return renderDoc();if(view==='settings')return renderSettings();}
function renderLogin(){app.innerHTML='<section class="center panel"><img src="icon-192.png" class="logo-large" alt=""><h1>'+(stored?'Anmelden':'LOCKBOX einrichten')+'</h1><p class="subtitle">'+(stored?'Deine geschützte Dokumentenablage':'Ein Passwort für beide getrennten Bereiche.')+'</p><form id="loginform"><label for="pw">Passwort</label><input id="pw" type="password" autocomplete="'+(stored?'current-password':'new-password')+'" required '+(!stored?'minlength="12"':'')+'>'+(!stored?'<label for="pw2">Passwort wiederholen</label><input id="pw2" type="password" minlength="12" autocomplete="new-password" required><p class="hint">Mindestens 12 Zeichen, möglichst eine lange einzigartige Passphrase. Ohne Passwort ist keine Wiederherstellung möglich.</p>':'')+'<button class="primary wide" type="submit">'+(stored?'Anmelden':'Tresore erstellen')+'</button><p class="error" id="login-error"></p></form></section>';$('#loginform').addEventListener('submit',login);}
async function login(ev){ev.preventDefault();if(busy)return;const pw=$('#pw').value,field=$('#login-error');if(!stored&&(pw.length<12||pw!==$('#pw2').value)){field.textContent='Die Passwörter stimmen nicht überein oder sind zu kurz.';return;}busy=true;const button=ev.target.querySelector('button');button.disabled=true;field.textContent='Tresore werden '+(stored?'entschlüsselt …':'verschlüsselt …');const gen=epoch;try{const existing=await readAll(),out={},updates={},base=await passwordKey(pw);if(!!existing.privat!==!!existing.versammlung)throw Error('Ein Tresor fehlt. Bitte nicht neu einrichten; Sicherung prüfen.');for(const k of SCOPES){let e=existing[k];const salt=e?e.salt:b64(random(16));const key=await deriveVaultKey(base,salt);const state=e?await openEnvelope(e,key,k):initial(k);if(!e){e=await seal(k,state,key,salt);updates[k]=e;}out[k]={key,e,state};}if(Object.keys(updates).length)await persist(updates,{privat:null,versammlung:null});stored=true;if(gen!==epoch)return;session=out;credentialKey=base;activity=time();view='home';scope=null;folder=null;render();navigator.storage?.persist?.().catch(()=>{});}catch(e){field.textContent=e.message;}finally{busy=false;button.disabled=false;}}
function folderPath(id,s=st()){const result=[];let cursor=id;while(cursor){const f=s.folders.find(x=>x.id===cursor);if(!f)break;result.unshift(f);cursor=f.parent;}return result;}
// A file stays in the same chronological position when it is renamed or moved.
function newestFirst(a,b){
  return b.created-a.created || a.name.localeCompare(b.name,'de') || a.id.localeCompare(b.id);
}
function renderFiles(){
  const s=st(), path=folderPath(folder);
  const folders=s.folders.filter(f=>f.parent===folder).sort((a,b)=>a.name.localeCompare(b.name,'de'));
  app.innerHTML='<div class="titlebar"><h1>'+LABEL[scope]+'</h1></div>'+
    '<div class="crumbs"><button data-act="folder">Ablage</button>'+path.map(f=>' / <button data-act="folder" data-id="'+esc(f.id)+'">'+esc(f.name)+'</button>').join('')+'</div>'+
    '<div class="bar file-bar"><button type="button" class="ghost search-toggle" id="search-toggle" aria-controls="search-panel" aria-expanded="'+searchOpen+'"><svg class="svg-icon" aria-hidden="true" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></svg><span>Dokumente suchen</span></button>'+
    btn('newfolder','Neuer Ordner','','ghost')+btn('import','Dateien importieren','','primary')+'</div>'+
    '<div class="search-panel" id="search-panel"'+(searchOpen?'':' hidden')+'><input id="search" type="search" placeholder="Dokumente suchen …" aria-label="Dokumente suchen" value="'+esc(search)+'" autocomplete="off"><button type="button" class="ghost" id="search-close">Schließen</button></div>'+
    (folder?'<div class="actions folder-actions" id="folder-controls">'+btn('renamefolder','Ordner umbenennen','','ghost')+btn('deletefolder','Ordner löschen','','ghost danger')+'</div>':'')+
    '<div id="results"></div><input id="pick" type="file" multiple hidden accept=".pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.odt,.ods,.txt,.csv,.png,.jpg,.jpeg,.gif,.webp,.heic,.heif">';
  const results=$('#results'), field=$('#search'), toggle=$('#search-toggle'), panel=$('#search-panel');
  function draw(){
    const query=search.trim().toLocaleLowerCase('de');
    const fs=st().files.filter(f=>!isNotebookRecord(f)&&(query?f.name.toLocaleLowerCase('de').includes(query):f.folder===folder)).sort(newestFirst);
    const controls=$('#folder-controls');if(controls)controls.hidden=!!query;
    const noteCount=s.files.filter(x=>isNotebookRecord(x)&&x.kind==='lockbox-task'&&!x.done).length;
    const notebook=folder===null?'<button class="folder-tile notebook-tile" data-act="notebook">'+icon('notebook')+'<span>Notizbuch</span><span class="count">'+(noteCount===1?'1 offene Aufgabe':noteCount+' offene Aufgaben')+'</span></button>':'';
    const emergency=folder===null&&scope==='privat'?'<button class="folder-tile emergency-tile" data-act="emergency">'+icon('emergency')+'<span>Notfallakten</span><span class="count">Sebastian · Lena</span></button>':'';
    results.innerHTML=(!query&&(folders.length||notebook||emergency)?'<div class="folders">'+notebook+emergency+folders.map(f=>{
      const count=s.files.filter(x=>!isNotebookRecord(x)&&x.folder===f.id).length;
      return '<button class="folder-tile" data-act="folder" data-id="'+esc(f.id)+'">'+icon('folder')+'<span>'+esc(f.name)+'</span><span class="count">'+count+(count===1?' Datei':' Dateien')+'</span></button>';
    }).join('')+'</div>':'')+'<h2>'+(query?'Suchergebnisse':'Dateien')+'</h2>'+
    (fs.length?'<div class="list">'+fs.map(f=>{
      const detail=fsize(f.size)+' · '+fmt(f.created)+(query?' · '+(folderPath(f.folder).map(x=>x.name).join(' / ')||'Ablage'):'');
      return '<button class="file-row" data-act="doc" data-id="'+esc(f.id)+'">'+icon('file')+'<span class="details"><strong>'+esc(f.name)+'</strong><small>'+esc(detail)+'</small></span><span>›</span></button>';
    }).join('')+'</div>':'<div class="empty">'+(query?'Keine passenden Dateien.':'Noch keine Dateien in diesem Ordner.')+'</div>');
  }
  function showSearch(open){
    searchOpen=open;panel.hidden=!open;toggle.setAttribute('aria-expanded',String(open));
    if(open){field.focus();}
    else{search='';field.value='';draw();toggle.focus();}
    topButtons();
  }
  toggle.onclick=()=>showSearch(!searchOpen);
  $('#search-close').onclick=()=>showSearch(false);
  field.addEventListener('input',e=>{search=e.target.value;draw();});
  field.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();showSearch(false);}});
  $('#pick').addEventListener('change',e=>importFiles([...e.target.files]));
  draw();
}
// Prepare exactly one deliberately chosen PDF for an existing emergency share.
 // Public retrieval and authenticated server administration remain separate.
function emergencyFiles(){
  if(!session||scope!=='privat')return [];
  return session.privat.state.files.filter(f=>!isNotebookRecord(f)&&actualMime(f)==='application/pdf').sort(newestFirst);
}
function emergencyTarget(id){
  const [person,type,...rest]=String(id).split(':');
  if(rest.length||!Object.hasOwn(EMERGENCY_PEOPLE,person)||!Object.hasOwn(EMERGENCY_TYPES,type))throw Error('Ungültige Notfallakte.');
  return {person:EMERGENCY_PEOPLE[person],type:EMERGENCY_TYPES[type]};
}
function renderEmergency(){
  if(!session||scope!=='privat'){home();return;}
  app.innerHTML='<div class="titlebar"><h1>Notfallakten</h1></div><div class="crumbs"><button data-act="overview">Ablage</button> / <span>Notfallakten</span></div>'+
    '<p class="muted">Nur die ausdrücklich ausgewählten PDF-Kopien sind für die Veröffentlichung bestimmt. Deine gedruckten QR-Codes bleiben unverändert.</p>'+
    '<div class="emergency-grid">'+Object.entries(EMERGENCY_PEOPLE).map(([id,person])=>
      '<section class="panel emergency-person"><h2>'+icon('emergency')+esc(person.name)+'</h2>'+
      Object.entries(EMERGENCY_TYPES).map(([kind,type])=>'<div class="emergency-document"><strong>'+esc(type.label)+'</strong>'+btn('emergency-pick','PDF vorbereiten','download','ghost',id+':'+kind)+'</div>').join('')+
      '<p class="muted emergency-directory">Serverordner: <code>'+esc(person.directory)+'</code></p></section>').join('')+'</div>'+
    '<section class="panel emergency-publish"><h2>Freigaben verwalten</h2><p>Öffne nach dem Export die geschützte Serververwaltung. Lade die vorbereitete PDF im jeweiligen Serverordner hoch oder ersetze dort die bisherige Datei. Zum Widerrufen entfernst du sie dort.</p>'+
    '<a class="emergency-admin-link" href="'+EMERGENCY_ADMIN+'" target="_blank" rel="noopener noreferrer">Serververwaltung öffnen <span aria-hidden="true">↗</span></a>'+
    '<p class="muted emergency-note">LOCKBOX lädt keine Dateien hoch und kann den Online-Status nicht prüfen. Teste Änderungen mit dem jeweiligen QR-Code über mobile Daten.</p></section>'+
    '<p class="hint">Jeder, der den jeweiligen QR-Code oder seine Zieladresse besitzt, kann die dort freigegebenen PDF-Dateien lesen und kopieren. Die übrigen Tresor-Inhalte sind nicht Teil dieser Freigabe. Speichere Exportkopien lokal und lösche sie nach Verwendung. Für Lena nur mit ihrem Einverständnis veröffentlichen.</p>';
}
function pickEmergency(id){
  const {person,type}=emergencyTarget(id),files=emergencyFiles();
  openDialog('<h2>'+esc(person.name)+' · PDF vorbereiten</h2><p>'+esc(type.label)+'</p>'+
    (files.length?'<label for="emergency-file">PDF aus PRIVAT auswählen</label><select id="emergency-file"><option value="">Bitte auswählen …</option>'+files.map(f=>'<option value="'+esc(f.id)+'">'+esc(f.name)+' · '+esc(folderPath(f.folder,session.privat.state).map(a=>a.name).join(' / ')||'Ablage')+' · '+esc(fsize(f.size))+'</option>').join('')+'</select>'+
    '<p class="hint">Prüfe, dass die Datei zu '+esc(person.name)+' gehört. Die Kopie wird unverschlüsselt als <strong>'+esc(type.filename)+'</strong> exportiert. Zielordner auf dem Server: <strong>'+esc(person.directory)+'</strong>.</p>'+
    '<div class="actions">'+btn('closemodal','Abbrechen','','ghost')+btn('emergency-export','PDF exportieren','download','primary',id)+'</div>':'<p class="hint">Es gibt noch keine PDF im privaten Bereich. Importiere das gewünschte Dokument zuerst in PRIVAT.</p><div class="actions">'+btn('closemodal','Schließen','','ghost')+'</div>'));
}
function handleEmergency(a,id){
  if(!session||scope!=='privat')return;
  if(a==='emergency'){
    if(view!=='files'||folder!==null)return;
    view='emergency';selected=null;search='';searchOpen=false;render();window.scrollTo(0,0);return;
  }
  if(view!=='emergency')return;
  if(a==='emergency-pick'){pickEmergency(id);return;}
  if(a==='emergency-export'){
    const {person,type}=emergencyTarget(id);
    const chosen=$('#emergency-file')?.value;
    const f=emergencyFiles().find(x=>x.id===chosen);
    if(!modal.open||!f)throw Error('Bitte eine PDF aus PRIVAT auswählen.');
    download(blobFor(f),type.filename);
    closeModal();
    notify('Export gestartet: '+person.name+' · '+type.filename+'. Noch nicht online freigegeben.');
  }
}

function renderNotebook(){
  const entries=st().files.filter(isNotebookRecord).sort((a,b)=>b.updated-a.updated||b.created-a.created||a.id.localeCompare(b.id));
  const pending=entries.filter(f=>f.kind==='lockbox-task'&&!f.done);
  const completed=entries.filter(f=>f.kind==='lockbox-task'&&f.done);
  const notes=entries.filter(f=>f.kind==='lockbox-note');
  function row(f){
    const task=f.kind==='lockbox-task',id=esc(f.id);
    return '<article class="notebook-entry'+(f.done?' notebook-done':'')+'">'+
      (task?'<button type="button" class="notebook-check" role="checkbox" aria-label="'+esc(notebookText(f))+'" aria-checked="'+f.done+'" data-act="note-toggle" data-id="'+id+'">'+(f.done?icon('check'):'')+'</button>':'')+
      '<button class="notebook-text" type="button" data-act="note-edit" data-id="'+id+'" aria-label="'+(task?'Aufgabe':'Notiz')+' bearbeiten"><span>'+esc(notebookText(f))+'</span></button>'+
      '<button type="button" class="ghost notebook-delete" data-act="note-delete" data-id="'+id+'" title="Löschen" aria-label="'+(task?'Aufgabe':'Notiz')+' löschen">'+icon('trash')+'</button></article>';
  }
  function section(title,list,empty){
    return '<section class="notebook-section"><h2>'+esc(title)+'</h2>'+
      (list.length?'<div class="notebook-list">'+list.map(row).join('')+'</div>':'<div class="empty">'+esc(empty)+'</div>')+'</section>';
  }
  app.innerHTML='<div class="titlebar"><h1>'+LABEL[scope]+'</h1></div><div class="crumbs"><button data-act="overview">Ablage</button> / <span>Notizbuch</span></div>'+
    '<div class="notebook-heading"><h2>'+icon('notebook')+' Notizbuch</h2><div class="notebook-add">'+
    btn('note-add','Neue Notiz','','ghost','lockbox-note')+btn('note-add','Neue Aufgabe','','primary','lockbox-task')+'</div></div>'+
    section('Offene Aufgaben ('+pending.length+')',pending,'Keine offenen Aufgaben.')+
    section('Notizen ('+notes.length+')',notes,'Noch keine Notizen.')+
    (completed.length?section('Erledigt ('+completed.length+')',completed,''):'');
}
function openNotebookEditor(kind,entry=null){
  const task=kind==='lockbox-task';
  openDialog('<h2>'+(entry?(task?'Aufgabe bearbeiten':'Notiz bearbeiten'):(task?'Neue Aufgabe':'Neue Notiz'))+'</h2>'+
    '<label for="notebook-input">'+(task?'Aufgabe':'Notiz')+'</label><textarea id="notebook-input" rows="6" maxlength="'+NOTE_LIMIT+'" spellcheck="false" autocorrect="off" autocomplete="off" placeholder="'+(task?'Was möchtest du erledigen?':'Deine Notiz …')+'">'+(entry?esc(notebookText(entry)):'')+'</textarea>'+
    '<p class="error" id="notebook-error" role="alert"></p><div class="actions">'+btn('closemodal','Abbrechen','','ghost')+btn('note-save','Speichern','','primary',entry?.id||kind)+'</div>');
  $('#notebook-input').focus();
}
async function handleNotebook(action,id){
  if(!scope||!session)return;
  if(action==='notebook'){folder=null;search='';searchOpen=false;selected=null;view='notebook';render();window.scrollTo(0,0);return;}
  if(view!=='notebook')return;
  const entry=st().files.find(f=>f.id===id&&isNotebookRecord(f));
  if(action==='note-add'&&(id==='lockbox-note'||id==='lockbox-task')){openNotebookEditor(id);return;}
  if(action==='note-edit'&&entry){openNotebookEditor(entry.kind,entry);return;}
  if(action==='note-delete'&&entry){
    openDialog('<h2>'+(entry.kind==='lockbox-task'?'Aufgabe':'Notiz')+' löschen?</h2><p>Dieser Eintrag wird aus deinem Notizbuch entfernt.</p><div class="actions">'+btn('closemodal','Abbrechen','','ghost')+btn('note-delete-confirm','Löschen','','danger',id)+'</div>');return;
  }
  const which=scope,ref=session;
  let next;
  if(action==='note-save'){
    const field=$('#notebook-input'),status=$('#notebook-error');
    if(!modal.open||!field||!status)return;
    const kind=entry?.kind||id;
    try{
      const record=makeNotebookRecord(kind,field.value,entry?.done,entry);
      next=changeNotebook(st(),entry?.id,record);
      await save(which,next);
    }catch(error){if(session===ref&&modal.open)status.textContent=error.message;return;}
    if(session===ref&&scope===which&&view==='notebook'){closeModal();render();notify('Eintrag gespeichert.');}
    return;
  }
  if(action==='note-toggle'&&entry?.kind==='lockbox-task'){
    next=changeNotebook(st(),entry.id,makeNotebookRecord(entry.kind,notebookText(entry),!entry.done,entry));
  }else if(action==='note-delete-confirm'&&entry&&modal.open){
    next=changeNotebook(st(),entry.id,null);
  }else return;
  await save(which,next);
  if(session===ref&&scope===which&&view==='notebook'){
    if(action==='note-delete-confirm'){closeModal();notify('Eintrag gelöscht.');}
    render();
  }
}
function actualMime(f){const data=unb64(f.data.slice(0,Math.min(f.data.length,64)));const head=String.fromCharCode(...data);if(head.startsWith('%PDF-'))return'application/pdf';if(data[0]===137&&head.slice(1,4)==='PNG')return'image/png';if(data[0]===255&&data[1]===216&&data[2]===255)return'image/jpeg';if(head.startsWith('GIF87a')||head.startsWith('GIF89a'))return'image/gif';if(head.startsWith('RIFF')&&head.slice(8,12)==='WEBP')return'image/webp';if(/\.(txt|csv)$/i.test(f.name))return'text/plain';return'application/octet-stream';}
function blobFor(f){return new Blob([unb64(f.data)],{type:actualMime(f)});}
// Fit the complete page to the available width without altering its proportions.
function pdfPageSize(base,width,dpr=1){
  const scale=width/base.width;
  const cssWidth=Math.max(1,Math.floor(base.width*scale));
  const cssHeight=Math.max(1,Math.floor(base.height*scale));
  const ratio=Math.min(Math.max(1,dpr),2,Math.sqrt(10000000/(cssWidth*cssHeight)));
  return {cssWidth,cssHeight,renderScale:scale*ratio};
}
// PDF coordinates are measured from the page's origin, not the HTML viewport.
function pdfLinkBox(viewport,rect){
  if(!Array.isArray(rect)||rect.length!==4||!rect.every(Number.isFinite))return null;
  const [x1,y1,x2,y2]=viewport.convertToViewportRectangle(rect);
  const xMin=Math.max(0,Math.min(x1,x2)),xMax=Math.min(viewport.width,Math.max(x1,x2));
  const yMin=Math.max(0,Math.min(y1,y2)),yMax=Math.min(viewport.height,Math.max(y1,y2));
  if(![xMin,xMax,yMin,yMax].every(Number.isFinite)||xMax<=xMin||yMax<=yMin)return null;
  return {left:xMin/viewport.width*100,top:yMin/viewport.height*100,
    width:(xMax-xMin)/viewport.width*100,height:(yMax-yMin)/viewport.height*100};
}
async function pdfDestinationPage(doc,dest){
  const target=typeof dest==='string'?await doc.getDestination(dest):dest;
  if(!Array.isArray(target)||!target.length)return null;
  const ref=target[0];
  const index=Number.isInteger(ref)?ref:
    (ref&&Number.isInteger(ref.num)&&Number.isInteger(ref.gen)?await doc.getPageIndex(ref):-1);
  return Number.isInteger(index)&&index>=0&&index<doc.numPages?index+1:null;
}
function showPdf(file,container){
  container.classList.add('pdf-preview');
  container.innerHTML='<p class="progress">PDF wird geöffnet …</p>';
  const owner={
    disposed:false,loadingTask:null,renderTask:null,resize:null,frame:0,generation:0,canvas:null,resizeHandler:null,
    dispose(){
      this.disposed=true;this.generation++;
      cancelAnimationFrame(this.frame);
      this.resize?.disconnect();
      if(this.resizeHandler){
        window.removeEventListener('resize',this.resizeHandler);
        window.visualViewport?.removeEventListener('resize',this.resizeHandler);
      }
      this.renderTask?.cancel();
      if(this.canvas){this.canvas.width=0;this.canvas.height=0;}
      if(this.loadingTask)Promise.resolve(this.loadingTask.destroy()).catch(()=>{});
      container.replaceChildren();
    }
  };
  pdfPreview=owner;
  (async()=>{
    try{
      const pdfjs=await import('./pdf.js');
      if(owner.disposed)return;
      pdfjs.GlobalWorkerOptions.workerSrc=new URL('./pdf.worker.js',location.href).href;
      owner.loadingTask=pdfjs.getDocument({data:unb64(file.data),isEvalSupported:false,useWasm:false,
        useWorkerFetch:false,useSystemFonts:true,isOffscreenCanvasSupported:false,
        enableXfa:false,disableFontFace:false});
      const doc=await owner.loadingTask.promise;
      if(owner.disposed)return;
      if(doc.numPages>500)throw Error('Das Dokument hat zu viele Seiten für die integrierte Vorschau.');
      container.innerHTML='<div class="pdf-toolbar" id="pdf-toolbar"'+(doc.numPages===1?' hidden':'')+'><div class="pdf-pagination"><button type="button" class="ghost" id="pdf-prev" aria-label="Vorherige Seite">‹</button><span id="pdf-count" aria-live="polite"></span><button type="button" class="ghost" id="pdf-next" aria-label="Nächste Seite">›</button></div></div><div class="pdf-stage" aria-busy="true"></div>';
      const stage=container.querySelector('.pdf-stage'),prev=container.querySelector('#pdf-prev'),next=container.querySelector('#pdf-next'),count=container.querySelector('#pdf-count');
      let number=1,lastLayout='',scrollToTop=true;
      function controls(){
        prev.hidden=next.hidden=doc.numPages===1;
        prev.disabled=number===1;next.disabled=number===doc.numPages;
        count.textContent='Seite '+number+' / '+doc.numPages;
      }
      function fail(error){
        if(owner.disposed)return;
        owner.dispose();
        container.innerHTML='<div class="empty"><p>PDF-Vorschau nicht verfügbar.</p><small>'+esc(error?.message||'Datei konnte nicht dargestellt werden.')+'</small></div>';
      }
      async function draw(){
        if(owner.disposed)return;
        const width=stage.clientWidth;
        if(width<1)return;
        const layout=[number,width,window.devicePixelRatio||1].join(':');
        if(lastLayout===layout)return;
        lastLayout=layout;
        const request=++owner.generation,pageNumber=number;
        owner.renderTask?.cancel();
        stage.setAttribute('aria-busy','true');
        let canvas=null,task=null;
        try{
          const page=await doc.getPage(pageNumber);
          if(owner.disposed||request!==owner.generation)return;
          const size=pdfPageSize(page.getViewport({scale:1}),width,window.devicePixelRatio||1);
          const viewport=page.getViewport({scale:size.renderScale});
          canvas=document.createElement('canvas');
          canvas.className='pdf-page';
          canvas.width=Math.max(1,Math.floor(viewport.width));
          canvas.height=Math.max(1,Math.floor(viewport.height));
          canvas.style.width=size.cssWidth+'px';canvas.style.height=size.cssHeight+'px';
          canvas.setAttribute('aria-label','Seite '+pageNumber+' von '+doc.numPages);
          task=page.render({canvasContext:canvas.getContext('2d',{alpha:false}),canvas,viewport,annotationMode:pdfjs.AnnotationMode.ENABLE});
          owner.renderTask=task;
          await task.promise;
          if(owner.disposed||request!==owner.generation)return;
          // Keep the PDF read-only: only local page destinations receive touch targets.
          // External links, interactive forms and PDF actions are not executed.
          let annotations=[];
          try{annotations=await page.getAnnotations({intent:'display'});}catch{}
          if(owner.disposed||request!==owner.generation)return;
          const links=[];
          for(const annotation of annotations){
            if(annotation.subtype!=='Link'||!annotation.dest||annotation.url||annotation.unsafeUrl||annotation.action)continue;
            const box=pdfLinkBox(viewport,annotation.rect);
            if(!box)continue;
            const button=document.createElement('button');
            button.type='button';button.className='pdf-link';
            button.setAttribute('aria-label','Zur verknüpften PDF-Seite');
            for(const [key,value] of Object.entries(box))button.style[key]=value+'%';
            button.onclick=async()=>{
              if(owner.disposed||number!==pageNumber||request!==owner.generation)return;
              try{
                const target=await pdfDestinationPage(doc,annotation.dest);
                if(owner.disposed||number!==pageNumber||request!==owner.generation)return;
                if(target===null)notify('Das Sprungziel ist nicht verfügbar.');
                else if(target===number)window.scrollTo(0,0);
                else changePage(target);
              }catch{
                if(!owner.disposed&&number===pageNumber&&request===owner.generation)notify('Das Sprungziel ist nicht verfügbar.');
              }
            };
            links.push(button);
          }
          if(owner.canvas){owner.canvas.width=0;owner.canvas.height=0;}
          owner.canvas=canvas;stage.style.height=size.cssHeight+'px';stage.replaceChildren(canvas,...links);
          stage.removeAttribute('aria-busy');
          if(scrollToTop){scrollToTop=false;window.scrollTo(0,0);}
        }catch(error){
          if(!owner.disposed&&request===owner.generation&&error?.name!=='RenderingCancelledException')fail(error);
        }finally{
          if(owner.renderTask===task)owner.renderTask=null;
          if(canvas&&owner.canvas!==canvas){canvas.width=0;canvas.height=0;}
        }
      }
      function schedule(){
        if(owner.disposed)return;
        cancelAnimationFrame(owner.frame);
        owner.frame=requestAnimationFrame(()=>{draw().catch(fail);});
      }
      function changePage(pageNumber){
        if(owner.disposed||pageNumber<1||pageNumber>doc.numPages||pageNumber===number)return;
        owner.generation++;owner.renderTask?.cancel();
        if(owner.canvas){owner.canvas.width=0;owner.canvas.height=0;owner.canvas=null;}
        stage.replaceChildren();number=pageNumber;lastLayout='';scrollToTop=true;controls();schedule();
      }
      prev.onclick=()=>changePage(number-1);next.onclick=()=>changePage(number+1);
      controls();
      window.scrollTo(0,0);
      owner.resizeHandler=schedule;
      window.addEventListener('resize',schedule);
      window.visualViewport?.addEventListener('resize',schedule);
      owner.resize=new ResizeObserver(schedule);
      owner.resize.observe(container);
      schedule();
    }catch(error){
      if(!owner.disposed){owner.dispose();container.innerHTML='<div class="empty"><p>PDF-Vorschau nicht verfügbar.</p><small>Bitte die Datei im PDF-Programm öffnen. '+esc(error?.message||'')+'</small></div>';}
    }
  })();
}

function renderDoc(){const f=st().files.find(x=>x.id===selected);if(!f){goFolder(folder);return;}const mime=actualMime(f),isPdf=mime==='application/pdf';
  const heading=isPdf?'<div class="pdf-heading"><button type="button" class="ghost pdf-back" data-act="back" aria-label="Zurück zum Ordner">‹ <span>Zurück</span></button><div class="pdf-heading-info"><h1 class="doc-title" title="'+esc(f.name)+'">'+esc(f.name)+'</h1><p class="muted">'+LABEL[scope]+' · '+esc(fsize(f.size))+' · '+esc(fmt(f.created))+'</p></div></div>':'<div class="titlebar"><button class="ghost" data-act="back">‹ Zurück</button><small>'+LABEL[scope]+'</small></div><h1 class="doc-title">'+esc(f.name)+'</h1><p class="muted">'+esc(fsize(f.size))+' · '+esc(fmt(f.created))+'</p>';
  app.innerHTML=heading+'<div class="doc-preview" id="preview"></div><div class="doc-actions">'+btn('email','E-Mail versenden','mail')+btn('print','Drucken','print')+btn('export','Datei exportieren','download')+(scope==='privat'?btn('share','Teilen / AirDrop','share'):'')+btn('move','Verschieben','move')+btn('rename','Umbenennen','rename')+btn('delete','Löschen','trash','danger')+'</div>';const p=$('#preview');if(mime.startsWith('image/')){previewUrl=URL.createObjectURL(blobFor(f));const img=document.createElement('img');img.src=previewUrl;img.alt=f.name;p.append(img);}else if(mime==='application/pdf'){app.classList.add('pdf-document');document.body.classList.add('pdf-view');showPdf(f,p);}else if(mime==='text/plain'){const pre=document.createElement('pre');pre.textContent=new TextDecoder().decode(unb64(f.data)).slice(0,1000000);p.append(pre);}else{p.innerHTML='<div class="empty">'+icon('file')+'<p>Vorschau für dieses Format nicht verfügbar.</p><small>Die Originaldatei bleibt unverändert erhalten.</small></div>';}}
function openDialog(html){mc.innerHTML=html;modal.showModal();}
function ask(title,body,ok='Bestätigen',inputHtml=''){return new Promise(resolve=>{confirmResolve=resolve;openDialog('<h2>'+esc(title)+'</h2><p>'+esc(body)+'</p>'+inputHtml+'<div class="actions"><button data-confirm="no" class="ghost">Abbrechen</button><button data-confirm="yes" class="primary">'+esc(ok)+'</button></div><p class="error" id="dialog-error"></p>');});}
modal.addEventListener('click',e=>{const b=e.target.closest('[data-confirm]');if(!b)return;const val=b.dataset.confirm==='yes'?($('#dialog-input')?$('#dialog-input').value:true):null;const r=confirmResolve;confirmResolve=null;closeModal();r?.(val);});
modal.addEventListener('close',()=>{if(modal.open)return;stopLan();if(confirmResolve){const r=confirmResolve;confirmResolve=null;r(null);}mc.replaceChildren();});
async function nameAsk(title,old=''){return ask(title,'Name eingeben.','Speichern','<input id="dialog-input" aria-label="Name" maxlength="180" value="'+esc(old)+'">');}
async function importFiles(files){if(!files.length||busy||!session)return;busy=true;const which=scope,target=folder,ref=session;try{const allowed=/\.(pdf|docx?|xlsx?|pptx?|odt|ods|txt|csv|png|jpe?g|gif|webp|heic|heif)$/i;let sum=ref[which].state.files.reduce((a,f)=>a+f.size,0);for(const file of files){validName(file.name);if(!allowed.test(file.name))throw Error('Nicht unterstütztes Dateiformat: '+file.name);if(file.size>MAX_FILE||sum+file.size>MAX_TOTAL)throw Error('Dateigröße überschreitet das Speicherlimit: 15 MB je Datei und 60 MB je Bereich.');if(which==='versammlung'&&/(^|[^a-z0-9])s[\s_-]*21([^0-9]|$)/i.test(file.name))throw Error('S-21-Dateien bleiben außerhalb von LOCKBOX.');sum+=file.size;}const next=structuredClone(ref[which].state);for(const file of files){next.files.push({id:uid(),name:validName(file.name),folder:target,size:file.size,mime:String(file.type||'application/octet-stream').slice(0,100),data:b64(new Uint8Array(await file.arrayBuffer())),created:time(),updated:time()});}if(session!==ref)return;await save(which,next);if(session===ref){render();notify(files.length+' Datei(en) verschlüsselt gespeichert.');}}catch(e){err(e);}finally{busy=false;}}
function download(blob,name){const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.rel='noopener';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);}
function shareFile(f){const file=new File([blobFor(f)],f.name,{type:actualMime(f)});if(navigator.canShare?.({files:[file]})){navigator.share({files:[file],title:f.name}).catch(e=>{if(e.name!=='AbortError')err(e);});}else{notify('Dateifreigabe wird hier nicht unterstützt. Bitte Datei exportieren und manuell anhängen.');}}
function printFile(f){const mime=actualMime(f);if(mime==='application/pdf'){// PDF printing depends on the system PDF viewer; offer its native interface.
const url=URL.createObjectURL(blobFor(f));const a=document.createElement('a');a.href=url;a.target='_blank';a.rel='noopener noreferrer';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),120000);notify('PDF geöffnet: Bitte den Druckdialog des PDF-Programms verwenden.');return;}
if(!mime.startsWith('image/')&&mime!=='text/plain'){notify('Dieses Format bitte exportieren und im passenden Programm drucken.');return;}const target=$('#print-area');target.replaceChildren();if(mime.startsWith('image/')){const url=URL.createObjectURL(blobFor(f)),im=document.createElement('img');im.onload=()=>{if(!session||!target.contains(im)){URL.revokeObjectURL(url);return;}window.print();setTimeout(()=>{URL.revokeObjectURL(url);target.replaceChildren();},1000);};im.src=url;target.append(im);}else{const pre=document.createElement('pre');pre.textContent=new TextDecoder().decode(unb64(f.data));target.append(pre);window.print();setTimeout(()=>target.replaceChildren(),1000);}}
function exportDoc(f){if(scope==='privat'){download(blobFor(f),f.name);return;}openDialog('<h2>Kontrollierter Export</h2><p>Die Datei wird unverschlüsselt ausgegeben. Speichere sie ausschließlich lokal oder auf einem zugelassenen Datenträger und lösche sie danach, wenn sie nicht mehr benötigt wird.</p><p class="hint">Keine iCloud, keine allgemeine Freigabe und keine private E-Mail für Versammlungsunterlagen.</p><div class="actions"><button data-act="closemodal">Abbrechen</button>'+btn('plainexport','Lokal exportieren','','primary')+'</div>');}
function emailDoc(f){
  if(scope==='privat'){shareFile(f);return;}
  download(blobFor(f),f.name);
}
function renderSettings(){
  app.innerHTML='<section class="settings-panel"><div class="titlebar"><h1>Einstellungen</h1>'+btn('home','Zurück','','ghost')+'</div><div class="panel"><h2>Datensicherung & Datenabgleich</h2><div class="action-grid">'+btn('backup','Sicherung erstellen','backup')+btn('restore','Sicherung wiederherstellen','download')+btn('sync','Synchronisieren','sync','primary')+'</div></div></section>';
}
function backupDialog(sync=false,fileSync=false){if(sync&&!fileSync){openDialog('<h2>Datenabgleich</h2><div class="action-grid">'+btn('lan','WLAN-Verbindung','sync','primary')+btn('file-sync','Sicherungsdatei','backup')+'</div><div class="actions">'+btn('closemodal','Schließen','','ghost')+'</div>');return;}openDialog('<h2>'+(sync?'Datenabgleich':'Datensicherung')+'</h2><p>'+(sync?'Exportiere einen verschlüsselten Bereich, übertrage ihn per USB-C oder AirDrop und importiere ihn auf dem anderen Gerät.':'Erstelle eine verschlüsselte Sicherungsdatei. Wähle im Systemdialog einen USB-Stick oder einen lokalen Speicherort.')+'</p><div class="action-grid">'+SCOPES.map(k=>btn('backupone',LABEL[k],'backup','',k)).join('')+'</div><p class="muted">Letzte erzeugte Sicherung: '+SCOPES.map(k=>LABEL[k]+': '+(session[k].state.lastBackup?fmt(session[k].state.lastBackup):'noch keine')).join(' · ')+'</p><div class="actions">'+btn(sync?'mergepick':'restore','Sicherung importieren','','ghost')+btn('closemodal','Schließen','','ghost')+'</div><p class="hint">Sicherungsdateien der beiden Bereiche getrennt aufbewahren. Eine erzeugte Datei ist noch keine bestätigte externe Sicherung.</p>');}
async function backupOne(which){if(!SCOPES.includes(which)||!session)return;const ref=session,next=structuredClone(ref[which].state);next.lastBackup=time();await save(which,next);if(session!==ref)return;const text=JSON.stringify({format:'LOCKBOX-BACKUP',version:1,vault:ref[which].e});const name='LOCKBOX-'+which+'-'+new Date().toISOString().replace(/[:.]/g,'-')+'.lockbox';const blob=new Blob([text],{type:'application/octet-stream'});closeModal();openDialog('<h2>Verschlüsselte Sicherung</h2><p>'+esc(LABEL[which])+' · '+esc(fsize(blob.size))+'</p><p>Speichere die Datei in „Auf meinem iPhone/iPad“ oder direkt auf einem USB-C-Speicher. Verschlüsselte Sicherungen lassen sich auch per AirDrop übertragen.</p><div id="backup-download"></div><div class="actions">'+btn('closemodal','Schließen','','ghost')+'</div>');const slot=$('#backup-download');const downloadButton=document.createElement('button');downloadButton.className='primary wide';downloadButton.textContent='Sicherung speichern';downloadButton.onclick=()=>download(blob,name);slot.append(downloadButton);const file=new File([blob],name,{type:'application/octet-stream'});if(navigator.canShare?.({files:[file]})){const shareButton=document.createElement('button');shareButton.className='wide';shareButton.textContent='Über Dateien / AirDrop teilen';shareButton.onclick=()=>navigator.share({files:[file],title:name}).catch(e=>{if(e.name!=='AbortError')err(e);});slot.append(shareButton);}}
function pickBackup(merge){
  closeModal();
  openDialog('<h2>'+(merge?'Daten abgleichen':'Sicherung wiederherstellen')+'</h2><div class="file-picker"><span id="backup-name" class="muted">Keine Datei ausgewählt</span><button type="button" class="primary" id="backup-choose">Datei auswählen</button><input id="backup-file" type="file" accept=".lockbox,application/octet-stream" hidden></div><div id="backup-alternate" hidden><label for="backup-password">Abweichendes Passwort der Sicherung</label><input id="backup-password" type="password" autocomplete="off"></div><div class="actions">'+btn('closemodal','Abbrechen','','ghost')+btn(merge?'mergeconfirm':'restoreconfirm',merge?'Abgleichen':'Wiederherstellen','','primary')+'</div><p id="restore-error" class="error"></p>');
  const input=$('#backup-file');
  $('#backup-choose').onclick=()=>input.click();
  input.onchange=()=>{
    $('#backup-name').textContent=input.files[0]?.name||'Keine Datei ausgewählt';
    $('#backup-alternate').hidden=true;
    $('#backup-password').value='';
    $('#restore-error').textContent='';
  };
}
function mergeState(a,b){const deleted=new Set([...a.deleted,...b.deleted]);const folders=new Map(),files=new Map();for(const f of [...a.folders,...b.folders])if(!deleted.has(f.id)&&(!folders.has(f.id)||folders.get(f.id).updated<f.updated))folders.set(f.id,{...f});for(const f of folders.values())if(f.parent&&!folders.has(f.parent))f.parent=null;for(const f of folders.values()){let p=f.parent,seen=new Set([f.id]);while(p){if(seen.has(p)){f.parent=null;break;}seen.add(p);p=folders.get(p)?.parent;}}for(const f of [...a.files,...b.files]){if(deleted.has(f.id))continue;const old=files.get(f.id);if(old&&old.data!==f.data){const copy={...f,id:uid(),name:(f.name.slice(0,155)+' (Konflikt)'),updated:time()};files.set(copy.id,copy);}else if(!old||old.updated<f.updated)files.set(f.id,{...f});}for(const f of files.values())if(f.folder&&!folders.has(f.folder))f.folder=null;return validateState({schema:1,files:[...files.values()],folders:[...folders.values()],deleted:[...deleted],lastBackup:a.lastBackup});}
async function decodeBackup(obj,base,explicitPassword=''){
  if(obj?.format!=='LOCKBOX-BACKUP'||obj.version!==1||!SCOPES.includes(obj.vault?.scope))throw Error('Keine gültige LOCKBOX-Sicherung.');
  const which=obj.vault.scope;
  envelopeCheck(obj.vault,which);
  const key=explicitPassword?await keyFor(explicitPassword,obj.vault.salt):await deriveVaultKey(base,obj.vault.salt);
  return {which,state:await openEnvelope(obj.vault,key,which)};
}
async function readBackup(merge){
  const input=$('#backup-file'),fi=input?.files[0],status=$('#restore-error');
  if(!fi){status.textContent='Bitte eine Sicherungsdatei auswählen.';return;}
  if(fi.size>MAX_BACKUP*1.35){status.textContent='Sicherungsdatei zu groß.';return;}
  const ref=session,base=credentialKey,alternate=$('#backup-alternate'),passwordField=$('#backup-password');
  try{
    status.textContent='Sicherung wird geprüft …';
    const obj=JSON.parse(await fi.text());
    if(obj?.format!=='LOCKBOX-BACKUP'||obj.version!==1||!SCOPES.includes(obj.vault?.scope))throw Error('Keine gültige LOCKBOX-Sicherung.');
    envelopeCheck(obj.vault,obj.vault.scope);
    let incoming;
    try{incoming=await decodeBackup(obj,base,passwordField.value);}
    catch(e){
      if(session!==ref||!status.isConnected)return;
      alternate.hidden=false;
      status.textContent='Mit dem aktuellen Passwort nicht lesbar. Falls die Sicherung ein anderes Passwort hat, gib es hier ein. Andernfalls ist die Datei möglicherweise beschädigt.';
      passwordField.value='';
      return;
    }
    if(session!==ref||!status.isConnected)return;
    const which=incoming.which,next=merge?mergeState(ref[which].state,incoming.state):incoming.state;
    closeModal();
    const confirm=await ask(merge?'Daten zusammenführen':'Tresor ersetzen',LABEL[which]+': '+next.files.filter(f=>!isNotebookRecord(f)).length+' Dateien und '+next.files.filter(isNotebookRecord).length+' Notizbucheinträge nach '+(merge?'Abgleich':'Wiederherstellung')+'. '+(merge?'':'Der bisherige Bereich wird überschrieben. Hast du ihn zuvor gesichert?'),merge?'Abgleichen':'Ersetzen');
    if(!confirm||session!==ref)return;
    await save(which,next);home();notify(LABEL[which]+': '+(merge?'Daten abgeglichen.':'Sicherung wiederhergestellt.'));
  }catch(e){if(status.isConnected)status.textContent=e.message;else err(e);}
}
function stopLan(){
  if(!lanController)return;
  const c=lanController;lanController=null;
  clearInterval(c.qrTimer);clearTimeout(c.finishTimer);
  c.scanner?.stop();c.peer?.close();c.base=null;c.ref=null;
  modal.classList.remove('qr-dialog');
}
function showLanDialog(){
  stopLan();
  if(!session||!credentialKey)return;
  if(typeof RTCPeerConnection!=='function'||!navigator.mediaDevices?.getUserMedia||typeof LockboxQR==='undefined'){
    openDialog('<h2>Synchronisieren</h2><p>Die WLAN-Kopplung ist in diesem Browser nicht verfügbar.</p><div class="actions">'+btn('file-sync','Sicherungsdatei','backup')+btn('closemodal','Schließen','','ghost')+'</div>');
    return;
  }
  modal.classList.add('qr-dialog');
  openDialog('<h2>Synchronisieren</h2><p id="lan-instruction">Beide Geräte im selben WLAN öffnen. Scanne zuerst mit dem iPhone den QR-Code des iPad.</p><div class="qr-grid" id="lan-grid"><section class="qr-box" id="qr-display"><h3>Mein QR-Code</h3><div class="qr-placeholder"><canvas id="lan-qr" hidden aria-label="QR-Verbindungscode"></canvas><span id="qr-loading">Wird vorbereitet …</span></div><small id="qr-part" class="muted"></small></section><section class="qr-box" id="qr-camera"><h3>QR-Code scannen</h3><video id="lan-video" muted autoplay playsinline></video><p class="hint" id="camera-hint" hidden></p><button id="camera-retry" class="ghost" hidden>Kamera erneut öffnen</button></section></div><p id="lan-status" class="wlan-progress" role="status">WLAN-Verbindung wird vorbereitet …</p><div class="actions">'+btn('file-sync','Sicherungsdatei','','ghost')+btn('closemodal','Schließen','','ghost')+'</div>');
  const c={ref:session,base:credentialKey,peer:null,scanner:null,phase:'offer',qrTimer:null,finishTimer:null};
  lanController=c;
  const alive=()=>lanController===c&&session===c.ref&&modal.open;
  const status=msg=>{if(alive())$('#lan-status').textContent=msg;};
  function stopVisuals(){
    clearInterval(c.qrTimer);c.scanner?.stop();
    if(alive())$('#lan-grid').hidden=true;
  }
  function failure(message,localDone=false){
    if(!alive())return;
    c.phase='failed';stopVisuals();
    $('#lan-instruction').hidden=true;
    status(message+(localDone?' Die lokalen Daten wurden bereits gespeichert. Bitte erneut synchronisieren.':''));
    c.peer?.close();
  }
  async function showQr(text,peer){
    const frames=await LockboxQR.encode(text);
    if(!alive()||peer!==c.peer||!['offer','answer'].includes(c.phase))return;
    clearInterval(c.qrTimer);let index=0;
    const canvas=$('#lan-qr');
    const draw=()=>{
      if(!alive()||peer!==c.peer)return;
      LockboxQR.draw(canvas,frames[index]);canvas.hidden=false;$('#qr-loading').hidden=true;
      $('#qr-part').textContent=frames.length>1?'QR-Code '+(index+1)+' / '+frames.length:'';
      index=(index+1)%frames.length;
    };
    draw();if(frames.length>1)c.qrTimer=setInterval(draw,800);
  }
  function makePeer(){
    const snapshot=Object.fromEntries(SCOPES.map(k=>[k,c.ref[k]]));
    const unchanged=()=>alive()&&SCOPES.every(k=>c.ref[k]===snapshot[k]);
    const peer=new LockboxLAN.Peer('both',{
      status(msg){
        if(!alive()||c.peer!==peer)return;
        if(msg==='Geräte werden geprüft …'){
          c.phase='transfer';stopVisuals();$('#lan-instruction').hidden=true;
        }
        status(msg);
      },
      payload(){
        if(!unchanged())throw Error('Daten wurden geändert. Bitte erneut synchronisieren.');
        return JSON.stringify({format:'LOCKBOX-SYNC',version:2,vaults:Object.fromEntries(SCOPES.map(k=>[k,snapshot[k].e]))});
      },
      async prepare(text){
        if(!unchanged())throw Error('Daten wurden geändert. Bitte erneut synchronisieren.');
        const incoming=JSON.parse(text),states={};
        if(incoming?.format!=='LOCKBOX-SYNC'||incoming.version!==2)throw Error('Ungültiger Datenabgleich.');
        for(const k of SCOPES){
          const remote=await decodeBackup({format:'LOCKBOX-BACKUP',version:1,vault:incoming.vaults?.[k]},c.base);
          if(remote.which!==k)throw Error('Die Bereiche stimmen nicht überein.');
          const local=snapshot[k].state;
          const existing=new Map(local.files.map(f=>[f.id,f.data]));
          if(remote.state.files.some(f=>existing.has(f.id)&&existing.get(f.id)!==f.data))throw Error('Unterschiedliche Originaldateien mit gleicher Kennung. Bitte Sicherungsdateien abgleichen.');
          if(k==='versammlung'&&remote.state.files.some(f=>/(^|[^a-z0-9])s[\s_-]*21([^0-9]|$)/i.test(f.name)))throw Error('S-21-Dateien bleiben außerhalb von LOCKBOX.');
          states[k]=peer.role==='offer'?mergeState(local,remote.state):mergeState(remote.state,local);
          states[k].lastBackup=local.lastBackup;
        }
        if(!unchanged())throw Error('Daten wurden geändert. Bitte erneut synchronisieren.');
        return states;
      },
      async commit(states){
        if(!unchanged())throw Error('Daten wurden geändert. Bitte erneut synchronisieren.');
        const updates={},expected={};
        for(const k of SCOPES){
          updates[k]=await seal(k,states[k],snapshot[k].key,snapshot[k].e.salt);
          expected[k]=snapshot[k].e.rev;
        }
        if(!unchanged())throw Error('Daten wurden geändert. Bitte erneut synchronisieren.');
        const ref=c.ref;
        await persist(updates,expected);
        if(session===ref)for(const k of SCOPES)ref[k]={key:snapshot[k].key,e:updates[k],state:states[k]};
      },
      done(){
        if(!alive()||c.peer!==peer)return;
        c.phase='done';stopVisuals();$('#lan-instruction').hidden=true;
        render();notify('Privat und Versammlung synchronisiert.');
        c.finishTimer=setTimeout(()=>{if(alive())closeModal();},1800);
      },
      error(message,localDone){if(alive()&&c.peer===peer)failure(message,localDone);}
    },c.base);
    c.peer=peer;return peer;
  }
  async function onCode(text){
    if(!alive()||c.phase!=='offer')return;
    let data;
    try{
      const type=JSON.parse(text)?.type;
      if(!['offer','answer'].includes(type))return;
      data=LockboxLAN.parsePair(text,type);
    }catch{return;}
    const peer=c.peer;
    if(data.type==='offer'){
      if(data.id===peer?.offerData?.id)return;
      c.phase='answer';c.scanner.stop();clearInterval(c.qrTimer);peer?.close();
      $('#qr-camera').hidden=true;$('#lan-qr').hidden=true;$('#qr-loading').hidden=false;$('#qr-part').textContent='';
      $('#lan-instruction').textContent='Jetzt mit dem iPad diesen Antwort-QR-Code scannen.';
      status('Antwort wird vorbereitet …');
      const reply=makePeer();
      try{const response=await reply.acceptOffer(text);if(!alive()||c.peer!==reply)return;await showQr(response,reply);if(alive()&&c.phase==='answer')status('Warte auf das iPad …');}
      catch(e){if(alive()&&c.peer===reply)failure(e.message);}
    }else{
      if(!peer?.offerData||data.id!==peer.offerData.id)return;
      c.phase='connecting';stopVisuals();$('#lan-instruction').hidden=true;
      status('Verbindung wird hergestellt …');
      try{await peer.acceptAnswer(text);}catch(e){if(alive()&&c.peer===peer)failure(e.message);}
    }
  }
  function startCamera(){
    if(!alive()||c.phase!=='offer')return;
    c.scanner?.stop();$('#camera-hint').hidden=true;$('#camera-retry').hidden=true;
    c.scanner=new LockboxQR.Scanner($('#lan-video'),onCode,()=>{
      if(!alive()||c.phase!=='offer')return;
      $('#camera-hint').textContent='Kamerazugriff nicht verfügbar. Bitte Kamera in Safari erlauben.';
      $('#camera-hint').hidden=false;$('#camera-retry').hidden=false;
    });
    c.scanner.start();
  }
  $('#camera-retry').onclick=startCamera;
  startCamera();
  (async()=>{
    const peer=makePeer();
    try{const text=await peer.offer();if(!alive()||c.peer!==peer||c.phase!=='offer')return;await showQr(text,peer);if(alive()&&c.phase==='offer')status('Bereit zum Scannen.');}
    catch(e){if(alive()&&c.peer===peer)failure(e.message);}
  })().catch(e=>{if(alive())failure(e.message);});
}

async function handle(a,id){if(a==='closemodal'){closeModal();return;}if(!session)return;if(a==='enter'){if(SCOPES.includes(id))enter(id);return;}if(a==='home'){home();return;}if(a==='folder'){goFolder(id);return;}if(a==='overview'){if(scope)goFolder(null);return;}if(a==='emergency'||a.startsWith('emergency-')){handleEmergency(a,id);return;}if(a==='notebook'||a.startsWith('note-')){await handleNotebook(a,id);return;}if(a==='doc'){if(!scope||!st().files.some(f=>f.id===id&&!isNotebookRecord(f)))return;selected=id;view='doc';render();window.scrollTo(0,0);return;}if(a==='back'){selected=null;view='files';render();window.scrollTo(0,0);return;}if(a==='import'){$('#pick').click();return;}if(a==='backup'){backupDialog();return;}if(a==='sync'){showLanDialog();return;}if(a==='file-sync'){closeModal();backupDialog(true,true);return;}if(a==='lan'){closeModal();showLanDialog();return;}if(a==='restore'||a==='mergepick'){pickBackup(a==='mergepick');return;}if(a==='backupone'){await backupOne(id);return;}if(a==='restoreconfirm'||a==='mergeconfirm'){await readBackup(a==='mergeconfirm');return;}if(!scope)return;
const which=scope,ref=session,f=st().files.find(x=>x.id===selected);if(a==='email'&&f){emailDoc(f);return;}if(a==='share'&&f&&which==='privat'){shareFile(f);return;}if(a==='export'&&f){exportDoc(f);return;}if(a==='plainexport'&&f){closeModal();download(blobFor(f),f.name);return;}if(a==='print'&&f){if(which==='versammlung'&&!await ask('Vertrauliche Unterlagen drucken','Nur an einem berechtigten Drucker ausgeben. Ausdrucke sofort entnehmen.','Drucken'))return;if(session===ref)printFile(f);return;}
const next=structuredClone(st());if(a==='newfolder'){const name=await nameAsk('Neuer Ordner');if(name===null)return;next.folders.push({id:uid(),name:validName(name),parent:folder,updated:time()});}else if(a==='renamefolder'){const target=next.folders.find(x=>x.id===folder);if(!target)return;const name=await nameAsk('Ordner umbenennen',target.name);if(name===null)return;target.name=validName(name);target.updated=time();}else if(a==='deletefolder'){if(next.folders.some(x=>x.parent===folder)||next.files.some(x=>x.folder===folder))throw Error('Bitte zuerst alle Dateien und Unterordner verschieben oder löschen.');const target=next.folders.find(x=>x.id===folder);if(!target||!await ask('Ordner löschen','Der leere Ordner wird entfernt.','Löschen'))return;next.deleted.push(folder);next.folders=next.folders.filter(x=>x.id!==folder);folder=target.parent;}else if(a==='rename'&&f){const name=await nameAsk('Datei umbenennen',f.name);if(name===null)return;const target=next.files.find(x=>x.id===f.id);target.name=validName(name);if(which==='versammlung'&&/(^|[^a-z0-9])s[\s_-]*21([^0-9]|$)/i.test(target.name))throw Error('S-21-Dateien bleiben außerhalb von LOCKBOX.');target.updated=time();}else if(a==='move'&&f){const opts=['<option value="">Ablage</option>',...next.folders.map(x=>'<option value="'+esc(x.id)+'" '+(x.id===f.folder?'selected':'')+'>'+esc(folderPath(x.id,next).map(y=>y.name).join(' / '))+'</option>')].join('');const dest=await ask('Datei verschieben','Zielordner auswählen.','Verschieben','<select id="dialog-input" aria-label="Zielordner">'+opts+'</select>');if(dest===null)return;const target=next.files.find(x=>x.id===f.id);target.folder=dest||null;target.updated=time();folder=dest||null;}else if(a==='delete'&&f){if(!await ask('Datei löschen','Die Datei wird aus diesem Tresor gelöscht. Ältere externe Sicherungen können sie weiterhin enthalten.','Endgültig löschen'))return;next.deleted.push(f.id);next.files=next.files.filter(x=>x.id!==f.id);selected=null;view='files';}else{return;}
if(session!==ref)return;await save(which,next);if(session===ref){render();notify('Änderung gespeichert.');}}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-act]');if(!b)return;activity=time();if(b.dataset.act==='closemodal'){closeModal();return;}if(busy)return;busy=true;try{await handle(b.dataset.act,b.dataset.id||'');}catch(e){err(e);}finally{busy=false;}});
$('#home').onclick=home;$('#switch-scope').onclick=()=>{if(!busy)home();};$('#lock').onclick=lock;$('#settings').onclick=()=>{if(session){view='settings';render();}};
const privacyDialog=$('#privacy-dialog');
$('#privacy-open').onclick=()=>{if(!privacyDialog.open){privacyDialog.showModal();privacyDialog.scrollTop=0;}};
$('#privacy-close').onclick=()=>privacyDialog.close();
for(const name of ['pointerdown','keydown','touchstart'])document.addEventListener(name,()=>{if(session&&time()-activity>=IDLE)lock();activity=time();},{passive:true});
setInterval(()=>{if(session&&time()-activity>=IDLE)lock();},1000);
document.addEventListener('visibilitychange',()=>{if(document.hidden){app.classList.add('locked-cover');}else{if(session&&time()-activity>=IDLE)lock();app.classList.remove('locked-cover');}});
window.addEventListener('pagehide',()=>{if(session)lock();});
(async()=>{try{if(!window.isSecureContext||!crypto.subtle||!window.indexedDB)throw Error('LOCKBOX benötigt HTTPS oder localhost und einen unterstützten Browser. Bitte nicht als lokale HTML-Datei starten.');db=await getDb();const e=await readAll();if(!!e.privat!==!!e.versammlung)throw Error('Ein Tresor fehlt. Bitte keine neuen Daten anlegen.');stored=!!e.privat;render();if('serviceWorker'in navigator){navigator.serviceWorker.register('./sw.js',{scope:'./'}).catch(()=>notify('Offline-Installation noch nicht verfügbar.'));}}catch(e){app.innerHTML='<div class="panel"><h1>LOCKBOX konnte nicht starten</h1><p>'+esc(e.message)+'</p></div>';}})();
