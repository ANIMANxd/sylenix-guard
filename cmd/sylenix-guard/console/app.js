// SPDX-License-Identifier: Apache-2.0
'use strict';
const view=document.querySelector('#view');
const $=s=>document.querySelector(s), all=s=>document.querySelectorAll(s)
const shapes={
 grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5',
 pulse:'M2 12h5l3-9 4 18 3-9h5',tools:'M3 6h5m4 0h9M3 17h10m4 0h4M8 3h4v6H8zM13 14h4v6h-4z',
 list:'M5 3h14v18H5z M9 8h6m-6 4h6m-6 4h4',block:'M5 5l14 14M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
 layers:'M2 7l10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5',
 help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4 3l-1 2m0 3v.1',
 monitor:'M2 4h20v13H2z M8 21h8m-4-4v4',sidebar:'M2 4h20v16H2zM9 4v16',box:'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5m-9 5v10',
 moon:'M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z',flow:'M2 9h6v6H2zM16 3h6v6h-6zm0 12h6v6h-6zM8 12h4V6h4m-4 6v6h4',
 expand:'M4 10V4h6M14 4h6v6m0 4v6h-6m-4 0H4v-6', filter:'M3 6h18M6 12h12m-9 6h6',
 mail:'M2 5h20v14H2z M2 6l10 7L22 6',shield:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6z M8 12l3 3 5-6',
 read:'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
 write:'M3 15l12-12 6 6-12 12H3zM12 6l6 6',send:'M2 10 22 2l-8 20-4-8zM10 14 22 2',
 check:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7 12l3 3 7-7',
 next:'M9 6l6 6-6 6',arrow:'M5 12h14m-6-6 6 6-6 6',x:'M6 6l12 12M6 18 18 6',down:'M12 3v15m-6-6 6 6 6-6'
}
const icon=(name,n=16)=>`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${shapes[name]}"/></svg>`
all('[data-icon]').forEach(b=>b.insertAdjacentHTML('afterbegin',icon(b.dataset.icon)))
const esc = text => String(text??'').replace(/[&<>"']/g, c=>'&#'+c.charCodeAt(0)+';');
const token = location.hash.slice(1) || sessionStorage.getItem('access');
history.replaceState(null,'','/');
if(token) sessionStorage.setItem('access',token);

let config={}, source='', rows=[], count=0, file, busy=false, draft;
let page='Overview', filter='', checks=[], blocked=[], groups=[];
function notice(text='') { $('#notice').textContent=text; $('#notice').hidden=!text; }
async function request(route,body='',force=false) {
 const res=await fetch('/'+route,{method:'POST',headers:{Authorization:'Bearer '+token,'X-Reverify':force?'1':'0'},body,redirect:'error',signal:AbortSignal.timeout(60000)});
 if(!res.ok) throw Error((await res.text()).trim());
 return res.json();
}
const title=(name,description)=>`<header><h1>${name}</h1><p class="muted">${description}</p></header>`;
const choices = new Map([
 ['allow',['Allowed','green']],['deny',['Blocked','red']],
 ['would block',['Would block','gold']],['observe',['Observed','blue']]
]);
function label(r){
 return choices.get(r.Decision) || [r.Decision || (r.Event==='ingest'?'Ingested':'Recorded'),'neutral'];
}
const ruleNotes=new Map([
 ['EGRESS_TARGET','The external destination did not meet the egress policy. Review the tool’s delivery permissions and allowed hosts.'],
 ['TAINT_SINK','This operation requires additional authorization after untrusted input entered the session.'],
 ['SENSITIVE_TARGET','The target matched a protected resource. Review the requested path and sensitive path rules.'],
 ['APPROVAL_GRANTED','The configured approval channel authorized this operation.'],
 ['APPROVAL_DENIED','The approval channel did not grant permission.']
]);
const isActivity=()=>page!=='Policy editor'&&page!=='Setup';
const sample=()=>source==='example';
const describe=r=>r.Tool||r.Event||'Audit event';
const time=r=>r.Time?.slice(11,23)||'—';
const names=new Map([
 ['read_untrusted','Untrusted read'],['read_sensitive','Sensitive read'],
 ['write_scoped','Scoped write'],['write_high_impact','High-impact write'],
 ['egress_external','External egress']
]);
const capability=r=>names.get(r.Capability)||r.Capability||'—';
const glyph=r=>r.Capability.startsWith('read')?'read':r.Capability==='write_scoped'?'write':sample()?'send':'pulse';
const shadow=r=>r.Decision==='would block'||r.Decision==='observe';
const sampleGroups=[
 ['Read messages','read',r=>r.Capability==='read_untrusted'],
 ['Local writes','write',r=>r.Capability==='write_scoped'],
 ['Email delivery','send',r=>r.Capability==='write_high_impact']
];
const auditGroups=[
 ['Allowed','check',r=>r.Decision==='allow'],
 ['Observe mode','read',shadow],
 ['Blocked','block',r=>r.Decision==='deny']
];
function outcome(r){
 const [name,color]=label(r);
 const [tone,symbol]=color==='red'?['bad','block']:color==='green'?['ok','check']:['muted',shadow(r)?'read':'down'];
 return `<span class="out ${tone}">${icon(symbol,14)}${esc(name)}</span>`;
}
function navigate(name){
 page=name; filter='';
 $('#map').classList.remove('big'); $('#options').hidden=true;
 document.body.classList.remove('closed');
 all('nav button').forEach(b=>b.classList.toggle('selected',b.dataset.page===page));
 $('#crumb').textContent=page;
 $('#activity').hidden=!isActivity(); view.hidden=isActivity();
 render();
}
function graph(){
 all('#graph button').forEach(b=>b.remove());
 const allowed=checks.filter(r=>r.Decision==='allow').length;
 $('#graph').insertAdjacentHTML('beforeend',`
 <button class="node agent"><i>${icon(sample()?'mail':'monitor',19)}</i><span>${sample()?'Email agent':'Local audit'}<small>${checks.length} decisions</small></span></button>
 <button class="node gate"><i>${icon('shield',23)}</i><span>Sylenix Guard<small>${allowed} allowed · ${blocked.length} blocked</small></span></button>
 ${groups.map(([name,symbol,test],i)=>{
   const n=checks.filter(test).length;
   const tone=i===2?'bad':i===1&&!sample()?'muted':'ok';
   return `<button class="node end" id="${'abc'[i]}"><i>${icon(symbol)}</i>${name}<span class="out ${tone}">${icon(tone==='bad'?'block':tone==='ok'?'check':'read',14)}${n}</span></button>`;
 }).join('')}`);
 $('.agent').onclick=()=>navigate('Tool access');
 $('.gate').onclick=()=>navigate('Decisions');
 all('.end').forEach((b,i)=>b.onclick=()=>{apply(filter===groups[i][0]?'':groups[i][0]);if(innerWidth<690)$('#feed').scrollIntoView()});
}
function activity(){
 const overview=page==='Overview';
 $('#heading').textContent=overview?(sample()?'Email operations':'Guard activity'):page;
 const date=rows[0]?.Time.slice(0,10);
 $('#subtitle').textContent=!rows.length?'No verified events available':sample()?'email-ops-agent   /   27 Dec 2026   /   07:58 UTC':
  `Latest ${rows.length} of ${count} events · ${date} UTC · ${config.signed?'Chain and signatures verified':'Hash chain verified'}`;
 $('#map').hidden=!overview||!checks.length;
 if(!$('#map').hidden)graph();
 $('#primary').textContent=overview?(blocked.length?'Review blocks':'Audit trail'):'Overview';
 $('#primary').insertAdjacentHTML('beforeend',icon('arrow'));
 $('#primary').onclick=()=>navigate(overview?(blocked.length?'Blocked calls':'Audit trail'):'Overview');
 $('#feedName').textContent=page==='Tool access'?'Tools':page==='Audit trail'?'Events':overview&&sample()?'Tool calls':'Decisions';
 const options=new Set(['All','Allowed','Blocked','Would block','Observed',...groups.map(g=>g[0])]);
 $('#options').innerHTML=[...options].map(n=>`<button>${n}</button>`).join('');
 all('#options button').forEach(b=>b.onclick=()=>apply(b.textContent==='All'?'':b.textContent));
 draw();
}
function apply(f){filter=f;$('#map').classList.remove('big');$('#options').hidden=true;draw()}
function draw(){
 let list=page==='Audit trail'?[...rows].reverse():page==='Blocked calls'?blocked:page==='After untrusted input'?checks.filter(r=>r.Tainted):checks;
 if(page==='Tool access'){
  const seen=new Set();
  list=list.filter(r=>r.Tool&&!seen.has(r.Tool)&&seen.add(r.Tool));
 }
 const group=groups.find(g=>g[0]===filter);
 if(filter)list=list.filter(group?group[2]:r=>label(r)[0]===filter);
 $('#amount').textContent=list.length;
 $('#applied').innerHTML=filter?`<button>${esc(filter)} ${icon('x',13)}</button>`:'';
 if(filter)$('#applied button').onclick=()=>apply('');
 all('.end').forEach((b,i)=>b.classList.toggle('on',groups[i]===group));
 $('#rows').innerHTML=`<div class="entry head"><span>Tool</span><span>Capability</span><span>${page==='Tool access'?'Last decision':'Outcome'}</span><time>Time (UTC)</time><span></span></div>`+
 list.map(r=>`<button class="entry" data-id="${r.Seq}"><span class="tool">${icon(glyph(r))}<code>${esc(describe(r))}</code></span><span>${esc(capability(r))}</span>${outcome(r)}<time>${esc(time(r))}</time>${icon('next',14)}</button>`).join('')+
 (list.length?'':'<p class="empty">No matching events in this view.</p>');
}
function panel(r){
 $('#panel').dataset.seq=r.Seq;
 const note=ruleNotes.get(r.Rule)||(r.Event==='ingest'?'Guard recorded a tool result. Its contents are excluded.':
 r.Decision==='allow'?'Permission was granted. Confirm execution in the downstream service.':'No additional rule explanation was recorded.');
 const fields={'Event':r.Event,'Rule':r.Rule||'—','Capability':capability(r),'Session flags':[r.Tainted?'Tainted':'',r.Confidential?'Confidential':''].filter(Boolean).join(', ')||'None recorded','Time (UTC)':r.Time};
 $('#panelBody').innerHTML=`<div class="rowhead">Audit event #${r.Seq}<button aria-label="Close">${icon('x')}</button></div>
 ${outcome(r)}<h2>${esc(describe(r))}</h2>${shadow(r)?'<p>Observe mode only. This decision was not enforced.</p>':''}
 <p>${esc(note)}</p><dl>${Object.entries(fields).map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
 <p>Adjacent events may belong to other sessions.</p>
 ${[rows[rows.indexOf(r)+1],rows[rows.indexOf(r)-1]].filter(Boolean).map(x=>`<button class="near" data-id="${x.Seq}">#${x.Seq} <code>${esc(describe(x))}</code></button>`).join('')}`;
 $('#panelBody button').onclick=()=>$('#panel').close();
 if(!$('#panel').open)$('#panel').showModal();
}
function results(){
 const q=$('#term').value.toLowerCase();
 const hits=rows.filter(r=>[r.Tool,r.Rule,r.Event,r.Seq,r.Capability,label(r)[0]].join(' ').toLowerCase().includes(q));
 $('#matches').innerHTML=hits.map(r=>`<button data-id="${r.Seq}"><code>#${r.Seq}  ${esc(describe(r))}</code>${outcome(r)}</button>`).join('')||'<p>No matches</p>';
}
function update(mode,data,error=''){
 const current=$('#panel').open&&source===mode?rows.find(r=>r.Seq===Number($('#panel').dataset.seq)):null;
 const changed=source!==mode||JSON.stringify(rows)!==JSON.stringify(data.events);
 if(mode!==source)filter='';
 source=mode;rows=data.events;count=data.count;
 groups=sample()?sampleGroups:auditGroups;
 checks=rows.filter(r=>choices.has(r.Decision));
 blocked=checks.filter(r=>r.Decision==='deny');
 $('.count').textContent=blocked.length;
 $('#status').textContent=error?'Audit unavailable':sample()?'Sample trace':mode==='follow'?'Following file':'Snapshot';
 $('#status').className=error?'bad':sample()?'':'ok';
 $('#context').textContent=error|| (sample()?'Synthetic email workflow recorded with the local Sidecar. No email was sent.':
 (config.signed?'Chain and signatures verified':'Hash chain verified · signatures unchecked')+' · '+count+' events · '+(mode==='follow'?'Checking for changes every five seconds.':'Imported snapshot.'));
 $('#resume').hidden=!config.follow||mode==='follow';
 $('#verify').hidden=sample()&&!error;
 notice(error);
 if(changed||error){
  const retained=current&&rows.find(r=>r.Seq===current.Seq&&JSON.stringify(r)===JSON.stringify(current));
  if(retained)panel(retained);
  else{$('#panel').close();$('#panelBody').replaceChildren()}
  if($('#search').open)results();
  else $('#matches').replaceChildren();
  if(error){$('#map').classList.remove('big');$('#graph').querySelectorAll('button').forEach(b=>b.remove())}
  if(isActivity())activity();
  else $('#rows').replaceChildren();
 }
}
let pendingFile;
async function load(mode,force=false){
 if(busy)return;
 busy=true;$('#open').disabled=$('#verify').disabled=$('#resume').disabled=true;
 try{
  const data=await request(mode,mode==='verify'?file:'',force);
  update(mode,data);
  if(force&&mode==='verify')navigate('Overview');
  if(force)$('#context').textContent+=' Checked at '+new Date().toLocaleTimeString()+'.';
 }catch(err){
  update(mode,{events:[],count:0},err.message||'Audit unavailable');
 }finally{
  busy=false;$('#open').disabled=$('#verify').disabled=$('#resume').disabled=false;
  if(pendingFile){file=pendingFile;pendingFile=null;await load('verify',true)}
 }
}
$('#open').onclick=$('#choose').onclick=()=>{$('#info').close();$('#audit').click()};
$('#audit').onchange=async e=>{
 const candidate=e.target.files[0];e.target.value='';
 if(!candidate)return;
 if(candidate.size>32*1024*1024){notice('Snapshot limit is 32 MiB. The current source is unchanged.');return}
 if(busy){pendingFile=candidate;return}
 file=candidate;
 await load('verify',true);
};
$('#source').onclick=$('#about').onclick=()=>$('#info').showModal();
$('#info button').onclick=()=>$('#info').close();
$('#verify').onclick=()=>load(source,true);
$('#resume').onclick=()=>load('follow',true);
$('#expand').onclick=()=>$('#map').classList.toggle('big');
$('#filter').onclick=()=>$('#options').hidden=!$('#options').hidden;
all('nav button').forEach(b=>b.onclick=()=>navigate(b.dataset.page));
$('#theme').onclick=()=>document.documentElement.classList.toggle('dark');
$('#menu').onclick=()=>document.body.classList.toggle('closed');
$('#term').oninput=results;
$('#find').onclick=$('#look').onclick=()=>{$('#term').value='';results();$('#search').showModal()};
document.addEventListener('click',e=>{
 if(!e.target.closest('#filter'))$('#options').hidden=true;
 const b=e.target.closest('[data-id]');
 if(b){$('#search').close();const r=rows.find(r=>r.Seq===+b.dataset.id);if(r)panel(r)}
 if(innerWidth<=960&&!e.target.closest('aside,#menu'))document.body.classList.remove('closed');
});
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){$('#map').classList.remove('big');$('#options').hidden=true}
 if(e.key==='Enter'&&e.target.id==='term'){e.preventDefault();$('#matches button')?.click()}
 if($('dialog[open]')||e.target.matches('input,textarea,select'))return;
 if((e.ctrlKey||e.metaKey)&&e.key==='k'||e.key==='/'){e.preventDefault();$('#find').click()}
});
navigate('Overview');
const starter={version:1,approval:'deny',servers:{'support-agent':{tools:{
 get_ticket:{class:'read_untrusted'},get_customer:{class:'read_sensitive'},save_note:{class:'write_scoped',allow_paths:['notes']},send_email:{class:'write_high_impact'}
}}}};
let text=JSON.stringify(starter,null,2), server='';
const classes=['read_untrusted','read_sensitive','write_scoped','write_high_impact','egress_external','read','write','exec','egress'];
function editor(){
 view.innerHTML=title('Policy editor','Prepare a Sidecar policy locally. A draft never changes a running agent.')+`
 <div class="card pad"><div class="row"><h2>Policy draft</h2><div class="actions"><input hidden type="file" id="upload" accept=".yaml,.yml,.json"><button id="import">Import policy</button><button id="validate">Validate</button><button id="save" class="primary">Export JSON</button></div></div>
 <p class="muted" id="feedback" role="status"></p>
 <div id="controls"></div>
 <details id="advanced"><summary>Policy source</summary><p class="muted">Paste YAML or JSON. Validate to update the controls. Visual edits convert the source to JSON and remove comments.</p><textarea id="raw" rows="16" spellcheck="false" aria-label="Policy source"></textarea></details></div>
 <div class="card pad"><h2>Before applying</h2><p>Review tool permissions and paths. Use <code>local_stored_keys</code> only for a verified local writer. Exported policies are unsigned. Review and sign as required before deploying.</p><button id="guide">Setup instructions →</button></div>`;
 $('#guide').onclick=()=>navigate('Setup');
 $('#raw').value=text;
 $('#raw').oninput=e=>{text=e.target.value;$('#controls').replaceChildren();$('#feedback').textContent='Unvalidated changes'};
 $('#validate').onclick=()=>validate(false);
 $('#save').onclick=()=>validate(true);
 $('#import').onclick=()=>$('#upload').click();
 $('#upload').onchange=async e=>{
  const f=e.target.files[0];if(!f)return;
  if(f.size>262144){$('#feedback').textContent='Policy exceeds 256 KiB.';return}
  const body=await f.text();
  if(!$('#raw'))return;
  text=body;$('#raw').value=text;validate(false);
 };
 validate(false);
}
async function validate(save){
 const snapshot=text, feedback=$('#feedback');
 try{
  const parsed=await request('policy',text);
  if(snapshot!==text||!feedback.isConnected)return;
  draft=parsed;
  feedback.className='muted';
  feedback.textContent=(JSON.stringify(parsed)===JSON.stringify(starter)?'Example policy · ':'')+'Valid structure · Check each permission before use.';
  controls();
  if(save){
   const a=document.createElement('a');
   a.href=URL.createObjectURL(new Blob([JSON.stringify(parsed,null,2)+'\n'],{type:'application/json'}));
   a.download='guard-policy.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
  }
 }catch(err){
  if(snapshot!==text||!feedback.isConnected)return;
  feedback.className='error';feedback.textContent=err.message;
  $('#controls').replaceChildren();$('#advanced').open=true;
 }
}
function controls(){
 const servers=Object.keys(draft.servers||{});
 if(!servers.includes(server))server=servers[0];
 if(!server){$('#controls').textContent='Add a named server in the policy source to configure tools.';return}
 const current=draft.servers[server];
 const tools=current.tools||Object.create(null);
 const options=(list,v)=>list.map(s=>`<option ${s===v?'selected':''}>${esc(s)}</option>`).join('');
 $('#controls').innerHTML=`<div class="form"><label>Server<select id="server">${options(servers,server)}</select></label><label>Approval channel<select id="approval">${options(['deny','dialog','webhook'],draft.approval||'deny')}</select></label></div>
 <p class="muted">Headless Sidecar uses deny or a configured webhook. Dialog is an MCP setting. Use one scoped directory per line.</p>
 <div class="row"><h2>Tool permissions</h2><button id="add">+ Add tool</button></div>
 <p></p>${Object.entries(tools).map(([key,t],i)=>`<div class="editor" data-index="${i}"><div class="form">
 <label>Tool name<input class="name" value="${esc(key)}"></label>
 <label>Capability<select class="class">${options(classes,t.class)}</select></label>
 <label>Allowed directories<textarea rows="2" class="paths" ${['write_scoped','write'].includes(t.class)?'':'disabled'}>${esc((t.allow_paths||[]).join('\n'))}</textarea></label></div>
 <div class="row"><small>${esc([t.trust?'Trusted tool':'',t.local_stored_keys?'Stored keys: '+t.local_stored_keys.join(', '):'',t.path_keys?'Path keys: '+t.path_keys.join(', '):''].filter(Boolean).join(' · '))}</small><button class="link remove">Remove</button></div></div>`).join('')}`;
 function changed(redraw=false){
  text=JSON.stringify(draft,null,2);$('#raw').value=text;$('#feedback').textContent='Draft changed · Validate before deployment.';
  if(redraw)controls();
 }
 $('#server').onchange=e=>{server=e.target.value;controls()};
 $('#approval').onchange=e=>{draft.approval=e.target.value;changed()};
 $('#add').onclick=()=>{
  let id='new_tool';while(Object.hasOwn(tools,id))id+='_';
  tools[id]={class:'exec'};current.tools=tools;changed(true);
  const input=$('.editor:last-child .name');input.select();input.focus();
 };
 document.querySelectorAll('.editor').forEach((el,i)=>{
  const key=Object.keys(tools)[i],tool=tools[key];
  el.querySelector('.name').onchange=e=>{
   const id=e.target.value.trim();
   if(!id||Object.hasOwn(tools,id)||!/^[\w.-]+$/.test(id)){
    e.target.value=key;$('#feedback').textContent='Use a unique tool name with letters, numbers, hyphens, dots or underscores.';return;
   }
   Object.defineProperty(tools,id,{value:tool,writable:true,enumerable:true,configurable:true});delete tools[key];changed(true);
  };
  el.querySelector('.class').onchange=e=>{
   tool.class=e.target.value;
   if(!['write_scoped','write'].includes(tool.class))delete tool.allow_paths;
   if(tool.class!=='write_scoped')delete tool.local_stored_keys;
   changed(true);
  };
  el.querySelector('.paths').oninput=e=>{
   const paths=e.target.value.split('\n').map(s=>s.trim()).filter(Boolean);
   if(paths.length)tool.allow_paths=paths;else delete tool.allow_paths;
   changed();
  };
  el.querySelector('.remove').onclick=()=>{delete tools[key];changed(true)};
 });
}
function render(){
 if(page==='Policy editor'){editor();return}
 if(page==='Setup'){
  view.innerHTML=title('Setup','Work with one Guard instance on this machine.')+`
  <div class="card pad"><h2>1. Connect an audit log</h2><p>Use Open audit for a snapshot of a local JSONL file up to 32 MiB. For automatic refresh, start the console with a specific audit file.</p>
  <pre>sylenix-guard console --audit ./state/audit-support-agent.jsonl</pre>
  <p class="muted">The console checks for changes every five seconds. Add <code>--pubkey audit.pub</code> to require Ed25519 signatures. A hash chain alone cannot prove who wrote the file or detect a removed suffix.</p></div>
  <div class="card pad"><h2>2. Prepare a policy</h2><p>Import a trusted local policy or start with the sample. Match the exact tool names and directories in your service, then validate and export.</p><button class="primary" id="edit">Open policy editor →</button></div>
  <div class="card pad"><h2>3. Try a disposable Sidecar instance</h2><p>From a test directory with the exported example, run the following commands. Connect a test client to the Sidecar. Use synthetic data only.</p>
  <pre>sylenix-guard policy validate guard-policy.json
sylenix-guard serve --name support-agent --policy guard-policy.json --state-dir ./state --approve deny</pre>
  <p class="muted">The console cannot apply policies, approve calls or verify the model’s final reply. Stop it with Ctrl+C in its terminal. Keep the private link to yourself.</p></div>`;
  $('#edit').onclick=()=>navigate('Policy editor');return;
 }
 activity();
}
async function start(){
 config=await request('status');
 $('#version').textContent='Guard · '+config.version;
 await load(config.follow?'follow':'example');
 setInterval(()=>{if(source==='follow'&&!document.hidden)load('follow')},5000);
}
start().catch(e=>{notice(e.message);$('#status').textContent='Disconnected'});
