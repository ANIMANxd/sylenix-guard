// SPDX-License-Identifier: Apache-2.0
'use strict';
const view=document.querySelector('#view');
const $=s=>document.querySelector(s), all=s=>document.querySelectorAll(s)
const shapes={
 fork:'M5 3v12a5 5 0 0 0 5 5h9m-4-4 4 4-4 3M5 13c0-6 6-6 10-6h4m-4-4 4 4-4 4',
 play:'M5 3v18l16-9z',history:'M3 11a9 9 0 1 1 2 7M3 4v7h6M12 7v6l4 2',
 trash:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
 plus:'M5 12h14M12 5v14',
 plug:'M8 3v5m8-5v5M5 8h14v3a7 7 0 0 1-14 0zM12 18v4',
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
 next:'M9 6l6 6-6 6',arrow:'M5 12h14m-6-6 6 6-6 6',x:'M6 6l12 12M6 18 18 6',down:'M12 3v15m-6-6 6 6 6-6',
 insight:'M3 17l5-5 4 3 8-9M14 6h7v7',settings:'M12 2v3m0 14v3M4.9 4.9l2.1 2.1m10 10 2.1 2.1M2 12h3m14 0h3M4.9 19.1 7 17m10-10 2.1-2.1M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8'
}
const icon=(name,n=16)=>`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${shapes[name]}"/></svg>`
all('[data-icon]').forEach(b=>b.insertAdjacentHTML('afterbegin',icon(b.dataset.icon)))
const esc = text => String(text??'').replace(/[&<>"']/g, c=>'&#'+c.charCodeAt(0)+';');
const linkToken = location.hash.slice(1);
const token = linkToken || safeSessionGet('access') || '';
if(token){
 safeSessionSet('access', token);
 if(!(linkToken && !prefSessionStorageAvailable))history.replaceState(null,'','/');
}else history.replaceState(null,'','/');

let config={}, source='', rows=[], count=0, file, busy=false, draft;
let page='Overview', filter='', checks=[], blocked=[], groups=[];
function notice(text='') { $('#notice').textContent=text; $('#notice').hidden=!text; }
async function request(route,body='',force=false,extra={}) {
 const res=await fetch('/'+route,{method:'POST',headers:{...extra,Authorization:'Bearer '+token,'X-Reverify':force?'1':'0'},body,redirect:'error',signal:AbortSignal.timeout(60000)});
 if(!res.ok) throw Error((await res.text()).trim());
 return res.json();
}
function ratioBar(count,total,kind='blocked'){
 const filled=total?100*(count||0)/total:0;
 return `<svg class="ratio ${kind}" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="6" fill="${total?'var(--base)':'var(--grid)'}"/><rect x="${100-filled}" width="${filled}" height="6" fill="currentColor"/></svg>`;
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
 ['APPROVAL_DENIED','The approval channel did not grant permission.'],
 ['NATIVE_SCOPED_READ','The request was an absolute path to an existing permitted file inside the operator-selected workspace, and its read class was enabled.'],
 ['NATIVE_NEW_NOTE','A new plain-text file directly inside the existing GuardNotes folder matched the operator-selected workspace and note rule.'],
 ['NATIVE_READ_SCOPE','The read was not an absolute existing file inside the operator-selected workspace, its read class was not enabled, or it matched a protected or sensitive path.'],
 ['NATIVE_WRITE','Only new plain-text notes directly inside GuardNotes can be authorized. Edits, overwrites and other writes are blocked.'],
 ['NATIVE_EXEC','Terminal and shell tools are not permitted by the native workspace policy.'],
 ['NATIVE_NETWORK','Network and browser tools are not permitted by the native workspace policy.'],
 ['NATIVE_UNCLASSIFIED','The tool is unsupported or unclassified by the native hook adapter and was blocked.'],
 ['NATIVE_INVALID','The hook request was malformed or ambiguous and was blocked.'],
 ['NATIVE_AUDIT_UNAVAILABLE','Guard could not write the local audit record, so the request was blocked.']
]);
const isActivity=()=>!['Policy editor','Setup','Session explorer','Policy history','Approvals','Policy simulator','Security insights','Settings'].includes(page);
const sample=()=>source==='example';
const describe=r=>r.Tool||r.Event||'Audit event';
const time=r=>formatTime(r.Time);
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
 ['Local draft','write',r=>r.Tool==='create_draft'],
 ['Email delivery','send',r=>r.Capability==='write_high_impact'],
 ['Attachment','list',r=>r.Tool==='download_attachment']
];
// Keep the map legible without dropping calls from the playback window.
function recordedGroups(events){
 const tools=[...new Set(events.map(describe))];
 const visible=tools.slice(0,tools.length>4?3:4);
 const routes=visible.map(name=>['Tool · '+name,'tools',r=>describe(r)===name,name]);
 if(tools.length>4)routes.push(['Other tools','layers',r=>!visible.includes(describe(r))]);
 return routes;
}
function outcome(r){
 const [name,color]=label(r);
 const [tone,symbol]=color==='red'?['bad','block']:color==='green'?['ok','check']:['muted',shadow(r)?'read':'down'];
 return `<span class="out ${tone}">${icon(symbol,14)}${esc(name)}</span>`;
}
function navigate(name){
 resetPlayback();
 if(page==='Setup'){stopPairing();setup.entry=null}
 $('#join').hidden=name==='Setup';
 page=name;window.scrollTo(0,0); filter='';focusSession='';
 $('#map').classList.remove('big'); $('#options').hidden=true;
 if(innerWidth<=960)document.body.classList.remove('closed');
 syncRail();
 all('nav button').forEach(b=>b.classList.toggle('selected',b.dataset.page===page));
 $('#crumb').textContent=page==='Setup'?'Connect agent':page;
 $('#activity').hidden=!isActivity(); view.hidden=isActivity();
 render();
 refreshRuntime(true);
}
function graph(){
 all('#graph button').forEach(b=>b.remove());
 const levels=sample()?[30,150,210,90]:groups.map((_,i)=>240*(i+.5)/groups.length);
 $('#graph').dataset.routes=sample()?'sample':String(groups.length);
 const wires=['M240 120H360',...levels.map(y=>'M590 120C665 120 635 '+y+' 710 '+y)];
 $('.wires').innerHTML=wires.map(d=>'<path class="wire" d="'+d+'"/><path class="wire pulsePath" pathLength="1" d="'+d+'"/>').join('');
 const allowed=checks.filter(r=>r.Decision==='allow').length;
 $('#mapKey').innerHTML='<span class="ok">●</span> '+allowed+' allowed <span class="bad">●</span> '+blocked.length+' blocked · '+checks.filter(shadow).length+' observe decisions';
 $('#graph').insertAdjacentHTML('beforeend',`
 <button class="node agent"><i>${icon(sample()?'mail':'monitor',19)}</i><span>${sample()?'Email agent':'Local audit'}<small>${checks.length} decisions</small></span></button>
 <button class="node gate"><i>${icon('shield',23)}</i><span>Guard<small>Decision point</small></span></button>
 ${groups.map(([name,symbol,test,display=name],i)=>{
   const calls=checks.filter(test),n=calls.length;
   const tone=calls.some(r=>r.Decision==='deny')?'bad':calls.every(r=>r.Decision==='allow')?'ok':'muted';
   return `<button class="node end" id="${'abcd'[i]}"><i>${icon(symbol)}</i><span title="${esc(display)}">${esc(display)}<small>${n} call${n===1?'':'s'}${!sample()&&tone==='bad'?' · '+calls.filter(r=>r.Decision==='deny').length+' blocked':''}</small></span><span class="out ${tone}">${icon(tone==='bad'?'block':tone==='ok'?'check':'read',14)}</span></button>`;
 }).join('')}`);
 $('.agent').onclick=()=>navigate('Tool access');
 $('.gate').onclick=()=>navigate('Decisions');
 all('.end').forEach((b,i)=>b.onclick=()=>{apply(filter===groups[i][0]?'':groups[i][0]);if(innerWidth<690)$('#feed').scrollIntoView()});
}
function activity(){
 const overview=page==='Overview';
 $('#firstRun').hidden=!overview||!sample()||safeSessionGet('hideIntro')==='yes';
 $('#primary').disabled=false;
 $('#accessCompare')?.remove();
 $('#filter').hidden=page==='Tool access';
 $('#heading').textContent=overview?(sample()?'Example · Email operations':'Guard activity'):page;

 $('#subtitle').textContent=!rows.length?'No verified events available':sample()?'email-ops-agent   /   '+formatDateTime(rows[0].Time):
  `Latest ${rows.length} of ${count} events · ${formatDateTime(rows[0]?.Time)} · ${config.signed?'Chain and signatures verified':'Hash chain verified'}`;
 $('#desk').hidden=$('#map').hidden=!overview||!checks.length;
 if(!$('#map').hidden){
  $('#mapContext').textContent=sample()?'Sample · recorded decisions':following()?'Following audit':'Saved snapshot';
  graph();
 }
 $('#primary').textContent=overview?(blocked.length?'Review blocks':'Audit trail'):'Overview';
 $('#primary').insertAdjacentHTML('beforeend',icon('arrow'));
 $('#primary').onclick=()=>navigate(overview?(blocked.length?'Blocked calls':'Audit trail'):'Overview');
 $('#feedName').textContent=page==='Tool access'?'Tools':page==='Audit trail'?'Events':page==='Decisions'||(overview&&sample())?'Tool calls':'Decisions';
 showMonitor();
 const options=new Set(['All','Allowed','Blocked','Would block','Observed',...groups.map(g=>g[0])]);
 $('#options').innerHTML=[...options].map(n=>`<button>${esc(n)}</button>`).join('');
 all('#options button').forEach(b=>b.onclick=()=>apply(b.textContent==='All'?'':b.textContent));
 draw();
}
function apply(f){resetPlayback();filter=f;$('#map').classList.remove('big');$('#options').hidden=true;draw()}
function draw(){
 let list=monitoring()?sessionEvents():page==='Audit trail'?[...rows].reverse():page==='Blocked calls'?blocked:page==='After untrusted input'?checks.filter(r=>r.Tainted):checks;
 const tabs=$('#decisionTabs');
 tabs.hidden=!['Decisions','Audit trail'].includes(page);
 tabs.replaceChildren();
 if(!tabs.hidden){
  for(const option of ['',...Array.from(choices.values(),entry=>entry[0])]){
   const total=option?list.filter(r=>label(r)[0]===option).length:list.length;
   if(!total&&option&&option!==filter)continue;
   const b=document.createElement('button');
   b.innerHTML=(option||'All')+' <small>'+total+'</small>';
   b.setAttribute('aria-pressed',String(filter===option));
   b.onclick=()=>{apply(option);tabs.querySelector('[aria-pressed=true]')?.focus({preventScroll:true})};
   tabs.append(b);
  }
 }
 if(page==='Tool access')return showTools();
 const group=groups.find(g=>g[0]===filter);
 if(filter)list=list.filter(group?group[2]:r=>label(r)[0]===filter);
 $('#amount').textContent=list.length;
 $('#applied').innerHTML=filter?`<button>${esc(filter)} ${icon('x',13)}</button>`:'';
 if(filter)$('#applied button').onclick=()=>apply('');
 all('.end').forEach((b,i)=>b.classList.toggle('on',groups[i]===group));
 $('#rows').innerHTML=`<div class="entry head"><span>Tool</span><span>${monitoring()?'Session state':'Capability'}</span><span>${page==='Tool access'?'Last decision':'Outcome'}</span><time>Time (${esc(displayZone())})</time><span></span></div>`+
 list.map(r=>`<button class="entry" data-id="${r.Seq}"><span class="tool">${icon(glyph(r))}<code>${esc(describe(r))}</code></span><span>${esc(monitoring()?sessionNotes(r):capability(r))}</span>${outcome(r)}<time>${esc(time(r))}</time>${icon('next',14)}</button>`).join('')+
 (list.length?'':'<p class="empty">No matching events in this view.</p>');
 if(page==='Overview'||monitoring())mountPlayback(list);

}
function panel(r){
 pausePlayback();
 $('#panel').dataset.seq=r.Seq;
 const note=ruleNotes.get(r.Rule)||(r.Event==='ingest'?'Guard recorded a tool result. Its contents are excluded.':
 r.Decision==='allow'?'Permission was granted. Confirm execution in the downstream service.':'No additional rule explanation was recorded.');
 const inSession=r.Session&&rows.includes(r);
 const context=inSession?rows.filter(x=>x.Session===r.Session):rows;
 const at=context.indexOf(r);
 const fields={'Event':r.Event,'Session':r.Session?sessionName(r.Session):'Unavailable','Rule':r.Rule||'—','Capability':capability(r),'Session flags':[r.Tainted?'Tainted':'',r.Confidential?'Confidential':''].filter(Boolean).join(', ')||'None recorded','Time':formatDateTime(r.Time)};
 $('#panelBody').innerHTML=`<div class="rowhead">Audit event #${r.Seq}<button aria-label="Close">${icon('x')}</button></div>
 ${outcome(r)}<h2>${esc(describe(r))}</h2>${shadow(r)?'<p>Observe mode only. This decision was not enforced.</p>':''}
 <p>${esc(note)}</p><dl>${Object.entries(fields).map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
 ${inSession?'<button id="inspectSession">View session →</button><button id="fullSession">Full timeline →</button><p>Nearby events in this session</p>':'<p>Adjacent events may belong to other sessions.</p>'}
 ${[at>=0&&context[at+1],context[at-1]].filter(Boolean).map(x=>`<button class="near" data-id="${x.Seq}">#${x.Seq} <code>${esc(describe(x))}</code></button>`).join('')}`;
 $('#panelBody button').onclick=()=>$('#panel').close();
 if(r.Tool&&['check','allow','block','observe'].includes(r.Event)){
 const reviewButton=document.createElement('button');
 reviewButton.textContent='Review policy →';
 reviewButton.onclick=()=>{$('#panel').close();beginReview(r)};
 $('#panelBody').append(reviewButton);
 const preview=document.createElement('button');preview.textContent='Simulate tool →';
 preview.onclick=()=>{$('#panel').close();simulationSeed=r;navigate('Policy simulator')};
 $('#panelBody').append(preview);
 }
 if(inSession)$('#fullSession').onclick=()=>{$('#panel').close();openExplorer(r.Session,r.Seq)};
 if(inSession)$('#inspectSession').onclick=()=>{$('#panel').close();navigate('Live monitor');selectSession(r.Session)};
 if(!$('#panel').open)$('#panel').showModal();
}
function results(){
 const q=$('#term').value.trim().toLowerCase();
 const hits=rows.filter(r=>[r.Tool,r.Rule,r.Event,r.Seq,r.Capability,label(r)[0]].join(' ').toLowerCase().includes(q));
 const destinations=[...all('nav button')].filter(b=>b.title.toLowerCase().includes(q)).slice(0,q?15:4);
 const links=destinations.map((b,i)=>`<button class="jumpPage" data-jump="${i}">${icon(b.dataset.icon)} ${esc(b.title)} ${icon('arrow',14)}</button>`).join('');
 $('#matches').innerHTML=(links?'<small>Go to</small>'+links:'')+(hits.length?'<small>Audit events</small>':'')+hits.map(r=>`<button data-id="${r.Seq}"><code>#${r.Seq}  ${esc(describe(r))}</code>${outcome(r)}</button>`).join('')||'<p>No matches</p>';
 all('[data-jump]').forEach(b=>b.onclick=()=>{$('#search').close();destinations[b.dataset.jump].click()});
}
function update(mode,data,error=''){
 const priorCount=count,previousSource=source;
 const current=$('#panel').open&&source===mode?rows.find(r=>r.Seq===Number($('#panel').dataset.seq)):null;
 const changed=source!==mode||count!==data.count||JSON.stringify(rows)!==JSON.stringify(data.events)||JSON.stringify(inventory)!==JSON.stringify(data.tools||[]);
 inventory=data.tools||[];
 limited=!!data.truncated;
 if(mode!==source)filter='';
 source=mode;rows=data.events;count=data.count;
 if(page!=='Setup'&&(mode!==previousSource||error||mode==='watch'||mode==='follow'))refreshRuntime(mode!==previousSource);
 auditProgress(data,error);
 recordPoll(mode,data,error);
 if(changed||error)resetPlayback();
 if(error||mode!==previousSource||mode==='verify'||count<priorCount||(review&&review.watch!==watched))clearReview();
 checks=rows.filter(r=>choices.has(r.Decision));
 groups=sample()?sampleGroups:recordedGroups(checks);
 if(filter&&(filter.startsWith('Tool · ')||filter==='Other tools')&&!groups.some(g=>g[0]===filter))filter='';
 blocked=checks.filter(r=>r.Decision==='deny');
 $('.count').textContent=blocked.length;
 $('#status').textContent=error?'Audit unavailable':data.waiting?'Waiting for audit':mode==='watch'?'Following '+watched:sample()?'Sample trace':mode==='follow'?'Following file':'Snapshot';
 $('#status').className=error?'bad':sample()||data.waiting?'':'ok';
 $('#context').textContent=error|| (data.waiting?'Waiting for the first record in audit-'+watched+'.jsonl.':'')|| (sample()?'Synthetic email workflow recorded with the local Sidecar. No email was sent.':
 (config.signed?'Chain and signatures verified':'Hash chain verified · signatures unchecked')+' · '+count+' events · '+(['watch','follow'].includes(mode)?'Checking for changes every five seconds.':'Imported snapshot.'));
 $('#resume').hidden=!(config.follow||watched)||['watch','follow'].includes(mode);
 if(page==='Setup')connectionStatus(error);
 if(page==='Security insights')insightsChanged(error);
 if(page==='Settings')settingsRuntime();
 $('#verify').hidden=sample()&&!error;
 notice(error);
 if(changed||error){
  explorerChanged(error);if(page==="Approvals")refreshApprovals();
  const retained=current&&rows.find(r=>r.Seq===current.Seq&&JSON.stringify(r)===JSON.stringify(current));
  if(retained)panel(retained);
  else{$('#panel').close();$('#panelBody').replaceChildren()}
  if($('#search').open)results();
  else $('#matches').replaceChildren();
  if(error){$('#map').classList.remove('big');$('#graph').querySelectorAll('button').forEach(b=>b.remove())}
  if(isActivity()){activity();if(newRecords>0)showArrivals(priorCount)}
  else $('#rows').replaceChildren();
 }
}
let pendingFile;
async function load(mode,force=false){
 if(busy)return;
 busy=true;$('#open').disabled=$('#verify').disabled=$('#resume').disabled=true;
 try{
  const data=await request(mode,mode==='watch'?watched:mode==='verify'?file:'',force);
  if(data.waiting){data.events=[];data.count=0}
  update(mode,data);
  if(force&&mode==='verify'&&!$('#info').open)navigate('Overview');
  if(force&&!data.waiting)$('#context').textContent+=' Checked at '+formatTime(Date.now())+'.';
 }catch(err){
  update(mode,{events:[],count:0},err.message||'Audit unavailable');
 }finally{
  busy=false;$('#open').disabled=$('#verify').disabled=$('#resume').disabled=false;
  paintStatus();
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
$('#resume').onclick=()=>load(config.follow?'follow':'watch',true);
$('#startHere').onclick=$('#join').onclick=()=>navigate('Setup');
$('#hideIntro').onclick=()=>{safeSessionSet('hideIntro','yes');$('#firstRun').hidden=true};
$('#expand').onclick=()=>$('#map').classList.toggle('big');
$('#filter').onclick=()=>$('#options').hidden=!$('#options').hidden;
all('nav button').forEach(b=>b.onclick=()=>b.dataset.page==='Session explorer'?openExplorer():navigate(b.dataset.page));
$('#theme').onclick=()=>toggleThemePreference();
function syncRail(){
 const expanded=innerWidth>960?!document.body.classList.contains('closed'):document.body.classList.contains('closed');
 $('#menu').setAttribute('aria-expanded',String(expanded));
 $('#menu').setAttribute('aria-label',expanded?'Collapse sidebar':'Expand sidebar');
}
for(const b of all('#rail button')){
 b.title=b.dataset.page==='Setup'?'Connect agent':b.dataset.page||b.textContent.trim();
 b.setAttribute('aria-label',b.title);
}
$('#menu').onclick=()=>{
 const closed=document.body.classList.toggle('closed');
 if(innerWidth>960)safeSessionSet('compactRail',closed?'yes':'no');
 syncRail()
};
function restoreRail(){
 document.body.classList.toggle('closed',innerWidth>960&&safeSessionGet('compactRail')==='yes');
 syncRail();
}
matchMedia('(max-width:960px)').onchange=restoreRail;
restoreRail();
$('#term').oninput=results;
$('#search').onkeydown=e=>{
 if(!['ArrowDown','ArrowUp'].includes(e.key))return;
 const items=[$('#term'),...all('#matches button')];
 const next=items.indexOf(document.activeElement)+(e.key==='ArrowDown'?1:-1);
 e.preventDefault();items[(next+items.length)%items.length].focus();
};
$('#find').onclick=$('#look').onclick=()=>{$('#term').value='';results();$('#search').showModal()};
document.addEventListener('click',e=>{
 if(!e.target.closest('#filter'))$('#options').hidden=true;
 const b=e.target.closest('[data-id]');
 if(b){$('#search').close();const r=rows.find(r=>r.Seq===+b.dataset.id);if(r)panel(r)}
 if(innerWidth<=960&&!e.target.closest('aside,#menu')){document.body.classList.remove('closed');syncRail()}
});
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){$('#map').classList.remove('big');$('#options').hidden=true}
 if(e.key==='Enter'&&e.target.id==='term'){e.preventDefault();$('#matches button')?.click()}
 if($('dialog[open]')||e.target.matches('input,textarea,select'))return;
 if((e.ctrlKey||e.metaKey)&&e.key==='k'||e.key==='/'){e.preventDefault();$('#find').click()}
});
const starter={version:1,approval:'deny',servers:{'support-agent':{tools:{
 get_ticket:{class:'read_untrusted'},get_customer:{class:'read_sensitive'},save_note:{class:'write_scoped',allow_paths:['notes']},send_email:{class:'write_high_impact'}
}}}};
let text=JSON.stringify(starter,null,2), server='';
const classes=['read_untrusted','read_sensitive','write_scoped','write_high_impact','egress_external','read','write','exec','egress'];
function editor(){
 view.innerHTML=title('Policy editor','Prepare a Sidecar policy locally. A draft never changes a running agent.')+`
 <div class="card pad"><div class="row"><h2>Policy draft</h2><div class="actions"><input hidden type="file" id="upload" accept=".yaml,.yml,.json"><button id="import">Import policy</button><button id="simulateDraft">Simulate</button><button id="validate">Validate</button><button id="save">Export JSON</button><button id="saveVersion" class="primary">Save version</button></div></div>
 <p class="muted">Save version keeps a validated copy in your local user configuration folder. <button id="historyLink">View history</button></p>
 <p class="muted" id="feedback" role="status"></p>
 <div id="controls"></div>
 <details id="advanced"><summary>Policy source</summary><p class="muted">Paste YAML or JSON. Validate to update the controls. Visual edits convert the source to JSON and remove comments.</p><textarea id="raw" rows="16" spellcheck="false" aria-label="Policy source"></textarea></details></div>
 <div class="card pad channelNote"><h2>Before applying</h2><p>Review tool permissions and paths. Use <code>local_stored_keys</code> only for a verified local writer. Exported policies are unsigned. Review and sign as required before deploying.</p><button id="guide">Connect agent →</button></div>`;
 $('#saveVersion').onclick=saveVersion;
 $('#simulateDraft').onclick=()=>testReview();
 $('#historyLink').onclick=()=>navigate('Policy history');
 $('#guide').onclick=()=>navigate('Setup');
 $('#raw').value=text;
 $('#raw').oninput=e=>{text=e.target.value;$('#controls').replaceChildren();$('#reviewGuide')?.remove();$('#feedback').textContent='Unvalidated changes'};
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
   const raw=JSON.stringify(parsed)+'\n',digest=await fileDigest(new TextEncoder().encode(raw));
   if(snapshot!==text||!feedback.isConnected)return;
   exportForLaunch(raw,parsed,'guard-policy.json',digest,'Editor export');
   feedback.textContent='Exported guard-policy.json. ';
   const next=document.createElement('button');next.textContent='Continue to Connect agent →';next.onclick=()=>navigate('Setup');feedback.append(next);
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
 <div class="row"><h2>Tool permissions</h2><button id="add">${icon("plus",14)}Add tool</button></div>
 <p></p>${Object.entries(tools).map(([key,t],i)=>`<div class="editor" data-index="${i}"><div class="form">
 <label><span>Tool name</span><input class="name" value="${esc(key)}"></label>
 <label><span>Capability</span><select class="class">${options(classes,t.class)}</select></label>
 <label><span>Allowed directories</span><textarea rows="1" class="paths" ${['write_scoped','write'].includes(t.class)?'':'disabled'}>${esc((t.allow_paths||[]).join('\n'))}</textarea></label></div>
 <div class="row"><small>${esc([t.trust?'Trusted tool':'',t.local_stored_keys?'Stored keys: '+t.local_stored_keys.join(', '):'',t.path_keys?'Path keys: '+t.path_keys.join(', '):''].filter(Boolean).join(' · '))}</small><button class="link remove" aria-label="Remove ${esc(key)}" title="Remove tool">${icon("trash",15)}</button></div></div>`).join('')}`;
 reviewControls();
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
 if(page==='Policy simulator')return simulationPage();
 if(page==='Approvals')return approvalPage();
 if(page==='Session explorer'){explorePage();return}
 if(page==='Security insights'){insightsPage();return}
 if(page==='Settings'){settingsPage();return}
 if(page==='Policy history'){historyPage();return}
 if(page==='Policy editor'){editor();return}
 if(page==='Setup'){onboard();return}
 activity();
}
async function start(){
 await loadPreferences();
 config=await request('status');
 $('#join').disabled=false;$('#version').textContent='Guard · '+config.version;
 watched=config.canWatch?safeSessionGet('watch')||'':'';
 const landing=consolePrefs.landing||'Overview';
 if(landing==='Session explorer')openExplorer();else navigate(landing);
 await load(config.follow?'follow':watched?'watch':'example');
 setInterval(()=>{if(page==='Setup'&&!document.hidden)refreshRuntime();if(['watch','follow'].includes(source)&&!document.hidden)load(source)},5000);
}
start().catch(e=>{notice(e.message);$('#status').textContent='Disconnected';if(!page||page==='Overview')navigate('Overview')});
