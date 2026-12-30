// SPDX-License-Identifier: Apache-2.0
'use strict';

// Version contents come only from validated snapshots. Every asynchronous
// view checks that its own controls are still mounted before replacing them.
let preferredVersion='';
async function saveVersion(){
 const button=$('#saveVersion'), feedback=$('#feedback'), snapshot=text;
 button.disabled=true;
 try{
  const {id}=await request('versions/save',snapshot);
  if(!button.isConnected)return;
  preferredVersion=id;
  feedback.className='muted';
  feedback.textContent='Saved '+id.slice(0,12)+' locally.'+(snapshot===text?'':' Newer edits are still unsaved.');
  if(snapshot===text)navigate('Policy history');
 }catch(e){feedback.className='error';feedback.textContent=e.message}
 finally{button.disabled=false}
}
function changes(before,after,path=[],out=[]){
 const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
 if(before===undefined&&object(after)&&Object.keys(after).length)before={};
 if(after===undefined&&object(before)&&Object.keys(before).length)after={};
 if(object(before)&&object(after)){
  for(const k of new Set([...Object.keys(before),...Object.keys(after)])){
   changes(Object.hasOwn(before,k)?before[k]:undefined,Object.hasOwn(after,k)?after[k]:undefined,[...path,k],out);
  }
 }else if(JSON.stringify(before)!==JSON.stringify(after)){
  out.push({path:path.map(k=>k.replaceAll('~','~0').replaceAll('/','~1')).join('/'),before,after});
 }
 return out;
}
function diffHTML(oldPolicy,newPolicy){
 const diff=changes(oldPolicy,newPolicy);
 const cell=v=>v===undefined?'<span class="muted">Absent</span>':esc(JSON.stringify(v));
 if(!diff.length)return '<p class="muted">No structural changes.</p>';
 return `<div class="diff"><div><strong>${diff.length} change${diff.length===1?'':'s'}</strong><strong>Before</strong><strong>After</strong></div>`+
 diff.map(d=>`<div><code>${esc(d.path)}</code><code class="before">${cell(d.before)}</code><code class="after">${cell(d.after)}</code></div>`).join('')+'</div>';
}
async function fileDigest(bytes){
 const hash=await crypto.subtle.digest('SHA-256',bytes);
 return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
}
async function readVersion(id){
 const {raw}=await request('versions/read',id);
 const actual=await fileDigest(new TextEncoder().encode(raw));
 if(actual!==id)throw Error('Revision fingerprint mismatch.');
 return {raw,policy:JSON.parse(raw)};
}
function downloadPolicy(raw,name){
 const a=document.createElement('a');
 a.href=URL.createObjectURL(new Blob([raw],{type:'application/json'}));
 a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
}
async function historyPage(){
 view.innerHTML=title('Policy history','Saved on this machine. Restoring a version changes only your draft.')+
 '<div class="row"><button id="editPolicy">← Policy editor</button><button id="reloadHistory">Refresh</button></div><div id="history"><p class="empty">Loading versions…</p></div>';
 const box=$('#history');
 $('#editPolicy').onclick=()=>navigate('Policy editor');
 $('#reloadHistory').onclick=historyPage;
 try{
  const revisions=await request('versions');
  if(!box.isConnected)return;
  if(!revisions.length){box.innerHTML=`<div class="quietState">${icon('history',24)}<h2>No saved versions</h2><p>Save a policy version to compare changes and restore earlier drafts.</p><button class="primary" id="firstVersion">Open policy editor ${icon('arrow',14)}</button></div>`;$('#firstVersion').onclick=()=>navigate('Policy editor');return}
  const options=revisions.map(v=>`<option value="${v.ID}">${esc(formatDateTime(v.Saved))} · ${v.ID.slice(0,10)}</option>`).join('');
  box.innerHTML=`<div class="card pad"><div class="row"><h2>Compare versions</h2><small>${revisions.length} saved</small></div>
   <div class="revisionRail" aria-label="Recent saved versions">${revisions.slice(0,6).map((v,i)=>`<button data-version-index="${i}"><code>${v.ID.slice(0,10)}</code><small>${esc(formatDateTime(v.Saved))}</small></button>`).join('')}</div>
   <div class="form"><label>Before<select id="fromRev"><option value="">Empty policy</option>${options}</select></label>
   <label>After<select id="toRev">${options}<option value="draft">Current editor draft</option></select></label></div>
   <div id="comparison"></div></div>
   <div id="handoff" class="card pad" hidden></div>`;
  const from=$('#fromRev'),to=$('#toRev'),comparison=$('#comparison'),handoff=$('#handoff');
  const index=Math.max(0,revisions.findIndex(r=>r.ID===preferredVersion));
  to.value=revisions[index].ID;
  from.value=revisions[index+1]?.ID||'';
  let serial=0;
  async function compare(){
   const ticket=++serial, id=to.value;
   all('[data-version-index]').forEach(el=>el.setAttribute('aria-pressed',String(revisions[el.dataset.versionIndex].ID===id)));
   handoff.hidden=true;handoff.replaceChildren();
   comparison.textContent='Checking versions…';
   try{
    const [before,after]=await Promise.all([from.value?readVersion(from.value):{policy:{}},
     id==='draft'?request('policy',text).then(policy=>({policy})):readVersion(id)]);
    if(ticket!==serial||!box.isConnected)return;
    comparison.innerHTML=diffHTML(before.policy,after.policy);
    if(id==='draft'){comparison.insertAdjacentHTML('beforeend','<p>Save this draft in the editor before preparing a deployment.</p>');return}
    preferredVersion=id;
    const servers=Object.keys(after.policy.servers||{});
    const tools=Object.values(after.policy.servers||{}).reduce((n,s)=>n+Object.keys(s.tools||{}).length,0);
    handoff.hidden=false;
    handoff.innerHTML=`<div class="row"><h2>Selected version · ${id.slice(0,10)}</h2><button id="restore">Restore to editor</button></div>
    <p>${esc(servers.join(', '))} · ${tools} tool${tools===1?'':'s'} · Approval channel ${esc(after.policy.approval||'default')}</p>
    <details><summary>Validated JSON</summary><pre>${esc(JSON.stringify(after.policy,null,2))}</pre></details>
    <h3>Deployment handoff</h3>
    <p>Verify the policy against your actual tools. Keep your previous version, use your existing signing process and restart the intended instance. Confirm a fresh test decision in Live monitor.</p>
    <p>SHA-256 <code>${id}</code></p>
    <label><input type="checkbox" id="reviewed"> I reviewed this version and its permissions.</label>
    <div class="actions"><button id="release" class="primary" disabled>Export reviewed policy</button>
    <button id="checkCopy">Compare local file</button><input hidden type="file" id="policyCopy" accept=".json,.yaml,.yml"></div>
    <p role="status" id="releaseStatus">Unsigned JSON. No running policy will change.</p>
    <div id="copyResult" role="status"></div>`;
    const fileInput=$('#policyCopy'),result=$('#copyResult');
    $('#checkCopy').onclick=()=>fileInput.click();
    let requestNumber=0;
    fileInput.onchange=async()=>{
     const selected=fileInput.files[0];fileInput.value='';
     if(!selected)return;
     const number=++requestNumber;
     result.textContent='Checking file…';
     try{
      if(selected.size>262144)throw Error('Policy exceeds 256 KiB.');
      const [revision,other,digest]=await Promise.all([readVersion(id),request('policy',selected),selected.arrayBuffer().then(fileDigest)]);
      if(number!==requestNumber)return;
      if(digest===id)result.textContent='Exact file match. This does not verify the running instance.';
      else if(!changes(revision.policy,other).length)result.textContent='Matching policy fields, different file bytes. Verify signatures separately.';
      else result.innerHTML='<p>Saved version compared with selected file</p>'+diffHTML(revision.policy,other);
     }catch(e){if(number===requestNumber)result.textContent=e.message}
    };
    const status=$('#releaseStatus'),check=$('#reviewed'),release=$('#release');
    check.onchange=()=>release.disabled=!check.checked;
    $('#restore').onclick=async()=>{
     if(!confirm('Replace the current editor draft with this saved version? Unsaved edits will be lost.'))return;
     try{
      const revision=await readVersion(id);
      if(ticket!==serial||!box.isConnected)return;
      text=JSON.stringify(revision.policy,null,2);server='';navigate('Policy editor');
     }catch(e){status.textContent=e.message}
    };
    release.onclick=async()=>{
     if(!check.checked)return;
     release.disabled=true;
     try{
      const revision=await readVersion(id);
      if(ticket!==serial||!box.isConnected||!check.checked)return;
      const filename='guard-policy-'+id.slice(0,12)+'.json';
      exportForLaunch(revision.raw,revision.policy,filename,id,'Reviewed export');
      status.textContent='Run from the folder containing '+filename+'. ';
      const next=document.createElement('button');
      next.textContent='Continue to Connect agent →';next.id='connectReviewed';
      next.onclick=()=>navigate('Setup');status.append(next);
     }catch(e){status.textContent=e.message}
     finally{check.checked=false;release.disabled=true}
    };
   }catch(e){if(ticket===serial){comparison.textContent=e.message;handoff.hidden=true}}
  }
  all('[data-version-index]').forEach(el=>el.onclick=()=>{
   const i=Number(el.dataset.versionIndex);
   to.value=revisions[i].ID;from.value=revisions[i+1]?.ID||'';compare();
  });
  from.onchange=to.onchange=compare;
  await compare();
 }catch(e){box.textContent=e.message}
}

const explorer={id:'index',page:0,filter:'',query:'',serial:0,loading:false,dirty:false};
function openExplorer(id='index',target=0){
 explorer.target=target;explorer.selected=0;
 Object.assign(explorer,{id,page:0,filter:'',query:'',dirty:false});
 navigate('Session explorer');
}
function explorerChanged(error){
 if(page!=='Session explorer')return;
 if(error||!rows.length){
  explorer.serial++;explorer.loading=false;explorer.dirty=false;
  view.innerHTML='<p class="empty">No verified session data available.</p>';
  return;
 }
 if(explorer.loading){explorer.dirty=true;return}
 explore();
}
function explorePage(){
 view.innerHTML=title('Session explorer','Explore the full verified audit in event order. Session labels are temporary.')+
 '<div class="row"><button id="sessionIndex">All sessions</button><button id="refreshTrace">Refresh</button></div><div id="traceBody"></div>';
 $('#sessionIndex').onclick=()=>openExplorer();
 $('#refreshTrace').onclick=explore;
 explore();
}
async function explore(){
 if(!$('#traceBody'))return explorePage();
 const body=$('#traceBody'), serial=++explorer.serial;
 const {id,filter:outcomeFilter,page:offset}=explorer;
 explorer.loading=true;
 const opened=new Set([...body.querySelectorAll('details[open]')].map(el=>el.dataset.seq));
 if(!body.childElementCount)body.textContent='Verifying audit…';
 try{
  if(!source||!rows.length)throw Error('No verified events. Connect an agent or open an audit.');
  const data=await request(source,source==='watch'?watched:source==='verify'?file:'',true,
    {'X-Explore':id,'X-Page':String(offset),'X-Outcome':outcomeFilter,...(explorer.target?{'X-Event':String(explorer.target)}:{})});
  if(serial!==explorer.serial||!body.isConnected)return;
  if(data.waiting||!data.sessions?.length)throw Error('No matching session in the verified audit.');
  if(id==='index'){
   const currentSearch=document.activeElement===body.querySelector('#sessionSearch');
   const position=currentSearch?document.activeElement.selectionStart:0;
   renderIndex(body,data);
   if(currentSearch){const input=$('#sessionSearch');input.focus();input.setSelectionRange(position,position)}
  }else{
   if(offset>0&&data.total<=offset*data.pageSize){explorer.page=0;explorer.dirty=true;return}
   explorer.page=data.page;
   renderTrace(body,data);
   explorer.target=0;
   body.querySelectorAll('details').forEach(el=>el.open=opened.has(el.dataset.seq));
  }
 }catch(e){
  if(serial===explorer.serial&&body.isConnected){body.replaceChildren();body.textContent=e.message}
 }finally{
  if(serial===explorer.serial){
   explorer.loading=false;
   if(explorer.dirty&&body.isConnected){explorer.dirty=false;explore()}
  }
 }
}
const fullTime=value=>formatDateTime(value);
function traceLabel(s){return s.ID==='unassigned'?'Unassigned events':sessionName(s.ID)}
function renderIndex(body,data){
 body.innerHTML=`<div class="card pad"><div class="row"><h2>${data.count} audit events</h2>
 <input id="sessionSearch" type="search" placeholder="Session label or last tool" aria-label="Search sessions"></div>
 <p class="muted">Records without identifiers appear under Unassigned events. They may come from different sessions.</p>
 ${data.limited?'<p class="error">Showing the first 4,096 session groups only.</p>':''}
 <div id="indexed"></div></div>`;
 const field=$('#sessionSearch');
 field.value=explorer.query;
 function list(){
  explorer.query=field.value;
  const q=field.value.trim().toLowerCase();
  const matches=data.sessions.filter(s=>[s.ID,traceLabel(s),s.LastTool].join(' ').toLowerCase().includes(q));
  $('#indexed').innerHTML=matches.map(s=>`<button class="traceGroup" data-group="${s.ID}">
   <span><code>${traceLabel(s)}</code><small>${esc(fullTime(s.Last))}</small></span>
   <span>${s.Events} events<small>${esc(s.LastTool||'No tool recorded')}</small></span>
   <span class="${s.Blocked?'bad':''}">${s.Blocked} blocked<small>${s.Shadow} would block</small>${ratioBar(s.Blocked,s.Allowed+s.Blocked)}</span>${icon('next',14)}</button>`).join('')||'<p>No matching sessions.</p>';
  all('[data-group]').forEach(b=>b.onclick=()=>openExplorer(b.dataset.group));
 }
 field.oninput=list;list();
}
function renderTrace(body,data){
 const s=data.sessions[0],start=explorer.page*data.pageSize;
 const filters=[['','All events'],['changes','State changes'],['deny','Blocked'],['allow','Allowed'],['observe','Observed'],['would block','Would block'],['ingest','Tool results']];
 const assigned=s.ID!=='unassigned';
 const first=(seq,label)=>seq?`<span>First ${label} flag <code>#${seq}</code></span>`:'';
 body.innerHTML=`<div class="card pad">
  <div class="row"><h2>${traceLabel(s)}</h2><select id="traceFilter" aria-label="Filter session events">${filters.filter(([k])=>assigned||k!=='changes').map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></div>
  <p class="muted">${esc(fullTime(s.First))} – ${esc(fullTime(s.Last))}</p>
  <div class="traceStats"><span>${s.Events} events</span><span>${s.Allowed} allowed</span><span class="${s.Blocked?'bad':''}">${s.Blocked} blocked</span><span>${s.Shadow} would block</span></div>
  ${assigned?`<div class="traceStats">${first(s.TaintAt,'taint')}${first(s.ConfidentialAt,'confidential')}</div>`:'<p>These records lack a session label. No shared state is inferred.</p>'}
  <div class="traceList">${data.events.map(r=>{
   const tags=[r.TaintChange?'Became tainted':r.Tainted?'Tainted':'',r.ConfidentialChange?'Became confidential':r.Confidential?'Confidential':''].filter(Boolean);
   return `<details class="traceEvent" data-tone="${choices.has(r.Decision)?traceTone(r):'neutral'}" data-seq="${r.Seq}"><summary><code>#${r.Seq}</code><span><code>${esc(describe(r))}</code><small>${esc(tags.join(' · ')||r.Event)}</small></span>
    <code class="traceRule">${esc(r.Rule||'—')}</code>${outcome(r)}<time>${esc(time(r))}</time></summary>
    <div><p>${esc(fullTime(r.Time))} · ${esc(r.Event)} · Capability ${esc(capability(r))}</p>
    <p>${esc(r.Rule||'No rule recorded')} ${esc(ruleNotes.get(r.Rule)||'')}</p>
    ${shadow(r)?'<p>Observe mode only. This event did not enforce a block.</p>':''}</div></details>`;
  }).join('')||'<p>No matching events.</p>'}</div>
  <div class="row"><small>${data.total?start+1:0}–${start+data.events.length} of ${data.total}</small>
  <div class="actions"><button id="earlier" ${!start?'disabled':''}>Earlier</button><button id="later" ${start+data.events.length>=data.total?'disabled':''}>Later</button></div></div></div>`;
 if(data.events.length){
  const wrap=document.createElement('div');
  wrap.className='sessionDesk';
  wrap.append(body.firstElementChild);
  const box=document.createElement('section');box.className='inspector';
  wrap.append(box);body.append(wrap);
  const nodes=[...body.querySelectorAll('.traceEvent')];
  function choose(i){
   explorer.selected=data.events[i].Seq;
   nodes.forEach((n,j)=>n.classList.toggle('focusEvent',i===j));
   inspectDecision(box,data.events[i]);
  }
  nodes.forEach((n,i)=>n.querySelector('summary').onclick=()=>choose(i));
  const selected=data.events.findIndex(r=>r.Seq===(explorer.target||explorer.selected));
  choose(selected>=0?selected:data.events.length-1);
  if(explorer.target&&selected>5)nodes[selected].scrollIntoView({block:'center'});
 }
 const field=$('#traceFilter');field.value=explorer.filter;
 field.onchange=()=>{explorer.filter=field.value;explorer.page=0;explore()};
 $('#earlier').onclick=()=>{if(explorer.loading)return;explorer.page--;explore();body.scrollIntoView()};
 $('#later').onclick=()=>{if(explorer.loading)return;explorer.page++;explore();body.scrollIntoView()};
}
