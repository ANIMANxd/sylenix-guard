// SPDX-License-Identifier: Apache-2.0
'use strict';

let simulationSeed, launchSimulation;
async function simulationPage(){
 const seed=simulationSeed;
 simulationSeed=null;
 const launch=launchSimulation;
 launchSimulation=null;
 const pinned=seed&&seed===review?.event&&!launch?review.before:null;
 const raw=launch?launch.raw:text;
 view.innerHTML=title('Policy simulator',launch?'Test the selected launch file and approval mode. No tools or reviewers are contacted.':'Test the current draft with synthetic calls. Nothing runs against your agent.')+`
 <div class="card pad"><div class="row"><h2>Sidecar · enforce</h2><button id="simEdit">Edit draft →</button></div>
 <div id="simBody" aria-live="polite">Checking draft…</div></div>`;
 if(launch)$('#simEdit').textContent='Back to launch →';
 $('#simEdit').onclick=()=>navigate(launch?'Setup':'Policy editor');
 const body=$('#simBody');
 let draft;
 try{draft=await request('policy',raw)}catch(e){body.textContent=e.message;return}
 if(!body.isConnected)return;
 const names=Object.keys(draft.servers||{});
 if(!names.length||draft.approval==='dialog'){
  body.textContent='Choose deny or webhook and define a server in the policy editor. Dialog is MCP only.';return
 }
 body.innerHTML=`<div class="form"><label>${launch?"Launch":"Draft"} server<select id="simServer">${names.map(n=>`<option>${esc(n)}</option>`).join('')}</select></label>
 <label>Compare with<select id="baseline"><option value="">${launch?"Launch only":"Draft only"}</option></select></label></div>
 <div class="row"><label>Starting state <select id="simState"><option>Clean</option><option>Tainted</option><option>Confidential + tainted</option></select></label>
 <span class="muted">${launch?'File':'Draft'} · ${esc(draft.approval||'deny')} · Effective approval · ${esc(launch?.channel||draft.approval||'deny')}</span></div>
 <p class="muted">${launch?esc(launch.filename)+' · '+esc(launch.digest.slice(0,12))+' · Simulation uses the selected file. ':''}${seed?'Original rule '+esc(seed.Rule||'unknown')+'. Draft policy may differ. ':''}${seed?`Event #${seed.Seq} supplies the tool and available flags only. Verify state and enter synthetic arguments. `:''}Use synthetic JSON only. Ingest assumes a successful, untrusted result for an allowed call, subject to tool trust. No approval is granted.</p>
 <datalist id="simTools"></datalist><div id="steps"></div>
 <div class="row"><div class="actions"><button id="addStep">+ Add call</button><button id="exampleSteps">Load example</button></div>
 <button id="runSim" class="primary">Run simulation</button></div>
 <p role="status" id="simStatus"></p></div>`;
 const list=$('#steps'),srv=$('#simServer'),state=$('#simState'),baseline=$('#baseline'),status=$('#simStatus');
 if(launch){srv.value=launch.name;srv.disabled=true;baseline.closest('label').hidden=true}
 else if(names.includes(server))srv.value=server;
 if(pinned&&pinned.server===srv.value)baseline.add(new Option('Before edits · '+pinned.server,'before',true,true));
 state.selectedIndex=seed?.Confidential?2:seed?.Tainted?1:0;
 let serial=0;
 function invalidate(){
  serial++;status.textContent='';body.querySelector('.saveTest')?.remove();
  list.querySelectorAll('output').forEach(o=>o.replaceChildren());
 }
 function tools(){
  const keys=Object.keys(draft.servers[srv.value].tools||{});
  $('#simTools').innerHTML=keys.map(t=>`<option value="${esc(t)}"></option>`).join('');
  $('#exampleSteps').hidden=!['get_ticket','save_note','send_email'].every(t=>keys.includes(t));
  return keys;
 }
 function number(){
  [...list.children].forEach((el,i)=>{
   el.querySelector('strong').textContent='Call '+(i+1);
   el.querySelector('button').disabled=list.children.length===1;
  });
  $('#addStep').disabled=list.children.length>=32;
 }
 function add(tool='',args='{}',ingest=false){
  invalidate();
  const el=document.createElement('section');el.className='simCall';
  el.innerHTML=`<div class="row"><strong></strong><label><input type="checkbox" ${ingest?'checked':''}> Ingest result</label><button>Remove</button></div>
  <div class="form"><label>Tool<input list="simTools" autocomplete="off" maxlength="160" spellcheck="false" value="${esc(tool)}"></label>
  <label>Arguments<textarea rows="1" autocomplete="off" spellcheck="false" placeholder="{}">${esc(args)}</textarea></label></div><output></output>`;
  el.querySelector('button').onclick=()=>{el.remove();number();invalidate()};
  list.append(el);number();
 }
 body.oninput=invalidate;
 srv.onchange=tools;
 $('#addStep').onclick=()=>add();
 $('#exampleSteps').onclick=()=>{
  list.replaceChildren();state.selectedIndex=0;
  add('get_ticket','{"id":"T-1"}',true);add('save_note','{"path":"notes/summary.txt"}');add('send_email');
 };
 const keys=tools();
 if(review?.sample&&seed===review.event&&!launch&&srv.value==='email-ops-agent'){
  $('#addStep').insertAdjacentHTML('afterend','<button id="emailTest">Test draft and delivery</button>');
  $('#emailTest').onclick=()=>{
   if(!confirm('Replace the call sequence with two synthetic email calls?'))return;
   list.replaceChildren();state.selectedIndex=1;
   add('create_draft','{"path":"drafts/reply.json","to":"client@example.test"}');
   add('send_email','{"to":"client@example.test"}');
  };
  srv.onchange=()=>{tools();$('#emailTest').hidden=srv.value!=='email-ops-agent'};
 }
 add(seed?.Tool||keys[0],seed?'':'{}');
 $('#runSim').onclick=async()=>{
  invalidate();
  const current=serial,els=[...list.children];
  try{
   const steps=els.map((el,i)=>{
    const tool=el.querySelector('[list]').value,args=el.querySelector('textarea').value;
    let obj;
    try{obj=JSON.parse(args)}catch{}
    if(!tool.trim()||!obj||typeof obj!=='object'||Array.isArray(obj))throw Error('Call '+(i+1)+' needs a tool name and a JSON object.');
    // Preserve duplicate keys for strict server validation.
    return `{"Tool":${JSON.stringify(tool)},"Ingest":${el.querySelector('[type=checkbox]').checked},"Arguments":${args}}`;
   });
   const run=policy=>request('simulate',`{"Approval":${JSON.stringify(launch?.channel||"")},"Policy":${JSON.stringify(policy)},"Server":${JSON.stringify(srv.value)},"Tainted":${state.selectedIndex>0},"Confidential":${state.selectedIndex===2},"Steps":[${steps.join(',')}]}`);
   status.textContent='Checking calls…';
   const now=await run(raw);
   if(current!==serial||!body.isConnected)return;
   const old=baseline.value==='before'?pinned:baseline.value?await readVersion(baseline.value):null;
   if(current!==serial||!body.isConnected)return;
   if(old&&!Object.hasOwn(old.policy.servers||{},srv.value))throw Error('Saved version has no matching server.');
   const before=old?await run(old.raw):null;
   if(current!==serial||!body.isConnected)return;
   const describeStep=r=>`<b class="${r.Decision==='deny'?'bad':r.Decision==='allow'?'ok':''}">${esc(r.Decision.replace('_',' '))}</b>${r.Rule?' · <code>'+esc(r.Rule)+'</code>':''} · ${r.Confidential?'Confidential + tainted':r.Tainted?'Tainted':'Clean'}${r.Ingested?' after ingest':''}${r.Mapped?'':' · Unmapped tool'}<div class="muted">${esc(r.Reason)}</div>`;
   els.forEach((el,i)=>{
    const out=el.querySelector('output');
    out.classList.toggle('comparePair',!!before);
    out.innerHTML=before?`<section><small>${old===pinned?'Before edits':'Saved version'}</small>${describeStep(before[i])}</section><section><small>Current draft</small>${describeStep(now[i])}</section>`:describeStep(now[i]);
   });
   if(!launch){
    body.insertAdjacentHTML('beforeend','<div class="saveTest"><p id="feedback">Save this policy locally for review. Simulation inputs are excluded.</p><button id="saveVersion">Save version →</button></div>');
    $('#saveVersion').onclick=()=>{if(text===raw)saveVersion();else invalidate()};
   }
   const changed=before?now.filter((r,i)=>r.Decision!==before[i].Decision).length:0;
   status.textContent=before?changed+' decision'+(changed===1?'':'s')+' changed from the comparison policy.':'Simulation complete.';
  }catch(e){if(current===serial)status.textContent=e.message}
 };
 try{
  if(!launch)for(const v of await request('versions'))baseline.add(new Option(formatDateTime(v.Saved)+' · '+v.ID.slice(0,10),v.ID));
 }catch{status.textContent='Saved versions unavailable. Draft simulation is available.'}
}

let approvalSerial=0;
function approvalPage(){
 view.innerHTML=title('Approvals','Review requests from the selected audit. Decisions stay with the configured reviewer.')+`
 <div class="card pad"><div class="row"><h2>Approval activity</h2><div class="actions"><button id="refreshApprovals">Refresh</button><button id="editChannel">Edit draft channel →</button></div></div>
 <div class="form"><label>Search<input type="search" id="approvalQuery" placeholder="Tool, session or channel"></label>
 <label>Outcome<select id="approvalStatus"><option>All</option><option>Unresolved</option><option>Granted</option><option>Denied</option></select></label></div>
 <div id="approvalTotals" class="muted" role="status"></div><div id="approvalRows"></div></div>
 <div class="card pad channelNote"><h2>Review channels</h2><p>Use the signed webhook for Sidecar or MCP, or the local dialog for MCP. Deny mode can block calls without asking a reviewer. Runtime flags may override the draft.</p>
 <p class="muted">Unresolved means no matching outcome in this audit window. Denied includes channel failures. A grant does not confirm execution.</p></div>`;
 $('#refreshApprovals').onclick=refreshApprovals;
 $('#editChannel').onclick=()=>{navigate('Policy editor');validate(false).then(()=>$('#approval')?.focus())};
 refreshApprovals();
}
async function refreshApprovals(){
 const serial=++approvalSerial,box=$('#approvalRows'),totals=$('#approvalTotals'),query=$('#approvalQuery'),filter=$('#approvalStatus');
 query.oninput=filter.onchange=null;
 box.replaceChildren();totals.textContent='Checking audit…';
 try{
  const data=rows.length?await request(source,source==='watch'?watched:source==='verify'?file:'',true,{'X-Explore':'approvals','X-Page':'0'}):{};
  if(serial!==approvalSerial||!box.isConnected)return;
  const items=(data.Items||[]).sort((a,b)=>b.Seq-a.Seq);
  totals.replaceChildren();
  if(items.length){
   if(data.Limited)totals.append('Latest 500 entries · ');
   for(const name of ['Unresolved','Granted','Denied']){
    const button=document.createElement('button');
    button.textContent=items.filter(r=>r.Status===name).length+' '+name.toLowerCase();
    button.dataset.status=name;
    button.onclick=()=>{filter.value=filter.value===name?'All':name;draw()};
    totals.append(button);
   }
  }else totals.textContent=(data.Limited?'Latest 500 entries · ':'')+['Unresolved','Granted','Denied'].map(s=>items.filter(r=>r.Status===s).length+' '+s.toLowerCase()).join('  ·  ');
  function draw(){
   totals.querySelectorAll('button').forEach(el=>el.setAttribute('aria-pressed',String(filter.value===el.dataset.status)));
   const visible=items.filter(r=>(filter.value==='All'||r.Status===filter.value)&&[r.Tool,r.Session,r.Channel].join(' ').toLowerCase().includes(query.value.toLowerCase().trim()));
   box.innerHTML=visible.map((r,i)=>{
    const ms=Date.parse(r.Time)-Date.parse(r.Requested);
    const delay=r.Status!=='Unresolved'&&ms>=0?' · '+ms+' ms':'';
    return `<div class="approvalLine"><div><code>${esc(r.Tool||'Unknown tool')}</code>
    <small>${esc(r.Channel||'Channel unavailable')} · #${r.Start&&r.Start!==r.Seq?r.Start+' → #':''}${r.Seq}${delay}</small></div>
    <div><b class="${r.Status==='Denied'?'bad':r.Status==='Granted'?'ok':''}">${esc(r.Status)}</b><small>${esc(formatDateTime(r.Time))}</small></div>
    ${r.Session?`<button data-approval="${i}">Session ${esc(r.Session.slice(0,6))} →</button>`:'<small>No session ID</small>'}</div>`;
   }).join('')||`<div class="quietState">${icon("shield",24)}<h2>${items.length?"No matches":"No requests to review"}</h2><p>${items.length?'No matching requests.':!rows.length?'No verified audit events available.':'No explicit approval requests or outcomes in this audit.'}</p></div>`;
   box.querySelectorAll('button').forEach(b=>b.onclick=()=>openExplorer(visible[b.dataset.approval].Session,visible[b.dataset.approval].Seq));
  }
  query.oninput=filter.onchange=draw;draw();
 }catch(e){if(serial===approvalSerial)totals.textContent=e.message}
}
