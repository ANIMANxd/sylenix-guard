// SPDX-License-Identifier: Apache-2.0
'use strict';
const monitoring=()=>page==='Live monitor';
const following=()=>source==='follow'||source==='watch';
let focusSession='', pollState='', lastChecked=0, lastCount=0, lastSource='', newRecords=0;
const sessionName=id=>id?'Session '+id.slice(0,10):'Unassigned';
const utc=value=>formatTime(value);
function recordPoll(mode,data,error){
 const identity=mode==='watch'?mode+'/'+watched:mode;
 const reset=identity!==lastSource||mode==='verify'||error||data.waiting||data.count<lastCount;
 if(reset)focusSession='';
 newRecords=reset||pollState!=='following'?0:Math.max(0,data.count-lastCount);
 lastSource=identity;
 lastCount=data.count;
 lastChecked=Date.now();
 pollState=error?'unavailable':data.waiting?'waiting':following()?'following':'snapshot';
}
function paintStatus(){
 if(!monitoring())return;
 const state=$('#watchState');
 const stale=following()&&Date.now()-lastChecked>15000;
 const failed=pollState==='unavailable';
 state.className=failed?'bad':stale?'stale':pollState==='following'?'ok':'';
 state.textContent=failed?'Audit unavailable':!pollState?'Connecting…':stale?'Refresh overdue':
   pollState==='waiting'?'Waiting for audit':sample()?'Sample trace':following()?'Following audit':'Imported snapshot';
 $('#watchTime').textContent=lastChecked?(failed?'Last attempt ':'Last check ')+utc(lastChecked):'';
 const stamp=Date.parse(rows[0]?.Time);
 $('#lastRecord').textContent=Number.isFinite(stamp)?'Latest event '+formatDateTime(stamp):'';
 $('#primary').disabled=busy;
 const summary=$('#windowSize');
 if(summary)summary.textContent='Latest '+rows.length+' of '+count+' events'+(newRecords?' · '+newRecords+' new since last check':'');
}
function showMonitor(){
 $('#monitor').hidden=!monitoring();
 if(!monitoring())return;
 $('#heading').textContent='Live monitor';
 $('#subtitle').textContent=following()?
  (source==='watch'?watched+' · ':'')+'Checks the audit every 5 seconds while visible. A quiet audit cannot confirm agent health.':
  'Static view. Connect an agent or launch with --audit for automatic updates.';
 $('#primary').textContent=following()?'Refresh now':'Connect agent';
 $('#primary').onclick=()=>following()?load(source,true):navigate('Setup');
 paintStatus();
 const sessions=new Map();
 for(const r of rows){
  const id=r.Session||'unassigned';
  if(!sessions.has(id))sessions.set(id,[]);
  sessions.get(id).push(r);
 }
 const selected=sessions.get(focusSession);
 if(!selected)focusSession='';
 const box=$('#sessions');
 const scroll=box.scrollTop;
 const total=rows.length;
 if(selected){
  const latest=selected[0];
  const flags=latest.Session?[latest.Tainted?'Tainted':'',latest.Confidential?'Confidential':''].filter(Boolean):[];
  box.innerHTML=`<div class="sessionbar"><button id="backSessions">← All events</button><code>${sessionName(latest.Session)}</code><span>${flags.join(' · ')||'No flags recorded'}</span></div>`;
  $('#backSessions').onclick=()=>selectSession('');
 }else if(!total){
  box.innerHTML='<p class="empty">No verified events to display.</p>';
 }else if(sessions.size===1&&sessions.has('unassigned')){
  box.innerHTML='<p class="empty">These records have no session IDs. Events are shown individually.</p>';
 }else{
  box.innerHTML='<div class="sessionbar"><h2>Sessions</h2><span id="windowSize"></span></div>'+
  [...sessions].map(([id,events])=>{
   const latest=events[0];
   const denied=events.filter(r=>r.Decision==='deny').length;
   return `<button class="sessionline" data-session="${id}"><code>${sessionName(latest.Session)}</code><span>${events.length} event${events.length===1?'':'s'}</span><span class="${denied?'bad':'muted'}">${denied} blocked</span><time>${esc(time(latest))}</time>${icon('next',14)}</button>`;
  }).join('');
  all('[data-session]').forEach(b=>b.onclick=()=>selectSession(b.dataset.session));
 }
 box.scrollTop=scroll;
 paintStatus();
 $('#feedName').textContent=selected?'Session events':'Recent events';
}
function selectSession(id){
 focusSession=id;filter='';
 showMonitor();draw();
}
function sessionEvents(){
 return focusSession?rows.filter(r=>(r.Session||'unassigned')===focusSession):rows;
}
function sessionNotes(r){
 if(!r.Session)return 'No session ID';
 const prior=rows.find(x=>x.Seq<r.Seq&&x.Session===r.Session);
 const notes=[];
 if(r.Tainted)notes.push(prior&&!prior.Tainted?'Became tainted':'Tainted');
 if(r.Confidential)notes.push(prior&&!prior.Confidential?'Became confidential':'Confidential');
 return notes.join(' · ')||'No flags';
}
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden&&following())load(source);
});
setInterval(paintStatus,3000);
