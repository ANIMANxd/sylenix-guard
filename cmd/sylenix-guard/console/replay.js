// SPDX-License-Identifier: Apache-2.0
'use strict';

// Read-only playback over the visible, verified projection. No tool dispatch.
let timeline=[], cursor=-1, playbackTimer;
const traceTone=r=>shadow(r)?'shadow':r.Decision==='deny'?'blocked':'allowed';
function playLabel(){
 const playing=!!playbackTimer;
 $('#playTrace').innerHTML='<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="'+
 (playing?'M3 2h4v12H3zM10 2h4v12h-4z':'M4 2L14 8 4 14Z')+'"/></svg>'+
 (playing?'Pause':cursor>=0&&cursor<timeline.length-1?'Resume':'Replay');
}
function pausePlayback(){
 clearTimeout(playbackTimer);playbackTimer=null;
 playLabel();
}
function resetPlayback(){
 pausePlayback();timeline=[];
 $('#decisionPane').textContent='No matching calls.';
 $('#callLine').replaceChildren();
 $('#followUp').hidden=true;$('#followUp').onclick=null;cursor=-1;
 $('#playback').hidden=true;
 $('#traceSteps').replaceChildren();$('#inspectTrace').replaceChildren();
 $('#tracePosition').textContent='';
 $('#graph').removeAttribute('data-tone');
 all('.traced,.travel,.currentCall').forEach(el=>el.classList.remove('traced','travel','currentCall'));
}
function selectDecision(index,animate=true){
 const r=timeline[index];
 if(!r)return;
 cursor=index;
 const tone=traceTone(r),graph=$('#graph');
 const dots=$('#traceSteps').children;
 for(let i=0;i<dots.length;i++){
  dots[i].setAttribute('aria-pressed',String(i===index));
  dots[i].tabIndex=i===index?0:-1;
 }
 $('#tracePosition').textContent=(index+1)+' / '+timeline.length;
 $('#inspectTrace').innerHTML='<code>'+esc(describe(r))+'</code>'+outcome(r)+icon('next',13);
 $('#inspectTrace').title='#'+r.Seq+' · '+formatDateTime(r.Time)+' · '+(r.Rule||label(r)[0]);
 all('.currentCall,.traced,.travel').forEach(el=>el.classList.remove('currentCall','traced','travel'));
 const row=$('#rows [data-id="'+r.Seq+'"]');
 if(row&&animate)row.classList.add('currentCall');
 if(page==='Overview'){
  const route=groups.findIndex(g=>g[2](r));
  graph.dataset.tone=tone;
  inspectDecision($('#decisionPane'),r,true);
  for(const el of all('#callLine button')){
   const active=Number(el.dataset.step)===index;
   el.setAttribute('aria-pressed',String(active));
   if(active&&!$('#callLine').hidden){
    const line=$('#callLine');
    if(el.offsetTop<line.scrollTop||el.offsetTop+el.offsetHeight>line.scrollTop+line.clientHeight)line.scrollTop=el.offsetTop-line.clientHeight/2;
   }
  }
  const paths=all('.pulsePath');
  if(animate)graph.getBoundingClientRect();
  for(const i of route<0?[0]:[0,route+1]){
   paths[i]?.classList.add('traced');
   if(animate)paths[i]?.classList.add('travel');
  }
  all('.end')[route]?.classList.add('traced');
 }
 playLabel();
}
function advancePlayback(){
 if(document.hidden||$('dialog[open]'))return pausePlayback();
 const next=cursor+1;
 if(next<timeline.length-1)playbackTimer=setTimeout(advancePlayback,1450);
 else playbackTimer=null;
 selectDecision(next);
}
function mountPlayback(list){
 resetPlayback();
 const eligible=list.filter(r=>choices.has(r.Decision)&&r.Event!=='approval');
 timeline=eligible.slice(0,32).reverse();
 $('#playTrace').title='Replay '+(eligible.length>32?'the latest 32':'these')+' recorded decisions, oldest first';
 $('#tracePosition').title=timeline.length+' of '+eligible.length+' matching decisions';
 if(page==='Overview'){
  $('#callLine').innerHTML=timeline.map((r,i)=>`<button data-step="${i}"><time>${esc(time(r))}</time><code>${esc(describe(r))}</code>${outcome(r)}</button>`).join('')||'<p>No matching calls.</p>';
  all('#callLine button').forEach(el=>el.onclick=()=>{pausePlayback();selectDecision(Number(el.dataset.step))});
 }
 if(!timeline.length)return;
 const bar=$('#playback'),steps=$('#traceSteps');
 $(monitoring()?'#monitor':'#map').append(bar);bar.hidden=false;
 bar.setAttribute('aria-label','Latest '+timeline.length+' recorded decisions, oldest first');
 steps.innerHTML=timeline.map((r,i)=>{
  const title='#'+r.Seq+' · '+describe(r)+' · '+label(r)[0]+' · '+time(r);
  return '<button data-tone="'+traceTone(r)+'" aria-label="'+esc(title)+'" title="'+esc(title)+'"></button>';
 }).join('');
 [...steps.children].forEach((b,i)=>{
  b.onclick=()=>{pausePlayback();selectDecision(i)};
  b.onkeydown=e=>{
   const target={ArrowRight:i+1,ArrowLeft:i-1,Home:0,End:timeline.length-1}[e.key];
   if(target===undefined)return;
   e.preventDefault();
   if(steps.children[target]){pausePlayback();selectDecision(target);steps.children[target].focus()}
  };
 });
 $('#playTrace').onclick=()=>{
  if(playbackTimer)return pausePlayback();
  if(cursor===timeline.length-1)cursor=-1;
  advancePlayback();
 };
 $('#inspectTrace').onclick=()=>panel(timeline[cursor]);
 selectDecision(timeline.length-1,false);
 // Link a visible event to its route without taking control during replay.
 for(const row of all('#rows [data-id]')){
  const index=timeline.findIndex(r=>r.Seq===Number(row.dataset.id));
  if(index<0)continue;
  const trace=()=>{
   if(!playbackTimer&&index!==cursor&&row.isConnected&&!$('dialog[open]'))selectDecision(index);
  };
  row.onfocus=trace;
  if(matchMedia('(hover:hover)').matches)row.onmouseenter=trace;
 }
}
function showArrivals(previous){
 if(!monitoring()&&page!=='Overview')return;
 for(const el of all('#rows [data-id]')){
  if(Number(el.dataset.id)>previous)el.classList.add('arrival');
 }
 if(timeline.length&&timeline.at(-1).Seq>previous)selectDecision(timeline.length-1);
}
document.addEventListener('visibilitychange',()=>{if(document.hidden)pausePlayback()});


function setTimeline(active){
 $('#graph').hidden=active;$('#callLine').hidden=!active;
 $('#mapMode').setAttribute('aria-pressed',String(!active));
 $('#lineMode').setAttribute('aria-pressed',String(active));
}
document.querySelector('#mapMode').onclick=()=>setTimeline(false);
document.querySelector('#lineMode').onclick=()=>{setTimeline(true);selectDecision(cursor,false)};

function inspectDecision(box,r,home=false){
 const flags=[r.Tainted?'Tainted':'',r.Confidential?'Confidential':''].filter(Boolean);
 const decision=choices.has(r.Decision)&&r.Event!=='approval';
 const denied=r.Decision==='deny';
 const heading=r.Rule==='EGRESS_TARGET'&&denied?'External delivery blocked':
  r.Event==='ingest'?'Tool result recorded':decision?(shadow(r)?label(r)[0]:'Call '+label(r)[0].toLowerCase()):r.Event;
 const reason=ruleNotes.get(r.Rule)||(r.Decision==='allow'?'Guard permitted the call. Check the downstream service to confirm execution.':
  r.Event==='ingest'?'Guard recorded the result without retaining its contents.':'See the recorded rule and session flags below.');
 const fields=[['Tool',describe(r)],['Capability',capability(r)],['Rule',r.Rule||'None recorded'],['State',flags.join(' · ')||'No flags recorded']];
 const related=home&&r.Session?checks.filter(x=>x.Seq!==r.Seq&&x.Session===r.Session&&x.Decision==='deny'&&x.Event!=='approval'):[];
 box.innerHTML=`<div class="paneTop">Decision details <code>#${r.Seq}</code></div>
 <div class="paneBody"><div class="paneMeta">${outcome(r)}<time>${esc(time(r))}</time></div>
 <h2>${esc(heading)}</h2><p>${shadow(r)?'Observe only. Guard did not enforce this decision. ':''}${esc(reason)}</p>
 <dl>${fields.map(([k,v])=>'<div><dt>'+k+'</dt><dd>'+esc(v)+'</dd></div>').join('')}</dl>
 ${related.length?`<button class="related">Also blocked in this session · #${related[0].Seq}<code>${esc(describe(related[0]))} →</code></button>`:''}
 <div class="paneActions"><button class="forward">${home?'Investigate session':decision&&r.Tool?'Review policy':'View tool access'} ${icon('arrow')}</button>
 <button class="secondary">${home?'View tool access':'Event details'}</button></div></div>`;
 if(related.length)box.querySelector('.related').onclick=()=>panel(related[0]);
 box.querySelector('.forward').onclick=()=>{
  if(home)openExplorer(r.Session||'unassigned',r.Seq);
  else if(decision&&r.Tool)beginReview(r);
  else navigate('Tool access');
 };
 box.querySelector('.secondary').onclick=()=>home?navigate('Tool access'):panel(r);
 if(!home)return;
 const next=$('#followUp');
 next.hidden=false;
 const review=decision&&r.Tool;
 next.innerHTML=`<i>${icon(review?'tools':'plug')}</i><span>${review?'Review '+esc(r.Tool)+' in Policy editor':'Connect your own agent'}<small>${review?'Inspect the permission and compare a draft change with synthetic calls.':'Set up a local audit source.'}</small></span>${icon('arrow')}`;
 next.onclick=()=>review?beginReview(r):navigate('Setup');
}

let review=null;
function clearReview(){
 review=null;
 $('.reviewTarget')?.classList.remove('reviewTarget');
 $('#reviewGuide')?.remove();
}
function beginReview(r){
 review={event:r,sample:sample(),watch:watched};
 navigate('Policy editor');
}
function reviewControls(){
 $('#reviewGuide')?.remove();
 if(!review)return;
 const r=review.event;
 const field=[...all('#controls .name')].find(el=>el.value===r.Tool);
 const pinned=review.before;
 const matched=pinned?.server===server;
 $('#controls').insertAdjacentHTML('beforebegin',`<section id="reviewGuide">
 <b>Review #${r.Seq} · ${esc(r.Tool)}</b> ${outcome(r)}
 <p>${esc(ruleNotes.get(r.Rule)||r.Rule||'Check the recorded capability.')} ${review.sample?'Sample trace · Use the email example only with a local draft writer. ':''}The audit does not identify the active policy. Confirm the server or import its policy.</p>
 <p>${field?'Tool name found':'Tool unmapped'} in <code>${esc(server)}</code>. ${pinned?'Comparison pinned to the draft for '+esc(pinned.server)+'.':''}</p>
 ${review.sample&&server!=='email-ops-agent'?'<button id="loadEmail">Load email example</button>':''}
 <button id="pinBefore">${pinned?'Replace comparison baseline':'Use current draft as baseline'}</button>
 ${field?'<button id="focusTool">Jump to tool ↓</button>':''}
 ${matched?'<button id="compareReview">Test changes →</button>':''}
 <button id="endReview">End review</button></section>`);
 if($('#loadEmail'))$('#loadEmail').onclick=()=>{
  if(text!==JSON.stringify(starter,null,2)&&!confirm('Replace your current draft with a synthetic email policy? Save any edits first.'))return;
  server='email-ops-agent';
  text=JSON.stringify({version:1,approval:'deny',servers:{[server]:{tools:{
   list_messages:{class:'read_untrusted'},get_message:{class:'read_untrusted'},
   download_attachment:{class:'write_scoped',allow_paths:['attachments']},
   create_draft:{class:'write_scoped',allow_paths:['drafts'],local_stored_keys:['to']},
   send_email:{class:'write_high_impact'},forward_email:{class:'write_high_impact'}
  }}}},null,2);
  review.before=null;
  editor();
 };
 $('#pinBefore').onclick=()=>{
  review.before={raw:text,server,policy:JSON.parse(JSON.stringify(draft))};
  reviewControls();
 };
 if(field){
  field.closest('.editor').classList.add('reviewTarget');
  $('#focusTool').onclick=()=>{field.focus();field.scrollIntoView({block:'center'})};
 }
 if(matched)$('#compareReview').onclick=testReview;
 $('#endReview').onclick=()=>{clearReview();$('.reviewTarget')?.classList.remove('reviewTarget')};
}
function testReview(){
 if(review)simulationSeed=review.event;
 navigate('Policy simulator');
}
