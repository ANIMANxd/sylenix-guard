// SPDX-License-Identifier: Apache-2.0
'use strict';

// A launch selection lasts only in this tab. It never proves process health.
let selectedLaunch=null, launchRevision=0;
function prepareLaunch(raw,policy,filename,digest,origin){
 const names=Object.keys(policy.servers||{}).filter(n=>simpleName.test(n));
 const name=names.includes(setup.name)?setup.name:names.length===1?names[0]:'';
 launchRevision++;
 comparisonFile=null;
 selectedLaunch={raw,policy,filename,digest,origin,names,name,channel:policy.approval==='webhook'?'':'deny'};
 setup.kind='sidecar';
 setup.name=name;
}
function exportForLaunch(raw,policy,filename,digest,origin){
 downloadPolicy(raw,filename);
 prepareLaunch(raw,policy,filename,digest,origin);
}
function launchControls(){
 const box=$('#launchControls'),item=selectedLaunch;
 if(!box)return;
 const agent=$('#agentName');
 agent.readOnly=!!item;
 if(item)agent.value=setup.name=item.name;
 box.innerHTML=(item?'<h2>Agent settings</h2>':'')+
 (item?'<p><strong>'+esc(item.filename)+'</strong> · '+esc(item.origin)+'</p>'+
 '<details><summary>Expected SHA-256</summary><code>'+esc(item.digest)+'</code></details>'+
 '<div class="form"><label>Policy server<select id="launchServer"><option value="">Select server</option>'+
 item.names.map(n=>'<option>'+esc(n)+'</option>').join('')+'</select></label>'+
 '<label>Launch approval<select id="launchChannel">'+
 (item.policy.approval==='webhook'?'<option value="">Choose how to launch</option><option value="webhook">Signed webhook</option><option value="deny">Deny-only test</option>':'<option value="deny">Deny</option>')+
 '</select></label></div><p id="launchHint" class="muted"></p>':
 '')+
 '<div class="actions"><input type="file" accept=".json,.yaml,.yml" id="launchFile" hidden><button id="chooseLaunch">'+
 (item?'Check file or renamed download':'Already have a Guard policy? Open file…')+'</button>'+
 (item?'<button id="clearLaunch">Change policy</button><button id="tryLaunch">Simulate launch</button>':'')+'</div>'+
 '<p id="launchProblem" class="error" role="alert"></p>';
 if(item?.origin==='Guided setup'){
  $('#launchServer').closest('.form').hidden=true;
 }
 $('#chooseLaunch').onclick=()=>$('#launchFile').click();
 $('#launchFile').onchange=async e=>{
  const file=e.target.files[0];e.target.value='';
  if(!file)return;
  const serial=++launchRevision;
  if(item)item.blocked=true;
  refresh();
  $('#launchProblem').textContent='Checking file…';
  try{
   if(file.size>262144)throw Error('Policy exceeds 256 KiB.');
   if(!/^[A-Za-z0-9_][A-Za-z0-9_ .()-]*\.(json|ya?ml)$/i.test(file.name))throw Error('Rename the file using letters, digits, spaces, underscores, parentheses, dots or hyphens.');
   const bytes=await file.arrayBuffer(),digest=await fileDigest(bytes);
   if(item&&digest!==item.digest)throw Error('File differs from the selected version. Choose the matching file or change policy.');
   const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
   const policy=await request('policy',raw);
   if(!e.target.isConnected||serial!==launchRevision)return;
   if(item){item.filename=file.name;item.blocked=false;item.origin='Exact file match'}
   else prepareLaunch(raw,policy,file.name,digest,'Selected local file');
   launchControls();refresh();
  }catch(err){if(serial===launchRevision&&e.target.isConnected)$('#launchProblem').textContent=err.message}
 };
 if(!item)return;
 $('#launchServer').value=item.name;
 $('#launchServer').onchange=e=>{
  stopPairing();agent.value=setup.name=item.name=e.target.value;refresh();
 };
 $('#launchChannel').value=item.channel;
 $('#launchChannel').onchange=e=>{item.channel=e.target.value;refresh()};
 $('#clearLaunch').onclick=()=>{
  launchRevision++;selectedLaunch=null;launchControls();refresh();
 };
 $('#tryLaunch').onclick=()=>{
  if($('#tryLaunch').disabled)return;
  launchSimulation={...item};navigate('Policy simulator');
 };
}
function launchCommand(command,port){
 const item=selectedLaunch;
 if(!item)return '';
 if(item.blocked)throw Error('Verify the selected policy file before continuing.');
 if(!item.names.includes(setup.name)||item.name!==setup.name)throw Error('Select a matching policy server.');
 if(item.policy.approval==='dialog')throw Error('Dialog is MCP only. Export a Sidecar policy with deny or webhook.');
 if(!item.channel)return '';
 const file=item.filename.includes(' ')||/[()]/.test(item.filename)?"'"+item.filename+"'":item.filename;
 const base=command+' serve --listen 127.0.0.1:'+port+' --name '+item.name+' --policy '+file+' --policy-sha256 '+item.digest+' --approve ';
 if(item.channel==='deny')return base+'deny';
 if(item.channel!=='webhook'||item.policy.approval!=='webhook')throw Error('Review the approval channel.');
 // Only fixed environment references enter the command. No endpoint or secret in the UI.
 return base+'webhook '+(config.binary?.endsWith('.exe')?
  '--webhook-url="$env:SYLENIX_WEBHOOK_URL" --webhook-secret-file="$env:SYLENIX_WEBHOOK_SECRET_FILE"':
  '--webhook-url="$SYLENIX_WEBHOOK_URL" --webhook-secret-file="$SYLENIX_WEBHOOK_SECRET_FILE"');
}
function showLaunchHint(){
 const item=selectedLaunch;
 if(!item||!$('#launchHint'))return;
 const channel=item.policy.approval||'deny';
 if(item.origin==='Guided setup'){
  $('#launchHint').textContent='Open a terminal in the folder where you downloaded '+item.filename+'. Run the command below and leave that terminal open. Requests that need approval will be denied.';
  $('#tryLaunch').disabled=!!item.blocked;
  return;
 }
 const explanation=!item.channel?'Choose signed review or explicitly test with approvals denied.':
 item.channel==='webhook'?'Set SYLENIX_WEBHOOK_URL and SYLENIX_WEBHOOK_SECRET_FILE in your shell to the internal endpoint and secret file path. Keep credentials out of this page.':
 'Requests are denied without contacting a reviewer.';
 $('#launchHint').textContent='File approval · '+channel+' — '+explanation+' Run from the file directory. Guard checks the fingerprint at startup.';
 $('#tryLaunch').disabled=!item.channel||item.blocked||!item.name||channel==='dialog';
}

// Live local identity is independent of the historical audit and editor draft.
let runtimeSerial=0, runtimeTimer, comparisonFile;
function refreshRuntime(reset=false){
 if(runtimePicker&&!reset)return;
 if(reset)runtimePicker=false;
 const serial=++runtimeSerial;
 clearTimeout(runtimeTimer);
 const setupPage=page==='Setup';
 const name=setupPage?setup.name:source==='watch'?watched:source==='follow'?config.boundName:'';
 const summary=$('#runtimeSummary');
 const box=setupPage?$('#runtimeCheck'):summary;
 summary.hidden=setupPage||!name;
 if(!box)return;
 if(!setupPage&&/^native-(hermes|cursor|claude|openclaw)-[a-f0-9]{24}$/.test(name)){
  box.textContent=rows.some(x=>x.Rule?.startsWith('NATIVE_'))?'Native hook decisions recorded. Hooks run only during tool calls.':'No native decisions recorded. Check hook approval under Connect agent and confirm the selected profile.';
  return;
 }
 if(!simpleName.test(name)){
  box.textContent=setupPage?'Enter a valid server name to detect Guard.':'';
  return;
 }
 if(reset)box.textContent='Checking local Guard…';
 runtimeTimer=setTimeout(async()=>{
  let result;
  try{result=await request('runtime',name)}catch{result={status:'unavailable'}}
  if(serial!==runtimeSerial||!box.isConnected)return;
  const p=result.policy;
  if(setupPage&&p){$('#verifyBox').hidden=false;$('#existingGuard').hidden=true}
  const launch=selectedLaunch?.name===name&&(!setupPage||setup.kind==='sidecar')?selectedLaunch:null;
  const manual=comparisonFile?.name===name?comparisonFile:null;
  const expected=manual||launch;
  const reason={ambiguous:'Multiple instances found. Give each a unique server name.',absent:'No running instance detected for this server.',unavailable:'Cannot confirm local process identity. Check the state directory and Guard version.'};
  let title={absent:'Waiting for Guard',ambiguous:'Multiple instances',unavailable:'Status unavailable'}[result.status]||'Running policy',note=reason[result.status]||'',tone='muted';
  const differences=[];
  if(p){
   if(setupPage&&p.Transport!==setup.kind)differences.push('Different transport');
   if(setupPage&&p.Transport===setup.kind&&setup.kind!=='stdio'&&p.Port!==Number($('#port')?.value))differences.push('Different listener port');
   if(launch&&p.Digest!==launch.digest&&manual)differences.push('Selected launch file differs');
   if(launch&&p.Approval!==launch.channel)differences.push('Approval channel differs');
   if(launch&&launch.blocked)differences.push('Selected file needs review');
   if(p.Mode==='observe')differences.push('Observe only. Calls are not blocked');
   if(!p.Digest)title='Built-in policy';
   else if(expected)title=expected.digest===p.Digest?'Policy file matches':'Policy file mismatch';
   else title=result.saved?'Saved version matches':'Running file detected';
   tone=differences.length||expected&&expected.digest!==p.Digest?'bad':p.Digest&&(expected||result.saved)?'ok':'muted';
   note=[p.Transport==='sidecar'?'Sidecar':p.Transport==='stdio'?'MCP stdio':'MCP HTTP',p.Port?'port '+p.Port:'',p.Mode,p.Approval+' approvals'].filter(Boolean).join(' · ');
  }
  const stamp=JSON.stringify([result,name,title,note,differences,expected?.filename,expected?.digest,!!manual]);
  if(!reset&&stamp===box.dataset.stamp&&box.querySelector('.checkedAt')){
   box.querySelector('.checkedAt').textContent=formatTime(Date.now());return;
  }
  box.dataset.stamp=stamp;
  box.innerHTML=`<div class="runtimeLine"><span><small>${esc(name)} · checked <span class="checkedAt">${esc(formatTime(Date.now()))}</span></small>
   <strong class="${tone}">${esc(title)}</strong></span>
   <button class="checkNow" aria-label="Recheck running policy">${icon('history',15)} Recheck</button></div>
   <p>${esc(note)}</p>
   ${differences.length?'<p class="bad">'+esc(differences.join(' · '))+'</p>':''}
   ${p?.Digest?`<details><summary>SHA-256 · ${esc(p.Digest.slice(0,12))}…</summary><code>${esc(p.Digest)}</code>
   <p>Exact startup bytes reported by the local process. This does not verify every runtime override or earlier calls.</p></details>
   <div class="actions"><button class="compareFile">Compare file</button><input type="file" hidden class="runtimeInput">
    ${manual?'<button class="clearCompare">Clear comparison</button>':''}
    ${result.saved?'<button class="showSaved">View version →</button>':''}</div>
   <p class="comparisonNote">${expected?'Compared with '+esc(expected.filename):'Select the original policy file for a byte comparison.'}</p>`:''}`;
  box.querySelector('.checkNow').onclick=()=>refreshRuntime(true);
  const input=box.querySelector('.runtimeInput');
  if(!input)return;
  const detail=box.querySelector('details');
  detail.open=runtimeExpanded===name;
  detail.ontoggle=()=>{if(detail.isConnected)runtimeExpanded=detail.open?name:''};
  if(result.saved)box.querySelector('.showSaved').onclick=()=>{preferredVersion=p.Digest;navigate('Policy history')};
  if(manual)box.querySelector('.clearCompare').onclick=()=>{comparisonFile=null;refreshRuntime(true)};
  box.querySelector('.compareFile').onclick=()=>{
   runtimePicker=true;
   input.click();
  };
  input.oncancel=()=>{runtimePicker=false};
  input.onchange=async()=>{
   runtimePicker=false;
   const file=input.files[0];
   if(!file)return;
   if(file.size>4*1024*1024){box.querySelector('.comparisonNote').textContent='Choose a file up to 4 MiB.';return}
   try{
    const digest=await fileDigest(await file.arrayBuffer());
    if(!input.isConnected)return;
    comparisonFile={name,digest,filename:file.name};refreshRuntime(true);
   }catch{box.querySelector('.comparisonNote').textContent='Unable to read file.'}
  };
 },reset?180:0);
}
let runtimeExpanded='',runtimePicker=false;
