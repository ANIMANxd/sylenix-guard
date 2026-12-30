// SPDX-License-Identifier: Apache-2.0
'use strict';

// Only the chosen entry is converted. Never persist, upload or run a client config.
function setupInput(){
 const input=$('#original'),select=$('#entryChoice');
 let chosen='',reading=0;
 function detect(commit){
  const raw=input.value.trim();
  select.hidden=true;
  $('#sourceChoice').hidden=true;
  $('#detected').textContent='';
  setup.entry=null;
  if(!raw){refresh();return}
  function reject(message){
   setup.entry=false;
   refresh();
   onboardingError(Error(message));
  }
  if(raw.length>262144)return reject('Use a configuration smaller than 256 KiB.');
  let name='',entry,multi=false;
  if(/^https?:\/\//i.test(raw)){
   if(!commit){setup.entry=false;refresh();$('#detected').textContent='Press Enter to use this server URL.';return}
   entry={url:raw};
  }else{
   let obj;
   try{obj=JSON.parse(raw)}catch{return reject('Paste a server URL or the JSON object containing command or url.')}
   if(!obj||typeof obj!=='object'||Array.isArray(obj))return reject('Choose one tool server from your app’s settings.');
   if(Object.hasOwn(obj,'servers')&&Object.hasOwn(obj,'mcpServers'))return reject('Paste one server entry so Guard knows which configuration to use.');
   const collection=Object.hasOwn(obj,'mcpServers')?obj.mcpServers:Object.hasOwn(obj,'servers')?obj.servers:null;
   setup.container=Object.hasOwn(obj,'servers')?'servers':'mcpServers';
   if(collection!==null){
    if(typeof collection!=='object'||Array.isArray(collection))return reject('Expected a list of named tool servers.');
    const names=Object.keys(collection);
    if(!names.length||names.length>256)return reject('Choose a file containing 1 to 256 server entries.');
    if(names.length>1){
     multi=true;
     select.replaceChildren(new Option('Select a server…',''));
     for(const n of names)select.add(new Option(n,n));
     select.hidden=false;
     $('#sourceChoice').hidden=false;
     if(!chosen||!Object.hasOwn(collection,chosen)){select.value='';setup.entry=false;refresh();return}
     select.value=chosen;
    }
    name=names.length===1?names[0]:chosen;
    entry=collection[name];
    if(!simpleName.test(name))return reject('This server name needs 1–64 letters, numbers, _ or -. Start with a letter or number. Rename it in your app first.');
   }else entry=obj;
  }
  if(!entry||typeof entry!=='object'||Array.isArray(entry))return reject('Select a server with a command or URL.');
  if(name)$('#agentName').value=setup.name=name;
  if(Object.hasOwn(entry,'url')){
   if(typeof entry.url!=='string'||!entry.url.trim()||Object.keys(entry).some(k=>!['url','type'].includes(k))||
     (entry.type&&!['http','streamable-http'].includes(entry.type)))return reject('Use a plain HTTP server URL. Settings with headers, credentials or another transport need manual configuration.');
   setup.kind='http';$('#transport').value='http';instructions();
   $('#upstream').value=entry.url;
   refresh();$('#upstream').focus({preventScroll:true});
   return;
  }
  setup.entry={name,entry,multi};
  refresh();
  if($('#generated').textContent)$('#detected').textContent=multi?'Only the entry for '+name+' will be copied. Leave the other servers unchanged.':'Local command detected · '+(name||setup.name);
 }
 input.oninput=e=>{reading++;chosen='';detect(e.inputType==='insertFromPaste'||e.data?.length>1||input.value.trim().startsWith('{')||!e.inputType)};
 input.onblur=()=>{if(input.isConnected&&/^https?:\/\//i.test(input.value.trim()))detect(true)};
 input.onkeydown=e=>{if(e.key==='Enter'&&/^https?:\/\//i.test(input.value.trim())){e.preventDefault();detect(true)}};
 select.onchange=()=>{chosen=select.value;detect(true)};
 $('#importConfig').onclick=()=>$('#clientFile').click();
 $('#clientFile').onchange=async e=>{
  const file=e.target.files[0];e.target.value='';
  if(!file)return;
  const job=++reading;
  input.value='';chosen='';detect(false);
  if(file.size>262144)return onboardingError(Error('Choose a JSON file up to 256 KiB.'));
  try{
   const raw=await file.text();
   if(job!==reading||!input.isConnected)return;
   input.value=raw;detect(true);
  }catch{if(job===reading&&input.isConnected)onboardingError(Error('Cannot read this file. Paste the server entry instead.'))}
 };
}

function updateGuide(){
 const out=$('#generated'),ready=!!out.textContent;
 const side=setup.kind==='sidecar',http=setup.kind==='http';
 const guide=$('#guideSteps');
 const bound=(source==='watch'&&watched===setup.name)||source==='follow';
 const steps=side?['Choose your language and name the agent.','Review what each tool does and download the settings file.','Start Guard, then add the client file and code to your project.']:
 http?['Enter your tool server address.','Copy the command and run it on the agent machine.','Replace the original URL in your app with the local address below.']:
 ['Open your app’s tool settings and find the server you use.','Paste its settings here. Guard prepares a replacement.','Replace just that server in your app and restart it.'];
 steps.push('Ask your agent to read one item. Check the new decision here.');
 let at=side?1:0;
 if(ready)at=http?1:2;
 if(bound&&ready)at=3;
 guide.innerHTML=steps.map((label,i)=>`<li ${i===at?'aria-current="step"':''}>${esc(label)}</li>`).join('');
 $('#guideSteps').hidden=bound&&!!$('#nextRead')&&!$('#nextRead').hidden;
 $('#verifyBox').hidden=!ready&&!bound;
 $('#existingGuard').hidden=bound||ready;
 if(side){
  const ts=setup.language==='ts';
  $('#sdkFile').href=ts?'/sdk/ts/sylenix_guard.ts':'/sdk/python/sylenix_guard.py';
  $('#sdkFile').textContent='Download sylenix_guard.'+(ts?'ts':'py');
  $('#sdkRow').hidden=!ready;
 }
 if(http){
  $('#copyURL').disabled=!ready;
  $('#copyURL').onclick=async()=>{
   const url='http://127.0.0.1:'+$('#port').value+'/mcp';
   try{await navigator.clipboard.writeText(url);$('#copyURL').textContent='Copied'}catch{onboardingError(Error('Copy the displayed local address manually.'))}
  };
 }
}

// Agent owners must classify tools themselves. A name cannot prove read-only behavior.
function setupCustom(){
 const area=$('#namesInput'),box=$('#reviewNames');
 const reset=()=>{box.replaceChildren();$('#buildFile').hidden=true;$('#setupError').textContent=''};
 box.onchange=()=>{$('#setupError').textContent=''};
 area.oninput=reset;
 $('#classify').onclick=()=>{
  reset();
  const keys=[...new Set(area.value.trim().split(/[\s,]+/).filter(Boolean))];
  if(!keys.length||keys.length>64||keys.some(k=>!/^[\w.-]{1,128}$/.test(k)))return onboardingError(Error('Use 1–64 distinct tool names with letters, digits, underscores, dots or hyphens. For larger sets, use the editor.'));
  $('#setupError').textContent='';
  for(const name of keys){
   const label=document.createElement('label');
   label.textContent=name;
   const select=document.createElement('select');
   select.dataset.tool=name;
   for(const [value,description] of [['','Choose what it does…'],['read_untrusted','Only reads ordinary information'],['read_sensitive','Only reads private information'],['write_high_impact','Changes records or performs actions']])select.add(new Option(description,value));
   label.append(select);box.append(label);
  }
  $('#buildFile').hidden=false;
 };
 $('#buildFile').onclick=async e=>{
  const button=e.currentTarget,name=setup.name;
  $('#setupError').textContent='';
  if(!simpleName.test(name))return onboardingError(Error('Enter a valid agent name.'));
  const tools=Object.create(null);
  for(const select of all('#reviewNames select')){
   if(!select.value){select.focus();return onboardingError(Error('Choose what every tool does before continuing.'))}
   tools[select.dataset.tool]={class:select.value};
  }
  if(!Object.keys(tools).length||selectedLaunch)return;
  const raw=JSON.stringify({version:1,approval:'deny',servers:{[name]:{tools}}});
  button.disabled=true;
  try{
   const policy=await request('policy',raw);
   const data=JSON.stringify(policy),digest=await fileDigest(new TextEncoder().encode(data));
   if(!button.isConnected||name!==setup.name||selectedLaunch||button.hidden||JSON.stringify(Object.fromEntries([...all('#reviewNames select')].map(el=>[el.dataset.tool,{class:el.value}])))!==JSON.stringify(tools))return;
   exportForLaunch(data,policy,name+'-guard.json',digest,'Guided setup');
   launchControls();refresh();$('#launchControls').scrollIntoView({block:'nearest'});
  }catch{if(button.isConnected)onboardingError(Error('These settings could not be validated. Review the tool names in the policy editor.'))}
  finally{button.disabled=false}
 };
}
