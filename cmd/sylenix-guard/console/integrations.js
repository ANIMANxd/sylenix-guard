// SPDX-License-Identifier: Apache-2.0
'use strict';

function mountClients(){
 const host=$('#nativeClients');
 const clients={hermes:['Hermes','~/.hermes/config.yaml'],claude:['Claude Code','~/.claude.json'],cursor:['Cursor','~/.cursor/mcp.json'],openclaw:['OpenClaw','~/.openclaw/openclaw.json']};
 const buttons=Object.entries(clients).map(([id,[name]])=>
  id==='openclaw'?'<button data-client="openclaw" aria-label="OpenClaw" aria-pressed="false"><svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true" fill="#ec574e"><path d="M7 2C-1 6 1 17 8 17l3 4 2-3-3-4c3-2 3-7 1-9L8 10zM25 2c8 4 6 15-1 15l-3 4-2-3 3-4c-3-2-3-7-1-9l3 5zM16 11c-6 0-5 11-1 14l-4 4 5-1 5 1-4-4c4-3 5-14-1-14"/></svg><span aria-hidden="true">OpenClaw</span></button>':
  `<button data-client="${id}" aria-label="${name}" aria-pressed="false"><img src="/${id}.${id==='hermes'?'png':'svg'}" alt="" width="32" height="32"><span aria-hidden="true">${name}</span></button>`).join('');
 host.innerHTML=`<div class="clientTabs" role="group" aria-label="Choose an app">${buttons}<button data-client="" aria-pressed="true">${icon('tools',16)}Manual setup</button></div><div id="clientBody" hidden></div>`;
 view.querySelector('header').append(host.querySelector('.clientTabs'));
 const body=$('#clientBody');
 let profile="",generation=0,timer,nativeTimer;
 function choose(id,changed){
  const job=++generation;clearTimeout(nativeTimer);
  clearTimeout(timer);
  all('[data-client]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.client===id)));
  $('#manualSetup').hidden=!!id;body.hidden=!id;
  body.replaceChildren();
  if(!id)return;
  stopPairing();
  const hermes=id==='hermes';
  const label=hermes?'Hermes · '+(profile||'Default'):clients[id][0];
  body.innerHTML=`<div class="card pad" id="nativePanel"></div><div class="card pad" id="mcpPanel"><div class="row"><h2>${label} · Local tool servers</h2><button id="rescan">Scan again</button></div>
  <p>Checking this machine…</p><div id="routes"></div></div>
  <div id="clientPlan" class="card pad" hidden></div>
  <p class="clientScope">MCP setup covers selected servers only. Native protection depends on the app calling Guard before a tool runs. Neither option is an OS sandbox.</p>`;
  $('#rescan').onclick=()=>choose(id);
  const current=()=>job===generation&&body.isConnected&&page==='Setup';
  request('integration',hermes&&profile?'hermes:'+profile:id).then(data=>{
   if(!current())return;
   if(hermes){
    const picker=document.createElement('div');picker.className='hermesProfiles';
    picker.innerHTML='<strong>Hermes agent</strong>';
    for(const name of ['',...(data.Profiles||[])]){
     const option=document.createElement('button');
     option.textContent=name||'Default';option.setAttribute('aria-pressed',String(profile===name));
     option.onclick=()=>{profile=name;choose(id)};
     picker.append(option);
    }
    body.prepend(picker);
   }
   const native=data.Native,panel=$('#nativePanel'),installed=native.Action==='disconnect';
   const caveat=id==='openclaw'?'Experimental · Only tools dispatched through the enabled plugin are checked. Other hooks can change the final request.':id==='claude'?'Claude Code may continue if a hook fails or times out.':id==='hermes'?'Approve the Guard hook when Hermes asks in a foreground terminal. Safe mode skips hooks. A recorded decision does not prove Hermes enforced it.':'Requires a Cursor version that supports preToolUse and failClosed.';
   panel.innerHTML=`<div class="row"><h2>${label} · Native tools</h2><span class="muted" id="nativeState"></span></div>
    <div class="clientRow"><div><strong>Workspace permissions</strong><small>Choose what this agent can do in one local folder. Shell, network, overwrites and MCP stay blocked when the hook runs.</small></div></div>
    <p id="nativeNote" role="status"></p><div id="nativeProof"></div><small class="muted">${caveat}</small>`;
   const state=$('#nativeState'),note=$('#nativeNote'),proof=$('#nativeProof');
   if(installed&&native.NeedsConsent){state.textContent='Approval required';state.className='bad'}
   else if(installed){state.textContent='Configured · Waiting for first tool call';state.className='muted'}
   else if(native.Action==='connect'){state.textContent=changed?.native&&changed.Action==='disconnect'?'Disconnected':'Agent detected · Not connected'}
   else{state.textContent=/^Open the app once/.test(native.Reason||'')?'Agent not detected':'Integration error';state.className='bad'}
   note.textContent=native.Reason||(installed?'Test with an absolute file path. Confirm the app follows Guard’s decision.':changed?.native?'Guard hook removed. Profile settings restored. Reopen '+label+' before continuing.':'Close '+label+' before connecting. Applies to this user profile across projects.');
   if(id==='openclaw'&&native.Action){
    note.textContent=installed?'Review and link this local plugin in OpenClaw, enable it and restart the gateway. Before disconnecting, uninstall the link in OpenClaw.':'Prepare a local plugin for the default OpenClaw gateway. OpenClaw manages approval. This affects all agents using the plugin.';
    if(installed){
     const guide=document.createElement('pre');
     guide.textContent='openclaw plugins install --link "$HOME/.openclaw/sylenix-guard-plugin"\nopenclaw plugins enable sylenix-guard';
     panel.append(guide);
    }
   }
   if(native.NeedsConsent){
    const cmd=profile?'hermes -p '+profile:'hermes';
    note.textContent='Protection is not active until Hermes approves this hook. In a terminal run '+cmd+' and answer y only after checking Event: pre_tool_call and the exact Guard command. This page refreshes after approval.';
    const copy=document.createElement('button');copy.textContent='Copy approval command';
    copy.onclick=async()=>{try{await navigator.clipboard.writeText(cmd);copy.textContent='Copied'}catch{copy.textContent=cmd}};
    note.append(' ',copy);
   }
   if(native.Action){
    const action=document.createElement('button');
    action.id='nativeAction';action.dataset.native=native.Action;
    action.textContent=installed?'Disconnect':id==='openclaw'?'Prepare plugin':'Connect native tools';
    if(!installed)action.className='primary';
    panel.querySelector('.clientRow').append(action);
    action.onclick=async()=>{
     if(!current()||action.disabled)return;
     if(installed&&!confirm(id==='openclaw'?'Uninstall the linked plugin in OpenClaw and stop the gateway first. Remove the local Guard plugin files?':'Close '+label+' first. Remove the Guard hook from this profile?'))return;
     clearTimeout(timer);clearTimeout(nativeTimer);selection++;
     body.querySelectorAll('button').forEach(el=>el.disabled=true);
     action.textContent=installed?'Removing…':'Connecting…';
     try{
      await request('integration/apply',native.Pin);
      if(current())choose(id,{native:true,Action:native.Action});
     }catch{
      if(!current())return;
      note.textContent='Could not confirm the change. Scan again before retrying.';
      action.textContent='Rescan needed';$('#rescan').disabled=false;
     }
    };
   }
   if(installed){
    const p=native.Permissions;
    const form=document.createElement('form');
    form.id='nativePermissions';
    form.innerHTML=`<label>Authorized workspace<input type="text" id="workspaceRoot" spellcheck="false" autocomplete="off" placeholder="Paste an absolute project folder path"></label>
     <div class="permissionChoices">
     <label><input type="checkbox" name="Documents"> <b>Read documents<small>Markdown, text and reStructuredText</small></b></label>
     <label><input type="checkbox" name="Source"> <b>Read source code<small>Supported source files only</small></b></label>
     <label><input type="checkbox" name="Notes"> <b>Create notes<small>New .txt files in GuardNotes only</small></b></label>
     </div><small>Use absolute paths for tool calls. To enable notes, create a GuardNotes folder in the workspace first.</small>
     <div class="row"><button class="primary" type="submit">Save permissions</button><button type="button" id="nativeRevoke">Block all</button><span role="status"></span></div>`;
    panel.querySelector('.clientRow').after(form);
    const root=form.querySelector('#workspaceRoot'),msg=form.querySelector('[role=status]');
    root.value=p.Root;
    const flags=[...form.querySelectorAll('[type=checkbox]')];
    flags.forEach(x=>x.checked=p[x.name]);
    msg.textContent=changed?.saved?(flags.some(x=>x.checked)?'Saved · applies on next call':'All tools blocked by policy'):flags.some(x=>x.checked)?'Saved for this installation':'All tools blocked by policy';
    form.oninput=()=>{form.dataset.dirty='yes';msg.textContent='Unsaved changes'};
    form.querySelector('#nativeRevoke').onclick=()=>{root.value='';flags.forEach(x=>x.checked=false);form.requestSubmit()};
    form.onsubmit=async e=>{
     e.preventDefault();
     if(!current()||form.dataset.saving)return;
     if(!root.value&&flags.some(x=>x.checked)){msg.textContent='Enter a project folder first.';return}
     form.dataset.dirty='yes';form.dataset.saving='yes';
     const Permissions={Root:root.value.trim()};
     flags.forEach(x=>Permissions[x.name]=x.checked);
     form.querySelectorAll('button,input').forEach(el=>el.disabled=true);
     try{
      await request('integration/permissions',JSON.stringify({Pin:native.Pin,Permissions}));
      if(current())choose(id,{native:true,saved:true});
     }catch(err){
      if(current()){msg.textContent=(err?.message||'').trim()||'Save failed. Check the folder and scan again.';form.querySelectorAll('button,input').forEach(el=>el.disabled=false);delete form.dataset.saving}
     }
    };
   }
   if(installed){
    const follow=async()=>{
     if(!current())return;
     if(!config.canWatch||config.follow){state.textContent='Configured · Audit unavailable';return}
     if(busy){nativeTimer=setTimeout(follow,500);return}
     watched=native.Audit;safeSessionSet('watch',watched);
     await load('watch',true);
     if(!current()||watched!==native.Audit)return;
     const start=changed?.saved?count:0;
     function check(){
      if(!current())return;
      if(watched!==native.Audit||source!=='watch'){proof.replaceChildren();state.className='muted';state.textContent='Configured · Watch paused';return}
      const call=$('#notice').hidden&&rows.find(x=>x.Seq>start&&x.Event==='check'&&x.Rule?.startsWith('NATIVE_')&&x.Rule!=='NATIVE_INVALID');
      if(call){
       state.textContent='Decision recorded · Enforcement unverified';state.className='muted';
       note.textContent='Check the outcome in your agent to confirm it followed this decision.';
       proof.innerHTML='<button id="nativeInspect">Inspect '+esc(describe(call))+' · #'+call.Seq+' →</button>';
       $('#nativeInspect').onclick=()=>openExplorer(call.Session||'unassigned',call.Seq);
      }else if(native.NeedsConsent){
       proof.replaceChildren();state.textContent='Approval required';state.className='bad';
       nativeTimer=setTimeout(()=>{if(current()&&!panel.querySelector('form[data-dirty]'))choose(id,{native:true})},3000);
       return;
      }else{
       proof.replaceChildren();state.className='muted';
       state.textContent=$('#notice').hidden?'Configured · Waiting for first tool call':'Configured · Audit unavailable';
      }
      nativeTimer=setTimeout(check,2000);
     }
     check();
    };
    if(!changed||changed.native)follow();
   }
   const routes=data.Routes||[],area=$('#routes');
   const states={missing:'No settings file found.',unsupported:'This file needs manual review.',unavailable:'Cannot safely read this settings file.'};
   $('#mcpPanel p').textContent=(states[data.State]||(!routes.length?'No user-level MCP servers configured.':'Choose a trusted tool server.'));
   if(!routes.length&&id==='openclaw'){
 area.textContent='Uses strict JSON at ~/.openclaw/openclaw.json under mcp.servers. JSON5, includes and remote servers require manual setup.';
 }else if(!routes.length){
    area.innerHTML='<p>No MCP server is needed for native protection.</p><button>Use manual setup →</button>';
    area.querySelector('button').onclick=()=>choose('');
   }
   if(routes.some(r=>r.Action)){
    $('#mcpPanel p').textContent=routes.some(r=>r.Action==='connect')?'Close '+label+' first. Connect backs up the selected entry and routes it through Guard. Requests requiring approval will be denied.':'Close '+label+' before disconnecting a server.';
   }
   if(installed&&routes.length)$('#mcpPanel p').textContent='Native protection blocks MCP calls that reach the hook, including calls to configured servers. Disconnect native protection to use MCP-only setup.';
   const message=document.createElement('p');
   message.setAttribute('role','status');area.before(message);
   if(changed&&!changed.native)message.textContent=changed.Name+(changed.Action==='connect'?' configured. Original entry backed up.':' restored. Reopen '+label+' to use the original server.');
   for(const r of routes){
    const row=document.createElement('div');row.className='clientRow';
    row.innerHTML=`<div><strong>${esc(r.Name||'Unsupported entry')}</strong><small>${esc(r.Reason||(r.Action==='disconnect'?'Guard configured · verify a call':'Local command · direct'))}</small></div>`;
    if(r.Action){
     if(r.Action==='disconnect'){
      const verify=document.createElement('button');verify.textContent='Verify';verify.onclick=()=>plan(r);row.append(verify);
     }
     const b=document.createElement('button'),attach=r.Action==='connect';
     b.dataset.action=r.Action;
     b.textContent=attach?'Connect':'Disconnect';
     if(attach&&installed)b.disabled=true;
     if(attach)b.className='primary';
     b.onclick=async()=>{
      if(!current()||b.disabled)return;
      if(!attach&&!confirm('Restore the original '+r.Name+' entry? Close '+label+' first.'))return;
      clearTimeout(timer);clearTimeout(nativeTimer);selection++;
      $('#clientPlan').hidden=true;
      body.querySelectorAll('button').forEach(el=>el.disabled=true);
      b.textContent=attach?'Connecting…':'Restoring…';
      try{
       await request('integration/apply',r.Pin);
       if(current())choose(id,r);
      }catch{
       if(!current())return;
       message.textContent='Could not confirm the update. Scan again to check the current settings before retrying.';
       $('#rescan').disabled=false;
       b.textContent='Rescan needed';
      }
     };
     row.append(b);
    }
    area.append(row);
   }
   const selected=routes.find(x=>x.Name===changed?.Name);
   if(changed&&!changed.native&&selected?.Action!==(changed.Action==='connect'?'disconnect':'connect'))message.textContent='Settings changed. Scan again to check the connection.';
   else if(selected?.Action==='disconnect')plan(selected);
  }).catch(()=>{if(current()){if(hermes&&profile){profile='';$('#mcpPanel p').textContent='Agent unavailable. Scan again to refresh Hermes profiles.'}else $('#mcpPanel p').textContent='Scan unavailable. Check your local console session.'}});
  let selection=0;
  function plan(r){
   if(nativeTimer){clearTimeout(nativeTimer);nativeTimer=null}
   clearTimeout(timer);
   const picked=++selection;
   const active=()=>current()&&picked===selection;
   const pane=$('#clientPlan');
   pane.hidden=false;
   pane.innerHTML=`<div class="row"><h2>${esc(r.Name)}</h2><span id="routeState">Checking…</span></div>
   <p>Reopen ${label} and ask it to read one item using ${esc(r.Name)}. Check the tool and time below.</p>
   <div id="clientProof"></div><p id="clientNote" role="status"></p>`;
      let start=null,watching=false;
   const proof=$('#clientProof'),note=$('#clientNote');
   async function watchRoute(){
    if(!active())return;
    if(config.follow||!config.canWatch){note.textContent='Open a console without --audit to follow this server.';return}
    if(busy){note.textContent='Audit verification is busy. Try again.';return}
    watched=r.Name;safeSessionSet('watch',watched);
    await load('watch',true);
    if(!active())return;
    if(source!=='watch'||watched!==r.Name||!$('#notice').hidden){note.textContent='Audit unavailable. Retry after checking the source.';return}
    start=count;watching=true;proof.textContent='Listening for a new decision…';
    note.textContent='';
   }
   async function poll(){
    if(!active())return;
    if(!document.hidden){
     let live;
     try{live=await request('runtime',r.Name)}catch{}
     if(!active())return;
     const running=live?.policy?.Transport==='stdio';
     const status=$('#routeState');
     status.textContent=running?(live.policy.Mode==='observe'?'Observe only':'Guard running'):live?.status==='ambiguous'?'Multiple instances':'Waiting for app';
     status.className=running&&live.policy.Mode==='enforce'?'ok':'muted';
     if(watching&&(!$('#notice').hidden||watched!==r.Name||source!=='watch'||count<start))watching=false;
     const call=watching&&rows.find(x=>x.Seq>start&&choices.has(x.Decision)&&x.Event!=='approval');
     if(call){
      proof.innerHTML='<button id="openProof">Inspect '+esc(describe(call))+' · #'+call.Seq+' →</button>';
      $('#openProof').onclick=()=>openExplorer(call.Session||'unassigned',call.Seq);
      note.textContent='New decision recorded. Confirm the tool and time. Scan again to refresh connection settings.';
     }else if(!watching&&!proof.querySelector('#watchRoute')){
      proof.innerHTML='<button id="watchRoute">Watch for a test call</button>';$('#watchRoute').onclick=watchRoute;
     }else if(watching)proof.textContent='Listening for a new decision…';
    }
    timer=setTimeout(poll,2500);
   }
   watchRoute();poll();
  }
 }
 all('[data-client]').forEach(b=>b.onclick=()=>choose(b.dataset.client));
}
