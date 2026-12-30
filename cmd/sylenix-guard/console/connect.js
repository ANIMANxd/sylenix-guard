// SPDX-License-Identifier: Apache-2.0
'use strict';
let inventory=[], limited=false, watched='', pairing, activeImport, baseline;
function declaredNames(){
 return source==='watch'&&watched===setup.registryFor?setup.registry:[];
}
function auditProgress(data,error){
 if(!['watch','follow'].includes(source)||error){baseline=undefined;return}
 const identity=source==='watch'?watched:'follow:'+config.boundName;
 if(baseline?.name!==identity||data.count<baseline.count)baseline={name:identity,count:data.count};
}
const setup={ports:{},kind:'stdio',name:'',language:'python',registry:[],registryFor:''};
const simpleName=/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
function showTools(){
 compareInventory();
 $('#applied').replaceChildren();
 const names=new Set(inventory.map(t=>t.Name));
 const peak=inventory.reduce((max,t)=>Math.max(max,t.Calls),0);
 const unused=declaredNames().filter(n=>!names.has(n));
 $('#amount').textContent=inventory.length+unused.length;
 $('#subtitle').textContent='Tool history across the verified audit. Past activity does not prove current access.';
 $('#rows').innerHTML=(limited?'<p class="error">Partial inventory. A name exceeded 160 bytes or the audit exceeds 4,096 tools.</p>':'')+
 '<div class="entry head"><span>Tool</span><span>Evidence</span><span>Last decision</span><time>Calls</time><span></span></div>'+
 inventory.map((t,i)=>`<button class="entry" data-tool-index="${i}"><span class="tool">${icon('tools')}<code>${esc(t.Name)}</code></span><span>${t.Quarantined?'Quarantine recorded':t.Listed?'MCP discovery':'Decision'}</span>${t.Calls?outcome(t.Last):'<span class="muted">No calls</span>'}<time class="callCount">${ratioBar(t.Calls,peak,"volume")}${t.Calls}</time>${icon('next',14)}</button>`).join('')+
 unused.map(n=>`<div class="entry"><span class="tool">${icon('tools')}<code>${esc(n)}</code></span><span>Agent registry</span><span class="muted">Declared</span><time>0</time></div>`).join('')+
 (inventory.length||unused.length?'':'<p class="empty">No tool names recorded yet. Refresh the MCP tool list or make a guarded call.</p>');
 if(unused.length)$('#subtitle').textContent='Declared tools come from the imported registry. Only recorded calls have verified decision history.';
 all('[data-tool-index]').forEach(b=>b.onclick=()=>panel(inventory[+b.dataset.toolIndex].Last));
}
function connectionStatus(error=''){
 const target=$('#connection');
 if(!target)return;
 const bound=(source==='follow'&&(!config.boundName||config.boundName===setup.name))||(source==='watch'&&watched===setup.name);
 const label=source==='follow'?'Launch file':watched;
 target.textContent=!bound?'No audit selected for this connection.':error?'Verification failed. No tools shown.':
 !count?'Waiting for the first audit record.':label+' · '+count+' verified events · '+inventory.length+' tools recorded';
 const fresh=bound&&baseline&&count>baseline.count;
 if(bound&&fresh)target.textContent+=' · '+(count-baseline.count)+' new events since watching';
 target.className=bound&&fresh?'ok':'muted';
 const last=bound&&!error&&fresh&&rows.find(r=>r.Seq>baseline.count&&choices.has(r.Decision)&&r.Event!=='approval');
 const next=$('#nextRead');
 next.hidden=!last;
 if(last){
  next.textContent='Inspect new decision · '+describe(last)+' →';
  next.onclick=()=>openExplorer(last.Session||'unassigned',last.Seq);
 }
 $('#watchTip').textContent=error?'Check the audit source and retry.':last?'A new decision is recorded. Confirm it belongs to your test call.':
 bound?'Make a harmless read through your agent. Earlier audit records alone cannot confirm this route.':
 $('#generated').textContent?'Once Guard is running, watch the audit and make a harmless read.':'Already started Guard? Enter its server name and watch the audit.';
 updateGuide();
 $('#toolReview').hidden=!bound||(!count&&!declaredNames().length);
 $('#catalog').textContent=bound&&count?inventory.slice(0,10).map(t=>t.Name).join('  ·  ')+(inventory.length>10?' …':''):'';
 $('#testConnection').textContent=bound?'Check again':'Watch audit';
 $('#draftSeen').hidden=!bound||!inventory.length||limited||source!=='watch';
}
function draftTools(names){
 if(!simpleName.test(setup.name))throw Error('Enter a server name first.');
 if(!names.length||names.some(n=>!/^[A-Za-z0-9_.-]{1,128}$/.test(n)))throw Error('Review unsupported tool names manually in the policy editor.');
 if(text!==JSON.stringify(starter,null,2)&&!confirm('Replace the current in-memory policy draft? Export it first to keep your edits.'))return;
 server=setup.name;
 text=JSON.stringify({version:1,approval:'deny',servers:{[server]:{tools:Object.fromEntries(names.map(n=>[n,{class:'write_high_impact'}]))}}},null,2);
 navigate('Policy editor');
}
function onboardingError(e){
 const msg=$('#setupError');
 if(msg)msg.textContent=e.message;
}
async function watch(){
 if(busy)return onboardingError(Error('Verification in progress. Try again shortly.'));
 if(config.follow)return load('follow',true);
 if(!config.canWatch||!simpleName.test(setup.name))return onboardingError(Error('Enter a valid server name in an unbound console.'));
 watched=setup.name;safeSessionSet('watch',watched);
 await load('watch',true);
}
function onboard(){
 if(baseline&&['watch','follow'].includes(source))baseline.count=count;
 if(!setup.name)setup.name=watched||config.boundName||'my-agent';
 view.innerHTML=title('Connect agent','Select your app or set up a connection manually.')+`
 <section id="nativeClients"></section>
 <div id="manualSetup">
 <div class="integrationChoices" role="group" aria-label="Choose integration">
 ${[['stdio','box','Tool settings','Paste JSON or choose a file.'],['http','flow','A server link','Your app uses a web address.'],['sidecar','tools','My agent’s code','I use Python or TypeScript.']].map(([kind,sym,name,help])=>`<button data-kind="${kind}"><i>${icon(sym,18)}</i><span>${name}<small>${help}</small></span></button>`).join('')}
 </div>
 <div class="onboard">
 <div class="card pad">
 <div class="row"><h2><span class="stepNo">1</span><span id="configureTitle">Configure</span></h2></div>
 <div class="form"><label class="compactTransport">Transport<select id="transport" tabindex="-1" aria-hidden="true"><option value="stdio">MCP · stdio</option><option value="http">MCP · Streamable HTTP</option><option value="sidecar">Sidecar · custom agent</option></select></label>
 <label>Agent or server name<input id="agentName" title="Use a unique name for this connection. Named server settings fill this in for you." autocomplete="off" maxlength="64" spellcheck="false"></label></div>
 <div id="instructions"></div>
 <p id="setupError" class="error" role="alert"></p>
 </div>
 <div class="card pad"><h2><span class="stepNo">2</span>Finish connecting</h2>
 <div class="routeSketch"><span>${icon('monitor',18)}Agent</span>${icon('arrow',14)}<span>${icon('shield',20)}Guard</span>${icon('arrow',14)}<span>${icon('tools',18)}Tools</span></div>
 <ol id="guideSteps"></ol>
 <button id="existingGuard">Guard is already running</button>
 <div id="verifyBox"><div id="runtimeCheck"></div>
 <h3>Audit activity</h3>
 <p id="helpWatch"></p>
 <div class="actions"><button id="testConnection" class="primary">Watch audit</button><button id="toolReview">View tools</button><button id="draftSeen">Draft from tools</button></div>
 <p id="connection" role="status"></p><code id="catalog"></code>
 <button id="nextRead" hidden></button><p id="watchTip" class="muted"></p></div>
 </div></div></div>`;

 $('#transport').value=setup.kind;
 $('#agentName').value=setup.name;
 all('[data-kind]').forEach(b=>b.onclick=()=>{
  if(setup.kind===b.dataset.kind)return;
  $('#transport').value=b.dataset.kind;$('#transport').dispatchEvent(new Event('change'));
 });
 $('#transport').onchange=e=>{setup.kind=e.target.value;instructions()};
 $('#agentName').oninput=e=>{setup.name=e.target.value;stopPairing();refresh()};
 $('#existingGuard').onclick=()=>{$('#verifyBox').hidden=false;$('#existingGuard').hidden=true;refreshRuntime(true)};
 $('#testConnection').onclick=async()=>{await watch();refreshRuntime(true)};
 $('#toolReview').onclick=()=>navigate('Tool access');
 $('#draftSeen').onclick=()=>{try{draftTools([...new Set([...inventory.map(t=>t.Name),...declaredNames()])])}catch(e){onboardingError(e)}};
 instructions();
 mountClients();
}
function instructions(){
 stopPairing();
 const side=setup.kind==='sidecar';
 all('[data-kind]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.kind===setup.kind)));
 $('#configureTitle').textContent=side?'Add Guard to your project':setup.kind==='http'?'Connect a server URL':'Add your tool server';
 $('#agentName').readOnly=false;setup.entry=null;
 $('#instructions').innerHTML=side?`
 <div id="launchControls"></div>
 <div id="newPolicy"><h3>Which tools can your agent call?</h3>
 <p>List their exact names, one per line. Include every tool your agent uses.</p>
 <textarea rows="3" id="namesInput" autocomplete="off" spellcheck="false" aria-label="Tool names" placeholder="get_ticket&#10;update_ticket"></textarea>
 <button id="classify">Review tools →</button>
 <div id="reviewNames"></div>
 <p>Only mark a tool as read-only if it cannot change anything or send data. Actions can run before untrusted input. After that, sensitive actions may be denied. Use the editor for email delivery, file writes or custom approval rules.</p>
 <button id="buildFile" class="primary" hidden>Download reviewed settings</button>
 <h3>Import directly from code</h3>
 <p>Alternatively, run a one-time snippet where your agent keeps a dictionary named <code>tools</code>.</p>
 <div class="actions">
 <button id="pair">Copy registry import</button><button id="draftRegistry" hidden>Review draft</button><button id="manual">Policy editor</button></div>
 <p id="pairStatus" class="muted" role="status"></p>
 <p>Review imported actions before exporting.</p></div>`:
 setup.kind==='stdio'?`
 <div class="row"><h3>Server settings</h3><input type="file" id="clientFile" hidden accept=".json"><button id="importConfig">Choose JSON file</button></div>
 <p>In your app, open Settings and look for Tools or MCP servers. Paste a server entry, a settings file or a URL here. Leave passwords and keys in your app.</p>
 <textarea id="original" rows="4" spellcheck="false" aria-label="Original MCP server JSON" placeholder='{"command":"python","args":["server.py"]}'></textarea>
 <label id="sourceChoice" hidden>Which server do you want to connect?<select id="entryChoice"></select></label><small id="detected"></small>
 <p data-ready>Replace the original connection, keeping other servers and security settings intact. Restart the app.</p>`:
 `<p>Paste the URL your app currently uses for its MCP tool server. Use HTTPS or local HTTP without keys or query strings.</p>
 <input id="upstream" aria-label="Upstream MCP URL" placeholder="http://127.0.0.1:9000/mcp">
 <p data-ready>After starting Guard, replace the original server URL in your app with <code>http://127.0.0.1:<span id="proxyPort"></span>/mcp</code> <button id="copyURL">Copy local URL</button></p>`;
 $('#instructions').insertAdjacentHTML('beforeend',`
 <div class="row"><h2>${setup.kind==='stdio'?'Updated tool settings':config.binary?.endsWith('.exe')?'Start Guard in PowerShell':'Start Guard'}</h2><button data-copy="generated">${config.canWatch?'Copy & watch':'Copy'}</button></div>
 <pre id="generated"></pre>
 ${setup.kind==='stdio'?'<button id="copySingle" data-ready>Copy just this server entry</button>':''}
 ${side?'<div id="sdkRow"><h3>Place this file beside your agent code</h3><a id="sdkFile" download></a></div>':''}
 ${side?'<div class="row"><h2>Route every tool call through this code</h2><button data-copy="dispatch">Copy</button></div><p>Use the function below instead of calling tools directly. Give each conversation a unique session ID. Stop if Guard returns an error.</p><pre id="dispatch"></pre>':'<p data-ready class="muted">Refresh the app’s tool list. Guard records the names your app requests without running the tools.</p>'}`);
 if(setup.kind!=='stdio'){
  const recommended=side?config.sidecarPort:config.proxyPort;
  $('#instructions').insertAdjacentHTML('afterbegin',`<div class="form"><label>Local port (suggested)<input id="port" inputmode="numeric" maxlength="5"></label>
  ${side?'<label>Project language<select id="language"><option value="python">Python</option><option value="ts">TypeScript</option></select></label>':''}</div>`);
  $('#port').value=setup.ports[setup.kind]??recommended;
  $('#port').oninput=e=>{setup.ports[setup.kind]=e.target.value;refresh()};
 }
 if(side){
  setupCustom();launchControls();
  $('#language').value=setup.language;
  $('#language').onchange=e=>{setup.language=e.target.value;stopPairing();refresh()};
  $('#pair').onclick=()=>pair().catch(onboardingError);
  $('#manual').onclick=()=>navigate('Policy editor');
  $('#draftRegistry').onclick=()=>{try{draftTools(setup.registry)}catch(e){onboardingError(e)}};
 }else if($('#original')){
  setup.entry=null;
  setupInput();
  $('#copySingle').onclick=async()=>{
   try{
    const result=JSON.parse(wrapper())[setup.container][setup.name];
    await navigator.clipboard.writeText(JSON.stringify(result,null,2));
    if(config.canWatch){baseline=undefined;await watch()}
    if($('#copySingle'))$('#copySingle').textContent='Entry copied';
   }catch{onboardingError(Error('Check the selected entry and allow clipboard access.'))}
  };
 }else $('#upstream').oninput=refresh;
 all('[data-copy]').forEach(b=>b.onclick=async()=>{
  const previous=b.textContent,name=setup.name;
  try{
   await navigator.clipboard.writeText($('#'+b.dataset.copy).textContent);
   b.textContent='Copied';setTimeout(()=>b.textContent=previous,1400);
   if(b.isConnected&&name===setup.name&&config.canWatch&&b.dataset.copy==='generated'){
    baseline=undefined;
    await watch();
   }
  }
  catch{onboardingError(Error('Select the code and copy it manually.'))}
 });
 refresh();
}
function wrapper(){
 const input=$('#original').value.trim();
 if(!input)return '';
 if(!setup.entry)return '';
 const {name,entry}=setup.entry;
 if(name&&setup.name!==name)throw Error('Use the same name as your selected server.');
 if(!entry||typeof entry.command!=='string'||!entry.command.trim()||entry.url||entry.env||entry.headers||entry.envFile||Object.keys(entry).some(k=>!['command','args','type','cwd'].includes(k)))throw Error('Use command, args and optional cwd only. Keep environment and authentication settings in your trusted client.');
 if(entry.type&&entry.type!=='stdio'||!Array.isArray(entry.args??[])||(entry.args??[]).some(a=>typeof a!=='string'))throw Error('Expected a stdio command and a string array for args.');
 if(/(^|[\\/])sylenix-guard(\.exe)?$/i.test(entry.command))throw Error('This server already uses Guard.');
 const replacement={...entry,command:config.binary||'sylenix-guard',args:['--name',setup.name,'--approve','deny','--',entry.command,...(entry.args??[])]};
 if(setup.entry.multi)return JSON.stringify(replacement,null,2);
 return JSON.stringify({[setup.container]:{[setup.name]:replacement}},null,2);
}
function generate(){
 if(setup.kind==='stdio')return wrapper();
 const port=$('#port').value;
 if(!/^[1-9][0-9]{0,4}$/.test(port)||Number(port)>65535)throw Error('Enter a port from 1 to 65535.');
 const binary=config.binary||'sylenix-guard';
 const command=binary.endsWith('.exe')?"& '"+binary.replaceAll("'","''")+"'":"'"+binary.replaceAll("'","'\\''")+"'";
 if(setup.kind==='sidecar')return launchCommand(command,port);
 const upstream=$('#upstream').value.trim();
 if(!upstream)return '';
 if(!/^https?:\/\/[A-Za-z0-9.-]+(:[0-9]+)?(\/[A-Za-z0-9._~/-]*)?$/.test(upstream))throw Error('Use a plain endpoint without credentials, query, fragment or shell characters.');
 const url=new URL(upstream);
 if(url.protocol==='http:'&&!['127.0.0.1','localhost'].includes(url.hostname))throw Error('Use HTTPS for remote endpoints.');
 if(['127.0.0.1','localhost'].includes(url.hostname)&&(url.port||'80')===port)throw Error('Use different ports for the upstream and proxy.');
 return command+' proxy --listen 127.0.0.1:'+port+' --name '+setup.name+' --approve deny --upstream '+url.href;
}
function refresh(){
 $('#setupError').textContent='';
 if($('#copySingle'))$('#copySingle').textContent='Copy just this server entry';
 $('#generated').textContent='';
 const valid=simpleName.test(setup.name);
 try{
  if(!valid)throw Error('Enter 1–64 letters, digits, underscores or hyphens. Start with a letter or digit.');
  $('#generated').textContent=generate();
 }catch(e){onboardingError(e)}
 if($('#proxyPort'))$('#proxyPort').textContent=$('#port').value;
 if($('#dispatch')){
  showLaunchHint();

  $('#newPolicy').hidden=!!selectedLaunch;
  $('#dispatch').textContent=valid&&$('#generated').textContent?dispatcher():'';
  $('#pair').disabled=!valid;
  const ready=setup.registryFor===setup.name&&setup.registry.length;
  $('#draftRegistry').hidden=!ready;
  $('#pairStatus').textContent=ready?setup.registry.length+' declared names · '+setup.registry.slice(0,8).join(', '):'The snippet expires in five minutes. It sends only tool names to this tab.';
 }
 all('[data-copy]').forEach(b=>b.disabled=!$('#'+b.dataset.copy).textContent);
 $('#helpWatch').textContent=config.follow?'This console is bound to its launch file. Reopen without --audit to follow a different server.':
  valid?'Local file · audit-'+setup.name+'.jsonl':'Enter the Guard server name to select its audit.';
 for(const el of all('[data-ready]'))el.hidden=!$('#generated').textContent;
 if($('#copySingle')&&setup.entry?.multi)$('#copySingle').hidden=true;
 for(const btn of all('[data-copy]')){
  const empty=!$('#'+btn.dataset.copy).textContent;
  btn.closest('.row').hidden=empty;
  if(btn.dataset.copy==='dispatch')btn.closest('.row').nextElementSibling.hidden=empty;
 }
 $('#testConnection').disabled=!config.follow&&(!config.canWatch||!valid);
 connectionStatus();
 refreshRuntime(true);
}
function dispatcher(){
 const name=JSON.stringify(setup.name);
 return setup.language==='python'?`from sylenix_guard import Guard
guard = Guard("http://127.0.0.1:${$('#port').value}")

# tools maps tool names to synchronous handlers returning text.
def dispatch(tools, session_id, tool, args):
    session = (${name}, session_id, ${name})
    handler = tools[tool]
    guard.check(*session, tool, args)
    result = handler(**args)
    return guard.ingest(*session, tool, result)["sanitized"]`:
 `import { Guard } from "./sylenix_guard.ts";
const guard = new Guard("http://127.0.0.1:${$('#port').value}");
type Args = Record<string, unknown>;
type Handler = (args: Args) => Promise<string>;

async function dispatch(tools: Record<string, Handler>,
  session_id: string, tool: string, args: Args) {
  if (!Object.hasOwn(tools, tool)) throw Error("Unknown tool");
  const handler = tools[tool];
  const call = {agent_id: ${name}, session_id, server: ${name}, tool};
  await guard.check({...call, arguments: args});
  const content = await handler(args);
  const result = await guard.ingest({...call, content});
  return result.sanitized;
}`;
}
function registration(key){
 const endpoint=location.origin+'/registry/import';
 return setup.language==='python'?`import json, http.client
conn = http.client.HTTPConnection("127.0.0.1", ${location.port}, timeout=5)
try:
    conn.request("POST", "/registry/import", json.dumps(list(tools.keys())),
                 {"Content-Type":"application/json","Authorization":"Bearer ${key}"})
    if conn.getresponse().status != 204:
        raise RuntimeError("Tool import rejected")
finally:
    conn.close()`:
 `const response = await fetch("${endpoint}", {
  method: "POST", redirect: "error",
  headers: {"Content-Type":"application/json", Authorization:"Bearer ${key}"},
  body: JSON.stringify(Object.keys(tools))
});
if (response.status !== 204) throw Error("Tool import rejected");`;
}
async function registry(action,key=''){
 const response=await fetch('/registry/'+action,{method:'POST',redirect:'error',
  headers:{Authorization:'Bearer '+token,'X-Import-Key':key},signal:AbortSignal.timeout(8000)});
 if(!response.ok)throw Error('Registry import expired or unavailable. Copy a fresh snippet.');
 return response.json();
}
function stopPairing(){
 clearTimeout(pairing);
 if(activeImport?.key)registry('cancel',activeImport.key).catch(()=>{});
 activeImport=null;
}
async function pair(){
 stopPairing();
 const job=activeImport={name:setup.name};
 const {key}=await registry('start');
 if(job!==activeImport){registry('cancel',key).catch(()=>{});return}
 job.key=key;
 try{await navigator.clipboard.writeText(registration(key))}
 catch{stopPairing();throw Error('Allow clipboard access in this browser to copy the import.')}
 if(job!==activeImport)return;
 $('#pairStatus').textContent='Copied. Run once inside your local agent with its tools dictionary in scope. Waiting for names…';
 async function poll(){
  try{
   const {names}=await registry('read',key);
   if(job!==activeImport)return;
   if(!names){pairing=setTimeout(poll,1500);return}
   activeImport=null;setup.registry=names;setup.registryFor=job.name;
   if(names.length<=64&&!$('#namesInput').value.trim()){
    $('#namesInput').value=names.join('\n');
    $('#classify').click();
   }
   refresh();
  }catch(e){if(job===activeImport){stopPairing();refresh();onboardingError(e)}}
 }
 pairing=setTimeout(poll,1000);
}


function compareInventory(){
 $('#accessCompare')?.remove();
 $('#feed').insertAdjacentHTML('beforebegin',`<section id="accessCompare">
  <div><h2>Compare recorded tools with a draft</h2><p>Names alone cannot confirm which policy ran.</p></div>
  <button id="accessCheck">Check coverage →</button></section>`);
 const box=$('#accessCompare');
 $('#accessCheck').onclick=async()=>{
  let parsed;
  try{parsed=await request('policy',text)}catch{box.querySelector('p').textContent='Validate your draft in Policy editor first.';return}
  if(!box.isConnected)return;
  const servers=Object.keys(parsed.servers||{});
  if(!servers.length){box.querySelector('p').textContent='Add a draft server in Policy editor first.';return}
  box.innerHTML=`<div><h2>Draft coverage</h2><p></p></div>
   <select aria-label="Draft server">${servers.map(n=>'<option>'+esc(n)+'</option>').join('')}</select>
   <button id="accessEdit">Edit draft →</button>`;
  const select=box.querySelector('select');
  if(servers.includes(server))select.value=server;
  $('#accessEdit').onclick=()=>{server=select.value;navigate('Policy editor')};
  function compare(){
   const tools=parsed.servers[select.value].tools||{};
   let matched=0;
   $('#rows .head span:nth-child(2)').textContent='Draft capability';
   all('[data-tool-index]').forEach(el=>{
    const t=inventory[Number(el.dataset.toolIndex)];
    const mapped=Object.hasOwn(tools,t.Name);
    if(mapped)matched++;
    const cell=el.children[1];
    cell.textContent=mapped?capability({Capability:tools[t.Name].class}):'Unmapped';
    if(t.Quarantined)cell.textContent+=' · Quarantined';
    cell.classList.toggle('bad',!mapped);
    el.title=cell.textContent;
   });
   box.querySelector('p').textContent=matched+' of '+inventory.length+' recorded names mapped. Draft only. This checks names only.';
  }
  select.onchange=compare;compare();
 };
}
