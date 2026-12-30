// SPDX-License-Identifier: Apache-2.0
'use strict';

const insightState = {
 serial: 0,
 loading: false,
 identity: '',
 data: null,
 error: '',
 waiting: false,
 stale: false,
 lastCount: null,
 filters: {outcome: 'review', flag: '', tool: '', rule: '', session: ''}
};
let insightLastFile = null;
let insightFileSerial = 0;

function insightIdentity() {
 let id = source + (source === 'watch' ? '/' + watched : '');
 if (source === 'verify' && file) {
  if (insightLastFile !== file) {
   insightLastFile = file;
   insightFileSerial++;
  }
  id += '/' + insightFileSerial;
 }
 return id;
}

function insightSourceLabel() {
 if (source === 'example') return 'Bundled sample trace (synthetic, not live)';
 if (source === 'verify') return 'Imported snapshot (static upload)';
 if (source === 'watch') return 'Following named audit · ' + watched;
 if (source === 'follow') return 'Following launch file (--audit)';
 return 'Not connected';
}

function insightVerificationLabel() {
 if (!source) return 'Waiting for a verified audit source';
 if (insightState.error || pollState === 'unavailable') return 'Verification failed · no data displayed';
 if (source === 'example') return 'Synthetic sample · own unsigned hash chain, independent of the operator key (not live, not authenticated identity)';
 if (pollState === 'waiting') return 'Waiting for the first verified record';
 if (config.signed) return 'Hash chain and Ed25519 signatures verified with the configured public key';
 return 'Hash chain verified · signatures unchecked (not authenticated identity)';
}

function insightHeaders() {
 const f = insightState.filters;
 const headers = {'X-Explore': 'insights', 'X-Page': '0', 'X-Outcome': f.outcome || ''};
 if (f.flag) headers['X-Insight-Flag'] = f.flag;
 if (f.tool) headers['X-Insight-Tool'] = f.tool;
 if (f.rule) headers['X-Insight-Rule'] = f.rule;
 if (f.session) headers['X-Insight-Session'] = f.session;
 return headers;
}

function renderInsightSource() {
 const card = document.getElementById('insightSourceCard');
 if (!card) return;
 const data = insightState.data;
 const sample = source === 'example';
 const failed = !!insightState.error || pollState === 'unavailable';
 const coverage = data
  ? `${data.Records} verified record${data.Records === 1 ? '' : 's'} · ${data.Decisions} decision${data.Decisions === 1 ? '' : 's'}`
  : insightState.waiting ? 'Waiting for the first verified record' : failed ? 'Unavailable while the source is unverified' : 'Verifying complete chain…';
 const range = data && data.First ? `${formatDateTime(data.First)} – ${formatDateTime(data.Last)}` : 'Unavailable';
 const dataLabel = failed ? 'Unavailable · source not verified' : sample ? 'Synthetic sample · not live' : source === 'verify' ? 'Static verified snapshot' : source === 'watch' || source === 'follow' ? 'Verified local audit · follows on the polling cycle' : 'Unavailable';
 card.innerHTML = `<div class="row sourceHead">
   <div class="row sourceTitle"><h2>${sample?"Email operations":esc(insightSourceLabel())}</h2>${sample ? '<span class="badge">Sample · not live</span>' : ''}</div>
   <div class="actions"><button id="insightRefresh"${insightState.loading ? ' disabled' : ''}>${insightState.loading ? 'Verifying…' : 'Refresh insights'}</button><button id="insightSourceOpen">Audit source</button></div>
  </div>
  <div class="sourceGrid">
   <div><small>Coverage</small><strong>${esc(coverage)}</strong></div>
   <div><small>Time range</small><strong>${esc(range)}</strong></div>
   <div><small>Verification</small><strong class="${failed ? 'bad' : ''}">${esc(insightVerificationLabel())}</strong></div>
  </div>
  ${!sample?'<small class="refreshHelp">'+esc(dataLabel)+' · Refresh for a full scan. Polling checks only the recent window.</small>':''}
  ${insightState.stale ? '<p class="staleNote" role="status">New verified audit events are available. Refresh insights to recompute this snapshot.</p>' : ''}`;
 const refresh = document.getElementById('insightRefresh');
 if (refresh) refresh.onclick = () => loadInsights();
 const open = document.getElementById('insightSourceOpen');
 if (open) open.onclick = () => $('#info').showModal();
}

function insightsPage() {
 Object.assign(insightState, {
  serial: insightState.serial + 1,
  loading: false,
  identity: '',
  data: null,
  error: '',
  waiting: false,
  stale: false,
  lastCount: null,
  filters: {outcome: 'review', flag: '', tool: '', rule: '', session: ''}
 });
 view.innerHTML = title('Security insights', 'Review enforced decisions and observe-mode predictions across the verified audit.') +
  '<div id="insightSourceCard" class="card pad insightSource"></div><div id="insightBody"><p class="empty">Verifying the full verified audit…</p></div>';
 renderInsightSource();
 loadInsights();
}

function insightsChanged(error = '') {
 if (page !== 'Security insights') return;
 const body = document.getElementById('insightBody');
 if (!body || !body.isConnected) return;
 if (error) {
  insightState.serial++;
  insightState.loading = false;
  insightState.data = null;
  insightState.waiting = false;
  insightState.stale = false;
  insightState.identity = '';
  insightState.error = error;
  renderInsightSource();
  body.innerHTML = `<div class="card pad"><p class="error" role="alert">${esc(error)}</p><p class="muted">No partial insights are shown. Stale data was cleared. Check the file, chain, size and public key, or choose another audit source.</p><div class="actions"><button id="insightRetry">Retry verification</button><button id="insightSourceFromError">Audit source</button></div></div>`;
  document.getElementById('insightRetry').onclick = () => loadInsights();
  document.getElementById('insightSourceFromError').onclick = () => $('#info').showModal();
  return;
 }
 const current = source ? insightIdentity() : '';
 if (current !== insightState.identity) {
  insightState.serial++;
  insightState.loading = false;
  insightState.data = null;
  insightState.waiting = false;
  insightState.stale = false;
  insightState.identity = '';
  insightState.error = '';
  renderInsightSource();
  if (source) loadInsights();
  return;
 }
 if (insightState.identity && count !== insightState.lastCount && !insightState.loading) {
  if (!insightState.stale) {
   insightState.stale = true;
   renderInsightSource();
  }
 }
}

async function loadInsights() {
 if (page !== 'Security insights') return;
 const body = document.getElementById('insightBody');
 if (!body || !body.isConnected) return;
 if (!source) {
  insightState.serial++;
  insightState.loading = false;
  insightState.data = null;
  insightState.error = '';
  insightState.waiting = false;
  insightState.identity = '';
  renderInsightSource();
  body.innerHTML = '<p class="empty">Waiting for a verified audit source. Connect an agent or open an audit.</p>';
  return;
 }
 const serial = ++insightState.serial;
 const mode = source;
 const watchName = watched;
 const fileRef = file;
 const identity = insightIdentity();
 insightState.loading = true;
 insightState.error = '';
 insightState.waiting = false;
 insightState.identity = identity;
 if (!insightState.data) {
  body.innerHTML = '<p class="empty">Verifying the full verified audit…</p>';
 } else {
  const status = document.getElementById('insightStatus');
  if (status) status.textContent = 'Verifying complete audit…';
 }
 renderInsightSource();
 try {
  const data = await request(mode, mode === 'watch' ? watchName : mode === 'verify' ? fileRef : '', true, insightHeaders());
  if (serial !== insightState.serial || !body.isConnected || page !== 'Security insights' || source !== mode || watched !== watchName || (mode === 'verify' && file !== fileRef)) return;
  if (data.waiting) {
   insightState.loading = false;
   insightState.data = null;
   insightState.waiting = true;
   insightState.error = '';
   insightState.identity = identity;
   insightState.lastCount = count;
   renderInsightSource();
   body.innerHTML = '<p class="empty">Waiting for the first verified audit record. No insights are calculated from an unavailable source.</p>';
   return;
  }
  insightState.loading = false;
  insightState.data = data;
  insightState.error = '';
  insightState.waiting = false;
  insightState.identity = identity;
  insightState.stale = false;
  insightState.lastCount = count;
  renderInsightSource();
  renderInsightBody();
 } catch (err) {
  if (serial !== insightState.serial || !body.isConnected || page !== 'Security insights' || source !== mode || watched !== watchName || (mode === 'verify' && file !== fileRef)) return;
  insightState.loading = false;
  insightState.data = null;
  insightState.error = err.message || 'No verified snapshot. Check the file, chain, size and public key.';
  insightState.waiting = false;
  insightState.stale = false;
  insightState.identity = '';
  renderInsightSource();
  body.innerHTML = `<div class="card pad"><p class="error" role="alert">${esc(insightState.error)}</p><p class="muted">No partial insights are shown. Stale data was cleared. Check the file, chain, size and public key, or choose another audit source.</p><div class="actions"><button id="insightRetry">Retry verification</button><button id="insightSourceFromError">Audit source</button></div></div>`;
  document.getElementById('insightRetry').onclick = () => loadInsights();
  document.getElementById('insightSourceFromError').onclick = () => $('#info').showModal();
 }
}

function insightRate(numerator, denominator, label) {
 if (!denominator) return `${label}: <strong>N/A</strong> (0 denominator)`;
 return `${label}: <strong>${numerator} / ${denominator}</strong> (${(numerator * 100 / denominator).toFixed(1)}%)`;
}

function insightListCard(titleText, list, totalGroups, limited, limit, kind, emptyText) {
 const shown = list.slice(0, 10);
 const rows = shown.map((row, i) => {
  const label = row.Key === '' ? 'No tool or rule recorded' : row.Key;
  return `<button class="insightRow" data-insight-list="${kind}" data-insight-index="${i}">
   <code>${esc(label)}</code><span>${row.Count}</span>${icon('next', 13)}</button>`;
 }).join('');
 const note = !list.length ? `<p class="empty">${esc(emptyText)}</p>` :
  `<p class="muted insightListNote">${list.length > shown.length ? `Top ${shown.length} of ${totalGroups} distinct` : `${totalGroups} distinct`}${limited ? ` · list capped at ${limit} groups; totals remain complete` : ''}.</p>`;
 return `<div class="card pad insightListCard"><div class="row"><h2>${esc(titleText)}</h2><small>${list.length ? shown.length + ' shown' : ''}</small></div>${rows || `<p class="empty">${esc(emptyText)}</p>`}${list.length ? note : ''}</div>`;
}

function surpriseInsightText(r) {
 return ruleNotes.get(r.Rule) || (r.Decision === 'allow' ? 'Permission was granted. An allowed decision does not prove the downstream action executed.' :
  r.Decision === 'deny' ? 'The call was blocked or denied. This does not prove an attack was attempted.' :
  r.Event === 'observe' ? 'Observe mode recorded a prediction. No live call was blocked.' : 'No additional rule explanation was recorded.');
}

function insightPanel(r) {
 const dialog = $('#panel');
 const body = $('#panelBody');
 if (!dialog || !body) return;
 const kind = r.Kind === 'native' ? 'Enforced native hook check' : r.Kind === 'sidecar' ? 'Enforced Sidecar check' : r.Kind === 'mcp' ? 'Enforced MCP allow/block' : 'Observe mode prediction (not enforced)';
 const fields = [
  ['Event', r.Event],
  ['Decision type', kind],
  ['Session', r.Session ? sessionName(r.Session) : 'Unavailable'],
  ['Rule', r.Rule || '—'],
  ['Capability', capability(r)],
  ['Taint flag', r.TaintKnown ? (r.Tainted ? 'Recorded true' : 'Recorded false') : 'Not recorded'],
  ['Confidential flag', r.ConfidentialKnown ? (r.Confidential ? 'Recorded true' : 'Recorded false') : 'Not recorded'],
  ['Time', formatDateTime(r.Time)]
 ];
 body.innerHTML = `<div class="rowhead">Audit event #${r.Seq}<button id="insightPanelClose" aria-label="Close">${icon('x')}</button></div>
  ${outcome(r)}<h2>${esc(describe(r))}</h2>
  ${shadow(r) ? '<p>Observe mode only. This prediction did not enforce a block.</p>' : ''}
  <p>${esc(surpriseInsightText(r))}</p>
  <dl>${fields.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
  ${r.Session ? '<button id="insightPanelSession">Open session timeline →</button>' : ''}
  ${['APPROVAL_DENIED', 'APPROVAL_GRANTED'].includes(r.Rule) ? '<button id="insightPanelApprovals">Open Approvals →</button>' : ''}`;
 $('#insightPanelClose').onclick = () => dialog.close();
 if (r.Session) $('#insightPanelSession').onclick = () => {
  dialog.close();
  openExplorer(r.Session,r.Seq);
 };
 if ($('#insightPanelApprovals')) $('#insightPanelApprovals').onclick = () => {
  dialog.close();
  navigate('Approvals');
 };
 if (!dialog.open) dialog.showModal();
}

function renderInsightBody() {
 const body = document.getElementById('insightBody');
 if (!body || !body.isConnected) return;
 const data = insightState.data;
 if (!data) {
  body.innerHTML = '<p class="empty">Verifying the full verified audit…</p>';
  return;
 }
 const f = insightState.filters;
 const enc = data.Enforced || {};
 const obs = data.Observe || {};
 const cov = data.Coverage || {};
 const flags = data.Flags || {};
 const appr = data.Approvals || {};
 const limits = data.Limits || {Tools: 256, Rules: 128, Repeated: 256, Evidence: 200};
 const notices = [];
 if (data.ToolsLimited) notices.push(`Blocked tool groups exceed the ${limits.Tools}-group cap; the top list is incomplete. Blocked totals remain complete.`);
 if (data.RulesLimited) notices.push(`Blocked rule groups exceed the ${limits.Rules}-group cap; the top list is incomplete. Blocked totals remain complete.`);
 if (data.WouldToolsLimited) notices.push(`Observe would-block tool groups exceed the ${limits.Tools}-group cap; the top list is incomplete. Observe totals remain complete.`);
 if (data.WouldRulesLimited) notices.push(`Observe would-block rule groups exceed the ${limits.Rules}-group cap; the top list is incomplete. Observe totals remain complete.`);
 if (data.RepeatedLimited) notices.push(`Repeated denial groups exceed the ${limits.Repeated}-group cap; some groups are not listed.`);
 if (data.EvidenceLimited) notices.push(`Evidence shows the latest ${(data.Evidence || []).length} of ${data.EvidenceTotal} matching events; refine filters to inspect older records.`);
 const flagMissing = Math.max(0, data.Decisions - flags.TaintRecorded);
 const confMissing = Math.max(0, data.Decisions - flags.ConfidentialRecorded);
 const outcomeOptions = [
  ['review', 'Blocked & would-block'],
  ['', 'All decisions'],
  ['deny', 'Enforced blocked'],
  ['allow', 'Enforced allowed'],
  ['would block', 'Observe would-block'],
  ['observe', 'Observe (would allow)']
 ];
 const flagOptions = [['', 'Any recorded flags'], ['tainted', 'Tainted recorded'], ['confidential', 'Confidential recorded']];
 const optionHTML = (options, selected) => options.map(([value, label]) => `<option value="${esc(value)}"${value === selected ? ' selected' : ''}>${esc(label)}</option>`).join('');
 const chips = [];
 if (f.tool) chips.push(`<button class="filterChip" data-insight-clear="tool">Tool: <code>${esc(f.tool || 'No tool recorded')}</code>${icon('x', 12)}</button>`);
 if (f.rule) chips.push(`<button class="filterChip" data-insight-clear="rule">Rule: <code>${esc(f.rule || 'No rule recorded')}</code>${icon('x', 12)}</button>`);
 if (f.session) chips.push(`<button class="filterChip" data-insight-clear="session">Session: <code>${esc(sessionName(f.session))}</code>${icon('x', 12)}</button>`);
 const evidence = data.Evidence || [];
 const focus=evidence.find(r=>r.Decision==='deny')||evidence.find(r=>r.Decision==='would block');
 const evidenceRows = evidence.map(r => `<button class="entry insightEntry" data-insight-evidence="${r.Seq}">
   <code>#${r.Seq}</code>
   <span class="tool">${icon(glyph(r))}<code>${esc(describe(r))}</code></span>
   ${outcome(r)}
   <code class="rule">${esc(r.Rule || '—')}</code>
   <time>${esc(time(r))}</time>${icon('next', 14)}
  </button>`).join('');
 let emptyEvidence;
 if (!data.Decisions) emptyEvidence = 'No decision records in this verified snapshot.';
 else if (data.EvidenceTotal === 0 && (f.tool || f.rule || f.session || f.flag || f.outcome !== 'review')) emptyEvidence = 'No matching decision events for these filters.';
 else emptyEvidence = 'No enforced blocks or observe would-block predictions in this snapshot.';
 const repeated = data.RepeatedDenials || [];
 const repeatedRows = repeated.slice(0, 10).map((row, i) => `<div class="insightRepeatRow">
   <button class="insightRowMain" data-insight-repeat="${i}">
    <span><code>${esc(row.Tool || 'No tool recorded')}</code><small>${esc(sessionName(row.Session))} · ${row.Denials} denials · last ${esc(formatDateTime(row.Last))}</small></span>${icon('filter', 14)}
   </button>
   <button class="link" data-insight-repeat-session="${i}">Session →</button>
  </div>`).join('');
 const repeatedNote = repeated.length ? `<p class="muted insightListNote">${repeated.length > 10 ? `Top 10 of ${repeated.length} repeated groups` : `${repeated.length} repeated group${repeated.length === 1 ? '' : 's'}`}${data.RepeatedLimited ? ` · capped at ${limits.Repeated} groups` : ''}. Labels are temporary per console process.</p>` : '<p class="empty">No repeated denials in identified sessions.</p>';
 body.innerHTML = `<p role="status" id="insightStatus" class="muted"></p>
  ${focus?`<section class="focusFinding"><div><small>${focus.Decision==='deny'?'Recorded block':'Observe prediction'} · #${focus.Seq}</small>
   <h2>${esc(describe(focus))} · ${esc(focus.Rule||label(focus)[0])}</h2>
   <p>${esc(surpriseInsightText(focus))}</p></div>
   <button id="findingFocus">${focus.Session?'Investigate session':'Inspect evidence'} →</button></section>`:''}
  <div class="insightSummary">
   <div class="card pad metric">
    <small>Enforced decisions</small>
    <div class="metricValue">${enc.Total || 0}</div>${ratioBar(enc.Blocked,enc.Total)}
    <p class="metricLine">${enc.Allowed || 0} allowed · ${enc.Blocked || 0} blocked</p>
    <p class="metricLine">Sidecar check: ${enc.SidecarAllowed || 0} allowed / ${enc.SidecarBlocked || 0} blocked<br>Native hook check: ${enc.NativeAllowed || 0} allowed / ${enc.NativeBlocked || 0} blocked<br>MCP allow/block: ${enc.MCPAllowed || 0} allowed / ${enc.MCPBlocked || 0} blocked</p>
    <p class="metricLine">${insightRate(enc.Blocked || 0, enc.Total || 0, 'Enforced block rate')}</p>
   </div>
   <div class="card pad metric">
    <small>Observe predictions</small>
    <div class="metricValue">${obs.Total || 0}</div>${ratioBar(obs.WouldBlock,obs.Total,"prediction")}
    <p class="metricLine">${obs.WouldBlock || 0} would block · ${obs.WouldAllow || 0} no block prediction</p>
    <p class="metricLine">${insightRate(obs.WouldBlock || 0, obs.Total || 0, 'Observe would-block rate')}</p>
    <p class="metricLine muted">Predictions only. Observe mode did not enforce these blocks.</p>
   </div>
   <div class="card pad metric">
    <small>Recorded flags &amp; approvals</small>
    <p class="metricLine">Tainted: ${flags.TaintTrue || 0} true · ${(flags.TaintRecorded || 0) - (flags.TaintTrue || 0)} false recorded · ${flagMissing} not recorded</p>
    <p class="metricLine">Confidential: ${flags.ConfidentialTrue || 0} true · ${(flags.ConfidentialRecorded || 0) - (flags.ConfidentialTrue || 0)} false recorded · ${confMissing} not recorded</p>
    <p class="metricLine muted">Only flags present in a record are counted as recorded.</p>
    <p class="metricLine">Approvals: ${appr.Requests || 0} requests · ${appr.Outcomes || 0} outcomes. <button class="link" id="insightApprovalsLink">Open Approvals →</button></p>
   </div>
  </div>
  <p class="muted insightNote">Counted once: ${cov.Decisions || 0} decisions from ${cov.Records || data.Records || 0} verified records. Excluded from decision rates: ${cov.ApprovalRequests || 0} approval requests, ${cov.ApprovalOutcomes || 0} approval outcomes, ${cov.Ingest || 0} ingests, ${cov.Discovery || 0} discovery records, ${cov.Other || 0} other. Allowed decisions do not prove execution; blocked decisions do not prove an attack was attempted; observe predictions were not enforced.</p>
  ${notices.length ? `<div class="card pad insightNotice"><p class="error">${esc(notices.join(' '))}</p></div>` : ''}
  <div class="card pad" id="evidenceCard">
   <div class="row"><h2>Supporting events</h2><small>${data.EvidenceTotal || 0} matching</small></div>
   <div class="form insightFilters">
    <label>Evidence outcome<select id="insightOutcome">${optionHTML(outcomeOptions, f.outcome)}</select></label>
    <label>Recorded flag<select id="insightFlag">${optionHTML(flagOptions, f.flag)}</select></label>
   </div>
   <div class="insightFilterBar">
    <span class="muted">Summary covers the full snapshot; these filters narrow only the evidence list.</span>
    <div class="actions">${chips.length ? chips.join('') + '<button id="insightClearDrill">Clear drill-down</button>' : ''}<button id="insightResetFilters">Reset filters</button></div>
   </div>
   <div class="insightEvents">
    <div class="entry head insightEntry insightHead"><span>#</span><span>Tool / event</span><span>Outcome</span><span>Rule</span><time>Time</time><span></span></div>
    ${evidenceRows || `<p class="empty">${esc(emptyEvidence)}</p>`}
   </div>
   ${data.EvidenceLimited ? `<p class="muted insightListNote">Showing the latest ${evidence.length} of ${data.EvidenceTotal} matching events.</p>` : ''}
  </div>
  <div class="insightColumns">
   ${insightListCard('Top blocked tools', data.TopBlockedTools || [], data.BlockedToolGroups || 0, !!data.ToolsLimited, limits.Tools, 'blockedTools', 'No enforced blocks in this snapshot.')}
   ${insightListCard('Top blocked rules', data.TopBlockedRules || [], data.BlockedRuleGroups || 0, !!data.RulesLimited, limits.Rules, 'blockedRules', 'No enforced blocks in this snapshot.')}
   ${insightListCard('Observe would-block tools', data.TopWouldBlockTools || [], data.WouldBlockToolGroups || 0, !!data.WouldToolsLimited, limits.Tools, 'wouldTools', 'No observe would-block predictions in this snapshot.')}
   ${insightListCard('Observe would-block rules', data.TopWouldBlockRules || [], data.WouldBlockRuleGroups || 0, !!data.WouldRulesLimited, limits.Rules, 'wouldRules', 'No observe would-block predictions in this snapshot.')}
   <div class="card pad insightListCard insightWide">
    <div class="row"><h2>Repeated denials</h2><small>${repeated.length ? Math.min(10, repeated.length) + ' shown' : ''}</small></div>
    ${repeatedRows || '<p class="empty">No repeated denials in identified sessions.</p>'}
    ${repeated.length ? repeatedNote : ''}
   </div>
  </div>`;
 const outcomeSelect = $('#insightOutcome');
 const flagSelect = $('#insightFlag');
 outcomeSelect.onchange = () => {
  insightState.filters.outcome = outcomeSelect.value;
  loadInsights();
 };
 flagSelect.onchange = () => {
  insightState.filters.flag = flagSelect.value;
  loadInsights();
 };
 all('[data-insight-clear]').forEach(button => button.onclick = () => {
  insightState.filters[button.dataset.insightClear] = '';
  loadInsights();
 });
 const clearDrill = $('#insightClearDrill');
 if (clearDrill) clearDrill.onclick = () => {
  insightState.filters.tool = '';
  insightState.filters.rule = '';
  insightState.filters.session = '';
  loadInsights();
 };
 $('#insightResetFilters').onclick = () => {
  insightState.filters = {outcome: 'review', flag: '', tool: '', rule: '', session: ''};
  loadInsights();
 };
 if(focus)$('#findingFocus').onclick=()=>focus.Session?openExplorer(focus.Session,focus.Seq):insightPanel(focus);
 $('#insightApprovalsLink').onclick = () => navigate('Approvals');
 all('[data-insight-evidence]').forEach(button => button.onclick = () => {
  const event = (insightState.data?.Evidence || []).find(row => row.Seq === Number(button.dataset.insightEvidence));
  if (event) insightPanel(event);
 });
 all('[data-insight-list]').forEach(button => button.onclick = () => {
  const lists = {
   blockedTools: insightState.data?.TopBlockedTools || [],
   blockedRules: insightState.data?.TopBlockedRules || [],
   wouldTools: insightState.data?.TopWouldBlockTools || [],
   wouldRules: insightState.data?.TopWouldBlockRules || []
  };
  const row = lists[button.dataset.insightList]?.[Number(button.dataset.insightIndex)];
  if (!row) return;
  const f = insightState.filters;
  f.tool = button.dataset.insightList.endsWith('Tools') ? row.Key : '';
  f.rule = button.dataset.insightList.endsWith('Rules') ? row.Key : '';
  f.session = '';
  f.outcome = button.dataset.insightList.startsWith('would') ? 'would block' : 'deny';
  f.flag = '';
  loadInsights();
 });
 all('[data-insight-repeat]').forEach(button => button.onclick = () => {
  const row = (insightState.data?.RepeatedDenials || [])[Number(button.dataset.insightRepeat)];
  if (!row) return;
  const f = insightState.filters;
  f.tool = row.Tool;
  f.rule = '';
  f.session = row.Session;
  f.outcome = 'deny';
  f.flag = '';
  loadInsights();
 });
 all('[data-insight-repeat-session]').forEach(button => button.onclick = () => {
  const row = (insightState.data?.RepeatedDenials || [])[Number(button.dataset.insightRepeatSession)];
  if (row) openExplorer(row.Session);
 });
}
