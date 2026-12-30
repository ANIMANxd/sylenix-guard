// SPDX-License-Identifier: Apache-2.0
'use strict';

// Preferences are persisted by the Go server in a minimal user-config file.
// Browser session storage is only used for the private link token and chosen
// audit name. It is scoped to this origin and tab and is accessed defensively.
const PREF_DEFAULTS = Object.freeze({theme: 'system', landing: 'Overview', time: 'utc'});
const PREF_LANDINGS = [
 ['Overview', 'Overview'],
 ['Live monitor', 'Live monitor'],
 ['Session explorer', 'Session explorer'],
 ['Security insights', 'Security insights'],
 ['Decisions', 'Decisions'],
 ['Tool access', 'Tool access'],
 ['Audit trail', 'Audit trail'],
 ['Approvals', 'Approvals'],
 ['Policy editor', 'Policy editor'],
 ['Policy simulator', 'Policy simulator'],
 ['Policy history', 'Policy history'],
 ['Setup', 'Connect agent']
];
const PREF_THEMES = [['system', 'System (follow OS)'], ['light', 'Light'], ['dark', 'Dark']];
let consolePrefs = {...PREF_DEFAULTS};
let prefSaveChain = Promise.resolve();
let prefRevision = 0;
const prefMemory = new Map();
let prefSessionStorageAvailable = true;

function safeSessionGet(key) {
 try {
  const value = window.sessionStorage.getItem(key);
  if (value !== null) prefMemory.set(key, value);
  return value;
 } catch {
  prefSessionStorageAvailable = false;
  return prefMemory.has(key) ? prefMemory.get(key) : null;
 }
}

function safeSessionSet(key, value) {
 prefMemory.set(key, value);
 try {
  window.sessionStorage.setItem(key, value);
 } catch {
  prefSessionStorageAvailable = false;
 }
}

function normalizePreferences(value) {
 const input = value && typeof value === 'object' ? value : {};
 return {
  theme: PREF_THEMES.some(([v]) => v === input.theme) ? input.theme : PREF_DEFAULTS.theme,
  landing: PREF_LANDINGS.some(([v]) => v === input.landing) ? input.landing : PREF_DEFAULTS.landing,
  time: ['utc', 'local'].includes(input.time) ? input.time : PREF_DEFAULTS.time
 };
}

function pad2(n) {
 return String(n).padStart(2, '0');
}

function offsetZone(date) {
 const minutes = -date.getTimezoneOffset();
 const sign = minutes >= 0 ? '+' : '-';
 const abs = Math.abs(minutes);
 return 'UTC' + sign + pad2(Math.floor(abs / 60)) + ':' + pad2(abs % 60);
}

function browserZone(value) {
 const d = value instanceof Date ? value : value === undefined ? new Date() : new Date(value);
 if (Number.isNaN(d.getTime())) return 'UTC';
 try {
  const parts = new Intl.DateTimeFormat(undefined, {timeZoneName: 'short'}).formatToParts(d);
  const zone = parts.find(part => part.type === 'timeZoneName')?.value;
  return zone || offsetZone(d);
 } catch {
  return offsetZone(d);
 }
}

function asDate(value) {
 if (value instanceof Date) return value;
 if (typeof value === 'number') return new Date(value);
 if (typeof value === 'string' && value) return new Date(value);
 return null;
}

// Canonical audit timestamps stay untouched in audit data and API responses.
// These helpers only format values for display, always with a zone label.
function formatDateTime(value) {
 if (value === undefined || value === null || value === '') return '—';
 const d = asDate(value);
 if (!d || Number.isNaN(d.getTime())) return 'Unknown time';
 if (consolePrefs.time !== 'local') return d.toISOString().replace('T', ' ').replace('Z', ' UTC');
 const zone = browserZone(d);
 return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')} ${zone}`;
}

function formatTime(value) {
 if (value === undefined || value === null || value === '') return '—';
 const d = asDate(value);
 if (!d || Number.isNaN(d.getTime())) return '—';
 if (consolePrefs.time !== 'local') return d.toISOString().slice(11, 19) + ' UTC';
 const zone = browserZone(d);
 return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())} ${zone}`;
}

function displayZone(value){
 if(consolePrefs.time!=='local')return 'UTC';
 return browserZone(value);
}

function effectiveDarkTheme() {
 if (consolePrefs.theme === 'dark') return true;
 if (consolePrefs.theme === 'light') return false;
 return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
}

function applyThemePreference() {
 const dark = effectiveDarkTheme();
 document.documentElement.classList.toggle('dark', dark);
 const button = document.getElementById('theme');
 if (button) {
  const label = dark ? 'Switch to light theme' : 'Switch to dark theme';
  button.setAttribute('aria-label', label);
  button.title = label;
 }
}

if (window.matchMedia) {
 const scheme = window.matchMedia('(prefers-color-scheme: dark)');
 const onSchemeChange = () => {
  if (consolePrefs.theme === 'system') applyThemePreference();
 };
 if (scheme.addEventListener) scheme.addEventListener('change', onSchemeChange);
 else if (scheme.addListener) scheme.addListener(onSchemeChange);
}
applyThemePreference();

async function loadPreferences() {
 try {
  consolePrefs = normalizePreferences(await request('preferences'));
 } catch {
  consolePrefs = normalizePreferences(PREF_DEFAULTS);
 }
 applyThemePreference();
 return consolePrefs;
}

function prefNote(text = '', bad = false) {
 const node = document.getElementById('prefStatus');
 if (!node) return;
 node.textContent = text;
 node.className = bad ? 'error' : 'muted';
}

function syncPreferencesUI() {
 const theme = document.getElementById('prefTheme');
 const landing = document.getElementById('prefLanding');
 const time = document.getElementById('prefTime');
 if (theme) theme.value = consolePrefs.theme;
 all('[data-palette]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.palette===consolePrefs.theme)));
 if (landing) landing.value = consolePrefs.landing;
 if (time) time.value = consolePrefs.time;
 applyThemePreference();
 if (typeof page !== 'undefined' && page === 'Settings') settingsRuntime();
}

function savePreferences(candidate, status = 'Saved for this OS user. Applied on every local console port.') {
 const normalized = normalizePreferences(candidate);
 const revision = ++prefRevision;
 prefNote('Saving…');
 prefSaveChain = prefSaveChain.then(async () => {
  try {
   const saved = await request('preferences/save', JSON.stringify(normalized));
   consolePrefs = normalizePreferences(saved);
   if (revision !== prefRevision) return;
   syncPreferencesUI();
   if (status) prefNote(status);
  } catch (e) {
   if (revision !== prefRevision) return;
   syncPreferencesUI();
   prefNote(e.message || 'Cannot save preferences.', true);
  }
 });
 return prefSaveChain;
}

async function resetPreferences() {
 if (!confirm('Reset local console preferences to defaults? Theme will follow the system, the landing view will be Overview and timestamps will use UTC.')) return;
 const revision = ++prefRevision;
 prefNote('Resetting…');
 prefSaveChain = prefSaveChain.then(async () => {
  try {
   const saved = await request('preferences/reset', '');
   consolePrefs = normalizePreferences(saved);
   if (revision !== prefRevision) return;
   syncPreferencesUI();
   prefNote('Preferences reset to defaults.');
  } catch (e) {
   if (revision !== prefRevision) return;
   syncPreferencesUI();
   prefNote(e.message || 'Cannot reset preferences.', true);
  }
 });
 await prefSaveChain;
}

function toggleThemePreference() {
 const next = effectiveDarkTheme() ? 'light' : 'dark';
 const landing = document.getElementById('prefLanding')?.value ?? consolePrefs.landing;
 const time = document.getElementById('prefTime')?.value ?? consolePrefs.time;
 savePreferences({landing, time, theme: next});
}

function preferenceOptions(options, selected) {
 return options.map(([value, label]) => `<option value="${esc(value)}"${value === selected ? ' selected' : ''}>${esc(label)}</option>`).join('');
}

function settingsSourceText() {
 if (!source) return pollState === 'unavailable' ? 'Audit unavailable.' : 'Connecting to the local audit source.';
 const failed = pollState === 'unavailable';
 let name;
 if (source === 'example') name = 'Bundled sample trace (synthetic, not live)';
 else if (source === 'verify') name = 'Imported snapshot (static upload)';
 else if (source === 'watch') name = 'Following named audit · ' + watched + ' (checks every 5 seconds while visible)';
 else if (source === 'follow') name = 'Following launch file (--audit) · checks every 5 seconds while visible';
 else name = 'Selected audit source';
 return failed ? name + ' · audit unavailable' : name;
}

function settingsVerificationText() {
 if (!source) return pollState === 'unavailable' ? 'Verification failed · no data displayed.' : 'Not verified yet.';
 if (pollState === 'unavailable') return 'Verification failed · no data displayed.';
 if (source === 'example') return 'Synthetic sample · own unsigned hash chain, independent of the operator key (not live, not authenticated identity).';
 if (pollState === 'waiting') return 'Waiting for the first verified record.';
 if (config.signed) return 'Hash chain and Ed25519 signatures verified with the configured public key.';
 return 'Hash chain verified · signatures unchecked (not authenticated identity).';
}

function settingsCoverageText() {
 if (pollState === 'unavailable') return 'No verified snapshot available.';
 if (!source || !pollState) return 'Loading source state…';
 if (pollState === 'waiting' || !count) return 'Waiting for the first verified record.';
 return `${count} verified record${count === 1 ? '' : 's'} available · activity views show the latest ${Math.min(rows.length, 500)}.`;
}

function settingsLimitsText() {
 return 'Imported snapshot 32 MiB · Activity window 500 records · Tool inventory 4,096 names and 160 bytes per name · Session explorer 4,096 groups and 100 events/page · Approvals 500 entries · Security insights 200 evidence rows (256 tool / 256 repeated-denial / 128 rule groups) · Policy drafts 256 KiB · Simulator 32 steps / 512 KiB.';
}

function settingsRuntime() {
 const box = document.getElementById('runtimeInfo');
 if (!box || !box.isConnected) return;
 const rows = [
  ['Version', config.version ? String(config.version) : 'Unavailable'],
  ['Source mode', settingsSourceText()],
  ['Verification', settingsVerificationText()],
  ['Coverage', settingsCoverageText()],
  ['Limits', settingsLimitsText()]
 ];
 box.innerHTML = rows.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('');
}

function settingsPage() {
 const localZone = browserZone();
 view.innerHTML = title('Settings', 'Customize this console without changing Guard policies or enforcement.') +
  `<div class="settingsGrid">
   <div class="card pad">
    <div class="row"><h2>Appearance</h2><select id="prefTheme" aria-label="Theme">${preferenceOptions(PREF_THEMES, consolePrefs.theme)}</select></div>
    <div class="themeSamples" role="group" aria-label="Theme previews">
     ${PREF_THEMES.map(([mode])=>`<button data-palette="${mode}" aria-pressed="${mode===consolePrefs.theme}">
     <span class="miniUI" aria-hidden="true"><i></i><i></i><i></i></span>
     <span>${mode[0].toUpperCase()+mode.slice(1)}${icon('check',14)}</span></button>`).join('')}
    </div>
    <div class="prefGrid">

     <label>Default landing view<select id="prefLanding">${preferenceOptions(PREF_LANDINGS, consolePrefs.landing)}</select></label>
     <label>Timestamps<select id="prefTime">
      <option value="utc"${consolePrefs.time === 'utc' ? ' selected' : ''}>UTC</option>
      <option value="local"${consolePrefs.time === 'local' ? ' selected' : ''}>Local time (${esc(localZone)})</option>
     </select></label>
    </div>
    <div class="actions"><button id="resetPrefs">Reset preferences</button></div>
    <p role="status" id="prefStatus" class="muted"></p>
    <p class="muted">Preferences are saved for this OS user in <code>sylenix-guard/console-preferences.json</code>.</p>
    <p class="muted" id="storageNote"></p>
   </div>
   <div class="card pad">
    <div class="row"><h2>Runtime information</h2><small>Read-only</small></div>
    <p class="muted">Current instance and audit source. Credentials and signing keys stay private.</p>
    <dl class="runtimeRows" id="runtimeInfo"></dl>
    <div class="actions"><button id="settingsSource">Audit source</button><button id="settingsPolicy">Policy editor</button><button id="settingsConnect">Connect agent</button></div>
   </div>
  </div>`;
 const saveFromControls = () => {
  savePreferences({
   theme: document.getElementById('prefTheme').value,
   landing: document.getElementById('prefLanding').value,
   time: document.getElementById('prefTime').value
  });
 };
 all('[data-palette]').forEach(b=>b.onclick=()=>{$('#prefTheme').value=b.dataset.palette;saveFromControls()});
 $('#prefTheme').onchange = saveFromControls;
 $('#prefLanding').onchange = saveFromControls;
 $('#prefTime').onchange = saveFromControls;
 $('#resetPrefs').onclick = resetPreferences;
 $('#settingsSource').onclick = () => $('#info').showModal();
 $('#settingsPolicy').onclick = () => navigate('Policy editor');
 $('#settingsConnect').onclick = () => navigate('Setup');
 $('#storageNote').textContent = prefSessionStorageAvailable
  ? 'The private link token and audit name use origin-scoped session storage. Closing this tab clears them.'
  : 'Browser session storage is unavailable in this tab, so the private-link token stays in this page context only and cannot persist across reloads. Preferences are still saved in the local user-config file and contain no tokens, secrets or audit data.';
 prefNote('');
 settingsRuntime();
}
