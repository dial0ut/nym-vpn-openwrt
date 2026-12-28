'use strict';
// Behavioural checks for the NymVPN LuCI view. Loads the real modules through
// the LuCI emulation in luci-env.js with a scripted rpc, drives the DOM the
// way a user would, and asserts on what the page does. Run with `npm test`.
const fs = require('fs');
const path = require('path');
const { createEnv } = require('./luci-env');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
let total = 0;
function check(cond, msg) {
  total++;
  console.log((cond ? '  ok   ' : '  FAIL ') + msg);
  if (!cond) failures++;
}
function section(name) {
  console.log('\n# ' + name);
}
function eq(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

// ---------------------------------------------------------------- fixtures
const GATEWAYS = [
  { id: 'A1', name: 'alpha-entry', country: 'DE', performance: 'High (load: Low, uptime: 99%)', bridges: true, family: 'Acme Ops' },
  { id: 'A2', name: 'alpha-two', country: 'DE', performance: 'Medium (load: Low, uptime: 98%)', bridges: false, family: null },
  { id: 'B1', name: 'beta-exit', country: 'FR', performance: 'High (load: Low, uptime: 99%)', bridges: true, family: 'Acme Ops' },
];
const CONNECTED = {
  state: 'connected', connected: true, connected_seconds: 5,
  entry_name: 'alpha-entry', entry_id: 'A1', entry_ip: '1.1.1.1', entry_country: 'DE', entry_family: 'Acme Ops',
  exit_name: 'beta-exit', exit_id: 'B1', exit_ip: '2.2.2.2', exit_country: 'FR', exit_family: 'Acme Ops',
};
const TUNNEL = { ipv6: 'off', two_hop: 'on', killswitch: 'on', circumvention_transports: 'off', legacy_split_tunnel: 'off', stealth_api: 'off',
  always_on: 'off', gateway_independence: { enabled: true, notifications: true } };
const AO_ACTIVE = { enabled: true, active: true, paused: false, attempt: 0, next_retry_secs: null, last_error: null, latched: null };

function baseInit(extra) {
  return Object.assign({
    status: { state: 'disconnected' },
    info: { version: '1.2.3' },
    tunnel_config: Object.assign({}, TUNNEL),
    account: { identity: 'DEVICE1', state: 'Active' },
    network: { network: 'mainnet' },
    daemon: { running: true, enabled: true },
    ad_block: { enabled: false },
    dns: { enabled: false, servers: '' },
    inbound_exemptions: [],
    split_exclusions: [],
    split_status: { nftset_supported: true },
    clients: [{ mac: 'aa:bb:cc:dd:ee:ff', ip: '192.168.1.50', hostname: 'laptop' }],
  }, extra || {});
}

function setup(opts) {
  opts = opts || {};
  const env = createEnv(opts);
  const view = env.require('view.nym-vpn.config');
  const container = view.render(opts.init || baseInit());
  env.document.body.appendChild(container);
  return Object.assign(env, { view, container });
}

// ----------------------------------------------------------------- helpers
const q = (t, sel) => t.document.querySelector(sel);
const qa = (t, sel) => Array.from(t.document.querySelectorAll(sel));
const byId = (t, id) => t.document.getElementById(id);
const cardTitles = (t) => qa(t, '.nym-card .nym-card-title').map((e) => e.textContent.trim());
const card = (t, title) => qa(t, '.nym-card').find((c) => c.querySelector('.nym-card-title').textContent.trim() === title);
const modal = (t) => q(t, '.nym-modal-overlay');
const modalButtons = (t) => qa(t, '.nym-modal-buttons button').map((b) => b.textContent);
const clickModalButton = (t, text) => qa(t, '.nym-modal-buttons button').find((b) => b.textContent === text).click();
const toasts = (t) => qa(t, '.nym-toast-message').map((e) => e.textContent);
const callsTo = (t, method) => t.calls.filter((c) => c.method === method).map((c) => c.params);
const actionBtn = (t) => t.container.querySelector('.nym-status-hero .nym-action-buttons button');
const statusLabel = (t) => t.container.querySelector('.nym-status-label').textContent;
function fire(t, el, type) {
  el.dispatchEvent(new t.window.Event(type, { bubbles: true, cancelable: true }));
}
function setToggle(t, id, checked) {
  const el = byId(t, id);
  el.checked = checked;
  fire(t, el, 'change');
  return el;
}
// The hero shows the picker of the current mode: wg (Fast) or mixnet.
const heroTunnel = (t) => (q(t, '.nym-mode-switch button.active').textContent === 'Fast' ? 'wg' : 'mixnet');
const countrySel = (t, role, tunnel) => q(t, 'select[name="' + (tunnel || heroTunnel(t)) + '_' + role + '_country"]');
const gatewayInput = (t, role, tunnel) => '[name="' + (tunnel || heroTunnel(t)) + '_' + role + '_gateway_id"]';
const modeButton = (t, name) => qa(t, '.nym-mode-switch button').find((b) => b.textContent === name);
async function pickGateways(t, entry, exit) {
  const entrySel = countrySel(t, 'entry');
  const exitSel = countrySel(t, 'exit');
  await entrySel.ensureLoaded();
  await exitSel.ensureLoaded();
  entrySel.value = entry || 'DE';
  fire(t, entrySel, 'change');
  exitSel.value = exit || 'FR';
  fire(t, exitSel, 'change');
  await sleep(30);
}
function connectEnv(overrides, initExtra) {
  let st = { state: 'disconnected' };
  const rpc = Object.assign({
    status: () => st,
    gateway_list_full: { gateways: GATEWAYS },
    connect: () => { st = CONNECTED; return { success: true }; },
  }, overrides || {});
  const t = setup({ rpc, init: baseInit(initExtra), undeclared: (overrides && overrides.__undeclared) || [] });
  t.setStatus = (s) => { st = s; };
  return t;
}

// --------------------------------------------------------------- scenarios
async function scenarioStructure() {
  section('page structure');
  const t = setup();
  check(eq(cardTitles(t), ['Tunnel Settings', 'Split Tunneling', 'Mixnet Tuning', 'DNS & Ad Blocking', 'Account', 'Service Management', 'Diagnostics', 'Daemon Logs']),
    'card order: ' + JSON.stringify(cardTitles(t)));
  check(!card(t, 'Privacy') && !byId(t, 'stats-toggle'), 'no Privacy card / statistics toggle');
  check(t.declared.indexOf('stats_get') === -1 && t.declared.indexOf('stats_set') === -1, 'stats_get / stats_set never declared');
  check(!t.calls.some((c) => /^stats_/.test(c.method)), 'no stats_* rpc call issued');
  const strayText = Array.from(t.document.body.querySelectorAll('*')).flatMap((el) => Array.from(el.childNodes)).filter((n) => n.nodeType === 3 && /^(null|undefined)$/.test(n.textContent.trim())).length;
  check(strayText === 0, 'no "null"/"undefined" text rendered anywhere on the page: ' + strayText);
  const rows = Array.from(card(t, 'Tunnel Settings').querySelectorAll('.nym-toggle-row .nym-toggle-title')).map((e) => e.textContent);
  check(rows[0] === 'Always On' && rows[1] === 'Kill-Switch', 'Always On leads Protection, kill-switch second: ' + JSON.stringify(rows));
  check(eq(rows.slice().sort(), ['Always On', 'Circumvention Transports', 'Gateway Independence', 'IPv6', 'Kill-Switch', 'Server Family Reminders', 'Stealth API Connect'].sort()),
    'all seven tunnel rows present, legacy split moved out, Fast/Mixnet on the hero');
  const splitCard = card(t, 'Split Tunneling');
  check(!!splitCard && splitCard.contains(byId(t, 'legacy-split-toggle')) && splitCard.contains(q(t, '.nym-split-section')), 'Split Tunneling card holds the legacy PBR switch and the exclusions');
  check(card(t, 'Tunnel Settings').contains(q(t, '.nym-inbound-section')), 'inbound services stay in Tunnel Settings');
  const groups = Array.from(card(t, 'Tunnel Settings').querySelectorAll('.nym-group-title')).map((e) => e.textContent);
  check(eq(groups, ['Protection', 'Inbound Services', 'Transport']), 'Tunnel Settings grouped: ' + JSON.stringify(groups));
  const protection = card(t, 'Tunnel Settings').querySelector('.nym-group');
  check(protection.contains(byId(t, 'killswitch-toggle')) && protection.contains(q(t, '.nym-inbound-section')) && protection.contains(byId(t, 'gw-independence-toggle')) && protection.contains(byId(t, 'family-reminders-toggle')) && protection.contains(byId(t, 'always-on-toggle')),
    'Protection holds kill-switch, its inbound exceptions, independence, reminders and always-on');
  check(q(t, '.nym-inbound-section').previousElementSibling === byId(t, 'killswitch-row'), 'inbound services sit directly under the kill-switch row');
  const tagged = qa(t, '.nym-toggle-row').filter((r) => r.querySelector('.nym-toggle-tag')).map((r) => r.querySelector('.nym-toggle-title').textContent);
  check(eq(tagged, ['Kill-Switch', 'Gateway Independence', 'Circumvention Transports', 'IPv6', 'Legacy Split Tunneling (PBR)']), 'reconnect tag on exactly the switches that apply on the next connect: ' + JSON.stringify(tagged));
  check(!qa(t, '.nym-toggle-desc').some((d) => /requires reconnect|applies immediately|no reconnect/i.test(d.textContent)), 'no row description repeats the reconnect note');
  check(byId(t, 'legacy-split-note').style.display === 'none', 'legacy note hidden while legacy split is off');
  check(q(t, '.nym-footer').textContent.indexOf('1.2.3') !== -1 && q(t, '.nym-footer').textContent.indexOf('mainnet') !== -1, 'footer shows version and network');
  check(q(t, '.nym-inbound-section').style.display === 'block' && q(t, '.nym-split-section').style.display === 'block', 'inbound and split sections shown (killswitch on, legacy off)');
  check(t.poll.queue.some((e) => e.i === 5) && t.poll.queue.some((e) => e.i === 10), 'status (5s) and daemon (10s) polls registered');

  const loaded = await t.view.load();
  check(t.calls.some((c) => c.method === 'init') && loaded && loaded.success === true, 'load() batches everything through init');

  // Legacy split on at load: killswitch greyed, sections hidden.
  const t2 = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { legacy_split_tunnel: 'on', killswitch: 'off' }) }) });
  check(byId(t2, 'killswitch-toggle').disabled && byId(t2, 'killswitch-row').style.opacity === '0.5', 'legacy split on: kill-switch disabled and dimmed');
  check(q(t2, '.nym-inbound-section').style.display === 'none' && q(t2, '.nym-split-section').style.display === 'none', 'legacy split on: inbound and split sections hidden');
  check(byId(t2, 'legacy-split-note').style.display === 'block' && /luci-app-pbr/.test(byId(t2, 'legacy-split-note').textContent), 'legacy split on: PBR note stands in for the exclusions');
  check(!/mixnet/.test(byId(t2, 'legacy-split-note').textContent), 'legacy split on, no mixnet route: nothing about them');
  const t2m = setup({ init: baseInit({ tunnel_config: { two_hop: 'on', legacy_split_tunnel: 'on', killswitch: 'off' },
      split_exclusions: [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1, via: 'mixnet' }] }) });
  check(/routed via the mixnet still use it/.test(byId(t2m, 'legacy-split-note').textContent), 'legacy split on: the hidden mixnet routes still apply, and the note says so');
}

// The cards carry one short clause per row; the full explanation sits behind
// an (i) button that expands inline, remembers itself in localStorage and
// links into the LuCI guide. Anchors are checked against the real headings
// of docs/guide/luci.md so a renamed section breaks the build here.
async function scenarioDisclosure() {
  section('progressive disclosure');
  const t = setup();
  const descs = qa(t, '.nym-toggle-desc').map((d) => d.textContent);
  const longest = Math.max(...descs.map((d) => d.length));
  check(descs.length >= 12 && longest <= 60, 'every row description is one clause of at most 60 characters (rows ' + descs.length + ', longest ' + longest + ')');
  check(qa(t, '.nym-card-description').length === 0 && qa(t, '.nym-tuning-warning').length === 0 && qa(t, '.nym-group-desc').length === 0, 'no card lead, tuning warning or static group description remains');

  const rowsWithMore = qa(t, '.nym-toggle-row').filter((r) => r.querySelector('.nym-more'));
  const titles = rowsWithMore.map((r) => r.querySelector('.nym-toggle-title').textContent);
  check(eq(titles, ['Always On', 'Kill-Switch', 'Gateway Independence', 'Server Family Reminders', 'Circumvention Transports', 'Stealth API Connect', 'IPv6', 'Reach the Mixnet Through Fast Mode', 'Legacy Split Tunneling (PBR)', 'Disable Poisson Delays', 'Disable Background Cover Traffic', 'Custom DNS', 'Ad Blocking']), 'long-form text behind an expander on every switch row: ' + JSON.stringify(titles));
  check(rowsWithMore.every((r) => {
    const b = r.querySelector('.nym-toggle-head .nym-info-btn');
    const p = r.querySelector('.nym-more');
    return b && b.tagName === 'BUTTON' && b.getAttribute('type') === 'button' && b.getAttribute('aria-controls') === p.id
      && b.getAttribute('aria-expanded') === 'false' && p.hidden && /^More about /.test(b.getAttribute('aria-label'));
  }), 'each expander is a type=button in the row head, aria-expanded=false, controlling its hidden panel');
  // Own head only: Protection contains the Inbound Services group.
  const groupsWithMore = qa(t, '.nym-group').filter((g) => g.querySelector(':scope > .nym-group-head .nym-info-btn')).map((g) => g.querySelector(':scope > .nym-group-head .nym-group-title').textContent);
  check(eq(groupsWithMore, ['Inbound Services', 'Exclusions']), 'group-level expanders on Inbound Services and Exclusions: ' + JSON.stringify(groupsWithMore));

  const ksRow = byId(t, 'killswitch-row');
  const ksBtn = ksRow.querySelector('.nym-info-btn');
  const ksPanel = ksRow.querySelector('.nym-more');
  const savesBefore = callsTo(t, 'tunnel_set').length;
  const wasChecked = byId(t, 'killswitch-toggle').checked;
  ksBtn.click();
  check(ksBtn.getAttribute('aria-expanded') === 'true' && !ksPanel.hidden && ksBtn.classList.contains('open'), 'click opens: aria-expanded=true, panel shown');
  check(byId(t, 'killswitch-toggle').checked === wasChecked && callsTo(t, 'tunnel_set').length === savesBefore, 'opening the details neither flips the switch nor saves');

  const link = ksPanel.querySelector('a.nym-learn-more');
  check(link && link.getAttribute('href') === 'https://docs.dial0ut.org/guide/luci/#kill-switch' && link.target === '_blank' && /noopener/.test(link.rel), 'Learn more links to the guide anchor in a new tab');
  const slugify = (h) => h.replace(/[^\w\s-]/g, '').trim().toLowerCase().replace(/[-\s]+/g, '-');
  const headings = fs.readFileSync(path.resolve(__dirname, '..', '..', 'docs', 'guide', 'luci.md'), 'utf8')
    .split('\n').filter((l) => /^#{1,6} /.test(l)).map((l) => slugify(l.replace(/^#+\s*/, '')));
  const hrefs = qa(t, 'a.nym-learn-more').map((a) => a.getAttribute('href'));
  const bad = hrefs.filter((h) => h.indexOf('https://docs.dial0ut.org/guide/luci/#') !== 0 || headings.indexOf(h.split('#')[1]) === -1);
  check(hrefs.length === rowsWithMore.length + groupsWithMore.length && bad.length === 0, 'every Learn more anchor is a heading in docs/guide/luci.md' + (bad.length ? ' — missing ' + JSON.stringify(bad) : ''));

  const mismatched = qa(t, '.nym-info-btn').filter((button) => {
    const label = button.getAttribute('aria-label').replace(/^More about /, '');
    const panel = byId(t, button.getAttribute('aria-controls'));
    const help = panel && panel.querySelector('a.nym-learn-more');
    return !help || help.hash !== '#' + slugify(label);
  }).map((button) => button.getAttribute('aria-label'));
  check(mismatched.length === 0, 'every help button links to its own named section' +
    (mismatched.length ? ' — mismatched ' + JSON.stringify(mismatched) : ''));

  check(t.window.localStorage.getItem('nym-more:killswitch-toggle') === '1', 'open state remembered in localStorage');
  const again = t.modules['nym-vpn.cards.tunnel-settings'].render(t.modules['nym-vpn.store'], t.modules['nym-vpn.api']);
  const againRow = again.querySelector('#killswitch-row');
  check(againRow.querySelector('.nym-info-btn').getAttribute('aria-expanded') === 'true' && !againRow.querySelector('.nym-more').hidden, 're-render restores the remembered open state');
  ksBtn.click();
  check(ksBtn.getAttribute('aria-expanded') === 'false' && ksPanel.hidden && t.window.localStorage.getItem('nym-more:killswitch-toggle') === null, 'click again closes and forgets');

  check(qa(t, '.nym-toggle-tag').length >= 5 && qa(t, '.nym-toggle-tag').every((tg) => tg.title === 'Takes effect on the next connect'), 'reconnect tags carry the convention in their title');
  check(ksRow.querySelector('.nym-toggle-warning') && byId(t, 'legacy-split-note') && byId(t, 'gw-independence-note'), 'live-state notes (kill-switch off, PBR owns routing, older daemon) are kept');
  const css = t.modules['nym-vpn.theme'].css;
  check(/\.nym-info-btn:focus-visible/.test(css) && /\.nym-more\[hidden\] \{ display: none/.test(css) && !/\.nym-card-description/.test(css), 'theme: focus ring on the expander, hidden panels collapse, lead style retired');
}

async function scenarioTunnelToggles() {
  section('tunnel settings toggles save the full set');
  const t = setup();
  setToggle(t, 'ipv6-toggle', true);
  await sleep(10);
  let sets = callsTo(t, 'tunnel_set');
  check(sets.length === 1 && eq(sets[0], { ipv6: 'on', two_hop: 'on', killswitch: 'on', circumvention: 'off', legacy_split_tunnel: 'off', stealth_api: 'off', always_on: 'off' }),
    'ipv6 change -> tunnel_set with all seven fields: ' + JSON.stringify(sets[0]));
  check(toasts(t).indexOf('Tunnel settings saved') !== -1, 'saved toast');

  setToggle(t, 'legacy-split-toggle', true);
  await sleep(10);
  const ks = byId(t, 'killswitch-toggle');
  sets = callsTo(t, 'tunnel_set');
  check(ks.disabled && !ks.checked, 'legacy split on (Split Tunneling card): kill-switch in Tunnel Settings unchecked and disabled');
  check(byId(t, 'killswitch-row').style.opacity === '0.5' && byId(t, 'legacy-split-note').style.display === 'block', 'kill-switch row dimmed, PBR note shown');
  check(sets[1].killswitch === 'off' && sets[1].legacy_split_tunnel === 'on', 'legacy split forces killswitch=off in the request');
  check(q(t, '.nym-inbound-section').style.display === 'none' && q(t, '.nym-split-section').style.display === 'none', 'sections hidden while legacy split is on');
  check(byId(t, 'killswitch-row').querySelector('.nym-toggle-warning').style.display === 'none', 'kill-switch leak warning hidden under legacy split');

  setToggle(t, 'legacy-split-toggle', false);
  await sleep(10);
  check(!ks.disabled && q(t, '.nym-split-section').style.display === 'block' && byId(t, 'legacy-split-note').style.display === 'none', 'legacy off: kill-switch enabled, split section back, note gone');
  check(callsTo(t, 'tunnel_set')[2].killswitch === 'off' && callsTo(t, 'tunnel_set')[2].legacy_split_tunnel === 'off', 'legacy off leaves the kill-switch off until the user re-enables it');
  check(byId(t, 'killswitch-row').querySelector('.nym-toggle-warning').style.display === 'block', 'kill-switch off -> leak warning visible');
  setToggle(t, 'killswitch-toggle', true);
  await sleep(10);
  check(q(t, '.nym-inbound-section').style.display === 'block' && byId(t, 'killswitch-row').querySelector('.nym-toggle-warning').style.display === 'none', 'kill-switch on -> inbound section shown, warning hidden');
  sets = callsTo(t, 'tunnel_set');
  check(sets[sets.length - 1].killswitch === 'on', 'kill-switch saved on');

  // Fast on the hero switch flips the hop count used by the chain.
  const t2 = connectEnv({}, { tunnel_config: Object.assign({}, TUNNEL, { two_hop: 'off' }) });
  modeButton(t2, 'Fast').click();
  await sleep(10);
  await pickGateways(t2);
  actionBtn(t2).click();
  await sleep(400);
  check(t2.container.querySelectorAll('.nym-chain-node').length === 2 && q(t2, '.nym-mode-label').textContent === 'Fast Mode', 'saved two-hop -> 2-node chain, Fast Mode');

  // Save failure keeps the toggle where the user put it and toasts.
  const t3 = setup({ rpc: { tunnel_set: { success: false, error: 'nope' } } });
  setToggle(t3, 'stealth-api-toggle', true);
  await sleep(10);
  check(toasts(t3).indexOf('Failed: nope') !== -1, 'failed tunnel_set toasts the error');
  const t4 = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { stealth_api_note: true }) }) });
  check(byId(t4, 'stealth-api-toggle').closest('.nym-toggle-row').querySelector('.nym-toggle-warning').style.display === 'block', 'stealth API note shown when the environment has no cover domains');
}

async function scenarioIndependenceToggles() {
  section('independence toggles bound to tunnel_get.gateway_independence');
  const t = setup({ init: baseInit({ tunnel_config: { two_hop: 'off', gateway_independence: { enabled: false, notifications: true } } }) });
  const ind = byId(t, 'gw-independence-toggle');
  const rem = byId(t, 'family-reminders-toggle');
  check(ind && !ind.checked, 'independence toggle reflects enabled:false');
  check(rem && rem.checked, 'reminders toggle reflects notifications:true');
  check(byId(t, 'gw-independence-note').style.display === 'none', 'unsupported note hidden');
  check(!t.calls.some((c) => c.method === 'tunnel_get'), 'no tunnel_get fallback when init carried the field');
  setToggle(t, 'gw-independence-toggle', true);
  setToggle(t, 'family-reminders-toggle', false);
  await sleep(20);
  const sets = callsTo(t, 'tunnel_set');
  check(sets.length === 2 && eq(sets[0], { gateway_independence: 'on' }) && eq(sets[1], { family_reminders: 'off' }),
    'tunnel_set called with only the changed key each time: ' + JSON.stringify(sets));
  check(toasts(t).some((m) => /independence enabled/.test(m)) && toasts(t).some((m) => /reminders disabled/.test(m)), 'toasts for both saves');

  const t2 = setup({
    init: baseInit({ tunnel_config: { two_hop: 'off', gateway_independence: { enabled: 'on', notifications: 'off' } } }),
    rpc: { tunnel_set: { success: false, error: 'nope' } },
  });
  const ind2 = byId(t2, 'gw-independence-toggle');
  check(ind2.checked && !byId(t2, 'family-reminders-toggle').checked, "'on'/'off' string form accepted");
  setToggle(t2, 'gw-independence-toggle', false);
  await sleep(20);
  check(ind2.checked === true, 'failed save reverts the switch');
  check(toasts(t2).some((m) => /Failed: nope/.test(m)), 'failure toast shown');

  const t3 = setup({ init: baseInit({ tunnel_config: { two_hop: 'off', gateway_independence: { enabled: true, notifications: true } } }), rpc: { tunnel_set: () => { throw new Error('boom'); } } });
  setToggle(t3, 'family-reminders-toggle', false);
  await sleep(20);
  check(byId(t3, 'family-reminders-toggle').checked === true && toasts(t3).some((m) => /Error: boom/.test(m)), 'rejected save reverts and toasts Error');
}

async function scenarioFallbackTunnelGet() {
  section('init without the field -> tunnel_get fallback');
  const t = setup({ init: baseInit({ tunnel_config: { two_hop: 'off' } }), rpc: { tunnel_get: { two_hop: 'off', gateway_independence: { enabled: false, notifications: false } } } });
  await sleep(20);
  check(t.calls.some((c) => c.method === 'tunnel_get'), 'tunnel_get requested');
  check(!byId(t, 'gw-independence-toggle').checked && !byId(t, 'family-reminders-toggle').checked, 'switches synced from tunnel_get');

  const t2 = setup({ init: baseInit({ tunnel_config: { two_hop: 'off' } }), rpc: { tunnel_get: { two_hop: 'off', stealth_api: 'off' } } });
  await sleep(20);
  check(byId(t2, 'gw-independence-toggle').disabled && byId(t2, 'gw-independence-note').style.display === 'block' && byId(t2, 'gw-independence-row').style.opacity === '0.5', 'older daemon: switches greyed with note');

  const t3 = setup({ init: baseInit({ tunnel_config: { two_hop: '' } }), rpc: { tunnel_get: { two_hop: '', raw_config: 'daemon down' } } });
  await sleep(20);
  check(!byId(t3, 'gw-independence-toggle').disabled && byId(t3, 'gw-independence-note').style.display === 'none', 'degraded reply (daemon down) changes nothing');

  // Reminders resolved from the fallback are what the connect flow consults.
  const t4 = connectEnv({ tunnel_get: { two_hop: 'on', gateway_independence: { enabled: true, notifications: false } }, tentative_gateways: { status: 'needs_relaxed' } },
    { tunnel_config: { two_hop: 'on' } });
  await sleep(20);
  await pickGateways(t4);
  actionBtn(t4).click();
  await sleep(400);
  check(!modal(t4) && eq(callsTo(t4, 'connect'), [{ relax_independence: true }]), 'reminders=off learned from tunnel_get -> relaxed connect without modal');
}

async function scenarioPickers() {
  section('gateway pickers');
  const t = setup({ rpc: { gateway_list_full: { gateways: GATEWAYS } } });
  await pickGateways(t);
  check(callsTo(t, 'gateway_list_full').length === 1, 'one gateway_list_full for the Fast list (warm-up + both sides share the cache)');
  const rows = qa(t, '.nym-gateway-option');
  const fams = qa(t, '.nym-gateway-option-family').map((c) => c.textContent).filter((s) => s);
  check(rows.length === 5, 'entry (3 incl. random) + exit (2 incl. random) rows rendered: ' + rows.length);
  check(fams.length === 2 && fams.every((c) => c === 'Acme Ops'), 'family text only on rows with one: ' + JSON.stringify(fams));
  // Equal-height rows: every row (Random included, family or not) has the
  // same line slots — name, telemetry, family — and the theme gives the name
  // a two-line minimum and the two lines a one-line minimum.
  const lineSig = (r) => ['name', 'meta', 'family'].map((k) => r.querySelectorAll('.nym-gateway-option-' + k).length).join('');
  const gatewayRows = rows.filter((r) => !r.classList.contains('compact'));
  const randomRows = rows.filter((r) => r.classList.contains('compact'));
  check(gatewayRows.every((r) => lineSig(r) === '111'), 'every gateway row has exactly one name, telemetry and family line: ' + JSON.stringify(gatewayRows.map(lineSig)));
  check(randomRows.length === 2 && randomRows.every((r) => lineSig(r) === '110' && r === r.parentNode.firstElementChild), 'the Random row is compact (no family slot) and first in each list');
  check(qa(t, '.nym-gateway-option-family').length === gatewayRows.length && qa(t, '.nym-gateway-option-family').filter((f) => !f.textContent).every((f) => !f.title), 'family line rendered on every row, empty and untitled when unknown');
  check(qa(t, '.nym-gateway-option-perf').length === 3, 'performance lines intact');
  // Ledger row: the bridge's "High (load: Low, uptime: 99%)" is split into a
  // tier label in the status column and a telemetry line under the name.
  const tiers = qa(t, '.nym-gateway-tier').map((e) => e.textContent + '/' + e.className.replace('nym-gateway-tier ', ''));
  check(eq(tiers, ['High/high', 'Medium/medium', 'High/high']), 'tier labels and classes from the performance string: ' + JSON.stringify(tiers));
  check(qa(t, '.nym-gateway-option-perf')[0].textContent === 'load low · uptime 99%', 'telemetry line parsed from the performance string');
  check(qa(t, '.nym-gateway-tier')[0].title === 'High (load: Low, uptime: 99%)', 'raw performance string kept in the tier title');
  check(qa(t, '.nym-gateway-option-name').every((e) => e.title === e.textContent), 'every name carries its full text in a title');
  check(qa(t, '.nym-gateway-option-status').every((s) => s.parentNode.classList.contains('nym-gateway-option') && s.previousElementSibling.classList.contains('nym-gateway-option-name') && s.nextElementSibling.classList.contains('nym-gateway-option-meta')), 'row order: name, status column, telemetry line');
  check(qa(t, '.nym-gateway-option-family').every((f) => f.parentNode.classList.contains('nym-gateway-option') && f.previousElementSibling.classList.contains('nym-gateway-option-meta')), 'family is its own last line of the row');
  check(qa(t, '.nym-gateway-option-icon').length === 0, 'signal-bars icon column gone');
  check(rows[0].querySelector('.nym-gateway-option-note') !== null && rows[0].querySelector('.nym-gateway-tier') === null, 'Random row has a note and no tier');
  check(qa(t, '.nym-gateway-option').every((r) => /--i:\d+/.test(r.getAttribute('style') || '')), 'rows carry the stagger index');
  const css = t.modules['nym-vpn.theme'].css;
  check(/\.nym-gateway-ct-tag \{[^}]*flex-shrink: 0/.test(css) && /\.nym-gateway-option \{[^}]*grid-template-columns: minmax\(0, 1fr\) auto/.test(css) && /\.nym-gateway-option-name \{[^}]*min-width: 0/.test(css) && /\.nym-gateway-option-meta, \.nym-gateway-option-family \{[^}]*grid-column: 1 \/ -1/.test(css), 'theme: content-sized status column, shrinkable name, full-width telemetry/family lines');
  check(/\.nym-gateway-option-name \{[^}]*-webkit-line-clamp: 2/.test(css) && !/\.nym-family-chip/.test(css), 'theme: two-line name clamp, chip style retired');
  check(/\.nym-gateway-option-name \{[^}]*min-height: 2\.7em/.test(css) && /\.nym-gateway-option-meta, \.nym-gateway-option-family \{[^}]*min-height: 1\.4em/.test(css), 'theme: fixed two-line name slot and one-line telemetry/family slots');
  check(/\.nym-gateway-option\.compact \.nym-gateway-option-name \{[^}]*min-height: 0/.test(css), 'theme: compact Random row drops the two-line name minimum');
  check(/\.nym-hero-gateway-row \{[^}]*grid-template-columns: minmax\(0, 1fr\) 200px minmax\(0, 1fr\)/.test(css) && !/\.nym-hero-gateway-panel \{[^}]*max-width: 280px/.test(css) && /max-width: 960px\) \{\s*\.nym-hero-gateway-row \{[^}]*"center center" "entry exit"/.test(css) && /max-width: 700px\) \{\s*\.nym-hero-gateway-row \{[^}]*"center" "entry" "exit"/.test(css), 'theme: hero grid with a 200px ring column, pickers unconstrained, ring-on-top mid layout, single column on phones');
  const entrySel = countrySel(t, 'entry');
  check(Array.from(entrySel.options).some((o) => o.value === 'DE' && /\(2\)/.test(o.textContent)), 'country dropdown counts intact');
  check(Array.from(entrySel.options).map((o) => o.value).slice(0, 2).join(',') === 'none,random', 'placeholder and Random options first');
  const names = qa(t, '.nym-gateway-option-name').map((e) => e.textContent);
  check(names[1] === 'alpha-entry' && names[2] === 'alpha-two', 'entry list sorted by performance (High before Medium)');
  check(qa(t, 'input' + gatewayInput(t, 'entry') + ':checked')[0].value === '', 'Random radio checked by default');
  qa(t, '.nym-gateway-option')[1].click();
  check(qa(t, '.nym-gateway-option')[1].classList.contains('selected') && !qa(t, '.nym-gateway-option')[0].classList.contains('selected'), 'clicking a row moves the selected class');

  // Circumvention transports on: non-bridge entry gateways sink and are disabled.
  const t2 = setup({ rpc: { gateway_list_full: { gateways: GATEWAYS } } });
  setToggle(t2, 'circumvention-toggle', true);
  await pickGateways(t2);
  const entryRows = Array.from(countrySel(t2, 'entry').closest('.nym-panel-picker').querySelectorAll('.nym-gateway-option'));
  const last = entryRows[entryRows.length - 1];
  check(last.classList.contains('disabled') && last.querySelector('input').disabled && /No CT/.test(last.textContent), 'CT on: bridges:false entry gateway disabled with No CT badge');
  const ctTag = last.querySelector('.nym-gateway-ct-tag');
  check(ctTag && ctTag.parentNode.classList.contains('nym-gateway-option-status') && !last.querySelector('.nym-gateway-option-name .nym-gateway-ct-tag') && ctTag.title.length > 0, 'No CT is its own tag in the status column, under the tier, with an explanatory title');
  check(last.querySelector('.nym-gateway-option-name').textContent === 'alpha-two', 'No CT no longer rides inside the name text');
  check(entryRows.filter((r) => r.querySelector('.nym-gateway-ct-tag')).length === 1 && qa(t2, '.nym-gateway-ct-tag').length === 1, 'exactly one No CT tag, on the bridges:false row');
  const exitRows = Array.from(countrySel(t2, 'exit').closest('.nym-panel-picker').querySelectorAll('.nym-gateway-option'));
  check(exitRows.every((r) => !r.classList.contains('disabled')), 'CT gating applies to the entry side only');

  // Degraded performance strings and the optional city field.
  const ODD = [
    { id: 'N1', name: 'na-node', country: 'DE', performance: 'N/A', bridges: true, city: 'Berlin' },
    { id: 'N2', name: 'bare-tier', country: 'DE', performance: 'Offline', bridges: true },
    { id: 'N3', name: 'weird', country: 'DE', performance: 'score=7', bridges: true, family: 'Fam' },
    { id: 'N4', name: 'x', country: 'FR', performance: 'High (load: Low, uptime: 99%)', bridges: true },
  ];
  const t7 = setup({ rpc: { gateway_list_full: { gateways: ODD } } });
  await pickGateways(t7);
  const rowFor = (name) => qa(t7, '.nym-gateway-option').find((r) => r.querySelector('.nym-gateway-option-name').textContent === name);
  const na = rowFor('na-node');
  check(na.querySelector('.nym-gateway-tier').textContent === 'N/A' && na.querySelector('.nym-gateway-tier').classList.contains('unknown') && !na.querySelector('.nym-gateway-option-perf') && na.querySelector('.nym-gateway-option-city').textContent === 'Berlin', 'N/A: tier reads N/A, no telemetry span, city shown');
  check(rowFor('bare-tier').querySelector('.nym-gateway-tier').textContent === 'Offline' && !rowFor('bare-tier').querySelector('.nym-gateway-option-perf'), 'bare tier word: tier only');
  check(rowFor('weird').querySelector('.nym-gateway-option-perf').textContent === 'score=7' && rowFor('weird').querySelector('.nym-gateway-option-family').textContent === 'Fam', 'unknown format: raw string kept as telemetry, family still shown');
  check(qa(t7, '.nym-gateway-option-city').length === 1, 'city only when the row has one');

  // The tier is the leading score word; the load uses the same words.
  const MIXED = [
    { id: 'M1', name: 'low-busy', country: 'DE', performance: 'Low (load: High, uptime: 95%)', bridges: true },
    { id: 'M2', name: 'na', country: 'DE', performance: 'N/A', bridges: true },
    { id: 'M3', name: 'med-busy', country: 'DE', performance: 'Medium (load: High, uptime: 90%)', bridges: true },
    { id: 'M4', name: 'off', country: 'DE', performance: 'Offline (load: High, uptime: 0%)', bridges: true },
    { id: 'M5', name: 'high-idle', country: 'DE', performance: 'High (load: Low, uptime: 99%)', bridges: true },
    { id: 'M6', name: 'x', country: 'FR', performance: 'High (load: Low, uptime: 99%)', bridges: true },
  ];
  const t8 = setup({ rpc: { gateway_list_full: { gateways: MIXED } } });
  await pickGateways(t8);
  const entryList = countrySel(t8, 'entry').closest('.nym-panel-picker');
  const tierOf = (name) => Array.from(entryList.querySelectorAll('.nym-gateway-option')).find((r) => r.querySelector('.nym-gateway-option-name').textContent === name).querySelector('.nym-gateway-tier');
  check(tierOf('low-busy').textContent === 'Low' && tierOf('low-busy').classList.contains('low'), '"Low (load: High, ...)" is tier Low, not High');
  check(tierOf('med-busy').textContent === 'Medium' && tierOf('med-busy').classList.contains('medium'), '"Medium (load: High, ...)" is tier Medium');
  check(tierOf('na').textContent === 'N/A' && tierOf('na').classList.contains('unknown'), 'N/A stays unknown');
  check(tierOf('off').textContent === 'Offline' && tierOf('off').classList.contains('offline'), '"Offline (load: High, ...)" is tier Offline');
  const order = Array.from(entryList.querySelectorAll('.nym-gateway-option-name')).map((e) => e.textContent).slice(1);
  check(order[0] === 'high-idle' && order[1] === 'med-busy' && order[order.length - 1] === 'off' && order.indexOf('low-busy') > 1, 'sorted by score: High, Medium, Low/unknown, Offline: ' + JSON.stringify(order));

  // Restore from the saved daemon selection on first render.
  const t3 = setup({ rpc: { gateway_list_full: { gateways: GATEWAYS }, gateway_get: { entry_type: 'gateway', entry_country: 'DE', entry_id: 'A2', exit_type: 'random' } } });
  await sleep(60);
  check(countrySel(t3, 'entry').value === 'DE' && q(t3, 'input' + gatewayInput(t3, 'entry') + '[value="A2"]').checked, 'saved gateway restored into the entry picker');
  check(countrySel(t3, 'exit').value === 'random', 'saved random exit restored');

  // Fallback to the per-country RPCs when the full list is unavailable.
  const t4 = setup({ rpc: { gateway_list_full: { error: 'no bridge' }, gateway_list_countries: { countries: [{ code: 'DE', count: 1 }] }, gateway_list_by_country: { gateways: [GATEWAYS[0]] } } });
  await pickGateways(t4, 'DE', 'DE');
  check(callsTo(t4, 'gateway_list_countries').length >= 1 && callsTo(t4, 'gateway_list_by_country').length >= 1 && qa(t4, '.nym-gateway-option').length === 4, 'older backend: per-country fallback used');
  const t5 = setup({ rpc: { gateway_list_full: { error: 'no bridge' }, gateway_list_countries: { countries: [{ code: 'DE', count: 1 }] }, gateway_list_by_country: { gateways: [] } } });
  await pickGateways(t5, 'DE', 'DE');
  check(qa(t5, '.nym-gateway-loading').filter((e) => e.textContent === 'No gateways available').length === 2, 'empty country shows No gateways available');
  const t6 = setup({ rpc: { gateway_list_full: { error: 'no bridge' }, gateway_list_countries: () => { throw new Error('down'); } } });
  await countrySel(t6, 'entry').ensureLoaded();
  check(countrySel(t6, 'entry').options[0].textContent === '— Failed to load —', 'country load failure shows in the placeholder');
}

async function scenarioModeSwitch() {
  section('Fast | Mixnet: one switch, a gateway pair per mode');
  const PAIRS = {
    wg: { tunnel: 'wg', entry_type: 'gateway', entry_country: 'DE', entry_id: 'A1', exit_type: 'country', exit_country: 'FR' },
    mixnet: { tunnel: 'mixnet', entry_type: 'random', exit_type: 'gateway', exit_country: 'FR', exit_id: 'B1', exit_name: 'beta-exit' },
  };
  const gwGet = (params) => PAIRS[params.tunnel || 'wg'];
  const t = connectEnv({ gateway_get: gwGet, tentative_gateways: { status: 'selected' } });
  await sleep(80);
  check(modeButton(t, 'Fast').classList.contains('active') && !modeButton(t, 'Mixnet').classList.contains('active'), 'two_hop on -> Fast active');
  check(countrySel(t, 'entry', 'wg') && countrySel(t, 'entry', 'wg').closest('.nym-status-hero'), 'hero shows the Fast picker');
  check(eq(callsTo(t, 'gateway_get').map((c) => c.tunnel).sort(), ['mixnet', 'wg']), 'each pair read with its tunnel');
  check(countrySel(t, 'entry', 'wg').value === 'DE' && q(t, 'input' + gatewayInput(t, 'entry', 'wg') + '[value="A1"]').checked, 'Fast pair restored into the Fast picker');
  check(callsTo(t, 'gateway_list_full').every((c) => c.gateway_type === 'wg'), 'Fast picker loads the WireGuard list: ' + JSON.stringify(callsTo(t, 'gateway_list_full')));
  check(!byId(t, 'two-hop-toggle'), 'Two-Hop row gone from Tunnel Settings');

  // Switch while disconnected: no question, the hero swaps pickers.
  modeButton(t, 'Mixnet').click();
  await sleep(30);
  check(callsTo(t, 'tunnel_set').length === 1 && callsTo(t, 'tunnel_set')[0].two_hop === 'off', 'Mixnet -> tunnel_set two_hop off');
  check(!modal(t) && modeButton(t, 'Mixnet').classList.contains('active'), 'no confirmation while disconnected');
  check(countrySel(t, 'exit', 'mixnet').closest('.nym-status-hero') && !countrySel(t, 'exit', 'wg'), 'hero shows the mixnet picker');
  check(q(t, '.nym-othergw-label').textContent === 'Fast gateways', 'the other-mode line names Fast in Mixnet mode');
  await sleep(60);
  check(countrySel(t, 'exit', 'mixnet').value === 'FR' && q(t, 'input' + gatewayInput(t, 'exit', 'mixnet') + '[value="B1"]').checked, 'mixnet pair restored into the mixnet picker');
  actionBtn(t).click();
  await sleep(400);
  const gs = callsTo(t, 'gateway_set');
  check(gs.length === 1 && gs[0].tunnel === 'mixnet' && gs[0].exit_id === 'B1' && gs[0].entry_random === true, 'connect in Mixnet saves the mixnet pair: ' + JSON.stringify(gs[0]));

  // Switch while connected: asked first.
  modeButton(t, 'Fast').click();
  check(modal(t) && /Switch to Fast/.test(q(t, '.nym-modal-title').textContent), 'connected -> confirmation');
  clickModalButton(t, 'Stay');
  await sleep(10);
  check(callsTo(t, 'tunnel_set').length === 1 && modeButton(t, 'Mixnet').classList.contains('active'), 'Stay -> nothing saved, still Mixnet');
  modeButton(t, 'Fast').click();
  clickModalButton(t, 'Switch');
  await sleep(10);
  check(callsTo(t, 'tunnel_set').length === 2 && callsTo(t, 'tunnel_set')[1].two_hop === 'on' && modeButton(t, 'Fast').classList.contains('active'), 'Switch -> two_hop on');
  check(countrySel(t, 'entry', 'wg').value === 'DE', 'Fast picks kept across the round trip');

  // A failed save puts the switch back.
  const t2 = setup({ rpc: { tunnel_set: { success: false, error: 'nope' } } });
  modeButton(t2, 'Mixnet').click();
  await sleep(10);
  check(modeButton(t2, 'Fast').classList.contains('active') && countrySel(t2, 'entry', 'wg'), 'failed save -> back to Fast, Fast picker shown');

  // The other mode's gateways: a line under the action button, edited
  // without touching the mode, connected or not.
  const t3 = setup({ rpc: { gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  check(!byId(t3, 'nym-mixnet-gateways') && !card(t3, 'Split Tunneling').querySelector('.nym-gateway-list, select[name^="mixnet_"]'), 'no gateway picker left in Split Tunneling');
  const line = byId(t3, 'nym-othergw');
  check(line && line.closest('.nym-status-hero') && q(t3, '.nym-action-buttons').nextElementSibling === line, 'the line sits in the hero, right under the action button');
  check(q(t3, '.nym-othergw-label').textContent === 'Mixnet gateways', 'Fast mode -> the line shows the mixnet pair');
  const values = (tt) => qa(tt, '.nym-othergw-value').map((e) => e.textContent);
  check(eq(values(t3), ['Automatic', '🇫🇷 beta-exit']), 'summary from the mixnet pair: ' + JSON.stringify(values(t3)));
  check(q(t3, '.nym-othergw-panel').style.display === 'none', 'pickers closed until Change');
  byId(t3, 'nym-othergw-change').click();
  await sleep(10);
  check(countrySel(t3, 'entry', 'mixnet').closest('#nym-othergw') && countrySel(t3, 'entry', 'wg').closest('.nym-hero-gateway-panel'), 'Change mounts the mixnet picker in the line, the Fast picker stays in the side columns');
  check(byId(t3, 'nym-othergw-change').style.display === 'none', 'Change hides while open');
  const entrySel = countrySel(t3, 'entry', 'mixnet');
  await entrySel.ensureLoaded();
  entrySel.value = 'DE';
  fire(t3, entrySel, 'change');
  await sleep(30);
  const a1 = q(t3, 'input' + gatewayInput(t3, 'entry', 'mixnet') + '[value="A1"]');
  check(a1.disabled && a1.closest('.nym-gateway-option').querySelector('.nym-gateway-taken-tag').textContent === 'Fast', 'the Fast pin is greyed and tagged Fast');
  check(callsTo(t3, 'gateway_list_full').some((c) => c.gateway_type === 'mixnet-entry'), 'mixnet picker loads the mixnet lists');
  byId(t3, 'nym-othergw-save').click();
  await sleep(30);
  const ms = callsTo(t3, 'gateway_set');
  check(ms.length === 1 && ms[0].tunnel === 'mixnet' && ms[0].entry_country === 'DE', 'Save -> gateway_set on the mixnet pair: ' + JSON.stringify(ms[0]));
  check(callsTo(t3, 'tunnel_set').length === 0 && modeButton(t3, 'Fast').classList.contains('active'), 'Save leaves the mode alone');
  check(q(t3, '.nym-othergw-panel').style.display === 'none' && toasts(t3).indexOf('Mixnet gateways saved') !== -1, 'panel closes, saved toast');

  // Connected in Fast with the mixnet tunnel up: the line still works, the
  // Fast gateways in use are greyed, and only the mixnet tunnel reconnects.
  const FAST_UP = Object.assign({}, CONNECTED, { mode: 'wireguard', side_tunnel: { state: 'up' } });
  const tc = setup({ init: baseInit({ status: FAST_UP }), rpc: { status: FAST_UP, gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  check(q(tc, '.nym-status-hero').classList.contains('connected') && byId(tc, 'nym-othergw').style.display !== 'none' && !/\.connected [^{]*\.nym-othergw/.test(tc.modules['nym-vpn.theme'].css), 'connected: the line is shown');
  byId(tc, 'nym-othergw-change').click();
  await sleep(60);
  const exitSel = countrySel(tc, 'exit', 'mixnet');
  await exitSel.ensureLoaded();
  exitSel.value = 'FR';
  fire(tc, exitSel, 'change');
  await sleep(30);
  const live = q(tc, 'input' + gatewayInput(tc, 'exit', 'mixnet') + '[value="B1"]');
  check(live.disabled && /Fast/.test(live.closest('.nym-gateway-option').textContent), 'connected: the exit Fast runs through is greyed in the mixnet picker');
  byId(tc, 'nym-othergw-save').click();
  await sleep(30);
  check(callsTo(tc, 'gateway_set').length === 1 && callsTo(tc, 'gateway_set')[0].tunnel === 'mixnet' && !modal(tc), 'connected Save: mixnet pair saved, no confirmation');
  check(callsTo(tc, 'tunnel_set').length === 0 && callsTo(tc, 'disconnect').length === 0 && modeButton(tc, 'Fast').classList.contains('active'), 'connected Save: no mode change, no disconnect');
  check(toasts(tc).indexOf('Mixnet gateways saved — the mixnet tunnel reconnects') !== -1, 'side tunnel running -> toast says only it reconnects');

  // A pair the mixnet tunnel refuses is reported beside the gateways to
  // change, and goes away with the refusal.
  const REFUSED = Object.assign({}, CONNECTED, { mode: 'wireguard', side_tunnel: { state: 'not_independent', violated: 'same ASN, <b>same</b> node family' } });
  const tn = setup({ init: baseInit({ status: REFUSED }), rpc: { status: REFUSED, gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  const refusal = q(tn, '.nym-othergw-warning');
  check(refusal.style.display === 'block' && /same ASN, <b>same<\/b> node family/.test(refusal.textContent) && !refusal.querySelector('b'), 'refused mixnet pair: reason under the Mixnet gateways line, as text');
  const nst = tn.require('nym-vpn.store');
  nst.applyStatus(FAST_UP);
  check(refusal.style.display === 'none' && refusal.textContent === '', 'mixnet tunnel up: no warning');
  nst.applyStatus(REFUSED);
  nst.applyStatus({ state: 'disconnected' });
  check(refusal.style.display === 'none', 'disconnected: no warning');

  // Mixnet mode: the line edits the Fast pair.
  const tm = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { two_hop: 'off' }) }), rpc: { gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  check(q(tm, '.nym-othergw-label').textContent === 'Fast gateways' && eq(values(tm), ['🇩🇪 A1', '🇫🇷 France']), 'Mixnet mode -> the line shows the Fast pair: ' + JSON.stringify(values(tm)));
  byId(tm, 'nym-othergw-change').click();
  await sleep(60);
  check(countrySel(tm, 'entry', 'wg').closest('#nym-othergw') && countrySel(tm, 'entry', 'mixnet').closest('.nym-hero-gateway-panel'), 'Fast picker in the line, mixnet picker in the side columns');
  check(countrySel(tm, 'entry', 'wg').value === 'DE' && q(tm, 'input' + gatewayInput(tm, 'entry', 'wg') + '[value="A1"]').checked, 'the Fast pair is filled in on open');
  byId(tm, 'nym-othergw-save').click();
  await sleep(30);
  const fs2 = callsTo(tm, 'gateway_set');
  check(fs2.length === 1 && fs2[0].tunnel === 'wg' && fs2[0].entry_id === 'A1' && fs2[0].exit_country === 'FR', 'Save -> gateway_set on the Fast pair: ' + JSON.stringify(fs2[0]));
  check(callsTo(tm, 'tunnel_set').length === 0 && modeButton(tm, 'Mixnet').classList.contains('active') && toasts(tm).indexOf('Fast gateways saved') !== -1, 'still Mixnet, saved toast');

  // Cancel goes back to the daemon's pair; a mode switch closes the line and
  // renames it.
  const tx = setup({ rpc: { gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  byId(tx, 'nym-othergw-change').click();
  await sleep(60);
  const xSel = countrySel(tx, 'exit', 'mixnet');
  xSel.value = 'DE';
  fire(tx, xSel, 'change');
  byId(tx, 'nym-othergw-cancel').click();
  await sleep(60);
  check(q(tx, '.nym-othergw-panel').style.display === 'none' && xSel.value === 'FR' && callsTo(tx, 'gateway_set').length === 0, 'Cancel: closed, back to the saved exit, nothing saved');
  byId(tx, 'nym-othergw-change').click();
  modeButton(tx, 'Mixnet').click();
  await sleep(30);
  check(q(tx, '.nym-othergw-panel').style.display === 'none' && q(tx, '.nym-othergw-label').textContent === 'Fast gateways' && countrySel(tx, 'exit', 'mixnet').closest('.nym-hero-gateway-panel'), 'mode switch: line closed and renamed, mixnet picker back in the side columns');

  // The Fast picker greys the mixnet pins while a mixnet route exists.
  const t4 = setup({
    rpc: { gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } },
    init: baseInit({ split_exclusions: [{ id: 'cli_1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1, via: 'mixnet' }] }),
  });
  await sleep(80);
  await pickGateways(t4, 'DE', 'FR');
  const b1 = q(t4, 'input' + gatewayInput(t4, 'exit', 'wg') + '[value="B1"]');
  check(b1.disabled && /Mixnet/.test(b1.closest('.nym-gateway-option').textContent), 'mixnet pin greyed in the Fast picker while a mixnet route exists');
  const t5 = setup({ rpc: { gateway_get: gwGet, gateway_list_full: { gateways: GATEWAYS } } });
  await sleep(80);
  await pickGateways(t5, 'DE', 'FR');
  check(!q(t5, 'input' + gatewayInput(t5, 'exit', 'wg') + '[value="B1"]').disabled, 'no mixnet route -> nothing greyed');
}

async function scenarioConnectSelectionGuard() {
  section('connect: explicit selection required');
  const t = connectEnv();
  actionBtn(t).click();
  await sleep(20);
  check(toasts(t).indexOf('Please select a country for entry and exit before connecting.') !== -1, 'both sides missing -> toast');
  check(callsTo(t, 'gateway_set').length === 0 && callsTo(t, 'connect').length === 0, 'nothing sent to the daemon');
  const t2 = connectEnv();
  await pickGateways(t2, 'DE', 'none');
  actionBtn(t2).click();
  await sleep(20);
  check(toasts(t2).indexOf('Please select a country for exit before connecting.') !== -1, 'exit missing -> names the exit');
}

async function scenarioConnectPlain() {
  section("connect: 'selected' / 'none' -> plain connect, gateway_set first");
  for (const status of ['selected', 'none']) {
    const t = connectEnv({ tentative_gateways: { status } });
    await pickGateways(t);
    actionBtn(t).click();
    await sleep(400);
    const gs = callsTo(t, 'gateway_set');
    check(gs.length === 1 && eq(gs[0], { entry_country: 'DE', exit_country: 'FR', entry_id: null, exit_id: null, entry_random: false, exit_random: false, residential_exit: null, tunnel: 'wg' }),
      status + ': gateway_set carries the picked countries and the Fast pair: ' + JSON.stringify(gs[0]));
    check(t.calls.findIndex((c) => c.method === 'gateway_set') < t.calls.findIndex((c) => c.method === 'tentative_gateways') && t.calls.findIndex((c) => c.method === 'tentative_gateways') < t.calls.findIndex((c) => c.method === 'connect'),
      status + ': gateway_set -> tentative_gateways -> connect order');
    check(eq(callsTo(t, 'connect'), [{}]), status + ': connect() without relax flag');
    check(!modal(t), status + ': no modal');
    check(statusLabel(t) === 'Connected' && actionBtn(t).textContent === 'Disconnect', status + ': reached Connected, button flipped');
    check(q(t, '.nym-uptime span').textContent === '00:05', status + ': uptime anchored to connected_seconds');
  }
  // Random + specific gateway id mapping.
  const t = connectEnv({ tentative_gateways: { status: 'selected' } });
  await pickGateways(t, 'random', 'FR');
  q(t, 'input' + gatewayInput(t, 'exit') + '[value="B1"]').click();
  actionBtn(t).click();
  await sleep(400);
  check(eq(callsTo(t, 'gateway_set')[0], { entry_country: null, exit_country: null, entry_id: null, exit_id: 'B1', entry_random: true, exit_random: false, residential_exit: null, tunnel: 'wg' }),
    'random entry + specific exit id: ' + JSON.stringify(callsTo(t, 'gateway_set')[0]));
}

async function scenarioNeedsRelaxed() {
  section('connect: needs_relaxed + reminders on -> modal');
  const t = connectEnv({ tentative_gateways: { status: 'needs_relaxed', entry: { id: 'A1', name: 'alpha-entry', country: 'DE', family: 'Acme Ops' }, exit: { id: 'B1', name: 'beta-exit', country: 'FR', family: 'Acme Ops' } } });
  await pickGateways(t);
  const btn = actionBtn(t);
  btn.click();
  await sleep(50);
  check(callsTo(t, 'connect').length === 0, 'no connect yet while modal open');
  check(btn.disabled && btn.textContent === 'Connecting', 'action button parked disabled during the check/modal');
  const m = modal(t);
  check(!!m && m.querySelector('.nym-modal-title').textContent === 'The selected servers are in the same operator family!', 'modal title');
  check(m && /alpha-entry.*beta-exit.*Acme Ops/.test(m.querySelector('.nym-modal-message').textContent), 'message names both gateways and the family');
  check(eq(modalButtons(t), ['Change servers', 'Connect anyway']), 'buttons: ' + JSON.stringify(modalButtons(t)));
  clickModalButton(t, 'Connect anyway');
  await sleep(400);
  check(!modal(t), 'modal closed');
  check(eq(callsTo(t, 'connect'), [{ relax_independence: true }]), 'connect(relax_independence=true)');
  check(statusLabel(t) === 'Connected', 'reached Connected');
  const fam = qa(t, '.nym-gateway-family').map((e) => e.textContent);
  check(fam.length === 2 && fam.every((f) => f === 'Acme Ops'), 'family under entry and exit: ' + JSON.stringify(fam));
  check(qa(t, '.nym-gateway-family.same').length === 2 && qa(t, '.nym-gateway-family-warn').length === 2, 'same-family warning on both sides');
  check(btn.textContent === 'Disconnect', 'button flipped to Disconnect');

  section('connect: needs_relaxed -> Change servers');
  const t2 = connectEnv({ tentative_gateways: { status: 'needs_relaxed' } });
  await pickGateways(t2);
  actionBtn(t2).click();
  await sleep(50);
  check(!!modal(t2) && /not independent/.test(modal(t2).querySelector('.nym-modal-message').textContent), 'generic message when families unknown');
  clickModalButton(t2, 'Change servers');
  await sleep(50);
  check(!modal(t2) && callsTo(t2, 'connect').length === 0, 'modal closed, no connect issued');
  check(actionBtn(t2).textContent === 'Connect' && !actionBtn(t2).disabled, 'button back to Connect');
  check(q(t2, '.nym-status-hero').className === 'nym-status-hero disconnected', 'hero back to disconnected');
  check(t2.document.activeElement === countrySel(t2, 'entry'), 'entry picker focused');

  section('connect: needs_relaxed + reminders off -> relaxed connect + toast');
  const t3 = connectEnv({ tentative_gateways: { status: 'needs_relaxed' } }, { tunnel_config: Object.assign({}, TUNNEL, { gateway_independence: { enabled: true, notifications: false } }) });
  await pickGateways(t3);
  actionBtn(t3).click();
  await sleep(400);
  check(!modal(t3) && eq(callsTo(t3, 'connect'), [{ relax_independence: true }]), 'no modal, connect(true)');
  check(toasts(t3).some((m) => /relaxed/.test(m)), 'relaxed toast: ' + JSON.stringify(toasts(t3)));
}

async function scenarioTentativeDegraded() {
  section('connect: tentative missing / rejecting / non-object / hanging -> plain connect');
  const cases = [
    ['undeclared method', { __undeclared: ['tentative_gateways'] }],
    ['rejecting method', { tentative_gateways: () => { throw new Error('Object not found'); } }],
    ['ubus status code reply', { tentative_gateways: 2 }],
    ['array reply', { tentative_gateways: [1] }],
  ];
  for (const [label, rpc] of cases) {
    const t = connectEnv(rpc);
    await pickGateways(t);
    actionBtn(t).click();
    await sleep(400);
    check(eq(callsTo(t, 'connect'), [{}]) && statusLabel(t) === 'Connected', label + ': plain connect');
  }
  const t = connectEnv({ tentative_gateways: () => new Promise(() => {}) });
  await pickGateways(t);
  const t0 = Date.now();
  actionBtn(t).click();
  await sleep(5500);
  check(callsTo(t, 'connect').length === 0 && actionBtn(t).disabled, 'hanging check: still waiting at 5.5 s');
  await sleep(1200);
  check(eq(callsTo(t, 'connect'), [{}]), 'hanging check: plain connect after ~6 s (' + (Date.now() - t0) + ' ms)');
}

async function scenarioConnectFailures() {
  section('connect: daemon-side failures');
  const t = connectEnv({ tentative_gateways: { status: 'selected' }, connect: { success: false, error: 'no account' } });
  await pickGateways(t);
  actionBtn(t).click();
  await sleep(100);
  check(toasts(t).indexOf('Connection failed: no account') !== -1, 'connect failure toast');
  check(actionBtn(t).textContent === 'Connect' && !actionBtn(t).disabled, 'button back to Connect after failure');

  const t2 = connectEnv({ tentative_gateways: { status: 'selected' }, connect: () => { t2.setStatus({ state: 'connecting' }); setTimeout(() => t2.setStatus({ state: 'disconnected', tunnel_error: 'PerformantExitGatewayUnavailable' }), 300); return { success: true }; } });
  await pickGateways(t2);
  actionBtn(t2).click();
  await sleep(100);
  check(actionBtn(t2).textContent === 'Cancel' && !actionBtn(t2).disabled && statusLabel(t2) === 'Connecting', 'Cancel armed once the connect is issued');
  await sleep(700);
  check(toasts(t2).some((m) => /Exit gateway unavailable/.test(m)), 'tunnel error during connect toasts once');
  check(statusLabel(t2) === 'Gateway unavailable' && actionBtn(t2).textContent === 'Connect', "label 'Gateway unavailable', button Connect");
  await t2.poll.fire(5);
  check(toasts(t2).filter((m) => /Exit gateway unavailable/.test(m)).length === 1, 'background poll does not re-toast the same error');

  const t3 = connectEnv({ tentative_gateways: { status: 'selected' }, connect: () => { t3.setStatus({ state: 'connecting', error_reason: 'logged_out' }); return { success: true }; } });
  await pickGateways(t3);
  actionBtn(t3).click();
  await sleep(500);
  check(toasts(t3).some((m) => /NO ACCOUNT CONFIGURED/.test(m)), 'account error during connect toasts the ERROR_COPY heading');
  check(callsTo(t3, 'disconnect').length === 1, 'and disconnects to leave a clean state');
}

async function scenarioDisconnectAndCancel() {
  section('disconnect and cancel');
  let st = CONNECTED;
  const t = setup({ init: baseInit({ status: CONNECTED }), rpc: { status: () => st, disconnect: () => { st = { state: 'disconnected' }; return { success: true }; } } });
  check(statusLabel(t) === 'Connected' && actionBtn(t).textContent === 'Disconnect', 'initial connected render');
  check(qa(t, '.nym-gateway-name').map((e) => e.textContent).join(',') === 'alpha-entry,beta-exit', 'gateway names rendered');
  actionBtn(t).click();
  check(statusLabel(t) === 'Disconnecting' && actionBtn(t).disabled, 'disconnecting look while the call is in flight');
  await sleep(400);
  check(eq(callsTo(t, 'disconnect'), [{}]) && statusLabel(t) === 'Disconnected' && actionBtn(t).textContent === 'Connect', 'settled at Disconnected');
  check(q(t, '.nym-uptime span').textContent === '--:--', 'uptime reset');
  check(qa(t, '.nym-gateway-empty').length === 2, 'gateway panels cleared');

  // A page opened while connected (or connecting) never showed its pickers:
  // they fill from the daemon now, and Connect finds a choice.
  const saved = { entry_type: 'country', entry_country: 'DE', exit_type: 'country', exit_country: 'FR' };
  for (const from of [CONNECTED, { state: 'connecting' }]) {
    let now = from;
    const tr = setup({ init: baseInit({ status: from }), rpc: {
      status: () => now, gateway_get: saved, gateway_list_full: { gateways: GATEWAYS },
      disconnect: () => { now = { state: 'disconnected' }; return { success: true }; },
      connect: () => { now = CONNECTED; return { success: true }; } } });
    await sleep(20);
    actionBtn(tr).click();
    await sleep(500);
    check(countrySel(tr, 'entry').value === 'DE' && countrySel(tr, 'exit').value === 'FR', 'opened while ' + from.state + ', then disconnected: pickers show the saved pair');
    actionBtn(tr).click();
    await sleep(100);
    check(callsTo(tr, 'connect').length === 1 && !toasts(tr).some((m) => /select a country/i.test(m)), 'opened while ' + from.state + ': Connect works without picking again');
  }

  const t2 = setup({ init: baseInit({ status: { state: 'connecting' } }), rpc: { status: { state: 'disconnected' }, disconnect: { success: true } } });
  check(actionBtn(t2).textContent === 'Cancel', 'connecting at load -> Cancel');
  actionBtn(t2).click();
  check(statusLabel(t2) === 'Cancelling', 'cancelling label');
  await sleep(50);
  check(toasts(t2).indexOf('Connection cancelled') !== -1 && actionBtn(t2).textContent === 'Connect', 'cancel -> toast, back to Connect');
}

async function scenarioErrorState() {
  section('error state NEEDS_RELAXED_INDEPENDENCE_CRITERIA from the background poll');
  for (const ident of ['NeedsRelaxedIndependenceCriteria', 'NEEDS_RELAXED_INDEPENDENCE_CRITERIA']) {
    const t = connectEnv();
    t.setStatus({ state: 'disconnected', tunnel_error: ident });
    await t.poll.fire(5);
    await sleep(20);
    const m = modal(t);
    check(!!m, ident + ': modal offered');
    check(m && m.querySelector('.nym-modal-message').textContent.indexOf('The selected entry and exit are not independent. Connect anyway or change servers.') === 0, ident + ': friendly message');
    check(statusLabel(t) === 'Not independent', ident + ": status label 'Not independent'");
    await t.poll.fire(5);
    check(qa(t, '.nym-modal-overlay').length === 1, ident + ': not re-offered on the next poll');
    clickModalButton(t, 'Connect anyway');
    await sleep(400);
    check(eq(callsTo(t, 'connect'), [{ relax_independence: true }]), ident + ': Connect anyway -> connect(true)');
    check(statusLabel(t) === 'Connected', ident + ': reached Connected');
  }
  const t = connectEnv();
  t.setStatus({ state: 'disconnected', tunnel_error: 'PerformantExitGatewayUnavailable' });
  await t.poll.fire(5);
  check(!modal(t) && toasts(t).some((m) => /Exit gateway unavailable/.test(m)), 'other tunnel errors keep the toast');
  check(statusLabel(t) === 'Gateway unavailable', "label 'Gateway unavailable'");
  t.setStatus({ state: 'disconnecting', error_reason: 'api_failure' });
  await t.poll.fire(5);
  check(statusLabel(t) === 'Halted' && actionBtn(t).disabled, "disconnecting with an error reason -> 'Halted', button disabled");
}

async function scenarioConnectedFamilies() {
  section('initial render while connected, families');
  const st = Object.assign({}, CONNECTED, { exit_family: 'Other Org' });
  const t = setup({ init: baseInit({ status: st }), rpc: { status: st } });
  const fam = qa(t, '.nym-gateway-family').map((e) => e.textContent);
  check(eq(fam, ['Acme Ops', 'Other Org']), 'families rendered: ' + JSON.stringify(fam));
  check(qa(t, '.nym-gateway-family-warn').length === 0, 'no warning when families differ');
  check(t.container.querySelectorAll('.nym-chain-node').length === 2, 'two-hop chain has two nodes');
  const st2 = { state: 'connected', connected_seconds: 1, entry_name: 'a', entry_id: 'A', exit_name: 'b', exit_id: 'B', entry: { family: 'X' }, exit: { family: 'x' } };
  const t2 = setup({ init: baseInit({ status: st2 }), rpc: { status: st2 } });
  check(qa(t2, '.nym-gateway-family.same').length === 2, 'nested {entry:{family}} shape, case-insensitive match');
  const st3 = { state: 'connected', connected_seconds: 1, entry_name: 'a', entry_id: 'A', exit_name: 'b', exit_id: 'B' };
  const t3 = setup({ init: baseInit({ status: st3, tunnel_config: Object.assign({}, TUNNEL, { two_hop: 'off' }) }), rpc: { status: st3 } });
  check(qa(t3, '.nym-gateway-family').length === 0 && q(t3, '.nym-gateway-name').textContent === 'a', 'older bridge without family: panels unchanged');
  check(t3.container.querySelectorAll('.nym-chain-node').length === 5 && q(t3, '.nym-mode-label').textContent === 'Mixnet Mode', 'five-hop chain, Mixnet Mode');
  const chain = q(t3, '.nym-connection-chain').innerHTML;
  await t3.poll.fire(5);
  check(q(t3, '.nym-connection-chain').innerHTML === chain && qa(t3, '.nym-gateway-name').length === 2, 'unchanged status poll does not rebuild the chain');
}

async function scenarioLewes() {
  section('Lewes protocol: session key exchange and gateway tag');
  const pq = Object.assign({}, CONNECTED, { lewes_protocol: true });
  const t = setup({ init: baseInit({ status: pq }), rpc: { status: pq } });
  const kex = q(t, '.nym-kex-label');
  check(kex.textContent === 'Post-quantum key exchange' && kex.classList.contains('pq') && kex.title.length > 0, 'LP session: post-quantum label, highlighted, with a title');
  const std = Object.assign({}, CONNECTED, { lewes_protocol: false });
  const t2 = setup({ init: baseInit({ status: std }), rpc: { status: std } });
  check(q(t2, '.nym-kex-label').textContent === 'Standard key exchange' && !q(t2, '.nym-kex-label').classList.contains('pq'), 'legacy session: standard label, not highlighted');
  const t3 = connectEnv({}, { status: CONNECTED });
  t3.setStatus(CONNECTED);
  check(q(t3, '.nym-kex-label').textContent === '', 'no field (mixnet or older bridge): nothing shown');
  // The label follows the session, not the page load.
  t3.setStatus(pq);
  await t3.poll.fire(5);
  check(q(t3, '.nym-kex-label').textContent === 'Post-quantum key exchange', 'poll picks up the key exchange');
  t3.setStatus({ state: 'disconnected' });
  await t3.poll.fire(5);
  check(q(t3, '.nym-kex-label').textContent === '', 'cleared on disconnect');

  // Two-hop lists send lewes true/false: only the exceptions are tagged.
  const gws = GATEWAYS.map((g) => Object.assign({}, g, { lewes: g.id !== 'A2' }));
  const t4 = setup({ rpc: { gateway_list_full: { gateways: gws } } });
  await pickGateways(t4);
  const tags = qa(t4, '.nym-gateway-nopq-tag');
  const tagged = tags.map((el) => el.closest('.nym-gateway-option').querySelector('.nym-gateway-option-name').textContent);
  check(tagged.length > 0 && tagged.every((n) => n === 'alpha-two') && tags.every((el) => el.textContent === 'No PQ' && el.parentNode.classList.contains('nym-gateway-option-status') && el.title.length > 0), 'No PQ only on the gateway without Lewes, in the status column, with a title');
  // Mixnet lists send null: never tagged.
  const t5 = setup({ rpc: { gateway_list_full: { gateways: GATEWAYS.map((g) => Object.assign({}, g, { lewes: null })) } } });
  await pickGateways(t5);
  check(qa(t5, '.nym-gateway-nopq-tag').length === 0, 'null (mixnet list): no No PQ tag');

  // The tags are explained under the list.
  const footer = q(t4, '.nym-gateway-list-footer');
  const btn = footer && footer.querySelector('.nym-info-btn');
  const panel = btn && t4.container.ownerDocument.getElementById(btn.getAttribute('aria-controls'));
  check(!!btn && !!panel && panel.hidden, 'legend: (i) button beside the gateway count, closed by default');
  btn.click();
  check(!panel.hidden && /No CT:/.test(panel.textContent) && /No PQ:/.test(panel.textContent) && /performance tier/.test(panel.textContent), 'legend explains the tier, No CT and No PQ');
  const more = panel.querySelector('a.nym-learn-more');
  check(more && /#gateway-tags$/.test(more.getAttribute('href')), 'legend links to the Gateway tags docs section');
  const ids = qa(t4, '.nym-gateway-list-footer .nym-info-btn').map((b) => b.getAttribute('aria-controls'));
  check(new Set(ids).size === ids.length, 'one legend per picker, unique panel ids: ' + JSON.stringify(ids));
  const css = t4.modules['nym-vpn.theme'].css;
  check(/\.nym-gateway-nopq-tag \{[^}]*flex-shrink: 0/.test(css) && /\.nym-kex-label\.pq \{/.test(css), 'theme styles the tag and the label');
}

async function scenarioInbound() {
  section('inbound services');
  const t = setup({ init: baseInit({ inbound_exemptions: [{ proto: 'tcp', dport: 443, label: 'https' }] }), rpc: { inbound_add: { success: true }, inbound_del: { success: true } } });
  check(qa(t, '.nym-exemption-row').length === 1 && q(t, '.nym-exemption-status').textContent === 'Active', 'existing exemption rendered Active (kill-switch on)');
  byId(t, 'nym-inbound-port').value = '70000';
  byId(t, 'nym-inbound-save').click();
  check(toasts(t).indexOf('Port must be between 1 and 65535') !== -1 && callsTo(t, 'inbound_add').length === 0, 'port range validated client-side');
  byId(t, 'nym-inbound-port').value = '443';
  byId(t, 'nym-inbound-save').click();
  check(toasts(t).indexOf('TCP/443 is already exempted') !== -1, 'duplicate rejected');
  byId(t, 'nym-inbound-proto').value = 'udp';
  byId(t, 'nym-inbound-port').value = '51820';
  byId(t, 'nym-inbound-label').value = 'wg';
  fire(t, byId(t, 'nym-inbound-label'), 'keydown');
  byId(t, 'nym-inbound-label').dispatchEvent(new t.window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await sleep(20);
  check(eq(callsTo(t, 'inbound_add'), [{ proto: 'udp', dport: 51820, label: 'wg' }]), 'Enter adds: inbound_add(udp, 51820, wg)');
  check(qa(t, '.nym-exemption-row').length === 2 && byId(t, 'nym-inbound-port').value === '', 'row appended, inputs cleared');
  check(toasts(t).indexOf('Added UDP/51820') !== -1, 'added toast');
  qa(t, '.nym-exemption-delete')[0].click();
  await sleep(20);
  check(eq(callsTo(t, 'inbound_del'), [{ proto: 'tcp', dport: 443 }]) && qa(t, '.nym-exemption-row').length === 1, 'delete removes the row');
  // The add form is on demand once exemptions exist, open from the start
  // when the list is empty; the RPC path above ran with it hidden.
  const tAdd = setup({ init: baseInit({ inbound_exemptions: [{ proto: 'tcp', dport: 443 }] }) });
  const opener = byId(tAdd, 'nym-inbound-add-open');
  check(byId(tAdd, 'nym-inbound-add').hidden && !opener.hidden && opener.getAttribute('aria-expanded') === 'false' && opener.closest('.nym-group-titlebar') !== null, 'with exemptions: add form hidden behind the "+ Add exemption" opener in the group head');
  opener.click();
  check(!byId(tAdd, 'nym-inbound-add').hidden && opener.hidden && opener.getAttribute('aria-expanded') === 'true', 'opener reveals the form and retires itself');
  const tEmpty = setup();
  check(!byId(tEmpty, 'nym-inbound-add').hidden && byId(tEmpty, 'nym-inbound-add-open').hidden && /No exemptions configured\.$/.test(q(tEmpty, '.nym-exemption-empty').textContent), 'no exemptions: form open from the start, opener hidden');
  const t2 = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { killswitch: 'off' }), inbound_exemptions: [{ proto: 'tcp', dport: 22 }] }) });
  check(q(t2, '.nym-exemption-status').textContent === 'Inert' && q(t2, '.nym-inbound-section').style.display === 'none', 'kill-switch off: rows Inert and section hidden');
  const t3 = setup({ rpc: { inbound_add: { success: false, error: 'denied' } } });
  byId(t3, 'nym-inbound-port').value = '80';
  byId(t3, 'nym-inbound-save').click();
  await sleep(20);
  check(toasts(t3).indexOf('denied') !== -1 && qa(t3, '.nym-exemption-row').length === 0 && q(t3, '.nym-exemption-empty'), 'failed add: pending row removed, empty state back');
}

async function scenarioSplit() {
  section('split tunneling');
  const t = setup({ init: baseInit({ split_exclusions: [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1 }] }), rpc: { split_add: { success: true, id: 'x2' }, split_del: { success: true }, split_set_enabled: { success: true } } });
  check(qa(t, '.nym-split-row').length === 1 && /laptop \(aa:bb:cc:dd:ee:ff\)/.test(q(t, '.nym-split-row').textContent), 'client exclusion shows hostname (mac)');
  byId(t, 'nym-split-client-save').click();
  check(toasts(t).indexOf('Select a device') !== -1, 'device required');
  byId(t, 'nym-split-client').value = 'aa:bb:cc:dd:ee:ff';
  byId(t, 'nym-split-client-save').click();
  check(toasts(t).indexOf('That device is already in the list') !== -1, 'duplicate device rejected');
  byId(t, 'nym-split-domain').value = 'Example.COM';
  byId(t, 'nym-split-domain-label').value = 'ex';
  byId(t, 'nym-split-domain-save').click();
  await sleep(20);
  check(eq(callsTo(t, 'split_add'), [{ type: 'domain', mac: '', domain: 'example.com', label: 'ex', via: 'wan' }]), 'domain lower-cased, bypass by default: ' + JSON.stringify(callsTo(t, 'split_add')));
  check(qa(t, '.nym-split-row').length === 2 && byId(t, 'nym-split-domain').value === '', 'row added and input cleared');
  const sw = qa(t, '.nym-split-row input[type="checkbox"]')[0];
  sw.checked = false;
  fire(t, sw, 'change');
  await sleep(20);
  check(eq(callsTo(t, 'split_set_enabled'), [{ id: 'x1', enabled: 0 }]) && qa(t, '.nym-split-row')[0].classList.contains('inert'), 'toggle off -> split_set_enabled(id, 0), row inert');
  qa(t, '.nym-split-row .nym-exemption-delete')[1].click();
  await sleep(20);
  check(eq(callsTo(t, 'split_del'), [{ id: 'x2' }]) && qa(t, '.nym-split-row').length === 1, 'delete by id');
  // Stored in UCI but not applied: the list follows the stored state, the
  // toast carries the error.
  const notApplied = { success: false, saved: true, error: 'Saved, but not applied: fw4 reload failed' };
  const tSaved = setup({ init: baseInit({ split_exclusions: [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1 }] }),
    rpc: { split_add: Object.assign({ id: 'x2' }, notApplied), split_del: notApplied, split_set_enabled: notApplied } });
  byId(tSaved, 'nym-split-domain').value = 'example.org';
  byId(tSaved, 'nym-split-domain-save').click();
  await sleep(20);
  check(qa(tSaved, '.nym-split-row').length === 2 && toasts(tSaved).indexOf(notApplied.error) !== -1 && byId(tSaved, 'nym-split-domain').value === '', 'saved-not-applied add: row shown, error toasted');
  const swSaved = qa(tSaved, '.nym-split-row input[type="checkbox"]')[0];
  swSaved.checked = false;
  fire(tSaved, swSaved, 'change');
  await sleep(20);
  check(qa(tSaved, '.nym-split-row')[0].classList.contains('inert') && toasts(tSaved).filter((m) => m === notApplied.error).length === 2, 'saved-not-applied toggle: row follows the stored state, error toasted');
  qa(tSaved, '.nym-split-row .nym-exemption-delete')[1].click();
  await sleep(20);
  check(qa(tSaved, '.nym-split-row').length === 1 && toasts(tSaved).filter((m) => m === notApplied.error).length === 3, 'saved-not-applied delete: row gone, error toasted');
  const tFail = setup({ init: baseInit({ split_exclusions: [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1 }] }),
    rpc: { split_del: { success: false, error: 'Failed to remove exclusion: read-only' } } });
  qa(tFail, '.nym-split-row .nym-exemption-delete')[0].click();
  await sleep(20);
  check(qa(tFail, '.nym-split-row').length === 1 && !q(tFail, '.nym-split-row').classList.contains('removing') && toasts(tFail).indexOf('Failed to remove exclusion: read-only') !== -1, 'unsaved delete: row stays, error toasted');

  const t2 = setup({ init: baseInit({ split_status: { nftset_supported: false }, clients: [] }) });
  check(!byId(t2, 'nym-split-domain') && /dnsmasq-full/.test(q(t2, '.nym-split-section').textContent), 'no nftset: domain row replaced by the dnsmasq-full hint');
  check(byId(t2, 'nym-split-client').options[0].textContent === 'No DHCP leases found', 'no leases placeholder');

  // Mixnet routes: the route select drives split_set_via, the add forms
  // carry the route, and a note says what mixnet routes have right now.
  const up = { state: 'up', connected_seconds: 9, entry: { id: 'M1' }, exit: { id: 'M2', name: 'mix-exit', country: 'CH' } };
  const tm = setup({ init: baseInit({ status: Object.assign({}, CONNECTED, { mode: 'wireguard', side_tunnel: up }),
      split_exclusions: [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1, via: 'wan' }] }),
    rpc: { split_set_via: { success: true }, split_add: { success: true, id: 'x2' } } });
  const note = byId(tm, 'nym-split-mixnet-note');
  check(note.style.display === 'none', 'no mixnet route: no mixnet note');
  const via = q(tm, '.nym-split-row .nym-split-via');
  check(via.value === 'wan', 'route select shows the stored route');
  via.value = 'mixnet';
  fire(tm, via, 'change');
  await sleep(20);
  check(eq(callsTo(tm, 'split_set_via'), [{ id: 'x1', via: 'mixnet' }]) && q(tm, '.nym-split-row .nym-split-via').value === 'mixnet', 'route change -> split_set_via, row follows');
  check(note.style.display === 'block' && note.textContent === 'Mixnet tunnel up, exiting via mix-exit.' && !note.classList.contains('nym-note-warn'), 'mixnet note: tunnel up');
  const store = tm.require('nym-vpn.store');
  store.applyStatus(Object.assign({}, CONNECTED, { mode: 'wireguard', side_tunnel: { state: 'connecting', retry_attempt: 2 } }));
  check(/connecting \(retry 2\)/.test(note.textContent) && note.classList.contains('nym-note-warn'), 'mixnet note follows the poll: connecting, warned');
  store.applyStatus(Object.assign({}, CONNECTED, { mode: 'wireguard', side_tunnel: { state: 'not_independent', violated: 'same node family' } }));
  check(/not independent \(same node family\)/.test(note.textContent) && /Gateway Independence in Tunnel Settings/.test(note.textContent) && /no connection until then/.test(note.textContent) && note.classList.contains('nym-note-warn'), 'mixnet note: refused pair, the reason and the way out: ' + note.textContent);
  store.applyStatus(Object.assign({}, CONNECTED, { mode: 'mixnet' }));
  check(/Mixnet mode/.test(note.textContent), 'mixnet note: Mixnet mode carries everything');
  store.applyStatus({ state: 'disconnected' });
  check(/while the VPN is disconnected/.test(note.textContent), 'mixnet note: VPN disconnected');
  byId(tm, 'nym-split-domain').value = 'exchange.example.com';
  byId(tm, 'nym-split-domain-route').value = 'mixnet';
  byId(tm, 'nym-split-domain-save').click();
  await sleep(20);
  check(eq(callsTo(tm, 'split_add'), [{ type: 'domain', mac: '', domain: 'exchange.example.com', label: '', via: 'mixnet' }]) && toasts(tm).indexOf('Added mixnet route') !== -1, 'add with the mixnet route');
  check(qa(tm, '.nym-split-row').length === 2 && qa(tm, '.nym-split-row .nym-split-via')[1].value === 'mixnet', 'added row shows its route');

  // How the mixnet tunnel reaches its entry: only with a mixnet route.
  const fastRow = (t) => byId(t, 'mixnet-through-fast-row');
  const wanOnly = [{ id: 'x1', type: 'client', mac: 'aa:bb:cc:dd:ee:ff', enabled: 1, via: 'wan' }];
  const tw = setup({ init: baseInit({ split_exclusions: wanOnly }), rpc: { split_set_via: { success: true } } });
  check(fastRow(tw).style.display === 'none', 'no mixnet route: no through-Fast switch');
  q(tw, '.nym-split-row .nym-split-via').value = 'mixnet';
  fire(tw, q(tw, '.nym-split-row .nym-split-via'), 'change');
  await sleep(20);
  check(fastRow(tw).style.display !== 'none' && byId(tw, 'mixnet-through-fast-toggle').checked, 'first mixnet route: the switch appears, on by default');
  const mixRoute = [Object.assign({}, wanOnly[0], { via: 'mixnet' })];
  const tf = setup({ init: baseInit({ split_exclusions: mixRoute, tunnel_config: Object.assign({}, TUNNEL, { mixnet_through_fast: 'off' }) }), rpc: { tunnel_set: { success: true } } });
  check(!byId(tf, 'mixnet-through-fast-toggle').checked, 'the switch shows the saved value');
  setToggle(tf, 'mixnet-through-fast-toggle', true);
  await sleep(20);
  check(eq(callsTo(tf, 'tunnel_set'), [{ mixnet_through_fast: 'on' }]) && toasts(tf).some((m) => /through the fast tunnel/.test(m)), 'saved alone, with a toast');
  const te = setup({ init: baseInit({ split_exclusions: mixRoute }), rpc: { tunnel_set: { success: false, error: 'boom' } } });
  setToggle(te, 'mixnet-through-fast-toggle', false);
  await sleep(20);
  check(byId(te, 'mixnet-through-fast-toggle').checked && toasts(te).some((m) => /boom/.test(m)), 'failed save: switch goes back, error toasted');
}

async function scenarioDns() {
  section('DNS and ad blocking');
  const t = setup({ init: baseInit({ dns: { enabled: true, servers: '1.1.1.1 9.9.9.9' }, ad_block: { enabled: true } }), rpc: { dns_set: { success: true }, ad_block_set: { success: true } } });
  check(qa(t, '.nym-dns-row').length === 2 && byId(t, 'dns-toggle').checked && byId(t, 'adblock-toggle').checked, 'servers and toggles from init');
  byId(t, 'dns-server-input').value = '999.1.1.1';
  byId(t, 'dns-add-btn').click();
  check(toasts(t).indexOf('Not a valid IPv4 or IPv6 address') !== -1 && callsTo(t, 'dns_set').length === 0, 'invalid address rejected client-side');
  byId(t, 'dns-server-input').value = '1.1.1.1';
  byId(t, 'dns-add-btn').click();
  check(toasts(t).indexOf('1.1.1.1 is already in the list') !== -1, 'duplicate rejected');
  byId(t, 'dns-server-input').value = '2606:4700:4700::1111';
  byId(t, 'dns-add-btn').click();
  await sleep(20);
  check(eq(callsTo(t, 'dns_set'), [{ enabled: true, servers: '1.1.1.1 9.9.9.9 2606:4700:4700::1111' }]), 'add re-sends the whole list: ' + JSON.stringify(callsTo(t, 'dns_set')));
  check(qa(t, '.nym-dns-row').length === 3, 'row added');
  qa(t, '.nym-dns-row .nym-exemption-delete')[0].click();
  await sleep(20);
  check(callsTo(t, 'dns_set')[1].servers === '9.9.9.9 2606:4700:4700::1111' && qa(t, '.nym-dns-row').length === 2, 'remove re-sends without it');
  setToggle(t, 'dns-toggle', false);
  await sleep(20);
  check(callsTo(t, 'dns_set')[2].enabled === false && toasts(t).indexOf('Custom DNS disabled') !== -1, 'dns toggle -> dns_set(false, list)');
  setToggle(t, 'adblock-toggle', false);
  await sleep(20);
  check(eq(callsTo(t, 'ad_block_set'), [{ enabled: false }]) && toasts(t).indexOf('Ad-blocking disabled') !== -1, 'adblock toggle -> ad_block_set(false)');

  const t2 = setup({ rpc: { dns_set: { success: false, error: 'bad' }, ad_block_set: () => { throw new Error('down'); } } });
  setToggle(t2, 'dns-toggle', true);
  setToggle(t2, 'adblock-toggle', true);
  await sleep(20);
  check(!byId(t2, 'dns-toggle').checked && toasts(t2).indexOf('Failed: bad') !== -1, 'failed dns_set reverts the toggle');
  check(!byId(t2, 'adblock-toggle').checked && toasts(t2).indexOf('Error: down') !== -1, 'rejected ad_block_set reverts the toggle');
  byId(t2, 'dns-server-input').value = '8.8.8.8';
  byId(t2, 'dns-add-btn').click();
  await sleep(20);
  check(qa(t2, '.nym-dns-row').length === 0 && q(t2, '.nym-exemption-empty'), 'failed add rolls the list back');
  const t3 = setup({ init: baseInit({ dns: { enabled: true, servers: '', user_managed: true } }) });
  check(/noresolv/.test(card(t3, 'DNS & Ad Blocking').textContent), 'user-managed dnsmasq notice shown');
}

async function scenarioMixnetTuning() {
  section('mixnet tuning');
  const t = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { disable_poisson: 'true', loop_cover_delay: '50' }) }) });
  check(byId(t, 'tuning-poisson-toggle').checked && !byId(t, 'tuning-cover-toggle').checked && byId(t, 'tuning-loop-cover').value === '50', 'init values bound');
  byId(t, 'tuning-message-delay').value = '3';
  card(t, 'Mixnet Tuning').querySelector('.nym-card-actions button').click();
  check(qa(t, '.nym-action-buttons').length === 1 && q(t, '.nym-status-hero').contains(q(t, '.nym-action-buttons')), 'only the hero carries the centred action button');
  check(toasts(t).some((m) => /out of range/.test(m)) && callsTo(t, 'tunnel_set').length === 0, 'out-of-range sending delay rejected without rpc');
  byId(t, 'tuning-message-delay').value = '';
  byId(t, 'tuning-packet-delay').value = '120';
  setToggle(t, 'tuning-cover-toggle', true);
  await sleep(20);
  check(eq(callsTo(t, 'tunnel_set'), [{ loop_cover_delay: '50', packet_delay: '120', message_delay: '', disable_poisson: 'on', disable_cover: 'on' }]),
    'tunnel_set with tuning fields, blanks left as-is: ' + JSON.stringify(callsTo(t, 'tunnel_set')));
  check(toasts(t).indexOf('Mixnet tuning saved') !== -1, 'saved toast');
}

async function scenarioAccount() {
  section('account card states');
  const t = setup();
  const body = card(t, 'Account');
  check(/DEVICE1/.test(body.textContent) && /Rotate keys/.test(body.textContent) && /Sign out/.test(body.textContent), 'logged in: identity, rotate, sign out');
  check(body.querySelector('.nym-card-status-text').textContent === 'Active', 'account state label');
  const t2 = setup({ init: baseInit({ account: { identity: '', state: 'LoggedOut' } }) });
  check(!!card(t2, 'Account').querySelector('textarea[name="mnemonic"]') && !card(t2, 'Account').querySelector('.nym-btn-secondary'), 'logged out: recovery phrase form, no reset button');
  const t3 = setup({ init: baseInit({ account: { identity: 'OLD', state: 'LoggedOut' } }) });
  check(!!card(t3, 'Account').querySelector('textarea') && /Stale account data/.test(card(t3, 'Account').textContent), 'stale identity while LoggedOut: form plus reset hint');
  const t4 = setup({ init: baseInit({ account: { available: false, daemon_running: false, daemon_enabled: false } }) });
  check(/Service not running/.test(card(t4, 'Account').textContent) && /not enabled at boot/.test(card(t4, 'Account').textContent) && card(t4, 'Account').querySelector('button').textContent === 'Start service', 'daemon unavailable: says so, offers Start service');
  const t5 = setup({ init: baseInit({ account: { identity: 'X', state: 'ErrorSomething' } }) });
  check(/Error Something/.test(card(t5, 'Account').textContent) && /Reset account state/.test(card(t5, 'Account').textContent), 'error state: camel-case split, Logout + Reset offered');
  const t6 = setup({ init: baseInit({ account: { identity: '', state: '' } }) });
  check(/Service not responding/.test(card(t6, 'Account').textContent), 'empty reply from an older bridge reads as unavailable');

  section('account flows');
  const t7 = setup({ init: baseInit({ account: { identity: '', state: 'LoggedOut' } }), rpc: { account_set: { success: true }, account_get: { identity: 'NEW', state: 'ReadyToConnect' } } });
  const form = card(t7, 'Account').querySelector('form');
  form.querySelector('textarea').value = ' word1  word2\nword3 ';
  form.querySelector('button[type="submit"]').click();
  await sleep(20);
  check(eq(callsTo(t7, 'account_set'), [{ mnemonic: 'word1 word2 word3', mode: 'api' }]), 'login collapses whitespace: ' + JSON.stringify(callsTo(t7, 'account_set')));
  check(!!modal(t7) && modal(t7).querySelector('.nym-modal-title').textContent === 'Logging In', 'progress modal shown');
  await sleep(1100);
  check(modal(t7) && modal(t7).classList.contains('success') && modal(t7).querySelector('.nym-modal-title').textContent === 'Ready', 'ReadyToConnect -> success modal');
  const t8 = setup({ rpc: { status: { state: 'connected' } } });
  card(t8, 'Account').querySelector('.nym-card-action.rotate').click();
  await sleep(20);
  check(toasts(t8).indexOf('Please disconnect before rotating keys') !== -1 && callsTo(t8, 'account_rotate_keys').length === 0, 'rotate refused while connected');
  const t9 = setup({ rpc: { status: { state: 'disconnected' }, account_rotate_keys: { success: true } } });
  card(t9, 'Account').querySelector('.nym-card-action.rotate').click();
  await sleep(20);
  check(callsTo(t9, 'account_rotate_keys').length === 1 && toasts(t9).indexOf('Keys rotated successfully') !== -1, 'rotate keys while disconnected');
  card(t9, 'Account').querySelector('.nym-card-action.danger').click();
  check(!!modal(t9) && modal(t9).querySelector('.nym-modal-title').textContent === 'Logout', 'sign out asks for confirmation');
  clickModalButton(t9, 'Cancel');
  check(!modal(t9) && callsTo(t9, 'account_forget').length === 0, 'cancel leaves the account alone');

  section('account card refresh on status changes');
  let st = { state: 'disconnected' };
  const t10 = setup({ rpc: { status: () => st, account_get: { identity: '', state: 'LoggedOut' } } });
  st = { state: 'disconnected', error_reason: 'logged_out' };
  await t10.poll.fire(5);
  await sleep(20);
  check(callsTo(t10, 'account_get').length === 1 && !!card(t10, 'Account').querySelector('textarea'), 'error_reason change re-fetches the account and rebuilds the card');
  await t10.poll.fire(5);
  check(callsTo(t10, 'account_get').length === 1, 'same reason on the next poll: no refetch');
  st = { state: 'disconnected', error_reason: 'logged_out', available: false };
  await t10.poll.fire(5);
  check(callsTo(t10, 'account_get').length === 2, 'availability change refetches too');
}

async function scenarioService() {
  section('service management');
  const t = setup({ init: baseInit({ daemon: { running: false, enabled: false } }), rpc: { daemon_status: { running: true, enabled: true }, daemon_start: { success: true, status: 'running', enabled: true } } });
  const svc = card(t, 'Service Management');
  check(svc.querySelector('.nym-card-status-text').textContent === 'Stopped · not enabled at boot' && svc.querySelector('.nym-card-status').classList.contains('stopped'), 'stopped + not enabled badge');
  const [startBtn, restartBtn, stopBtn] = Array.from(svc.querySelectorAll('.nym-card-action'));
  check(!startBtn.disabled && stopBtn.disabled, 'Start enabled, Stop disabled while stopped');
  await t.poll.fire(10);
  check(svc.querySelector('.nym-card-status-text').textContent === 'Running' && startBtn.disabled && !stopBtn.disabled, 'daemon_status poll flips the badge and buttons');
  const t2 = setup({ init: baseInit({ daemon: { running: false } }), rpc: { daemon_start: { success: true, status: 'running' }, account_get: { identity: 'D', state: 'Active' } } });
  card(t2, 'Service Management').querySelector('.nym-card-action.success').click();
  await sleep(20);
  check(callsTo(t2, 'daemon_start').length === 1 && callsTo(t2, 'account_get').length === 1, 'start -> daemon_start, account card re-asked');
  check(!!modal(t2) && modal(t2).classList.contains('success'), 'success modal');
  const t3 = setup({ rpc: { status: { state: 'connected' } } });
  Array.from(card(t3, 'Service Management').querySelectorAll('.nym-card-action'))[1].click();
  await sleep(20);
  check(!!modal(t3) && /disconnect you/.test(modal(t3).querySelector('.nym-modal-message').textContent) && eq(modalButtons(t3), ['Cancel', 'Restart']), 'restart while connected asks first');
  clickModalButton(t3, 'Cancel');
  check(callsTo(t3, 'daemon_restart').length === 0, 'cancelled restart does nothing');
  // daemon_restart blocks for the init script's real restart; the call must
  // run with a longer LuCI rpc timeout than the page-wide one and put it back.
  let seenTimeout;
  const t4 = setup({ rpc: { status: { state: 'disconnected' }, daemon_restart: () => { seenTimeout = t4.L.env.rpctimeout; return { success: true, status: 'running', enabled: true }; } } });
  Array.from(card(t4, 'Service Management').querySelectorAll('.nym-card-action'))[1].click();
  await sleep(20);
  check(callsTo(t4, 'daemon_restart').length === 1 && seenTimeout === 60 && t4.L.env.rpctimeout === 30, 'restart raises the rpc timeout to 60 s for that call and restores it: ' + seenTimeout + '/' + t4.L.env.rpctimeout);
  check(!!modal(t4) && modal(t4).classList.contains('success'), 'restart success modal');
}

async function scenarioAlwaysOn() {
  section('always on drives the daemon setting');
  const onInit = baseInit({ tunnel_config: Object.assign({}, TUNNEL, { always_on: 'on' }), status: { state: 'connected', always_on: AO_ACTIVE } });
  const t = setup({ init: onInit });
  const line = byId(t, 'always-on-status');
  check(byId(t, 'always-on-toggle').checked && line.textContent === 'Active' && line.classList.contains('active'), 'tunnel_config.always_on=on -> switch on, status line Active');
  check(!byId(t, 'watchdog-interval-row') && qa(t, '.nym-pill').length === 0 && !/nym-pill|nym-interval-row/.test(t.modules['nym-vpn.theme'].css), 'no interval pills, their styles gone');
  check(t.declared.indexOf('watchdog_get') === -1 && t.declared.indexOf('watchdog_set') === -1 && !t.calls.some((c) => /watchdog/.test(c.method)), 'watchdog_get / watchdog_set never declared or called');
  setToggle(t, 'always-on-toggle', false);
  await sleep(10);
  const sets = callsTo(t, 'tunnel_set');
  check(sets.length === 1 && eq(sets[0], { ipv6: 'off', two_hop: 'on', killswitch: 'on', circumvention: 'off', legacy_split_tunnel: 'off', stealth_api: 'off', always_on: 'off' }),
    'toggle off -> tunnel_set with always_on=off and the full set: ' + JSON.stringify(sets[0]));
  check(line.textContent === 'Off' && !line.classList.contains('active') && toasts(t).indexOf('Tunnel settings saved') !== -1, 'status line follows the switch at once, saved toast');
  setToggle(t, 'always-on-toggle', true);
  await sleep(10);
  check(callsTo(t, 'tunnel_set')[1].always_on === 'on' && line.textContent === 'Active', 'toggle on -> always_on=on, line Active');

  // The 5 s status poll feeds the line from status.always_on.
  let st = { state: 'disconnected', always_on: Object.assign({}, AO_ACTIVE, { attempt: 3, next_retry_secs: 42, last_error: 'SetRouting' }) };
  const t2 = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { always_on: 'on' }) }), rpc: { status: () => st } });
  const line2 = byId(t2, 'always-on-status');
  await t2.poll.fire(5);
  check(line2.textContent === 'Retrying in 42 s (attempt 3)' && !line2.classList.contains('active'), 'retrying: ' + line2.textContent);
  st = { state: 'disconnected', always_on: Object.assign({}, AO_ACTIVE, { active: false, paused: true }) };
  await t2.poll.fire(5);
  check(line2.textContent === 'Paused — disconnected by you', 'paused after a user disconnect');
  st = { state: 'disconnected', tunnel_error: 'NeedsRelaxedIndependenceCriteria', always_on: Object.assign({}, AO_ACTIVE, { last_error: 'NeedsRelaxedIndependenceCriteria', latched: 'NeedsRelaxedIndependenceCriteria' }) };
  await t2.poll.fire(5);
  check(line2.textContent === 'Stopped: The selected entry and exit are not independent. Connect anyway or change servers. — fix and connect', 'latched: ' + line2.textContent);
  st = { state: 'disconnected', always_on: Object.assign({}, AO_ACTIVE, { latched: 'InactiveSubscription' }) };
  await t2.poll.fire(5);
  check(line2.textContent === 'Stopped: NO ACTIVE SUBSCRIPTION — fix and connect', 'latched account error reuses the connect flow heading');
  st = { state: 'offline', reconnect: true, always_on: AO_ACTIVE };
  await t2.poll.fire(5);
  check(line2.textContent === 'Waiting for network' && statusLabel(t2) === 'Waiting for network' && actionBtn(t2).textContent === 'Cancel', 'offline+reconnect: line and hero say Waiting for network, Cancel offered');
  check(t2.container.querySelector('.nym-status-hero').classList.contains('offline') && /\.nym-status-hero\.offline/.test(t2.modules['nym-vpn.theme'].css), 'hero carries the offline class and the theme styles it');
  st = { state: 'offline', reconnect: false, always_on: Object.assign({}, AO_ACTIVE, { enabled: false, active: false }) };
  await t2.poll.fire(5);
  check(line2.textContent === 'Off' && statusLabel(t2) === 'Offline' && actionBtn(t2).textContent === 'Connect', 'plain offline: line Off, hero Offline, Connect offered');
  st = { state: 'connected', connected: true, connected_seconds: 1, always_on: AO_ACTIVE };
  await t2.poll.fire(5);
  check(line2.textContent === 'Active' && line2.classList.contains('active'), 'back to Active once connected');

  // Older bridge without status.always_on: the line follows the switch.
  const t3 = setup({ init: baseInit({ tunnel_config: Object.assign({}, TUNNEL, { always_on: 'on' }) }) });
  check(byId(t3, 'always-on-status').textContent === 'Active', 'no supervisor view in status -> line follows the switch');
  const t4 = setup({ init: baseInit({ status: { state: 'offline', reconnect: true } }) });
  check(statusLabel(t4) === 'Waiting for network' && byId(t4, 'always-on-status').textContent === 'Off', 'initial render of an offline status');

  // A failed save keeps the switch and toasts, like every tunnel switch.
  const t5 = setup({ rpc: { tunnel_set: { success: false, error: 'no' } } });
  setToggle(t5, 'always-on-toggle', true);
  await sleep(10);
  check(toasts(t5).indexOf('Failed: no') !== -1, 'failed tunnel_set toasts');
}

async function scenarioLogsAndDiagnostics() {
  section('daemon logs');
  const logs = '2026-09-06T10:00:00Z  INFO nym: up\n2026-09-06T10:00:01Z ERROR nym: <b>bad</b>\n2026-09-06T10:00:02Z  INFO nym: fine';
  const t = setup({ rpc: { logs_get: { success: true, logs: logs } } });
  const logsCard = card(t, 'Daemon Logs');
  logsCard.querySelector('.nym-card-header').click();
  await sleep(20);
  check(logsCard.classList.contains('expanded') && eq(callsTo(t, 'logs_get'), [{ lines: 200 }]), 'expanding fetches 200 lines');
  const viewer = logsCard.querySelector('.nym-log-viewer');
  check(viewer.querySelectorAll('.nym-log-error').length === 1 && viewer.querySelectorAll('.nym-log-info').length === 2 && !viewer.querySelector('b'), 'levels coloured, markup escaped');
  const filter = logsCard.querySelectorAll('select')[2];
  filter.value = 'err0';
  fire(t, filter, 'change');
  const filtered = viewer.textContent.split('\n');
  check(filtered.length === 2 && /⋯/.test(filtered[0]) && /bad/.test(filtered[1]) && !/fine/.test(viewer.textContent), 'Errors only filter: skipped run collapsed to ⋯, error line kept');
  check(logsCard.querySelector('.nym-log-status').textContent === 'live', 'live when expanded');
  logsCard.querySelector('.nym-card-header').click();
  check(logsCard.querySelector('.nym-log-status').textContent === 'paused', 'paused when collapsed');

  section('diagnostics');
  const report = { dns: { system: { ok: true, value: [{ hostname: 'nymvpn.com', resolution: { ok: true, value: ['1.2.3.4'] }, resolution_duration_ms: 12 }] } },
    http: { ok: true, value: { health_response: { ok: false, error: 'timeout' } } },
    gateway: { tcp: { ok: true } } };
  const t2 = setup({ rpc: { diagnostic_run: { success: true, report: JSON.stringify(report) } } });
  const diag = card(t2, 'Diagnostics');
  diag.querySelector('button').click();
  await sleep(20);
  check(eq(callsTo(t2, 'diagnostic_run'), [{ skip_dns: false, skip_http: false, gateway: '' }]), 'diagnostic_run(false, false, "")');
  const chips = Array.from(diag.querySelectorAll('.nym-diag-chip')).map((c) => c.textContent);
  check(eq(chips, ['PASS', 'FAIL', 'PASS']), 'PASS/FAIL rows: ' + JSON.stringify(chips));
  check(Array.from(diag.querySelectorAll('.nym-diag-group-title')).map((e) => e.textContent).join('|') === 'DNS Resolution|VPN API (HTTP)|Gateway', 'groups in order');
}

// The bridge answers a call to a hung daemon itself after 25 s (error_code
// daemon_timeout). The page must wait long enough to see that reply and
// show it like any other daemon failure.
async function scenarioDaemonTimeout() {
  section('daemon_timeout replies from the bridge');
  const TIMEOUT = 'The VPN service did not answer within 25 s';
  const t = connectEnv({ tentative_gateways: { status: 'selected' }, connect: { success: false, error: TIMEOUT, error_code: 'daemon_timeout' } });
  check(t.L.env.rpctimeout === 30, 'page-wide rpc timeout outlasts the bridge deadline: ' + t.L.env.rpctimeout);
  await pickGateways(t);
  actionBtn(t).click();
  await sleep(100);
  check(toasts(t).indexOf('Connection failed: ' + TIMEOUT) !== -1 && actionBtn(t).textContent === 'Connect', 'timed-out connect toasts the reason, button back to Connect');

  // status/account_get time out into their "not responding" shapes.
  let st = { state: 'disconnected' };
  const t2 = setup({ rpc: { status: () => st, account_get: { identity: '', state: '', raw_info: TIMEOUT, available: false, daemon_running: true, daemon_enabled: true, error_code: 'daemon_timeout' } } });
  st = { state: 'unknown', connected: false, raw_state: TIMEOUT, available: false, daemon_running: true, daemon_enabled: true, error_code: 'daemon_timeout' };
  await t2.poll.fire(5);
  await sleep(20);
  check(/Service not responding/.test(card(t2, 'Account').textContent) && !card(t2, 'Account').querySelector('textarea'), 'timed-out status poll: account card says the service is not responding, no login form');

  // A timed-out gateway list does not fall back to the per-country RPCs,
  // which would each wait on the same hung daemon again.
  const hung = { success: false, error: TIMEOUT, error_code: 'daemon_timeout' };
  const tGw = setup({ rpc: { gateway_list_full: hung, gateway_list_countries: { countries: [{ code: 'DE', count: 1 }] } } });
  await countrySel(tGw, 'entry').ensureLoaded();
  check(callsTo(tGw, 'gateway_list_countries').length === 0 && countrySel(tGw, 'entry').options[0].textContent === '— Failed to load —', 'timed-out gateway list: no per-country fallback, dropdown says it failed');
  const tGw2 = setup({ rpc: { gateway_list_full: hung, gateway_list_by_country: { gateways: [GATEWAYS[0]] } } });
  const rejected = await tGw2.modules['nym-vpn.api'].gatewaysForCountry('mixnet-entry', 'DE').then(() => null, (e) => e);
  check(callsTo(tGw2, 'gateway_list_by_country').length === 0 && rejected && rejected.code === 'daemon_timeout' && rejected.message === TIMEOUT, 'timed-out gateway list: no per-country list fallback, rejects with the reason');
  const tOld = setup({ rpc: { gateway_list_full: { error: 'no bridge' }, gateway_list_countries: { countries: [{ code: 'DE', count: 1 }] } } });
  await countrySel(tOld, 'entry').ensureLoaded();
  check(callsTo(tOld, 'gateway_list_countries').length === 1, 'other failures still fall back for older backends');

  let diagTimeout;
  const t3 = setup({ rpc: { diagnostic_run: () => { diagTimeout = t3.L.env.rpctimeout; return { success: false, error: 'The VPN service did not answer within 28 s', error_code: 'daemon_timeout' }; } } });
  card(t3, 'Diagnostics').querySelector('button').click();
  await sleep(20);
  check(diagTimeout === 60 && t3.L.env.rpctimeout === 30, 'diagnostic runs with the slow-call rpc timeout: ' + diagTimeout);
  check(card(t3, 'Diagnostics').querySelector('.nym-diag-results').textContent === 'The VPN service did not answer within 28 s', 'timed-out diagnostic shows the reason');
}

// LuCI's dom.append assigns a bare string child through innerHTML, so any
// daemon, directory, UCI or lease string that reaches E() unwrapped is
// markup. Feed one hostile value into every data field the page shows and
// check that it comes back as text and never as elements. The icon SVGs
// carry no event handlers, so any img or on* attribute is an injection.
async function scenarioHostileStrings() {
  section('untrusted strings render as text');
  const H = '"><svg onload="window.__xss=1"><img src=x onerror="window.__xss=1">';
  const injected = (t) => qa(t, 'img, [onerror], [onload]').length;
  const texts = (t, sel) => qa(t, sel).map((e) => e.textContent);
  const shows = (t, sel) => texts(t, sel).some((s) => s.indexOf(H) !== -1);

  const st = { state: 'connected', connected: true, connected_seconds: 5,
    entry_name: H, entry_id: H, entry_ip: H, entry_country: H, entry_family: H,
    exit_name: H, exit_id: H, exit_ip: H, exit_country: H, exit_family: H };
  const t = setup({
    rpc: { status: st },
    init: baseInit({
      status: st,
      info: { version: H },
      network: { network: H },
      account: { identity: H, state: H },
      inbound_exemptions: [{ proto: 'tcp', dport: H, label: H }],
      split_exclusions: [{ id: 'x1', type: 'client', mac: H, label: H, enabled: 1 }, { id: 'x2', type: 'domain', domain: H, label: H, enabled: 1 }],
      clients: [{ mac: H, ip: H, hostname: H }],
    }),
  });
  check(injected(t) === 0, 'connected page with hostile fields: no injected elements (' + injected(t) + ')');
  check(qa(t, '.nym-gateway-name').length === 2 && qa(t, '.nym-gateway-name').every((e) => e.textContent === H && e.title === H), 'gateway name kept as text and as a plain title');
  check(eq(texts(t, '.nym-gateway-id'), [H, H]) && eq(texts(t, '.nym-gateway-ip'), [H, H]) && eq(texts(t, '.nym-gateway-family'), [H, H]), 'gateway id, ip and family round-trip');
  check(eq(texts(t, '.nym-footer-item span'), [H, H]), 'footer version and network round-trip');
  check(q(t, '.nym-info-frame-value').textContent === H && q(t, '.nym-card-status-text').textContent === H, 'account identity and state round-trip');
  check(shows(t, '.nym-exemption-port') && shows(t, '.nym-exemption-row .nym-exemption-label'), 'inbound port and label round-trip');
  check(texts(t, '.nym-split-row .nym-exemption-label').filter((s) => s === H || s === H + ' (' + H + ')').length === 4, 'split device, domain and labels round-trip');
  check(Array.from(byId(t, 'nym-split-client').options).some((o) => o.textContent === H + ' — ' + H + ' — ' + H), 'lease hostname, ip and mac round-trip in the device list');

  const tErr = setup({ init: baseInit({ account: { identity: 'X', state: 'Error' + H } }) });
  check(injected(tErr) === 0 && shows(tErr, '.nym-account-state'), 'account error state round-trips');

  // Pickers, the pre-connect modal and the failure toast.
  const gws = [{ id: H, name: H, country: H, performance: H, city: H, family: H, bridges: true }];
  const tent = { status: 'needs_relaxed', entry: { id: H, name: H, family: H }, exit: { id: H, name: H, family: H } };
  const t2 = connectEnv({ gateway_list_full: { gateways: gws }, tentative_gateways: tent, connect: { success: false, error: H } });
  await pickGateways(t2, H, H);
  check(injected(t2) === 0, 'hostile directory: no injected elements (' + injected(t2) + ')');
  check(Array.from(countrySel(t2, 'entry').options).some((o) => o.textContent.indexOf(H) !== -1), 'unknown country code shown as text in the dropdown');
  check(qa(t2, '.nym-gateway-option-name').filter((e) => e.textContent === H && e.title === H).length === 2, 'picker row names round-trip');
  check(shows(t2, '.nym-gateway-option-perf') && shows(t2, '.nym-gateway-option-city') && shows(t2, '.nym-gateway-option-family'), 'performance, city and family round-trip');
  actionBtn(t2).click();
  await sleep(60);
  check(!!modal(t2) && modal(t2).querySelector('.nym-modal-message').textContent.indexOf('Entry ' + H + ' and exit ' + H + ' are both run by ' + H) === 0 && injected(t2) === 0, 'same-family modal names the gateways as text');
  clickModalButton(t2, 'Connect anyway');
  await sleep(100);
  check(toasts(t2).indexOf('Connection failed: ' + H) !== -1 && injected(t2) === 0, 'daemon error toast round-trips');

  const t3 = setup({ rpc: { gateway_list_full: { error: 'no bridge' }, gateway_list_countries: { countries: [{ code: 'DE', count: 1 }] }, gateway_list_by_country: () => { throw new Error(H); } } });
  await pickGateways(t3, 'DE', 'DE');
  check(injected(t3) === 0 && texts(t3, '.nym-gateway-loading').filter((s) => s === 'Error: ' + H).length === 2, 'picker load error round-trips');

  const t4 = setup({ rpc: { split_add: { success: false, error: H } } });
  byId(t4, 'nym-split-domain').value = 'example.com';
  byId(t4, 'nym-split-domain-save').click();
  await sleep(20);
  check(injected(t4) === 0 && toasts(t4).indexOf(H) !== -1, 'split add error toast round-trips');
}

(async () => {
  const started = Date.now();
  await scenarioStructure();
  await scenarioDisclosure();
  await scenarioTunnelToggles();
  await scenarioIndependenceToggles();
  await scenarioFallbackTunnelGet();
  await scenarioPickers();
  await scenarioModeSwitch();
  await scenarioConnectSelectionGuard();
  await scenarioConnectPlain();
  await scenarioNeedsRelaxed();
  await scenarioTentativeDegraded();
  await scenarioConnectFailures();
  await scenarioDisconnectAndCancel();
  await scenarioErrorState();
  await scenarioConnectedFamilies();
  await scenarioLewes();
  await scenarioInbound();
  await scenarioSplit();
  await scenarioDns();
  await scenarioMixnetTuning();
  await scenarioAccount();
  await scenarioService();
  await scenarioAlwaysOn();
  await scenarioLogsAndDiagnostics();
  await scenarioDaemonTimeout();
  await scenarioHostileStrings();
  console.log('\n' + total + ' checks, ' + failures + ' failure(s), ' + (Date.now() - started) + ' ms');
  process.exit(failures ? 1 : 0);
})().catch((e) => {
  console.error('CRASH', e);
  process.exit(2);
});
