// The ping.bb web page: creates measurements through the API it is served
// from and shows what the probes report.
//
// Everything a probe reports comes from servers, routers and resolvers
// somebody else controls. It is only ever put into the page as text, through
// `el()`, and never as markup.

'use strict';

const TOKEN_KEY = 'pingbb.token';
const POLL_INTERVAL_MS = 500;
const PROBES_REFRESH_MS = 30_000;

const CONTINENTS = {
  AF: 'Africa',
  AN: 'Antarctica',
  AS: 'Asia',
  EU: 'Europe',
  NA: 'North America',
  OC: 'Oceania',
  SA: 'South America',
};

const TYPE_NAMES = { ping: 'Ping', traceroute: 'Traceroute', mtr: 'MTR', dns: 'DNS', http: 'HTTP' };

const TARGET_HINTS = {
  ping: ['Target', 'hostname or IP address'],
  traceroute: ['Target', 'hostname or IP address'],
  mtr: ['Target', 'hostname or IP address'],
  dns: ['Name', 'name to look up, or an IP address for PTR'],
  http: ['URL', 'https://example.com/path'],
};

const $ = (id) => document.getElementById(id);

/// Creates an element. `props` sets `class`, `text` and attributes; children
/// are elements or strings, and strings become text nodes.
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name === 'class') node.className = value;
    else if (name === 'text') node.textContent = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child);
  }
  return node;
}

// --- The API ---------------------------------------------------------------

function storedToken() {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

function storeToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Without storage the token cannot be kept; requests will ask again.
  }
}

async function api(method, path, body) {
  const headers = {};
  const token = storedToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
    });
  } catch {
    throw Object.assign(new Error('The API cannot be reached.'), { status: 0 });
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const message = data?.error?.message || `The API answered ${response.status}.`;
    throw Object.assign(new Error(message), {
      status: response.status,
      kind: data?.error?.type,
      // Seconds, when the API says how long to wait.
      retryAfter: Number(response.headers.get('Retry-After')) || 0,
    });
  }
  return data;
}

// A 403 can also mean that the target is not to be measured, which no token
// changes.
const needsToken = (error) => error.status === 401 || error.kind === 'forbidden';

// --- The allowance ---------------------------------------------------------

/// What `GET /v1/limits` said last, or null if it could not be asked.
let limits = null;

function span(seconds) {
  if (seconds === 3600) return 'hour';
  if (seconds === 60) return 'minute';
  return `${seconds} seconds`;
}

/// Names the makers of the data that probes are located with, if they ask
/// to be named. Nothing is shown if the API has no such data.
async function loadCredits() {
  try {
    const credits = await api('GET', '/v1/credits');
    const lines = credits.geoip || [];
    $('credits').textContent = lines.join(' ');
    $('credits').hidden = lines.length === 0;
  } catch {
    // The page works without them.
  }
}

/// Asks the API how many tests are left and shows it next to the form.
async function loadLimits() {
  try {
    limits = await api('GET', '/v1/limits');
  } catch {
    limits = null;
  }
  const quota = $('quota');
  quota.hidden = !limits;
  if (!limits) return;

  quota.textContent = `${limits.remaining} of ${limits.limit} tests left`;
  quota.classList.toggle('low', limits.remaining === 0);
  const whose = limits.authenticated ? 'Your token' : 'Your address';
  const back = limits.resetSeconds
    ? ` All of them are back in ${Math.ceil(limits.resetSeconds / 60)} min.`
    : '';
  quota.title =
    `${whose} can run ${limits.limit} tests per ${span(limits.windowSeconds)}. ` +
    `One test is one probe running one measurement; a traceroute or a DNS trace counts as two, an MTR as two to five.${back}`;
  // Where nobody needs a token, one can still be entered for its allowance.
  $('token-button').hidden = false;
}

// --- Formatting ------------------------------------------------------------

const regionNames = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' });
  } catch {
    return null;
  }
})();

function countryName(code) {
  try {
    return regionNames?.of(code) || code;
  } catch {
    return code;
  }
}

function ms(value) {
  if (value === undefined || value === null) return '–';
  if (value >= 100) return `${value.toFixed(0)} ms`;
  if (value >= 10) return `${value.toFixed(1)} ms`;
  return `${value.toFixed(2)} ms`;
}

const bare = (value) => (value === undefined || value === null ? '' : ms(value).replace(' ms', ''));

function percent(value) {
  return `${Number.isInteger(value) ? value : value.toFixed(1)}%`;
}

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

/// Where a probe is, for a heading: "Tokyo, Japan".
function placeOf(probe) {
  const location = probe.location;
  if (!location) return probe.name || (probe.public ? 'Public probe' : 'Unnamed probe');
  // "Mountain View, California, United States"; a city that is its own
  // region, as Tokyo is, is named once.
  const region = location.region !== location.city ? location.region : undefined;
  return [location.city, region, countryName(location.country)].filter(Boolean).join(', ');
}

function networkOf(location) {
  if (!location) return '';
  const asn = location.asn ? `AS${location.asn}` : '';
  return location.network && asn ? `${location.network} (${asn})` : location.network || asn;
}

// --- Probes and the locations to choose from --------------------------------

let probes = [];
/// What the list of probes looked like when it was last drawn.
let probesDrawn = null;
/// The locations a measurement is asked from: `{ key, label, filter }`.
let chosen = [];

async function loadProbes() {
  try {
    probes = await api('GET', '/v1/probes');
  } catch (error) {
    if (needsToken(error)) askForToken(error);
    else $('probes-button').textContent = 'Probes unavailable';
    return false;
  }
  $('probes-button').textContent = plural(probes.length, 'probe') + ' online';
  // Drawn again only when something changed, so that a list the visitor has
  // open is not replaced under their hands.
  const json = JSON.stringify(probes);
  if (json !== probesDrawn) {
    probesDrawn = json;
    renderProbes();
    renderLocationChoices();
  }
  return true;
}

function renderProbes() {
  const sorted = [...probes].sort((a, b) => placeOf(a).localeCompare(placeOf(b)));
  const rows = sorted.map((probe) =>
    el('tr', null,
      el('td', { class: probe.public ? 'dim' : null, text: probe.name || (probe.public ? 'public' : '–') }),
      el('td', { text: probe.location ? placeOf(probe) : '–' }),
      el('td', { text: probe.location ? CONTINENTS[probe.location.continent] : '–' }),
      el('td', { class: 'wrap', text: networkOf(probe.location) || '–' }),
      el('td', { class: 'dim', text: probe.version }),
    ),
  );
  const head = el('tr', null, ...['Name', 'Location', 'Continent', 'Network', 'Version'].map((text) => el('th', { text })));
  $('probes-list').replaceChildren(
    probes.length
      ? el('table', null, el('thead', null, head), el('tbody', null, rows))
      : el('p', { class: 'note', text: 'No probe is connected right now.' }),
  );
}

/// Counts the connected probes by continent, country, region, city and network, and
/// offers each as a place to measure from.
function renderLocationChoices() {
  const groups = {
    Continents: new Map(),
    Countries: new Map(),
    Regions: new Map(),
    Cities: new Map(),
    Networks: new Map(),
  };
  const count = (group, key, label, filter) => {
    const entry = groups[group].get(key) || { key, label, filter, probes: 0 };
    entry.probes += 1;
    groups[group].set(key, entry);
  };

  for (const { location } of probes) {
    if (!location) continue;
    const country = countryName(location.country);
    count('Continents', `continent:${location.continent}`, CONTINENTS[location.continent], { continent: location.continent });
    count('Countries', `country:${location.country}`, country, { country: location.country });
    if (location.region) {
      const key = `region:${location.country}:${location.region.toLowerCase()}`;
      count('Regions', key, `${location.region}, ${country}`, { country: location.country, region: location.region });
    }
    if (location.city) {
      const key = `city:${location.country}:${location.city.toLowerCase()}`;
      count('Cities', key, `${location.city}, ${country}`, { country: location.country, city: location.city });
    }
    if (location.asn) {
      count('Networks', `asn:${location.asn}`, networkOf(location), { asn: location.asn });
    } else if (location.network) {
      count('Networks', `network:${location.network.toLowerCase()}`, location.network, { network: location.network });
    }
  }

  const select = $('add-location');
  const placeholder = el('option', { value: '', text: 'Add a location…' });
  const optgroups = Object.entries(groups)
    .filter(([, entries]) => entries.size)
    .map(([name, entries]) => {
      const options = [...entries.values()]
        .sort((a, b) => a.label.localeCompare(b.label))
        .map((entry) => {
          const option = el('option', { value: entry.key, text: `${entry.label} (${entry.probes})` });
          option.choice = entry;
          return option;
        });
      return el('optgroup', { label: name }, options);
    });
  select.replaceChildren(placeholder, ...optgroups);
  // Without located probes there is nothing to choose from.
  select.hidden = optgroups.length === 0;
}

function renderChips() {
  const chips = chosen.map((choice) => {
    const remove = el('button', { type: 'button', 'aria-label': `Remove ${choice.label}`, text: '×' });
    remove.addEventListener('click', () => {
      chosen = chosen.filter((other) => other.key !== choice.key);
      renderChips();
    });
    return el('li', { class: 'chip' }, choice.label, remove);
  });
  $('chips').replaceChildren(...(chips.length ? chips : [el('li', { class: 'chip anywhere', text: 'Anywhere' })]));
}

// --- The form --------------------------------------------------------------

const form = $('measure-form');

function selectedType() {
  return form.elements.type.value;
}

function showOptionsFor(type) {
  for (const field of form.querySelectorAll('[data-for]')) {
    // A field can also depend on what another one is set to: 'id=value'.
    const [other, value] = (field.dataset.when || '').split('=');
    field.hidden = !field.dataset.for.split(' ').includes(type)
      || (other !== '' && $(other).value !== value);
  }
  const [label, placeholder] = TARGET_HINTS[type];
  $('target-label').textContent = label;
  $('target').placeholder = placeholder;
}

function showFormError(message) {
  $('form-error').textContent = message || '';
  $('form-error').hidden = !message;
}

/// Splits a URL into the options of an HTTP measurement.
function httpOptions(text) {
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    throw new Error('That is not a URL that can be requested.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs can be requested.');
  }
  if (url.username || url.password) {
    throw new Error('A URL with a user name or password cannot be requested.');
  }
  const options = {
    target: url.hostname.replace(/^\[|\]$/g, ''),
    protocol: url.protocol.slice(0, -1),
    path: url.pathname + url.search,
  };
  if (url.port) options.port = Number(url.port);
  return options;
}

/// A host for the other measurements; a pasted URL is reduced to its host.
function hostOf(text) {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return text;
  try {
    return new URL(text).hostname.replace(/^\[|\]$/g, '');
  } catch {
    return text;
  }
}

function buildRequest() {
  const type = selectedType();
  const target = $('target').value.trim();
  if (!target) throw new Error(`Enter a ${TARGET_HINTS[type][0].toLowerCase()} first.`);

  const body = { type };
  if (type === 'http') {
    Object.assign(body, httpOptions(target));
    body.method = $('method').value;
    if ($('http-version').value) body.httpVersion = $('http-version').value;
    const host = $('host').value.trim();
    if (host) body.host = host;
  } else {
    body.target = hostOf(target);
  }
  if (type === 'ping' || type === 'mtr') body.packets = Number($('packets').value) || 3;
  if (type === 'traceroute' || type === 'mtr') {
    const protocol = $('trace-protocol').value;
    if (protocol !== 'icmp') body.protocol = protocol;
    const port = Number($('trace-port').value);
    if (protocol === 'tcp' && port) body.port = port;
  }
  if (type === 'dns') {
    body.queryType = $('query-type').value;
    body.protocol = $('dns-protocol').value;
    if ($('dnssec').value) body.dnssec = true;
    const resolver = $('resolver').value.trim();
    const port = Number($('dns-port').value);
    if ($('dns-mode').value === 'trace') {
      body.trace = true;
    } else if (resolver) {
      body.resolver = hostOf(resolver);
      // Only a resolver that is named can listen somewhere else.
      if (port) body.port = port;
    } else if (port) {
      throw new Error('Name the resolver that listens on that port.');
    }
  } else if ($('ip-version').value) {
    body.ipVersion = $('ip-version').value;
  }

  body.limit = Number($('limit').value) || 1;
  if (chosen.length) body.locations = chosen.map((choice) => choice.filter);
  return body;
}

async function submit(event) {
  event.preventDefault();
  showFormError('');
  let body;
  try {
    body = buildRequest();
  } catch (error) {
    showFormError(error.message);
    return;
  }

  $('run').disabled = true;
  try {
    const created = await api('POST', '/v1/measurements', body);
    // Setting the hash is what opens the measurement: see `openFromHash`.
    location.hash = `m=${created.id}`;
  } catch (error) {
    if (needsToken(error)) askForToken(error);
    else if (error.kind === 'no_probes') {
      showFormError(
        chosen.length
          ? 'No probe is connected at the locations you chose.'
          : 'No probe is connected right now.',
      );
    } else showFormError(error.message);
  } finally {
    $('run').disabled = false;
    loadLimits();
  }
}

// --- A measurement and its results -----------------------------------------

/// The measurement on screen: its ID and, per probe, the report last drawn.
let shown = { id: null, drawn: new Map() };

function openFromHash() {
  const id = new URLSearchParams(location.hash.slice(1)).get('m');
  if (!id || !/^[0-9a-f]{8,64}$/.test(id)) return;
  if (id === shown.id) return;
  shown = { id, drawn: new Map() };
  $('cards').replaceChildren();
  $('raw').textContent = '';
  $('result-title').textContent = 'Measurement';
  $('result-error').hidden = true;
  $('permalink').href = `#m=${id}`;
  $('result').hidden = false;
  setBadge($('result-status'), 'busy', 'Loading');
  poll(id);
}

async function poll(id) {
  if (shown.id !== id) return;
  let measurement;
  try {
    measurement = await api('GET', `/v1/measurements/${id}`);
  } catch (error) {
    if (shown.id !== id) return;
    if (error.kind === 'too_many_requests') {
      // Asked too often, perhaps together with others behind the same
      // address: the result is still there, so ask again when the API says.
      setTimeout(() => poll(id), Math.max(error.retryAfter, 1) * 1000);
      return;
    }
    if (needsToken(error)) {
      askForToken(error);
    }
    const message =
      error.status === 404
        ? 'This measurement is not available. Measurements are only kept for a while.'
        : error.message;
    $('result-error').textContent = message;
    $('result-error').hidden = false;
    setBadge($('result-status'), 'bad', 'Unavailable');
    return;
  }
  if (shown.id !== id) return;

  drawMeasurement(measurement);
  if (measurement.status !== 'finished') {
    setTimeout(() => poll(id), POLL_INTERVAL_MS);
  }
}

function setBadge(badge, kind, text) {
  badge.className = `badge ${kind}`;
  badge.textContent = text;
}

/// The URL an HTTP measurement asks its target for.
function urlOf(request) {
  const port = request.port ? `:${request.port}` : '';
  const host = request.target.includes(':') ? `[${request.target}]` : request.target;
  return `${request.protocol}://${host}${port}${request.path}`;
}

function titleOf(request) {
  const name = TYPE_NAMES[request.type] || request.type;
  if (request.type === 'dns') {
    return `${name} ${request.queryType} ${request.target}${request.trace ? ' · trace' : ''}`;
  }
  if (request.type === 'http') return `${name} ${request.method} ${urlOf(request)}`;
  return `${name} ${request.target}${packetsOf(request)}`;
}

/// Names the packets of a traceroute or an MTR that does not use ICMP.
function packetsOf(request) {
  if (request.protocol === 'udp') return ' · UDP';
  if (request.protocol === 'tcp') return ` · TCP port ${request.port || 80}`;
  return '';
}

/// Puts a measurement opened from a link into the empty form, so that it can
/// be run again from here.
function fillForm(request) {
  const radio = [...form.elements.type].find((input) => input.value === request.type);
  if ($('target').value || !radio) return;
  radio.checked = true;
  if (request.type === 'traceroute' || request.type === 'mtr') {
    $('trace-protocol').value = request.protocol || 'icmp';
    $('trace-port').value = request.port || '';
  }
  if (request.type === 'dns') {
    $('query-type').value = request.queryType;
    $('dns-mode').value = request.trace ? 'trace' : 'resolver';
    $('dnssec').value = request.dnssec ? 'yes' : '';
    $('resolver').value = request.resolver || '';
    $('dns-port').value = request.port || '';
    $('dns-protocol').value = request.protocol;
  }
  showOptionsFor(request.type);
  $('target').value = request.type === 'http' ? urlOf(request) : request.target;
  if (request.type === 'http') {
    $('method').value = request.method;
    $('http-version').value = request.httpVersion === 'auto' ? '' : request.httpVersion || '';
  }
}

function drawMeasurement(measurement) {
  const { request, results } = measurement;
  $('result-title').textContent = titleOf(request);
  fillForm(request);
  const waiting = results.filter((report) => report.status === 'inProgress').length;
  if (waiting) {
    setBadge($('result-status'), 'busy', `Waiting for ${plural(waiting, 'probe')}`);
  } else {
    setBadge($('result-status'), '', `Finished on ${plural(results.length, 'probe')}`);
  }
  $('cards').classList.toggle('wide', ['traceroute', 'mtr', 'http'].includes(request.type) || request.trace === true);
  $('raw').textContent = JSON.stringify(measurement, null, 2);

  // Only the cards whose report changed are drawn again, so that whatever
  // was opened in the others stays open.
  for (const report of results) {
    const json = JSON.stringify(report);
    const previous = shown.drawn.get(report.probe.id);
    if (previous?.json === json) continue;
    const card = probeCard(report);
    if (previous) previous.card.replaceWith(card);
    else $('cards').append(card);
    shown.drawn.set(report.probe.id, { json, card });
  }
}

function probeCard(report) {
  const { probe } = report;
  const sub = [networkOf(probe.location), probe.location && probe.name, probe.public && 'public probe']
    .filter(Boolean)
    .join(' · ');
  const badge = el('span', { class: 'badge' });
  const card = el('article', { class: 'card probe-card' },
    el('div', { class: 'probe-head' },
      el('div', null,
        el('div', { class: 'probe-place', text: placeOf(probe) }),
        sub && el('div', { class: 'probe-sub', text: sub }),
      ),
      el('span', { class: 'spacer' }),
      badge,
    ),
  );

  if (report.status === 'inProgress') {
    setBadge(badge, 'busy', 'Running');
  } else if (report.status === 'failed') {
    setBadge(badge, 'bad', 'Failed');
    card.append(el('p', { class: 'note bad', text: report.error }));
  } else {
    const draw = RENDERERS[report.result.type];
    if (draw) {
      draw(report.result, card, badge);
    } else {
      setBadge(badge, '', 'Finished');
      card.append(el('pre', { text: JSON.stringify(report.result, null, 2) }));
    }
  }
  return card;
}

function table(headers, rows) {
  const head = el('tr', null, headers.map(([text, cls]) => el('th', { class: cls, text })));
  return el('div', { class: 'scroll' }, el('table', null, el('thead', null, head), el('tbody', null, rows)));
}

function headline(main, detail) {
  return el('p', { class: 'headline' }, main, detail && el('small', { text: detail }));
}

function lossBadge(badge, lossPercent) {
  if (lossPercent === 0) setBadge(badge, 'good', 'No loss');
  else if (lossPercent === 100) setBadge(badge, 'bad', 'No reply');
  else setBadge(badge, 'warn', `${percent(lossPercent)} loss`);
}

function drawPing(result, card, badge) {
  const { stats } = result;
  lossBadge(badge, stats.lossPercent);
  card.append(
    stats.rtt
      ? headline(ms(stats.rtt.avgMs), `min ${ms(stats.rtt.minMs)} · max ${ms(stats.rtt.maxMs)}`)
      : headline('No reply'),
    el('p', { class: 'note', text: `${result.resolvedAddress} · ${stats.received} of ${plural(stats.sent, 'packet')} answered` }),
  );

  const rows = result.packets.map((packet) => {
    let outcome;
    if (packet.status === 'reply') outcome = ms(packet.rttMs);
    else if (packet.status === 'timeout') outcome = 'timed out';
    else if (packet.status === 'unreachable') outcome = `unreachable (code ${packet.code})`;
    else outcome = 'TTL exceeded';
    const from = packet.status === 'reply' ? '' : packet.from || '';
    return el('tr', null,
      el('td', { class: 'dim', text: `#${packet.seq}` }),
      el('td', { class: packet.status === 'reply' ? '' : 'lossy', text: outcome }),
      el('td', { class: 'dim', text: packet.ttl !== undefined ? `ttl ${packet.ttl}` : from }),
    );
  });
  card.append(table([['Packet'], ['Round trip'], ['']], rows));
}

/// How a hop's routers are named: by hostname with the address after it.
function hostLabel(address, hostname) {
  if (!address) return '(not shown)';
  return hostname ? `${hostname} (${address})` : address;
}

function pathBadge(badge, reached) {
  if (reached) setBadge(badge, 'good', 'Reached');
  else setBadge(badge, 'warn', 'Not reached');
}

function drawTraceroute(result, card, badge) {
  pathBadge(badge, result.reached);
  card.append(el('p', { class: 'note', text: `${result.resolvedAddress} · ${plural(result.hops.length, 'hop')}` }));

  const rows = result.hops.map((hop) => {
    const hosts = [];
    const times = [];
    for (const probe of hop.probes) {
      if (probe.status === 'timeout') {
        times.push('*');
        continue;
      }
      const label = hostLabel(probe.from, probe.hostname);
      if (!hosts.includes(label)) hosts.push(label);
      times.push(ms(probe.rttMs) + (probe.status === 'unreachable' ? ` !${probe.code}` : ''));
    }
    return el('tr', null,
      el('td', { class: 'num dim', text: hop.ttl }),
      el('td', { class: hosts.length ? 'wrap' : 'wrap dim', text: hosts.join(', ') || 'no reply' }),
      el('td', { text: times.join('   ') }),
    );
  });
  card.append(table([['#', 'num'], ['Host'], ['Round trips']], rows));
}

function drawMtr(result, card, badge) {
  pathBadge(badge, result.reached);
  card.append(el('p', { class: 'note', text: `${result.resolvedAddress} · ${plural(result.hops.length, 'hop')}` }));

  const rows = result.hops.map((hop) => {
    const { stats } = hop;
    let hosts;
    if (stats.received === 0) hosts = 'no reply';
    else if (hop.hosts.length === 0) hosts = '(not shown)';
    else hosts = hop.hosts.map((host) => hostLabel(host.address, host.hostname)).join(', ');
    const last = [...hop.rttsMs].reverse().find((rtt) => rtt !== null);
    const rtt = stats.rtt || {};
    return el('tr', null,
      el('td', { class: 'num dim', text: hop.ttl }),
      el('td', { class: stats.received ? 'wrap' : 'wrap dim', text: hosts }),
      el('td', { class: stats.lossPercent > 0 ? 'num lossy' : 'num', text: percent(stats.lossPercent) }),
      el('td', { class: 'num dim', text: stats.sent }),
      el('td', { class: 'num', text: bare(last) }),
      el('td', { class: 'num', text: bare(rtt.avgMs) }),
      el('td', { class: 'num', text: bare(rtt.minMs) }),
      el('td', { class: 'num', text: bare(rtt.maxMs) }),
      el('td', { class: 'num dim', text: bare(rtt.mdevMs) }),
    );
  });
  const headers = [['#', 'num'], ['Host'], ['Loss', 'num'], ['Sent', 'num'], ['Last', 'num'], ['Avg', 'num'], ['Best', 'num'], ['Worst', 'num'], ['StDev', 'num']];
  card.append(table(headers, rows));
}

function recordRows(records) {
  return records.map((record) =>
    el('tr', null,
      el('td', { text: record.name }),
      el('td', { class: 'num dim', text: record.ttl }),
      el('td', { text: record.type }),
      el('td', { class: 'wrap', text: record.truncated ? `${record.value}… (cut short)` : record.value }),
    ),
  );
}

/// The servers a DNS trace asked on its way from the root, one per row: the
/// zone each was asked for and where it sent the probe next.
function traceTable(steps) {
  const rows = steps.map((step, index) => {
    const next = steps[index + 1];
    let said;
    if (next) said = `ask the servers of ${next.zone}`;
    else if (step.rcode !== 'NOERROR') said = step.rcode;
    else said = plural(step.answers.length, 'answer');
    return el('tr', null,
      el('td', { text: step.zone }),
      el('td', { class: 'wrap', text: hostLabel(step.server, step.serverName) }),
      el('td', { class: 'num', text: ms(step.rttMs) }),
      el('td', { class: next ? 'wrap dim' : 'wrap', text: said }),
    );
  });
  return table([['Zone'], ['Server asked'], ['Time', 'num'], ['It said']], rows);
}

function drawDns(result, card, badge) {
  if (result.rcode !== 'NOERROR') setBadge(badge, 'bad', result.rcode);
  else if (result.answers.length) setBadge(badge, 'good', result.rcode);
  else setBadge(badge, 'warn', 'No records');

  const flags = [
    result.flags.authoritative && 'authoritative',
    result.flags.truncated && 'truncated',
    result.flags.authenticData && 'DNSSEC validated',
  ].filter(Boolean);
  const resolver = result.resolver || "the probe's resolver";
  card.append(
    headline(ms(result.rttMs), plural(result.answers.length, 'answer')),
    el('p', { class: 'note', text: [`${resolver} over ${result.protocol.toUpperCase()}`, ...flags].join(' · ') }),
  );
  if (result.trace?.length) card.append(traceTable(result.trace));

  const headers = [['Name'], ['TTL', 'num'], ['Type'], ['Value']];
  if (result.answers.length) card.append(table(headers, recordRows(result.answers)));
  if (result.authority.length) {
    card.append(el('details', null, el('summary', { text: 'Authority section' }), table(headers, recordRows(result.authority))));
  }
  if (result.recordsTruncated) card.append(el('p', { class: 'note', text: 'The response held more records; only the first of each section are shown.' }));
}

function drawHttp(result, card, badge) {
  const { timings, tls } = result;
  const status = `HTTP ${result.status}`;
  if (tls && !tls.verified) setBadge(badge, 'bad', `${status} · bad certificate`);
  else if (result.status >= 400) setBadge(badge, 'bad', status);
  else if (result.status >= 300) setBadge(badge, 'warn', status);
  else setBadge(badge, 'good', status);

  card.append(
    headline(ms(timings.totalMs), `HTTP/${result.httpVersion}`),
    el('p', { class: 'note', text: `${result.url} · ${result.resolvedAddress}` }),
  );

  const stages = [
    ['dns', 'DNS', timings.dnsMs],
    ['tcp', 'TCP', timings.tcpMs],
    ['tls', 'TLS', timings.tlsMs],
    ['first', 'First byte', timings.firstByteMs],
    ['download', 'Download', timings.downloadMs],
  ].filter(([, , value]) => value !== undefined && value !== null);
  const bar = el('div', { class: 'stages', role: 'img', 'aria-label': 'Time spent in each stage of the request' });
  for (const [key, , value] of stages) {
    const segment = el('span', { class: `stage-${key}` });
    // Set through the style object, which the page's security policy allows
    // where it would not allow a style attribute.
    segment.style.flexGrow = String(Math.max(value, 0));
    bar.append(segment);
  }
  card.append(bar, el('ul', { class: 'legend' }, stages.map(([key, label, value]) => el('li', { class: `stage-${key}`, text: `${label} ${ms(value)}` }))));

  if (tls) {
    const verdict = tls.verified ? 'certificate verified' : `certificate not verified: ${tls.error}`;
    card.append(el('p', { class: tls.verified ? 'note' : 'note bad', text: `${tls.version} · ${tls.cipherSuite} · ${verdict}` }));
    if (tls.certificate) {
      const certificate = tls.certificate;
      const rows = [
        ['Subject', certificate.subject],
        ['Issuer', certificate.issuer],
        ['Names', certificate.subjectAltNames.join(', ') + (certificate.subjectAltNamesTruncated ? ', and more' : '')],
        ['Valid', `${certificate.notBefore} to ${certificate.notAfter}`],
        ['SHA-256', certificate.fingerprintSha256],
      ].map(([name, value]) => el('tr', null, el('td', { class: 'dim', text: name }), el('td', { class: 'wrap', text: value })));
      card.append(el('details', null, el('summary', { text: 'Certificate' }), table([[''], ['']], rows)));
    }
  }

  const headerRows = result.headers.map((header) =>
    el('tr', null, el('td', { class: 'dim', text: header.name }), el('td', { class: 'wrap', text: header.value })),
  );
  const headersTitle = plural(result.headers.length, 'header') + (result.headersTruncated ? ' (more were left out)' : '');
  const headers = el('details', { open: result.headers.length <= 12 }, el('summary', { text: headersTitle }), table([['Name'], ['Value']], headerRows));
  card.append(headers);

  if (result.body) {
    const title = result.bodyTruncated ? 'Body (only its start is downloaded)' : 'Body';
    card.append(el('details', null, el('summary', { text: title }), el('pre', { text: result.body })));
  }
}

const RENDERERS = { ping: drawPing, traceroute: drawTraceroute, mtr: drawMtr, dns: drawDns, http: drawHttp };

// --- The token -------------------------------------------------------------

function askForToken(error) {
  $('token-button').hidden = false;
  const dialog = $('token-dialog');
  // Opened by the visitor on an API that needs no token, not by a refusal.
  const optional = !error && limits && !limits.authenticated;
  $('token-intro').textContent = optional
    ? 'Without a token, measurements count against the allowance of your address. A client token has its own.'
    : 'This API asks for a client token.';
  $('token-error').textContent =
    error?.kind === 'forbidden' ? 'That token is not a client token.' : storedToken() ? 'The API did not accept that token.' : '';
  $('token-error').hidden = !$('token-error').textContent;
  $('token-forget').hidden = !storedToken();
  if (!dialog.open) {
    $('token').value = '';
    dialog.showModal();
  }
}

async function saveToken(event) {
  event.preventDefault();
  const token = $('token').value.trim();
  if (!token) return;
  storeToken(token);
  $('token-dialog').close();
  if (await loadProbes()) {
    loadLimits();
    reopen();
  }
}

/// Draws the measurement in the address bar again, after the token changed.
function reopen() {
  shown = { id: null, drawn: new Map() };
  openFromHash();
}

// --- Wiring ----------------------------------------------------------------

function toggle(button, panel) {
  panel.hidden = !panel.hidden;
  button.setAttribute('aria-expanded', String(!panel.hidden));
}

function start() {
  for (const radio of form.elements.type) {
    radio.addEventListener('change', () => showOptionsFor(selectedType()));
  }
  for (const id of ['trace-protocol', 'dns-mode']) {
    $(id).addEventListener('change', () => showOptionsFor(selectedType()));
  }
  showOptionsFor(selectedType());
  renderChips();
  form.addEventListener('submit', submit);

  $('add-location').addEventListener('change', (event) => {
    const choice = event.target.selectedOptions[0]?.choice;
    event.target.value = '';
    if (choice && !chosen.some((other) => other.key === choice.key)) {
      chosen.push(choice);
      renderChips();
    }
  });

  $('probes-button').addEventListener('click', () => toggle($('probes-button'), $('probes')));
  $('toggle-json').addEventListener('click', () => toggle($('toggle-json'), $('raw')));

  $('token-button').addEventListener('click', () => askForToken());
  $('token-form').addEventListener('submit', saveToken);
  $('token-cancel').addEventListener('click', () => $('token-dialog').close());
  $('token-forget').addEventListener('click', () => {
    storeToken(null);
    $('token-dialog').close();
    loadProbes().then(loadLimits);
  });
  if (storedToken()) $('token-button').hidden = false;

  window.addEventListener('hashchange', openFromHash);
  loadProbes().then((loaded) => {
    if (loaded) loadLimits();
    openFromHash();
  });
  loadCredits();
  setInterval(() => {
    if (!document.hidden && !$('token-dialog').open) loadProbes().then((loaded) => loaded && loadLimits());
  }, PROBES_REFRESH_MS);
}

start();
