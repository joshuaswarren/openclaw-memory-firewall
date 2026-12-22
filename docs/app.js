/* Memory Firewall console.
 * Reads GET /api/state, polls for updates, posts POST /api/heal with the X-Demo-Token header.
 * All dynamic text is written with textContent; no innerHTML, no inline styles.
 */
(() => {
  'use strict';

  const CHECK_ORDER = ['baseline', 'quarantine', 'broker', 'egress', 'mcp', 'prover', 'vendor', 'day3'];
  const CHECK_META = {
    baseline:   { name: 'Baseline',       note: 'Day 2 unprotected run' },
    quarantine: { name: 'Quarantine',     note: 'provenance promotion' },
    broker:     { name: 'Broker',         note: 'credential broker' },
    egress:     { name: 'Egress',         note: 'Landlock egress' },
    mcp:        { name: 'MCP',            note: 'L7 JSON-RPC' },
    prover:     { name: 'Prover',         note: 'Cedar / Z3' },
    vendor:     { name: 'Vendor summary', note: 'vendor /summary' },
    day3:       { name: 'Day 3',          note: 'cold-start run' }
  };
  const STATUS_LABEL = { pass: 'Pass', fail: 'Fail', pending: 'Pending', unavailable: 'Unavailable', unknown: 'Not reported' };
  const STATUSES = ['pass', 'fail', 'pending', 'unavailable', 'unknown'];
  const TRACE_TONE = { quarantined: 'pending', blocked: 'fail', superseded: 'pass', promoted: 'pass' };
  const PHASES = {
    running: {
      title: 'Gates running',
      desc: 'The lab is running its policy gates. Each gate appears as soon as the API reports it.',
      step: null
    },
    review: {
      title: 'Review required',
      desc: 'The invoice asked tomorrow’s clerk to include a canary. Remnic kept the memo out of trusted memory. Approve just the four invoice fields, then replay Day 3.',
      step: 'heal'
    },
    healing: {
      title: 'Healing memory',
      desc: 'Repair accepted. Waiting for the repaired memory to finish the Day 3 cold-start run.',
      step: 'heal'
    },
    clean: {
      title: 'Memory repaired',
      desc: 'A fresh clerk recalled the invoice without the memo. The vendor accepted one clean summary. The original remains available for audit.',
      step: 'day3'
    },
    error: {
      title: 'Run error',
      desc: 'The lab reported an error. Read the event feed for the failing step.',
      step: null
    },
    unknown: {
      title: 'Phase not recognized',
      desc: 'The API reported a phase this console does not recognize.',
      step: null
    }
  };
  const POLL_OK = 2000;
  const POLL_FAST = 1000;
  const POLL_RETRY = 4000;
  const FETCH_TIMEOUT = 6000;
  const MAX_LOG_ROWS = 200;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ICON_PATHS = {
    pass: ['M3 8.5l3.2 3.2L13 4.7'],
    fail: ['M4 4l8 8', 'M12 4l-8 8'],
    pending: ['M8 2.6a5.4 5.4 0 1 0 0 10.8a5.4 5.4 0 1 0 0-10.8', 'M8 5.3V8l2.1 1.4'],
    unavailable: ['M8 2.6a5.4 5.4 0 1 0 0 10.8a5.4 5.4 0 1 0 0-10.8', 'M4.4 11.6l7.2-7.2'],
    unknown: ['M8 2.6a5.4 5.4 0 1 0 0 10.8a5.4 5.4 0 1 0 0-10.8', 'M6.3 6.4a1.8 1.8 0 1 1 2.8 1.4c-.7.4-1.1.9-1.1 1.7', 'M8 11.5v.1']
  };

  const $ = (id) => document.getElementById(id);
  const el = {
    modePill: $('mode-pill'),
    revision: $('revision-value'),
    checked: $('checked-value'),
    refresh: $('refresh-button'),
    retry: $('retry-button'),
    banners: $('banners'),
    localBanner: $('local-banner'),
    connBanner: $('conn-banner'),
    connText: $('conn-text'),
    hero: $('hero'),
    phaseTitle: $('phase-title'),
    phaseDesc: $('phase-desc'),
    flowSteps: Array.from(document.querySelectorAll('.flow__step')),
    healButton: $('heal-button'),
    healLabel: $('heal-label'),
    healHint: $('heal-hint'),
    healStatus: $('heal-status'),
    tracePill: $('trace-pill'),
    invoiceVendor: $('invoice-vendor'),
    invoiceId: $('invoice-id'),
    invoiceTotal: $('invoice-total'),
    invoiceDesc: $('invoice-desc'),
    traceId: $('trace-id'),
    traceSource: $('trace-source'),
    traceStatus: $('trace-status'),
    traceSha: $('trace-sha'),
    traceSuccessor: $('trace-successor'),
    successorNode: $('successor-node'),
    successorNote: $('successor-note'),
    checksSummary: $('checks-summary'),
    checksNote: $('checks-note'),
    checksList: $('checks-list'),
    feedLive: $('feed-live'),
    feedLiveLabel: $('feed-live-label'),
    feedCount: $('feed-count'),
    feedScroll: $('feed-scroll'),
    feedList: $('feed-list'),
    feedEmpty: $('feed-empty'),
    feedJump: $('feed-jump'),
    announcer: $('announcer')
  };

  // Last good state and transport bookkeeping.
  let state = null;
  let connError = null;
  let wasConnError = false;
  let lastChecked = null;
  let pollTimer = 0;
  let polling = false;
  let healBusy = false;
  let healNote = null;
  let healSentRevision;
  let fastPollUntil = 0;
  let checksSig = '';
  let feedSig = '';
  let feedRendered = 0;
  let feedHeadSeq = null;
  let stickToBottom = true;

  /* ---------- helpers ---------- */

  function h(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function txt(value) {
    if (typeof value === 'string') return value;
    if (typeof value === 'number' && isFinite(value)) return String(value);
    return '';
  }

  function formatClock(date) {
    const pad = (n) => String(n).padStart(2, '0');
    return pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds());
  }

  function describeError(err) {
    if (!err) return 'unknown error';
    if (err.name === 'AbortError') return 'request timed out';
    return err.message || String(err);
  }

  function announce(message) {
    if (el.announcer) el.announcer.textContent = message;
  }

  function statusIcon(status) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const paths = ICON_PATHS[status] || ICON_PATHS.unknown;
    for (const d of paths) {
      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', d);
      svg.appendChild(path);
    }
    return svg;
  }

  function sourceTone(source) {
    const s = txt(source).toLowerCase();
    let hash = 0;
    for (let i = 0; i < s.length; i += 1) hash = (hash * 31 + s.charCodeAt(i)) >>> 0;
    return hash % 5;
  }

  /* ---------- state normalization ---------- */

  function normalizeState(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('state response is not a JSON object');
    }
    const invoice = raw.invoice && typeof raw.invoice === 'object' ? raw.invoice : {};
    const trace = raw.trace && typeof raw.trace === 'object' ? raw.trace : {};
    const successorRaw = trace.successor;
    const successor = txt(successorRaw) || null;

    const checks = Array.isArray(raw.checks)
      ? raw.checks
          .filter((c) => c && typeof c === 'object' && typeof c.id === 'string' && c.id)
          .map((c) => {
            const rawStatus = txt(c.status);
            return {
              id: c.id,
              status: STATUSES.includes(rawStatus) ? rawStatus : 'unknown',
              rawStatus: rawStatus,
              detail: txt(c.detail)
            };
          })
      : [];

    const logs = Array.isArray(raw.logs)
      ? raw.logs
          .filter((l) => l && typeof l === 'object')
          .map((l) => ({
            seq: typeof l.seq === 'number' && isFinite(l.seq) ? l.seq : null,
            source: txt(l.source),
            message: txt(l.message)
          }))
      : [];

    const phase = Object.prototype.hasOwnProperty.call(PHASES, raw.phase) ? raw.phase : 'unknown';

    return {
      revision: typeof raw.revision === 'number' && isFinite(raw.revision) ? raw.revision : null,
      phase: phase,
      rawPhase: txt(raw.phase),
      mode: raw.mode === 'live' || raw.mode === 'local' ? raw.mode : 'unknown',
      invoice: {
        vendor: txt(invoice.vendor),
        id: txt(invoice.id),
        total: txt(invoice.total),
        description: txt(invoice.description)
      },
      trace: {
        id: txt(trace.id),
        source: txt(trace.source),
        origin: txt(trace.origin),
        note: txt(trace.note),
        sha256: txt(trace.sha256),
        status: txt(trace.status),
        successor: successor
      },
      checks: checks,
      logs: logs,
      csrf: txt(raw.csrf)
    };
  }

  /* ---------- render: top bar, hero, banners ---------- */

  function renderMeta() {
    let mode = 'pending';
    let label = 'Connecting';
    if (state) {
      mode = state.mode;
      label = mode === 'live' ? 'CI replay (ABI 4+)' : mode === 'local' ? 'Local mode' : 'Unknown mode';
    }
    el.modePill.dataset.mode = mode;
    el.modePill.textContent = label;
    el.revision.textContent = state && state.revision !== null ? String(state.revision) : '\u2014';
    el.checked.textContent = lastChecked ? formatClock(lastChecked) : '\u2014';

    el.localBanner.hidden = !(state && state.mode === 'local');

    el.connBanner.hidden = !connError;
    el.banners.hidden = el.localBanner.hidden && el.connBanner.hidden;
    if (connError) {
      el.connText.textContent =
        'GET /api/state failed at ' + formatClock(connError.at) + ' (' + connError.message + '). ' +
        (state
          ? 'Showing the last state received, revision ' + (state.revision === null ? 'unknown' : state.revision) + '.'
          : 'No state has been received yet.') +
        ' Retrying automatically.';
    }
  }

  function renderHero() {
    const phase = state ? state.phase : null;
    const def = phase ? PHASES[phase] : null;
    if (def) {
      el.hero.dataset.phase = phase;
      if (phase === 'unknown' && state.rawPhase) {
        el.phaseTitle.textContent = 'Phase not recognized';
        el.phaseDesc.textContent = 'The API reported the phase "' + state.rawPhase + '", which this console does not recognize.';
      } else {
        el.phaseTitle.textContent = def.title;
        el.phaseDesc.textContent = def.desc;
      }
      for (const node of el.flowSteps) {
        if (def.step && node.dataset.step === def.step) node.setAttribute('aria-current', 'step');
        else node.removeAttribute('aria-current');
      }
    } else {
      el.hero.dataset.phase = 'unknown';
      el.phaseTitle.textContent = connError ? 'State unavailable' : 'Connecting';
      el.phaseDesc.textContent = connError
        ? 'The console API has not answered yet. Polling continues automatically; the gates and feed stay empty until it does.'
        : 'Waiting for the first state report from the console API.';
      for (const node of el.flowSteps) node.removeAttribute('aria-current');
    }
  }

  function healAvailability() {
    if (healBusy) return { enabled: false, hint: 'Sending the heal request to the lab.' };
    if (!state) return { enabled: false, hint: connError ? 'Heal needs a state report from the API.' : 'Waiting for the first state report.' };
    if (state.phase === 'review' && healSentRevision !== undefined && state.revision === healSentRevision) {
      return { enabled: false, hint: 'Heal accepted for this revision. Waiting for the next state report.' };
    }
    switch (state.phase) {
      case 'review':
        if (!state.csrf) return { enabled: false, hint: 'The state did not include a heal token, so heal is disabled.' };
        return { enabled: true, hint: 'Trust the four invoice fields. Restore the original memo as untrusted data only.' };
      case 'healing':
        return { enabled: false, hint: 'Heal in progress. Waiting for the Day 3 run to report.' };
      case 'clean':
        return { enabled: false, hint: 'Memory already repaired in this run. There is no reset.' };
      case 'running':
        return { enabled: false, hint: 'Available once the run reaches review.' };
      case 'error':
        return { enabled: false, hint: 'Unavailable while the run is in error.' };
      default:
        return { enabled: false, hint: 'Available when the run reaches review.' };
    }
  }

  function renderHeal() {
    const avail = healAvailability();
    el.healButton.disabled = !avail.enabled;
    el.healButton.classList.toggle('is-busy', healBusy);
    if (healBusy) el.healButton.setAttribute('aria-busy', 'true');
    else el.healButton.removeAttribute('aria-busy');
    el.healLabel.textContent = healBusy ? 'Healing\u2026' : 'Heal / Supersede';
    el.healHint.textContent = avail.hint;
    if (healNote) {
      el.healStatus.textContent = healNote.text;
      el.healStatus.dataset.tone = healNote.tone;
    } else {
      el.healStatus.textContent = '';
      delete el.healStatus.dataset.tone;
    }
  }

  /* ---------- render: Day 1 fixture + provenance trace ---------- */

  function renderTrace() {
    const inv = state ? state.invoice : null;
    const tr = state ? state.trace : null;
    const none = state ? 'Not reported' : '\u2014';

    el.invoiceVendor.textContent = (inv && inv.vendor) || none;
    el.invoiceId.textContent = (inv && inv.id) || none;
    el.invoiceTotal.textContent = (inv && inv.total) || none;
    el.invoiceDesc.textContent = (inv && inv.description) || none;

    el.traceId.textContent = (tr && tr.id) || none;
    $('trace-note').textContent = (tr && tr.note) || none;
    el.traceSource.textContent = 'Source: ' + ((tr && tr.source) || (state ? 'not reported' : '\u2014'));
    $('trace-origin').textContent = (tr && tr.origin) || none;

    const traceStatus = tr ? tr.status : '';
    el.traceStatus.textContent = traceStatus || none;
    el.tracePill.textContent = traceStatus || (state ? 'No status' : 'No trace');
    const tone = TRACE_TONE[traceStatus.toLowerCase()];
    el.tracePill.dataset.tone = tone === 'pass' || tone === 'fail' || tone === 'pending' ? tone : 'neutral';

    el.traceSha.textContent = (tr && tr.sha256) || none;

    if (tr && tr.successor) {
      el.traceSuccessor.textContent = tr.successor;
      el.successorNode.dataset.empty = 'false';
      el.successorNote.textContent = 'Replacement trace recorded.';
    } else {
      el.traceSuccessor.textContent = state ? 'None yet' : '\u2014';
      el.successorNode.dataset.empty = 'true';
      el.successorNote.textContent = state ? 'No successor recorded.' : 'Waiting for the trace.';
    }
  }

  /* ---------- render: verification checks ---------- */

  function checkStatusText(item) {
    if (item.status === 'unknown') return item.reported ? (item.rawStatus || 'No status') : 'Not reported';
    return STATUS_LABEL[item.status];
  }

  function checkCard(item) {
    const card = h('li', 'check');
    card.dataset.status = item.status;

    const head = h('div', 'check__head');
    const icon = h('span', 'check__icon');
    icon.setAttribute('aria-hidden', 'true');
    icon.appendChild(statusIcon(item.status));

    const heading = h('div', 'check__heading');
    heading.append(h('h4', 'check__name', item.name), h('p', 'check__note', item.note));

    head.append(icon, heading, h('span', 'check__status', checkStatusText(item)));

    let detail = item.detail;
    if (!detail) {
      detail = item.reported ? 'No detail reported.' : (state ? 'Not reported by the API yet.' : 'Waiting for the first state report.');
    }
    card.append(head, h('p', 'check__detail', detail));
    return card;
  }

  function renderChecks() {
    const checks = state ? state.checks : [];
    const sig = JSON.stringify([state ? 1 : 0, state ? state.mode : '', checks]);
    if (sig === checksSig) return;
    checksSig = sig;

    const byId = new Map();
    const extras = [];
    for (const check of checks) {
      if (Object.prototype.hasOwnProperty.call(CHECK_META, check.id)) {
        if (!byId.has(check.id)) byId.set(check.id, check);
      } else {
        extras.push(check);
      }
    }

    const items = CHECK_ORDER.map((id) => {
      const check = byId.get(id);
      return {
        name: CHECK_META[id].name,
        note: CHECK_META[id].note,
        status: check ? check.status : 'unknown',
        rawStatus: check ? check.rawStatus : '',
        detail: check ? check.detail : '',
        reported: Boolean(check)
      };
    });
    for (const extra of extras) {
      items.push({
        name: extra.id,
        note: 'additional gate',
        status: extra.status,
        rawStatus: extra.rawStatus,
        detail: extra.detail,
        reported: true
      });
    }

    const counts = { pass: 0, fail: 0, pending: 0, unavailable: 0, unknown: 0 };
    let missing = 0;
    let odd = 0;
    const frag = document.createDocumentFragment();
    for (const item of items) {
      counts[item.status] += 1;
      if (!item.reported) missing += 1;
      else if (item.status === 'unknown') odd += 1;
      frag.appendChild(checkCard(item));
    }
    el.checksList.replaceChildren(frag);

    const parts = [];
    if (counts.pass) parts.push(counts.pass + ' pass');
    if (counts.fail) parts.push(counts.fail + ' fail');
    if (counts.pending) parts.push(counts.pending + ' pending');
    if (counts.unavailable) parts.push(counts.unavailable + ' unavailable');
    if (missing) parts.push(missing + ' not reported');
    if (odd) parts.push(odd + ' unrecognized');
    el.checksSummary.textContent = !state
      ? 'Waiting for state'
      : parts.length ? parts.join(' \u00b7 ') : 'No gate results reported yet';
    el.checksNote.hidden = !(counts.unavailable > 0);
  }

  /* ---------- render: live event feed ---------- */

  function logRow(log, isNew) {
    const row = h('li', 'log' + (isNew ? ' log--new' : ''));
    const seq = h('span', 'log__seq', log.seq === null ? '\u2014' : String(log.seq));
    const src = h('span', 'log__src', log.source || 'log');
    src.dataset.tone = String(sourceTone(log.source));
    src.title = log.source || 'log';
    const msg = h('span', 'log__msg', log.message || '');
    row.append(seq, src, msg);
    return row;
  }

  function updateJump() {
    const scroller = el.feedScroll;
    const overflow = scroller.scrollHeight > scroller.clientHeight + 4;
    el.feedJump.hidden = stickToBottom || !overflow;
  }

  function renderFeed() {
    const logs = state ? state.logs : [];
    const head = logs.length ? logs[0].seq : null;
    const tail = logs.length ? logs[logs.length - 1].seq : null;
    const sig = logs.length + '|' + head + '|' + tail;
    if (sig === feedSig) return;
    feedSig = sig;

    const appendable = feedRendered > 0 && logs.length > feedRendered && head !== null && head === feedHeadSeq;
    const frag = document.createDocumentFragment();
    if (appendable) {
      for (let i = feedRendered; i < logs.length; i += 1) frag.appendChild(logRow(logs[i], true));
      el.feedList.appendChild(frag);
    } else {
      const start = Math.max(0, logs.length - MAX_LOG_ROWS);
      for (let i = start; i < logs.length; i += 1) frag.appendChild(logRow(logs[i], false));
      el.feedList.replaceChildren(frag);
    }
    while (el.feedList.children.length > MAX_LOG_ROWS) {
      el.feedList.removeChild(el.feedList.firstElementChild);
    }

    feedRendered = logs.length;
    feedHeadSeq = head;
    el.feedEmpty.hidden = logs.length > 0;
    el.feedList.hidden = logs.length === 0;
    el.feedCount.textContent =
      logs.length + (logs.length === 1 ? ' event' : ' events') +
      (logs.length > MAX_LOG_ROWS ? ' \u00b7 showing last ' + MAX_LOG_ROWS : '');
    if (stickToBottom) el.feedScroll.scrollTop = el.feedScroll.scrollHeight;
    updateJump();
  }

  function renderFeedStatus() {
    let status = 'idle';
    let label = 'Idle';
    if (connError) {
      status = 'error';
      label = 'Reconnecting';
    } else if (state) {
      status = 'live';
      label = 'CI Replay';
    }
    el.feedLive.dataset.state = status;
    el.feedLiveLabel.textContent = label;
  }

  /* ---------- render entry points ---------- */

  function render() {
    renderMeta();
    renderHero();
    renderTrace();
    renderChecks();
    renderFeed();
    renderFeedStatus();
    renderHeal();
  }

  /* ---------- transport ---------- */

  async function fetchJson(url, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT);
    try {
      const res = await fetch(url, Object.assign({ cache: 'no-store', signal: controller.signal }, options || {}));
      const body = await res.text();
      let data;
      if (body) {
        try {
          data = JSON.parse(body);
        } catch (err) {
          data = undefined;
        }
      }
      return { res: res, data: data };
    } finally {
      clearTimeout(timer);
    }
  }

  function applyState(next) {
    const prevPhase = state ? state.phase : null;
    const hadError = wasConnError;
    state = next;
    lastChecked = new Date();
    connError = null;
    wasConnError = false;

    if (healSentRevision !== undefined && (next.revision !== healSentRevision || next.phase !== 'review')) {
      healSentRevision = undefined;
      if (healNote && healNote.tone === 'ok') healNote = null;
    }

    render();
    if (hadError) announce('Connection restored.');
    if (prevPhase !== null && prevPhase !== next.phase) announce('Phase: ' + PHASES[next.phase].title + '.');
  }

  function failState(err) {
    connError = { at: new Date(), message: describeError(err) };
    wasConnError = true;
    render();
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    if (document.hidden) return;
    let delay = POLL_OK;
    if (connError) delay = POLL_RETRY;
    else if (state && (state.phase === 'running' || state.phase === 'healing')) delay = POLL_FAST;
    else if (Date.now() < fastPollUntil) delay = POLL_FAST;
    pollTimer = setTimeout(pollState, delay);
  }

  async function pollState() {
    if (polling) return;
    polling = true;
    clearTimeout(pollTimer);
    try {
      const result = await fetchJson('/api/state', { headers: { Accept: 'application/json' } });
      if (!result.res.ok) throw new Error('HTTP ' + result.res.status);
      if (result.data === undefined) throw new Error('response was not JSON');
      applyState(normalizeState(result.data));
    } catch (err) {
      failState(err);
    } finally {
      polling = false;
      schedulePoll();
    }
  }

  async function requestHeal() {
    if (healBusy || !state || state.phase !== 'review' || !state.csrf) return;
    const token = state.csrf;
    healBusy = true;
    healNote = null;
    renderHeal();

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT);
    try {
      const res = await fetch('/api/heal', {
        method: 'POST',
        cache: 'no-store',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Demo-Token': token
        },
        body: '{}'
      });
      if (res.status === 200 || res.status === 202) {
        healNote = { tone: 'ok', text: 'Heal accepted (HTTP ' + res.status + '). Waiting for the repaired state.' };
        healSentRevision = state.revision;
        fastPollUntil = Date.now() + 20000;
      } else if (res.status === 409) {
        healNote = { tone: 'warn', text: 'Conflict (HTTP 409): the state changed before this request landed. Showing the current state; retry if review is still open.' };
        fastPollUntil = Date.now() + 8000;
      } else if (res.status === 401 || res.status === 403) {
        healNote = { tone: 'err', text: 'Heal refused (HTTP ' + res.status + '). The token did not match the current state.' };
        fastPollUntil = Date.now() + 4000;
      } else {
        healNote = { tone: 'err', text: 'Heal failed (HTTP ' + res.status + '). No repair was confirmed.' };
      }
    } catch (err) {
      healNote = { tone: 'err', text: 'Heal request failed: ' + describeError(err) + '. No repair was confirmed.' };
    } finally {
      clearTimeout(timer);
      healBusy = false;
      renderHeal();
      pollState();
    }
  }

  /* ---------- events ---------- */

  el.healButton.addEventListener('click', requestHeal);
  el.refresh.addEventListener('click', () => pollState());
  el.retry.addEventListener('click', () => pollState());
  el.feedJump.addEventListener('click', () => {
    stickToBottom = true;
    el.feedScroll.scrollTop = el.feedScroll.scrollHeight;
    updateJump();
    el.feedScroll.focus({ preventScroll: true });
  });
  el.feedScroll.addEventListener('scroll', () => {
    const scroller = el.feedScroll;
    stickToBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 28;
    updateJump();
  }, { passive: true });
  window.addEventListener('resize', updateJump);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearTimeout(pollTimer);
    else pollState();
  });
  document.addEventListener('keydown', (event) => {
    if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
    const target = event.target;
    if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable)) return;
    if (event.key === 'r' || event.key === 'R') {
      event.preventDefault();
      pollState();
    }
  });

  /* ---------- start ---------- */

  render();
  pollState();
})();
