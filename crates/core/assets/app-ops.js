/* ByteHive — Ops module (Overview, Events, Security, Settings) */
(function () {
  'use strict';

  var BH = window.BH;
  if (!BH) return;

  /* ==========================================================================
     Constants and module state
     ========================================================================== */
  var TAB_DEFS = [
    { id: 'overview', label: 'Overview' },
    { id: 'events', label: 'Events' },
    { id: 'security', label: 'Security' },
    { id: 'users', label: 'Users & Groups' },
    { id: 'settings', label: 'Settings' }
  ];
  var TAB_IDS = TAB_DEFS.map(function (t) { return t.id; });

  var SEC_TAB_DEFS = [
    { id: 'clients', label: 'Known Clients' },
    { id: 'keys', label: 'API Keys' },
    { id: 'holds', label: 'Delete Holds' }
  ];
  var SEC_TAB_IDS = SEC_TAB_DEFS.map(function (t) { return t.id; });

  var USERS_TAB_DEFS = [
    { id: 'users', label: 'Users' },
    { id: 'groups', label: 'Groups' }
  ];
  var USERS_TAB_IDS = USERS_TAB_DEFS.map(function (t) { return t.id; });

  var SCOPE_DEFS = [
    { id: 'framework', label: 'Framework', tag: '[framework]', icon: 'ops', web: false, desc: 'Core HTTP server, portal, and runtime configuration.' },
    { id: 'filesync', label: 'FileSync', tag: '[apps.filesync]', icon: 'refresh', web: false, desc: 'Bidirectional filesystem sync over TLS 1.3.' },
    { id: 'filebrowser', label: 'File Browser', tag: '[apps.filebrowser]', icon: 'files', web: true, desc: 'Web file manager — browse, upload, download, share configured shares.' },
    { id: 'notes', label: 'Notes', tag: '[apps.notes]', icon: 'notes', web: true, desc: 'Markdown notes stored on the server.' }
  ];
  var SCOPE_IDS = SCOPE_DEFS.map(function (s) { return s.id; });

  var RESTART_LABEL = {
    framework: 'the server',
    filesync: 'FileSync',
    filebrowser: 'File Browser',
    notes: 'Notes'
  };

  var SETTINGS_HELP = {
    'framework.http_addr': 'HTTP listen address for the core server. Restart required.',
    'framework.log_level': 'Minimum log level written by the framework.',
    'filesync.mode': 'Server listens for TLS clients; client syncs shares to a remote server.',
    'filesync.bind_addr': 'Address the sync server listens on. Restart required.',
    'filesync.exclude_patterns': 'Glob excludes, one entry per line. Blank lines are ignored.',
    'filesync.exclude_regex': 'Regex excludes, one entry per line. Blank lines are ignored.',
    'filesync.trash_expiry_days': 'Auto-purge trash older than N days. 0 keeps trash forever.',
    'filesync.full_scan_interval_secs': 'Interval between periodic full rescans, in seconds.',
    'filebrowser.max_upload_mb': 'Maximum size of a single upload, in MiB.',
    'filebrowser.allow_delete': 'Allow delete in the Files UI. Off rejects delete requests.',
    'notes.storage_mode': 'Notes are kept in <code>notes.json</code> next to <code>config.toml</code>.',
    'notes.share_id': 'Share that holds the notes folder.',
    'notes.folder': 'Folder relative to the share root. Leave empty for the share root.',
    'notes.max_note_bytes': 'Maximum size per note write, in bytes (1,000,000 ≈ 0.95 MiB).'
  };

  var HOSTPORT_RE = /^(?:\[[0-9a-fA-F:]+\]|[^\s:\/]+):(\d{1,5})$/;
  var CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;

  function makeScopeState() {
    return {
      loaded: false,
      loading: false,
      error: '',
      draft: null,
      saved: null,
      raw: null,
      notice: false,
      saveError: '',
      baseDirs: [],
      savedBaseDirs: [],
      serverShares: [],
      savedServerShares: [],
      fsServerError: ''
    };
  }

  var st = {
    active: false,
    host: null,
    seq: 0,
    docAttached: false,
    tab: 'overview',
    secTab: 'clients',
    usersTab: 'users',
    pending: new Set(),
    overview: {
      loaded: false,
      loading: false,
      req: 0,
      statusLoaded: false,
      framework: '',
      apps: [],
      statusErr: '',
      clients: [],
      clientsMode: '',
      clientsNote: '',
      clientsErr: '',
      shares: [],
      sharesErr: '',
      spaces: [],
      spacesErr: '',
      holds: [],
      holdErr: '',
      expanded: new Set()
    },
    events: {
      source: 'events',
      topic: 'all',
      search: '',
      open: new Set(),
      unsub: null,
      server: {
        loaded: false,
        loading: false,
        req: 0,
        lines: [],
        error: '',
        level: 'all',
        search: '',
        open: new Set(),
        hasMore: false,
        nextCursor: null,
        reachedBeginning: false,
        loadingOlder: false,
        olderError: '',
        seq: 0
      }
    },
    grantModal: null,
    security: {
      loaded: false,
      loading: false,
      req: 0,
      errors: { clients: '', users: '', groups: '', keys: '', holds: '' },
      clients: [],
      clientsMode: '',
      clientsNote: '',
      users: [],
      groups: [],
      keys: [],
      spaces: [],
      holds: [],
      holdsNote: ''
    },
    settings: {
      scope: 'framework',
      status: null,
      metaLoaded: false,
      metaLoading: false,
      metaError: '',
      shares: [],
      sharesError: '',
      base_dirs: [],
      spacesError: '',
      saving: false,
      scopes: {
        framework: makeScopeState(),
        filesync: makeScopeState(),
        filebrowser: makeScopeState(),
        notes: makeScopeState()
      }
    }
  };

  function blankScopeState() {
    return makeScopeState();
  }

  /* ==========================================================================
     Small shared helpers
     ========================================================================== */
  function esc(v) {
    if (typeof BH.esc === 'function') return BH.esc(v == null ? '' : String(v));
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function ic(name, cls) {
    if (typeof BH.icon !== 'function') return '';
    try {
      return cls ? BH.icon(name, cls) : BH.icon(name);
    } catch (e) {
      return '';
    }
  }

  function toast(msg, kind) {
    if (typeof BH.toast !== 'function') return;
    try { BH.toast(String(msg == null ? '' : msg), kind); } catch (e) { /* ignore */ }
  }

  function errorText(res) {
    if (!res) return 'Request failed.';
    var e = res.error;
    if ((e == null || e === '') && res.data && typeof res.data === 'object') {
      e = res.data.error || res.data.message;
    } else if ((e == null || e === '') && typeof res.data === 'string' && res.data.trim()) {
      e = res.data.trim().slice(0, 300);
    }
    if (e && typeof e === 'object') {
      try { e = e.message || JSON.stringify(e); } catch (err) { e = String(e); }
    }
    if (e != null && String(e).trim() !== '') return String(e);
    return 'Request failed' + (res.status ? ' (' + res.status + ')' : '') + '.';
  }

  async function apiCall(method, path, body) {
    try {
      var opts = {};
      if (body !== undefined) opts.body = body;
      var res = await BH.api(method, path, opts);
      if (!res) return { ok: false, status: 0, error: 'No response from server.' };
      if (!res.ok) {
        return { ok: false, status: res.status || 0, data: res.data, error: errorText(res) };
      }
      return res;
    } catch (e) {
      return { ok: false, status: 0, error: (e && e.message) ? e.message : String(e) };
    }
  }

  function isPlainObject(v) {
    return !!v && typeof v === 'object' && !Array.isArray(v);
  }

  function cloneJson(v) {
    if (v === undefined) return undefined;
    try { return JSON.parse(JSON.stringify(v)); } catch (e) { return null; }
  }

  function str(v) {
    return v == null ? '' : String(v);
  }

  function trim(v) {
    return str(v).trim();
  }

  function pad2(n) {
    return (n < 10 ? '0' : '') + n;
  }

  function toMs(v) {
    if (typeof v === 'number' && isFinite(v)) return v;
    if (typeof v === 'string' && /^\d+$/.test(v)) return Number(v);
    return NaN;
  }

  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  function fmtAbs(ms) {
    ms = toMs(ms);
    if (!isFinite(ms) || ms <= 0) return '—';
    var d = new Date(ms);
    if (isNaN(d.getTime())) return '—';
    var now = new Date();
    var date = MONTHS[d.getMonth()] + ' ' + d.getDate() + (d.getFullYear() !== now.getFullYear() ? ', ' + d.getFullYear() : '');
    return date + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }

  function fmtSpan(ms) {
    var s = Math.max(1, Math.round(ms / 1000));
    if (s < 60) return s + 's';
    var m = Math.round(s / 60);
    if (m < 60) return m + 'm';
    var h = Math.round(m / 60);
    if (h < 48) return h + 'h';
    return Math.round(h / 24) + 'd';
  }

  function fmtAgo(ms) {
    ms = toMs(ms);
    if (!isFinite(ms) || ms <= 0) return '—';
    var diff = Date.now() - ms;
    if (diff < 0) return 'in ' + fmtSpan(-diff);
    if (diff < 45000) return 'just now';
    if (diff < 3600000) return Math.round(diff / 60000) + 'm ago';
    if (diff < 86400000) return Math.round(diff / 3600000) + 'h ago';
    if (diff < 14 * 86400000) return Math.round(diff / 86400000) + 'd ago';
    return fmtAbs(ms);
  }

  function fmtExpiry(ms) {
    if (ms == null) return 'never';
    ms = toMs(ms);
    if (!isFinite(ms)) return 'never';
    var diff = ms - Date.now();
    if (diff <= 0) return 'expired';
    return 'in ' + fmtSpan(diff);
  }

  function fmtUptime(secs) {
    if (secs == null || secs === '') return '—';
    if (typeof BH.fmtUptime === 'function') {
      try {
        var out = BH.fmtUptime(Number(secs));
        if (out) return out;
      } catch (e) { /* fall through */ }
    }
    var n = Number(secs);
    if (!isFinite(n) || n < 0) return '—';
    var d = Math.floor(n / 86400);
    var h = Math.floor((n % 86400) / 3600);
    var m = Math.floor((n % 3600) / 60);
    if (d) return d + 'd ' + pad2(h) + 'h ' + pad2(m) + 'm';
    return pad2(h) + 'h ' + pad2(m) + 'm';
  }

  function fmtClock(ms) {
    ms = toMs(ms);
    if (!isFinite(ms)) return '—';
    if (typeof BH.fmtTime === 'function') {
      try {
        var t = BH.fmtTime(ms);
        if (t) return t;
      } catch (e) { /* fall through */ }
    }
    var d = new Date(ms);
    if (isNaN(d.getTime())) return '—';
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function cleanLines(v) {
    return str(v).split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean).join('\n');
  }

  function linesToArray(v) {
    var c = cleanLines(v);
    return c ? c.split('\n') : [];
  }

  function arrToLines(v) {
    if (!Array.isArray(v)) return '';
    return v.filter(function (x) { return typeof x === 'string' || typeof x === 'number'; }).map(String).join('\n');
  }

  function isValidHostPort(v) {
    var s = trim(v);
    if (!s || CONTROL_RE.test(s)) return false;
    var m = HOSTPORT_RE.exec(s);
    if (!m) return false;
    var p = Number(m[1]);
    return p >= 1 && p <= 65535;
  }

  function isWholeNumber(v) {
    var s = trim(v);
    if (!/^\d+$/.test(s)) return false;
    return Number.isSafeInteger(Number(s));
  }

  function isPositiveWhole(v) {
    return isWholeNumber(v) && Number(trim(v)) > 0;
  }

  function emptyHtml(iconName, title, desc, extraHtml) {
    return '<div class="empty">' + ic(iconName) + '<b>' + esc(title) + '</b>' +
      (desc ? '<span>' + esc(desc) + '</span>' : '') +
      (extraHtml ? '<div class="row">' + extraHtml + '</div>' : '') +
      '</div>';
  }

  function errNoteHtml(text, retryLabel, retryAction) {
    return '<div class="bh-ops-errnote" role="alert">' + ic('alert') + '<span>' + esc(text) +
      (retryLabel ? ' <button class="link" type="button" data-ops-action="' + esc(retryAction || '') + '">' + esc(retryLabel) + '</button>' : '') +
      '</span></div>';
  }

  function pendingCall(key, btn, fn) {
    if (st.pending.has(key)) return Promise.resolve({ ok: false, skipped: true });
    st.pending.add(key);
    if (btn) {
      btn.disabled = true;
      btn.setAttribute('aria-busy', 'true');
    }
    return Promise.resolve()
      .then(fn)
      .then(function (res) {
        st.pending.delete(key);
        if (btn && btn.isConnected) {
          btn.disabled = false;
          btn.removeAttribute('aria-busy');
        }
        return res;
      }, function (err) {
        st.pending.delete(key);
        if (btn && btn.isConnected) {
          btn.disabled = false;
          btn.removeAttribute('aria-busy');
        }
        return { ok: false, status: 0, error: (err && err.message) ? err.message : String(err) };
      });
  }

  function isBusy(key) {
    return st.pending.has(key);
  }

  function busyAttr(key) {
    return isBusy(key) ? ' disabled' : '';
  }

  function notifyAttentionChanged() {
    try {
      if (typeof BH.refreshAttentionBadge === 'function') {
        var r = BH.refreshAttentionBadge();
        if (r && typeof r.catch === 'function') r.catch(function () {});
      }
    } catch (e) { /* ignore */ }
  }

  async function askConfirm(opts) {
    if (typeof BH.confirm !== 'function') return false;
    try { return await BH.confirm(opts); } catch (e) { return false; }
  }

  async function askPrompt(opts) {
    if (typeof BH.prompt !== 'function') return null;
    try {
      var v = await BH.prompt(opts);
      return v == null ? null : String(v);
    } catch (e) { return null; }
  }

  async function copyText(text) {
    if (typeof BH.copyText === 'function') {
      try {
        var ok = await BH.copyText(String(text == null ? '' : text));
        return ok !== false;
      } catch (e) { return false; }
    }
    try {
      await navigator.clipboard.writeText(String(text == null ? '' : text));
      return true;
    } catch (e) { return false; }
  }

  async function copyShareLink(token) {
    if (!token) return;
    try {
      var out;
      if (typeof BH.copyShareUrl === 'function') out = await BH.copyShareUrl(token);
      else out = await copyText(window.location.origin + '/s/' + encodeURIComponent(token));
      if (out === false) toast('Could not copy share link', 'err');
    } catch (e) {
      toast('Could not copy share link', 'err');
    }
  }

  function openOpsModal(html, opts) {
    if (typeof BH.openModal !== 'function') return;
    opts = opts || {};
    var marker = '<span data-ops-modal hidden></span>';
    var o = {};
    if (opts.className) o.className = opts.className;
    if (typeof opts.onOpen === 'function') o.onOpen = opts.onOpen;
    try { BH.openModal(marker + html, o); } catch (e) { /* ignore */ }
  }

  function closeOpsModal() {
    if (typeof BH.closeModal === 'function') {
      try { BH.closeModal(); } catch (e) { /* ignore */ }
    }
  }

  function focusEl(id) {
    var el = document.getElementById(id);
    if (el && typeof el.focus === 'function') {
      try { el.focus({ preventScroll: true }); } catch (e) { el.focus(); }
    }
  }

  /* ==========================================================================
     Style injection + palette registration
     ========================================================================== */
  var OPS_CSS =
    '.bh-ops-errnote{display:flex;align-items:flex-start;gap:7px;margin:9px 0;font-size:11.5px;line-height:1.5;color:var(--red)}' +
    '.bh-ops-errnote .ic{width:13px;height:13px;margin-top:2px;flex:none}' +
    '.bh-ops-errnote .link{color:var(--accent)}' +
    '.bh-ops-check{display:flex;align-items:center;gap:7px;margin-top:8px;font:500 11.5px/1.4 var(--sans);color:var(--t2);cursor:pointer}' +
    '.bh-ops-check input{margin:0}' +
    '.bh-ops-checks{display:flex;flex-direction:column;gap:7px;max-height:170px;overflow:auto;padding:8px 9px;border:1px solid var(--line);border-radius:var(--r);background:var(--inset)}' +
    '.bh-ops-check-row{display:flex;align-items:center;gap:8px;font:400 12px/1.4 var(--sans);color:var(--t2);cursor:pointer}' +
    '.bh-ops-gpill-x{padding:0;margin:0 0 0 4px;border:0;background:none;color:var(--t3);font:500 11px/1 var(--mono);cursor:pointer}' +
    '.bh-ops-gpill-x:hover{color:var(--red)}' +
    '.bh-ops-stack{display:flex;flex-direction:column;gap:12px}' +
    '.bh-ops-inline{display:flex;align-items:center;gap:8px;flex-wrap:wrap}' +
    '.bh-ops-grant-form{display:flex;flex-direction:column;gap:10px;border-top:1px solid var(--line-soft);padding-top:12px}' +
    '#opsGrantList{max-height:210px;overflow:auto;padding-right:2px}' +
    '.bh-ops-grant-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,.9fr);gap:10px;align-items:start}' +
    '@media (max-width:520px){.bh-ops-grant-grid{grid-template-columns:minmax(0,1fr)}}' +
    '.ops-events{gap:14px}' +
    '.ev-src-tabs{margin-bottom:0}' +
    '.sl-head{display:grid;grid-template-columns:minmax(64px,auto) 54px minmax(110px,190px) minmax(0,1fr) 16px;gap:10px;padding:8px 2px;font:600 9.5px/1 var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--t3)}' +
    '.sl-row{display:grid;grid-template-columns:minmax(64px,auto) 54px minmax(110px,190px) minmax(0,1fr) 16px;align-items:baseline;gap:10px;width:100%;padding:calc(var(--ry) + 1px) 2px;background:none;border:0;text-align:left;color:inherit;cursor:pointer;font-size:12px;transition:background .1s ease}' +
    '.sl-row:hover{background:rgba(255,255,255,.026)}' +
    '.ev-item.open .sl-row{background:rgba(255,172,28,.045)}' +
    '.sl-time{font:400 11.5px/1.5 var(--mono);color:var(--t2);font-variant-numeric:tabular-nums;white-space:nowrap}' +
    '.sl-lvl{display:inline-flex;align-items:center;gap:5px;font:600 9.5px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;color:var(--t3)}' +
    '.sl-lvl::before{content:"";width:5px;height:5px;border-radius:50%;background:currentColor;flex:none}' +
    '.sl-lvl.error{color:var(--red)}.sl-lvl.warn{color:var(--amber)}.sl-lvl.info{color:var(--blue)}.sl-lvl.debug,.sl-lvl.trace{color:var(--t3)}' +
    '.sl-target{font:500 11.5px/1.5 var(--mono);color:var(--t2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}' +
    '.sl-msg{font:400 12px/1.5 var(--sans);color:var(--t2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}' +
    '.sl-row .chev{width:14px;height:14px;color:var(--t3);transition:transform .15s ease;align-self:center}' +
    '.ev-item.open .sl-row .chev{transform:rotate(90deg);color:var(--accent)}' +
    '.sl-body{padding:0 2px 12px;animation:detailIn .16s ease-out both}' +
    '.sl-body-in{border:1px solid var(--line);background:var(--inset);border-radius:var(--r);overflow:hidden}' +
    '.sl-body-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:5px 6px 5px 10px;border-bottom:1px solid var(--line-soft);background:#151a1f}' +
    '.sl-body-head .tt{margin:0}' +
    '.sl-raw{margin:0;padding:9px 11px;font:400 11.5px/1.6 var(--mono);color:var(--t1);overflow:auto;max-height:240px;white-space:pre-wrap;word-break:break-word;tab-size:2}' +
    '.sl-end{font-size:11.5px;color:var(--t3);white-space:nowrap}' +
    '.sl-foot-acts{margin-left:auto;display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap}' +
    '@media (max-width:980px){' +
      '.sl-head{grid-template-columns:minmax(64px,auto) 54px minmax(0,1fr) 16px}' +
      '.sl-head > span:nth-child(3),.sl-head > span:nth-child(5){display:none}' +
      '.sl-row{grid-template-columns:minmax(64px,auto) 54px minmax(0,1fr) 16px}' +
      '.sl-row .sl-target{display:none}' +
    '}' +
    '@media (max-width:720px){' +
      '.sl-head{grid-template-columns:minmax(54px,auto) 44px minmax(0,1fr) 14px;gap:6px 8px}' +
      '.sl-row{grid-template-columns:minmax(54px,auto) 44px minmax(0,1fr) 14px;gap:6px 8px}' +
      '.sl-msg{white-space:normal;overflow:visible}' +
      '.sl-body{padding:0 0 10px}' +
    '}';

  function injectStyle() {
    try {
      if (typeof BH.addStyle === 'function') BH.addStyle(OPS_CSS, 'bh-ops-css');
    } catch (e) { /* ignore */ }
  }

  function registerPalette() {
    if (typeof BH.registerPalette !== 'function') return;
    try {
      BH.registerPalette(function () {
        if (typeof BH.isAdmin !== 'function' || !BH.isAdmin()) return [];
        return SCOPE_DEFS.map(function (def) {
          return {
            group: 'Settings',
            label: 'Settings › ' + def.label,
            icon: def.icon,
            hint: def.tag,
            run: function () {
              if (typeof BH.go === 'function') BH.go('ops', { tab: 'settings', scope: def.id });
            }
          };
        });
      });
    } catch (e) { /* ignore */ }
  }

  /* ==========================================================================
     Shell, chrome, lifecycle
     ========================================================================== */
  function isTabAlive(tab) {
    return !!(st.active && st.tab === tab && st.host && st.host.isConnected);
  }

  function syncShellClasses() {
    var main = document.getElementById('main');
    if (main) main.classList.toggle('ops-mode', !!st.active);
    if (document.body) document.body.classList.toggle('settings-open', !!(st.active && st.tab === 'settings'));
  }

  function opsShellHtml() {
    return '<div class="ops-wrap">' + opsBarHtml() + '<div class="ops-content" id="opsContent"></div></div>';
  }

  function tabMarkHtml(id) {
    if (id === 'events') {
      return eventsLive() ? '<i class="tdot t-filesync" aria-hidden="true"></i>' : '';
    }
    if (id === 'security') {
      return attentionCountCached() > 0 ? '<i class="tab-dot" aria-hidden="true"></i><span class="sr">needs attention</span>' : '';
    }
    return '';
  }

  function opsBarHtml() {
    var tabs = TAB_DEFS.map(function (t) {
      var on = st.tab === t.id;
      return '<button class="tab" type="button" role="tab" id="opstab-' + t.id + '" data-ops-action="ops-tab" data-tab="' + t.id + '" aria-selected="' + on + '" aria-controls="opsContent" tabindex="' + (on ? '0' : '-1') + '">' +
        esc(t.label) + '<span class="ops-tab-mark" id="opsMark-' + t.id + '">' + tabMarkHtml(t.id) + '</span></button>';
    }).join('');
    return '<div class="ops-bar" id="opsBar">' +
      '<div class="ops-bar-l">' +
        '<div class="ops-title">Operations</div>' +
        '<div class="tabs ops-tabs" id="opsTabs" role="tablist" aria-label="Operations sections">' + tabs + '</div>' +
      '</div>' +
      '<button class="ops-back" type="button" data-ops-action="ops-home" title="Back to Home">' + ic('arrowLeft') + '<span>Back to Home</span></button>' +
      '</div>';
  }

  function updateOpsBarMarks() {
    if (!st.active) return;
    var em = document.getElementById('opsMark-events');
    if (em) em.innerHTML = eventsLive() ? '<i class="tdot t-filesync" aria-hidden="true"></i>' : '';
    var sm = document.getElementById('opsMark-security');
    if (sm) {
      var n = attentionCountCached();
      sm.innerHTML = n > 0 ? '<i class="tab-dot" aria-hidden="true"></i><span class="sr">needs attention</span>' : '';
    }
  }

  function attentionCountCached() {
    var pending = 0;
    var holds = 0;
    if (st.security.loaded) {
      pending = pendingClients(st.security.clients).length;
      holds = st.security.holds.length;
    } else if (st.overview.loaded) {
      pending = pendingClients(st.overview.clients).length;
      holds = st.overview.holds.length;
    }
    return pending + holds;
  }

  function pendingClients(list) {
    return (Array.isArray(list) ? list : []).filter(function (c) {
      return normClientStatus(c.status) === 'pending';
    });
  }

  function normClientStatus(s) {
    var v = String(s == null ? '' : s).toLowerCase();
    return v === 'pending' || v === 'allowed' || v === 'rejected' ? v : v || 'unknown';
  }

  function clientResyncState(c) {
    if (!c) return null;
    var approvedRaw = c.resync_approved_ms;
    var approvedMs = 0;
    if (approvedRaw != null && approvedRaw !== '') {
      var parsed = toMs(approvedRaw);
      if (isFinite(parsed) && parsed > 0) approvedMs = parsed;
    }
    if (approvedMs) {
      return {
        key: 'approved',
        html: '<span class="pill ok" title="' + esc('Resync approved ' + fmtAbs(approvedMs)) + '">Resync approved</span>'
      };
    }
    if (c.resync_required === true) {
      return { key: 'required', html: '<span class="pill hold">Resync required</span>' };
    }
    return null;
  }

  function clientResyncActionHtml(state, fp, anyBusy) {
    if (!state || state.key !== 'required') return '';
    return '<button class="btn btn-secondary sm" type="button" data-ops-action="client-op" data-op="approve-resync" data-fp="' + esc(fp) + '"' + (anyBusy ? ' disabled' : '') + '>' + ic('refresh') + 'Approve resync</button>';
  }

  function renderOps(host, opts) {
    opts = opts || {};
    detachDoc();
    unsubscribeEvents();

    if (typeof BH.isAdmin !== 'function' || !BH.isAdmin()) {
      st.active = false;
      st.tab = 'overview';
      st.host = host;
      syncShellClasses();
      if (host) {
        host.innerHTML = '<div class="view-inner"><div class="empty">' + ic('shield') +
          '<b>Administrator access required.</b><span>Operations is available to administrators only.</span></div></div>';
      }
      return;
    }

    st.active = true;
    st.host = host;
    st.seq += 1;

    var tab = opts && typeof opts.tab === 'string' && TAB_IDS.indexOf(opts.tab) !== -1 ? opts.tab : 'overview';
    st.tab = tab;

    var hasScopeOpt = opts && typeof opts.scope === 'string' && SCOPE_IDS.indexOf(opts.scope) !== -1;
    var hasSecOpt = opts && typeof opts.secTab === 'string' && SEC_TAB_IDS.indexOf(opts.secTab) !== -1;
    var hasUsersOpt = opts && typeof opts.usersTab === 'string' && USERS_TAB_IDS.indexOf(opts.usersTab) !== -1;
    if (hasScopeOpt) st.settings.scope = opts.scope;
    if (hasSecOpt) st.secTab = opts.secTab;
    if (hasUsersOpt) st.usersTab = opts.usersTab;
    if (tab === 'settings' && !hasScopeOpt) st.settings.scope = SCOPE_IDS[0];
    if (tab === 'security' && !hasSecOpt) st.secTab = SEC_TAB_IDS[0];
    if (tab === 'users' && !hasUsersOpt) st.usersTab = USERS_TAB_IDS[0];
    if (opts && typeof opts.topic === 'string') st.events.topic = opts.topic || 'all';
    if (opts && typeof opts.search === 'string') st.events.search = opts.search;

    attachDoc();
    subscribeEvents();

    host.innerHTML = opsShellHtml();
    if (typeof BH.setChrome === 'function') {
      try { BH.setChrome({ title: 'Operations', folio: 'OPS' }); } catch (e) { /* ignore */ }
    }
    syncShellClasses();
    updateOpsBarMarks();
    enterCurrentTab();
  }

  function enterCurrentTab() {
    if (!st.active) return;
    if (st.tab === 'overview') {
      loadOverview();
    } else if (st.tab === 'events') {
      renderEvents();
    } else if (st.tab === 'security') {
      renderSecurity();
      loadSecurity();
    } else if (st.tab === 'users') {
      renderUsersGroups();
      loadSecurity();
    } else if (st.tab === 'settings') {
      renderSettings();
      ensureSettingsMeta();
      ensureScope(st.settings.scope);
    }
  }

  function cleanupOps() {
    st.active = false;
    st.seq += 1;
    unsubscribeEvents();
    detachDoc();
    st.grantModal = null;
    var root = document.getElementById('modalRoot');
    if (root && root.querySelector('[data-ops-modal]')) closeOpsModal();
    syncShellClasses();
    st.host = null;
  }

  function routeOptsForTab(tab) {
    var opts = { tab: tab };
    if (tab === 'settings') opts.scope = st.settings.scope;
    else if (tab === 'security') opts.secTab = st.secTab;
    else if (tab === 'users') opts.usersTab = st.usersTab;
    return opts;
  }
  function pushOpsRoute() {
    if (typeof BH.pushRoute !== 'function') return;
    try { BH.pushRoute('ops', routeOptsForTab(st.tab)); } catch (e) { /* ignore */ }
  }
  function gotoOpsTab(tab, focus) {
    if (TAB_IDS.indexOf(tab) === -1) return;
    if (tab === st.tab) {
      if (focus) focusActiveOpsTab();
      return;
    }
    var opts = routeOptsForTab(tab);
    var beforeSeq = st.seq;
    if (typeof BH.go === 'function') {
      try { BH.go('ops', opts); } catch (e) { /* fall through */ }
    }
    if (st.seq === beforeSeq && st.active && st.host && st.host.isConnected) {
      // Core did not re-render (for example while running as an embedded test stub).
      st.tab = tab;
      st.host.innerHTML = opsShellHtml();
      syncShellClasses();
      updateOpsBarMarks();
      enterCurrentTab();
      pushOpsRoute();
    }
    if (focus) focusActiveOpsTab();
  }

  function focusActiveOpsTab() {
    var tabs = document.querySelectorAll('#opsTabs .tab');
    for (var i = 0; i < tabs.length; i++) {
      if (tabs[i].getAttribute('aria-selected') === 'true') {
        try { tabs[i].focus({ preventScroll: true }); } catch (e) { tabs[i].focus(); }
        return;
      }
    }
  }

  /* ==========================================================================
     Overview
     ========================================================================== */
  function appStatusInfo(status) {
    var s = String(status == null ? '' : status).toLowerCase();
    if (s === 'running') return { key: 'running', label: 'Running', cls: 'ok' };
    if (s === 'stopped') return { key: 'stopped', label: 'Stopped', cls: 'off' };
    if (s === 'failed') return { key: 'failed', label: 'Failed', cls: 'err' };
    if (s === 'not_configured') return { key: 'not_configured', label: 'Not configured', cls: 'off' };
    return { key: s || 'unknown', label: s ? (s.charAt(0).toUpperCase() + s.slice(1)) : 'Unknown', cls: 'off' };
  }

  function shortFp(fp) {
    var s = str(fp);
    if (!s) return '';
    return s.length > 18 ? s.slice(0, 20) + '…' : s;
  }

  function holdSample(h) {
    if (!h) return '';
    if (Array.isArray(h.sample)) {
      for (var i = 0; i < h.sample.length; i++) {
        if (h.sample[i] != null && String(h.sample[i]) !== '') return String(h.sample[i]);
      }
    } else if (typeof h.sample === 'string' && h.sample) {
      return h.sample;
    }
    return '';
  }

  function holdCount(h) {
    if (!h) return 0;
    if (typeof h.paths_count === 'number' && isFinite(h.paths_count)) return h.paths_count;
    if (typeof h.count === 'number' && isFinite(h.count)) return h.count;
    if (Array.isArray(h.sample)) return h.sample.length;
    return 0;
  }

  function holdLabel(h) {
    var s = holdSample(h);
    if (s) return s;
    if (h && h.hold_id) return 'Hold ' + h.hold_id;
    return 'Held deletion';
  }

  function holdOriginLabel(origin) {
    var v = str(origin);
    if (!v) return '';
    if (v === 'live-delete') return 'Live deletion burst';
    if (v === 'server-rescan') return 'Server rescan tripwire';
    if (v === 'client-rescan') return 'Client rescan tripwire';
    if (v === 'inbound-ledger') return 'Inbound ledger replay';
    return v;
  }

  function holdSpaceLabel(h) {
    if (!h) return 'share';
    return h.spaceName || h.spaceId || h.share_id || 'share';
  }

  function holdDevice(h) {
    if (!h) return 'unknown device';
    return h.device || h.node_id || h.fingerprint || 'unknown device';
  }

  function appRowHtml(a) {
    var name = str(a.name);
    var open = st.overview.expanded.has(name);
    var info = appStatusInfo(a.status);
    var statusDetail = trim(a.status_detail);
    var isRunning = info.key === 'running';
    var isNotConf = info.key === 'not_configured';
    var canStart = !isRunning && !isNotConf;
    var canStop = isRunning;
    var canRestart = !isNotConf;
    var uptime = isRunning ? fmtUptime(a.uptime_secs) : '—';
    var desc = str(a.description);
    var html = '<tr class="r' + (open ? ' open' : '') + '" tabindex="0" data-ops-action="toggle-app" data-app="' + esc(name) + '" aria-expanded="' + open + '"' + (open ? ' aria-controls="app-d-' + esc(name) + '"' : '') + '>' +
      '<td class="caret">' + ic('chevR', 'chev') + '</td>' +
      '<td><span class="cellname"><b class="mono">' + esc(name) + '</b><span class="mono" style="color:var(--t3);font-size:11px">' + esc(str(a.version)) + '</span></span></td>' +
      '<td class="hide-sm" style="max-width:430px"><span style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(desc) + '">' + esc(desc || '—') + '</span></td>' +
      '<td><span class="st ' + info.cls + '"><i class="dot ' + info.cls + '"></i>' + esc(info.label) + '</span></td>' +
      '<td class="num mono">' + esc(uptime) + '</td></tr>';

    if (open) {
      var kv = [];
      kv.push(['Status', info.label]);
      if (statusDetail) kv.push(['Detail', statusDetail]);
      kv.push(['Version', str(a.version) || '—']);
      kv.push(['Uptime', uptime]);
      if (a.http_prefix) kv.push(['HTTP prefix', str(a.http_prefix)]);
      if (a.ui_prefix) kv.push(['UI prefix', str(a.ui_prefix)]);
      if (a.nav_label) kv.push(['Nav label', str(a.nav_label)]);
      var configToml = str(a.config_toml);
      var busyAny = isBusy('app:' + name + ':start') || isBusy('app:' + name + ':stop') || isBusy('app:' + name + ':restart');
      var disAny = busyAny ? ' disabled' : '';
      var disWiz = busyAny ? ' disabled' : '';
      var wizardBtn = !isRunning
        ? '<button class="btn btn-primary sm" type="button" data-ops-action="app-wizard" data-app="' + esc(name) + '" title="Open the setup wizard for ' + esc(name) + '"' + disWiz + '>' + ic('settings') + 'Setup wizard</button>'
        : '<button class="btn btn-ghost sm" type="button" data-ops-action="app-wizard" data-app="' + esc(name) + '" title="Reconfigure ' + esc(name) + ' with the setup wizard"' + disWiz + '>' + ic('edit') + 'Reconfigure</button>';
      var configHtml = configToml
        ? esc(configToml)
        : '<span class="dex">' + (isNotConf ? 'Not configured yet — use the setup wizard to choose settings.' : 'No configuration.') + '</span>';
      html += '<tr class="detail"><td colspan="5"><div class="detail-in" id="app-d-' + esc(name) + '">' +
        '<div class="kv-grid">' + kv.map(function (item) {
          return '<div class="kv"><span class="k">' + esc(item[0]) + '</span><span class="v">' + esc(item[1]) + '</span></div>';
        }).join('') + '</div>' +
        '<div class="ev-body-in">' +
          '<div class="ev-body-head"><span class="cap">config.toml</span>' +
            '<button class="tt" type="button" data-ops-action="copy-app-config" data-app="' + esc(name) + '">' + ic('copy', 'ico-inline') + 'Copy TOML</button>' +
          '</div>' +
          '<pre class="json">' + configHtml + '</pre>' +
        '</div>' +
        '<div class="detail-acts">' +
          (isRunning ? '' : wizardBtn) +
          '<button class="btn btn-secondary sm" type="button" data-ops-action="app-op" data-app="' + esc(name) + '" data-op="start"' + (!canStart || busyAny ? ' disabled' : '') + '>' + ic('play') + 'Start</button>' +
          '<button class="btn btn-danger sm" type="button" data-ops-action="app-op" data-app="' + esc(name) + '" data-op="stop"' + (!canStop || busyAny ? ' disabled' : '') + '>' + ic('stop') + 'Stop</button>' +
          '<button class="btn btn-secondary sm" type="button" data-ops-action="app-op" data-app="' + esc(name) + '" data-op="restart"' + (!canRestart || busyAny ? ' disabled' : '') + '>' + ic('refresh') + 'Restart</button>' +
          '<span class="spacer"></span>' +
          (isRunning ? wizardBtn : '') +
          (a.ui_prefix && (name === 'filebrowser' || name === 'notes')
            ? '<button class="btn btn-ghost sm" type="button" data-ops-action="open-view" data-view="' + (name === 'notes' ? 'notes' : 'files') + '">' + ic(name === 'notes' ? 'notes' : 'files') + (name === 'notes' ? 'Open notes' : 'Open files') + '</button>'
            : '') +
        '</div>' +
      '</div></td></tr>';
    }
    return html;
  }

  function clientPendingRowHtml(c) {
    var fp = str(c.fingerprint);
    var label = c.label || c.node_id || 'Client';
    var addr = str(c.addr);
    var requested = str(c.requested_user);
    var bound = str(c.bound_user);
    var bindUser = requested || bound;
    var resync = clientResyncState(c);
    var lastSync = toMs(c.last_sync_ms);
    var busyKey = function (op) { return 'client:' + fp + ':' + op; };
    var anyBusy = ['approve', 'reject', 'delete', 'label', 'approve-resync'].some(function (op) { return isBusy(busyKey(op)); });
    var meta = [];
    if (addr) meta.push('<span class="mono">' + esc(addr) + '</span>');
    meta.push('<span class="mono" title="' + esc(fp) + '">fp ' + esc(shortFp(fp) || '—') + '</span>');
    if (requested) meta.push('<span class="warn">requested by ' + esc(requested) + '</span>');
    if (bound) meta.push('<span>bound to ' + esc(bound) + '</span>');
    if (bindUser) meta.push('<span class="warn">approval will bind ' + esc(bindUser) + '</span>');
    if (isFinite(lastSync) && lastSync > 0) meta.push('<span>last sync ' + esc(fmtAgo(lastSync)) + '</span>');
    if (c.first_seen_ms) meta.push('<span>first seen ' + esc(fmtAgo(c.first_seen_ms)) + '</span>');
    var approveTitle = bindUser ? ' title="Approve and bind to ' + esc(bindUser) + '"' : '';
    return '<div class="attn">' +
      '<span class="attn-ic">' + ic('shield') + '</span>' +
      '<div class="attn-body">' +
        '<div class="attn-t"><b>' + esc(label) + '</b><span>wants to connect</span>' +
          (requested ? '<span class="pill hold">requested user ' + esc(requested) + '</span>'
            : (bound ? '<span class="pill">bound user ' + esc(bound) + '</span>' : '')) +
          (resync ? resync.html : '') +
        '</div>' +
        '<div class="attn-m">' + meta.join('<span>·</span>') + '</div>' +
      '</div>' +
      '<div class="attn-acts">' +
        '<button class="btn btn-ghost sm" type="button" data-ops-action="client-op" data-op="reject" data-fp="' + esc(fp) + '"' + (anyBusy || isBusy(busyKey('reject')) ? ' disabled' : '') + '>Reject</button>' +
        '<button class="btn btn-primary sm" type="button" data-ops-action="client-op" data-op="approve" data-fp="' + esc(fp) + '"' + approveTitle + (anyBusy || isBusy(busyKey('approve')) ? ' disabled' : '') + '>' + ic('check') + 'Approve</button>' +
        clientResyncActionHtml(resync, fp, anyBusy || isBusy(busyKey('approve-resync'))) +
      '</div>' +
    '</div>';
  }

  function holdAttnRowHtml(h) {
    var spaceId = str(h.spaceId || h.share_id);
    var holdId = str(h.hold_id);
    var count = holdCount(h);
    var device = holdDevice(h);
    var user = str(h.bound_user || h.user);
    var originLabel = holdOriginLabel(h.origin);
    var sample = holdSample(h);
    var busyKey = function (d) { return 'hold:' + spaceId + ':' + holdId + ':' + d; };
    var anyBusy = isBusy(busyKey('confirm')) || isBusy(busyKey('discard'));
    return '<div class="attn">' +
      '<span class="attn-ic">' + ic('trash') + '</span>' +
      '<div class="attn-body">' +
        '<div class="attn-t"><b>' + esc(holdLabel(h)) + '</b><span class="pill hold">' + esc(String(count)) + ' ' + (count === 1 ? 'path' : 'paths') + '</span>' +
          '<span class="pill">' + esc(holdSpaceLabel(h)) + '</span></div>' +
        '<div class="attn-m">' +
          '<span>delete hold</span>' +
          '<span>·</span><span>device ' + esc(device) + '</span>' +
          (user ? '<span>·</span><span>user ' + esc(user) + '</span>' : '') +
          (originLabel ? '<span>·</span><span>' + esc(originLabel) + '</span>' : '') +
          (h.created_ms ? '<span>·</span><span>held ' + esc(fmtAgo(h.created_ms)) + '</span>' : '') +
          (sample && sample !== holdLabel(h) ? '<span>·</span><span class="mono">' + esc(sample) + '</span>' : '') +
        '</div>' +
      '</div>' +
      '<div class="attn-acts">' +
        '<button class="btn btn-secondary sm" type="button" data-ops-action="hold-op" data-decision="discard" data-space="' + esc(spaceId) + '" data-hold="' + esc(holdId) + '"' + (anyBusy || isBusy(busyKey('discard')) ? ' disabled' : '') + '>Release</button>' +
        '<button class="btn btn-danger sm" type="button" data-ops-action="hold-op" data-decision="confirm" data-space="' + esc(spaceId) + '" data-hold="' + esc(holdId) + '"' + (anyBusy || isBusy(busyKey('confirm')) ? ' disabled' : '') + '>' + ic('trash') + 'Confirm delete</button>' +
      '</div>' +
    '</div>';
  }

  function canManageShareLink(s) {
    if (!s) return false;
    if (typeof s.can_manage === 'boolean') return s.can_manage;
    if (typeof BH.isAdmin === 'function' && BH.isAdmin()) return true;
    var me = BH.user && BH.user.username ? str(BH.user.username) : '';
    return !!(me && str(s.created_by) === me);
  }

  function sharesLedgerHtml() {
    var o = st.overview;
    if (o.sharesErr) {
      return '<div class="attn-list">' + emptyHtml('alert', 'Could not load share links.', o.sharesErr) + '</div>';
    }
    var shares = o.shares || [];
    if (!shares.length) {
      return '<div class="attn-list"><div class="attn-ok">' + ic('check') + '<span>No active share links. Create one from Files.</span></div></div>';
    }
    var rows = shares.map(function (s) {
      var token = str(s.token);
      var manage = canManageShareLink(s);
      var locked = !!s.password_protected;
      var name = str(s.name) || str(s.path) || ('/s/' + shortFp(token));
      var subParts = [];
      if (s.path && str(s.path) !== name) subParts.push(str(s.path));
      if (s.share_id) subParts.push('share ' + str(s.share_id));
      if (!subParts.length && token) subParts.push('/s/' + shortFp(token));
      var expiry = fmtExpiry(s.expires_ms);
      var expTitle = s.expires_ms == null ? 'Never expires' : fmtAbs(s.expires_ms);
      var revBusy = isBusy('share:' + token + ':revoke');
      return '<tr class="r">' +
        '<td><span class="cellname"><b>' + esc(name) + '</b>' +
          (subParts.length ? '<span class="csub">' + esc(subParts.join(' · ')) + '</span>' : '') +
        '</span></td>' +
        '<td>' + (locked ? '<span class="pill locked">' + ic('lock') + 'password</span>' : '<span class="pill share">' + ic('globe') + 'public</span>') + '</td>' +
        '<td class="num mono">' + esc(String(Number(s.download_count) || 0)) + '</td>' +
        '<td title="' + esc(expTitle) + '">' + esc(expiry) + '</td>' +
        '<td class="row-acts">' +
          (token && manage
            ? '<button class="tt" type="button" data-ops-action="share-copy" data-token="' + esc(token) + '">Copy link</button>' +
              '<button class="tt danger" type="button" data-ops-action="share-revoke" data-token="' + esc(token) + '"' + (revBusy ? ' disabled' : '') + '>Revoke</button>'
            : '<span class="dex">—</span>') +
        '</td>' +
      '</tr>';
    }).join('');
    return '<div class="tbl-wrap"><table class="lg shares-ledger"><thead><tr>' +
      '<th>Share</th><th>Mode</th><th class="num">Downloads</th><th>Expiry</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function overviewHtml() {
    var o = st.overview;
    if (!o.loaded) {
      return '<div class="view-inner view-enter">' + emptyHtml('refresh', 'Loading operations data…', 'Fetching live status from the core.') + '</div>';
    }

    var apps = Array.isArray(o.apps) ? o.apps : [];
    var clients = Array.isArray(o.clients) ? o.clients : [];
    var shares = Array.isArray(o.shares) ? o.shares : [];
    var pending = pendingClients(clients);
    var holds = Array.isArray(o.holds) ? o.holds : [];
    var attn = pending.length + holds.length;

    var running = apps.filter(function (a) { return String(a.status || '').toLowerCase() === 'running'; }).length;
    var stopped = apps.filter(function (a) { return String(a.status || '').toLowerCase() === 'stopped'; }).length;
    var failed = apps.filter(function (a) { return String(a.status || '').toLowerCase() === 'failed'; }).length;
    var notConfigured = apps.filter(function (a) { return String(a.status || '').toLowerCase() === 'not_configured'; }).length;

    var appSub;
    if (o.statusErr) appSub = 'unavailable';
    else if (!apps.length) appSub = 'none available';
    else if (running === apps.length) appSub = 'all running';
    else {
      var appParts = [running + ' running'];
      if (notConfigured) appParts.push(notConfigured + ' not configured');
      if (stopped) appParts.push(stopped + ' stopped');
      if (failed) appParts.push(failed + ' failed');
      appSub = appParts.join(' · ');
    }

    var attnParts = [];
    if (pending.length) attnParts.push(pending.length + ' client' + (pending.length === 1 ? '' : 's'));
    if (holds.length) attnParts.push(holds.length + ' hold' + (holds.length === 1 ? '' : 's'));
    var attnSub = attnParts.length ? attnParts.join(' · ') : ((o.clientsErr || o.holdErr || o.spacesErr) ? 'partial data' : 'nothing pending');

    var clientSub;
    if (o.clientsErr) clientSub = 'unavailable';
    else if (o.clientsMode === 'client') clientSub = 'server mode only';
    else if (pending.length) clientSub = pending.length + ' pending';
    else clientSub = clients.length ? 'none pending' : 'no clients';

    var summary =
      '<div class="summary" role="group" aria-label="Operations summary">' +
        '<div class="sum-cell"><span class="sum-l">Apps</span><span class="sum-line"><span class="sum-v">' +
          esc(o.statusErr ? '—' : (running + '/' + apps.length)) +
        '</span><span class="sum-s">' + esc(appSub) + '</span></span></div>' +
        '<button class="sum-cell" type="button" data-ops-action="jump-attention" aria-label="Summary: ' + attn + ' items need attention. Jump to needs attention.">' +
          '<span class="sum-l">Attention</span><span class="sum-line"><span class="sum-v ' + (attn ? 'warn' : 'ok') + '">' + esc(String(attn)) + '</span><span class="sum-s">' + esc(attnSub) + '</span></span></button>' +
        '<div class="sum-cell"><span class="sum-l">Shares</span><span class="sum-line"><span class="sum-v">' +
          esc(o.sharesErr ? '—' : String(shares.length)) +
        '</span><span class="sum-s">' + esc(o.sharesErr ? 'unavailable' : 'active') + '</span></span></div>' +
        '<button class="sum-cell" type="button" data-ops-action="jump-security" aria-label="Summary: ' + clients.length + ' known clients. Open Known Clients.">' +
          '<span class="sum-l">Known clients</span><span class="sum-line"><span class="sum-v">' +
            esc(o.clientsErr ? '—' : String(clients.length)) +
          '</span><span class="sum-s">' + esc(clientSub) + '</span></span></button>' +
        '<div class="sum-cell"><span class="sum-l">Framework</span><span class="sum-line"><span class="sum-v" style="font-size:17px">' +
          esc(o.framework ? 'v' + o.framework : '—') +
        '</span><span class="sum-s">version</span></span></div>' +
      '</div>';

    var errors = [];
    if (o.statusErr) errors.push('Core status: ' + o.statusErr);
    if (o.clientsErr) errors.push('Known clients: ' + o.clientsErr);
    if (o.sharesErr) errors.push('Share links: ' + o.sharesErr);
    if (o.spacesErr) errors.push('Spaces: ' + o.spacesErr);
    if (o.holdErr) errors.push('Delete holds: ' + o.holdErr);
    var errBlock = errors.length
      ? '<div class="block">' + errNoteHtml(errors.join(' · '), 'Retry', 'overview-refresh') + '</div>'
      : '';

    var appsBlock =
      '<section class="block" aria-labelledby="h-ops-apps">' +
        '<div class="sec-head"><h2 id="h-ops-apps">Applications</h2><span class="sec-rule"></span>' +
          '<span class="sec-meta">' + esc(o.loading ? 'Refreshing…' : (apps.length + ' app' + (apps.length === 1 ? '' : 's') + ' · select a row to expand')) +
            ' <button class="tt" type="button" data-ops-action="overview-refresh"' + (o.loading ? ' disabled' : '') + '>Refresh</button>' +
          '</span></div>' +
        (o.statusErr && !apps.length
          ? '<div class="attn-list">' + emptyHtml('alert', 'Applications unavailable.', o.statusErr) + '</div>'
          : (!apps.length
            ? '<div class="attn-list">' + emptyHtml('ops', 'No applications available.') + '</div>'
            : '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
                '<th class="caret"><span class="sr">Expand</span></th><th>Application</th><th class="hide-sm">Description</th><th>Status</th><th class="num">Uptime</th>' +
              '</tr></thead><tbody>' + apps.map(appRowHtml).join('') + '</tbody></table></div>')) +
      '</section>';

    var attnRows = pending.map(clientPendingRowHtml).join('') + holds.map(holdAttnRowHtml).join('');
    var attnEmpty;
    if (attn) attnEmpty = '';
    else if (o.clientsErr || o.holdErr || o.spacesErr) attnEmpty = '<div class="attn-list">' + emptyHtml('alert', 'Attention data is partially unavailable.', 'Review the error above, then retry.') + '</div>';
    else attnEmpty = '<div class="attn-list"><div class="attn-ok">' + ic('check') + '<span>All clear — no pending clients or delete holds.</span></div></div>';
    var clientNote = o.clientsNote ? '<p class="sec-note">' + ic('info') + '<span>' + esc(o.clientsNote) + '</span></p>' : '';

    var attnBlock =
      '<section class="block" id="attention" aria-labelledby="h-ops-attn">' +
        '<div class="sec-head"><h2 id="h-ops-attn">Needs attention</h2><span class="sec-rule"></span><span class="sec-meta">' +
          esc(o.loading ? 'Refreshing…' : (attn ? attn + ' open' : 'clear')) +
        '</span></div>' +
        (attn ? '<div class="attn-list">' + attnRows + '</div>' : attnEmpty) +
        clientNote +
      '</section>';

    var sharesBlock =
      '<section class="block" id="ops-shares" aria-labelledby="h-ops-shares">' +
        '<div class="sec-head"><h2 id="h-ops-shares">Active shares</h2><span class="sec-rule"></span><span class="sec-meta">' +
          esc(o.loading ? 'Refreshing…' : (o.sharesErr ? 'unavailable' : (shares.length + ' active · manage in Files'))) +
        '</span></div>' +
        sharesLedgerHtml() +
      '</section>';

    return '<div class="view-inner view-enter">' + summary + errBlock + appsBlock +
      '<div class="ov-grid ops-split">' + attnBlock + sharesBlock + '</div></div>';
  }

  function renderOverview() {
    if (!isTabAlive('overview')) return;
    var host = document.getElementById('opsContent');
    if (!host) return;
    host.innerHTML = overviewHtml();
    updateOpsBarMarks();
  }

  async function fetchSpacesAndHolds() {
    var spaces = [];
    var spacesErr = '';
    var spRes = await apiCall('GET', '/api/filebrowser/spaces-defs');
    if (spRes.ok && spRes.data) {
      spaces = normalizeSpaces(spRes.data.shares);
    } else {
      var fbRes = await apiCall('GET', '/api/core/shares');
      if (fbRes.ok && fbRes.data) {
        spaces = normalizeSpaces(fbRes.data.shares);
      } else {
        spacesErr = errorText(spRes);
      }
    }

    var holds = [];
    var holdErrors = [];
    var holdsNote = '';
    var seen = new Set();
    var targets = [];
    spaces.forEach(function (sp) {
      var id = str(sp.id);
      if (!id || seen.has(id)) return;
      seen.add(id);
      targets.push(sp);
    });

    var results = await Promise.all(targets.map(function (sp) {
      return apiCall('GET', '/api/filesync/spaces/' + encodeURIComponent(str(sp.id)) + '/holds');
    }));

    results.forEach(function (res, idx) {
      var sp = targets[idx];
      if (res.ok && res.data) {
        var list = Array.isArray(res.data.holds) ? res.data.holds : [];
        list.forEach(function (h) {
          if (!isPlainObject(h)) return;
          var copy = {};
          Object.keys(h).forEach(function (k) { copy[k] = h[k]; });
          copy.spaceId = str(sp.id);
          copy.spaceName = str(sp.name) || str(sp.id);
          holds.push(copy);
        });
      } else {
        var msg = errorText(res);
        if (/only available in server mode/i.test(msg)) {
          holdsNote = msg;
        } else if (res.status === 400 || res.status === 404) {
          // FileSync not registered or holds unavailable in this deployment.
        } else {
          holdErrors.push(msg);
        }
      }
    });

    return {
      spaces: spaces,
      spacesErr: spacesErr,
      holds: holds,
      holdErr: holdErrors.length ? holdErrors[0] : '',
      holdsNote: holdsNote
    };
  }

  function normalizeSpaces(list) {
    if (!Array.isArray(list)) return [];
    return list.filter(isPlainObject).map(function (s) {
      var id = s.share_id || s.id || '';
      return {
        raw: s,
        id: str(id),
        share_id: str(id),
        name: str(s.name) || str(id),
        path: str(s.path),
        owner: str(s.owner),
        role: str(s.role)
      };
    });
  }

  async function loadOverview() {
    var o = st.overview;
    o.loading = true;
    o.req += 1;
    var req = o.req;
    var seq = st.seq;
    if (isTabAlive('overview')) renderOverview();

    var pStatus = apiCall('GET', '/api/core/status');
    var pClients = apiCall('GET', '/api/filesync/known-clients');
    var pShares = apiCall('GET', '/api/filebrowser/shares');
    var pHolds = fetchSpacesAndHolds();

    var results = await Promise.all([pStatus, pClients, pShares, pHolds]);
    if (req !== o.req) return;

    var statusRes = results[0];
    var clientsRes = results[1];
    var sharesRes = results[2];
    var holdData = results[3];

    if (statusRes.ok && statusRes.data) {
      o.framework = str(statusRes.data.framework);
      o.apps = Array.isArray(statusRes.data.apps) ? statusRes.data.apps : [];
      o.statusErr = '';
      o.statusLoaded = true;
    } else {
      o.statusErr = errorText(statusRes);
      o.statusLoaded = false;
    }

    if (clientsRes.ok && clientsRes.data) {
      o.clients = Array.isArray(clientsRes.data.clients) ? clientsRes.data.clients : [];
      o.clientsMode = str(clientsRes.data.mode);
      o.clientsNote = str(clientsRes.data.note);
      o.clientsErr = '';
    } else {
      o.clientsErr = errorText(clientsRes);
    }

    if (sharesRes.ok && sharesRes.data) {
      o.shares = Array.isArray(sharesRes.data.shares) ? sharesRes.data.shares : [];
      o.sharesErr = '';
    } else {
      o.sharesErr = errorText(sharesRes);
    }

    o.spaces = holdData.spaces || [];
    o.holds = holdData.holds || [];
    o.spacesErr = holdData.spacesErr || '';
    o.holdErr = holdData.holdErr || '';
    if (holdData.holdsNote) o.clientsNote = o.clientsNote || holdData.holdsNote;

    o.loaded = true;
    o.loading = false;

    if (st.seq === seq && isTabAlive('overview')) renderOverview();
    updateOpsBarMarks();
  }

  async function appOp(name, op, btn) {
    if (['start', 'stop', 'restart'].indexOf(op) === -1) return;
    var key = 'app:' + name + ':' + op;
    var res = await pendingCall(key, btn, function () {
      return apiCall('POST', '/api/core/apps/' + encodeURIComponent(name) + '/' + op);
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      var past = op === 'start' ? 'started' : op === 'stop' ? 'stopped' : 'restarted';
      toast(name + ' ' + past);
    } else {
      toast(res.error, 'err');
    }
    if (isTabAlive('overview')) await loadOverview();
  }

  async function clientOp(fp, op, btn, client) {
    if (!fp) return;
    var key = 'client:' + fp + ':' + op;
    var path = '/api/filesync/known-clients/' + encodeURIComponent(fp);
    var res = await pendingCall(key, btn, function () {
      if (op === 'approve') return apiCall('POST', path + '/approve', {});
      if (op === 'reject') return apiCall('POST', path + '/reject', {});
      if (op === 'approve-resync') return apiCall('POST', path + '/approve-resync', {});
      if (op === 'delete') return apiCall('DELETE', path);
      return Promise.resolve({ ok: false, skipped: true });
    });
    if (!res || res.skipped) return;
    var label = (client && (client.label || client.node_id)) || shortFp(fp);
    if (res.ok) {
      if (op === 'approve') toast(label + ' approved');
      else if (op === 'approve-resync') toast('Resync approved · ' + label);
      else if (op === 'reject') toast(label + ' rejected', 'warn');
      else toast(label + ' removed');
      notifyAttentionChanged();
      await refreshCurrentData();
    } else {
      toast(res.error, 'err');
    }
  }

  async function clientLabelOp(fp, client, btn) {
    if (!fp) return;
    var key = 'client:' + fp + ':label';
    if (isBusy(key)) return;
    var val = await askPrompt({
      title: 'Label client',
      label: 'Client label',
      value: (client && client.label) || '',
      placeholder: 'e.g. studio-laptop',
      confirmLabel: 'Save label',
      allowEmpty: true,
      hint: 'Used to identify this client in Operations and logs. Leave blank to clear the label.'
    });
    if (val == null) return;
    var res = await pendingCall(key, btn, function () {
      return apiCall('POST', '/api/filesync/known-clients/' + encodeURIComponent(fp) + '/label', { label: val });
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('Client label saved');
      notifyAttentionChanged();
      await refreshCurrentData();
    } else {
      toast(res.error, 'err');
    }
  }

  async function clientDeleteOp(fp, client, btn) {
    if (!fp) return;
    var label = (client && (client.label || client.node_id)) || shortFp(fp);
    var ok = await askConfirm({
      title: 'Remove known client?',
      body: 'Remove <code>' + esc(label) + '</code> from the known-clients list? The client will need approval again if it reconnects.',
      confirmLabel: 'Remove client',
      danger: true
    });
    if (!ok) return;
    await clientOp(fp, 'delete', btn, client);
  }

  function findHold(spaceId, holdId) {
    var lists = [st.overview.holds, st.security.holds];
    for (var i = 0; i < lists.length; i++) {
      var list = Array.isArray(lists[i]) ? lists[i] : [];
      for (var j = 0; j < list.length; j++) {
        var h = list[j];
        if (str(h.hold_id) !== str(holdId)) continue;
        var sid = str(h.spaceId || h.share_id);
        if (!spaceId || sid === str(spaceId)) return h;
      }
    }
    return null;
  }

  async function holdOp(spaceId, holdId, decision, btn) {
    if (!spaceId || !holdId) return;
    if (decision !== 'confirm' && decision !== 'discard') return;
    var hold = findHold(spaceId, holdId);
    var label = hold ? holdLabel(hold) : holdId;
    var count = hold ? holdCount(hold) : 0;
    var space = hold ? holdSpaceLabel(hold) : spaceId;
    var ok = await askConfirm(decision === 'confirm'
      ? {
          title: 'Confirm delete?',
          body: 'Confirm the held deletion for <code>' + esc(label) + '</code>' + (count ? ' (' + esc(String(count)) + ' ' + (count === 1 ? 'path' : 'paths') + ')' : '') + ' in <code>' + esc(space) + '</code>? The held paths will be deleted.',
          confirmLabel: 'Confirm delete',
          danger: true
        }
      : {
          title: 'Release delete hold?',
          body: 'Release the delete hold for <code>' + esc(label) + '</code> in <code>' + esc(space) + '</code>? The held deletion will be discarded and the files will stay in place.',
          confirmLabel: 'Release hold'
        });
    if (!ok) return;

    var key = 'hold:' + spaceId + ':' + holdId + ':' + decision;
    var res = await pendingCall(key, btn, function () {
      return apiCall('POST', '/api/filesync/spaces/' + encodeURIComponent(spaceId) + '/holds/' + encodeURIComponent(holdId), { decision: decision });
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast(decision === 'confirm' ? 'Delete confirmed · held paths purged' : 'Delete hold released');
      notifyAttentionChanged();
      await refreshCurrentData();
    } else {
      toast(res.error, 'err');
    }
  }

  async function shareRevokeOp(token, btn) {
    if (!token) return;
    var share = (st.overview.shares || []).find(function (s) { return str(s.token) === str(token); });
    if (share && !canManageShareLink(share)) {
      toast('You do not have permission to revoke this share link.', 'err');
      return;
    }
    var name = share ? (share.name || share.path || token) : token;
    var ok = await askConfirm({
      title: 'Revoke share link?',
      body: 'Revoke the public link for <code>' + esc(name) + '</code>? Anyone using this link will lose access immediately.',
      confirmLabel: 'Revoke link',
      danger: true
    });
    if (!ok) return;
    var key = 'share:' + token + ':revoke';
    var res = await pendingCall(key, btn, function () {
      return apiCall('DELETE', '/api/filebrowser/share?token=' + encodeURIComponent(token));
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('Share link revoked');
      if (isTabAlive('overview')) await loadOverview();
    } else {
      toast(res.error, 'err');
    }
  }

  async function copyAppConfig(name) {
    var app = (st.overview.apps || []).find(function (a) { return str(a.name) === name; });
    if (!app) return;
    var toml = str(app.config_toml);
    if (!toml) { toast('No configuration to copy', 'warn'); return; }
    var ok = await copyText(toml);
    if (!ok) toast('Could not copy configuration', 'err');
  }

  async function refreshCurrentData() {
    if (securitySurfaceAlive()) return loadSecurity();
    if (isTabAlive('overview')) return loadOverview();
    return Promise.resolve();
  }

  /* ==========================================================================
     Events ledger
     ========================================================================== */
  function eventName(ev) {
    return str((ev && (ev.name || ev.topic || ev.group)) || '(event)');
  }

  function eventGroup(ev) {
    if (ev && ev.group) return str(ev.group);
    var n = eventName(ev);
    var i = n.indexOf('.');
    return i > 0 ? n.slice(0, i) : n;
  }

  function eventTime(ev) {
    if (ev && ev.time) return str(ev.time);
    if (ev && ev.ts != null) return fmtClock(ev.ts);
    return '—';
  }

  function eventKey(ev) {
    if (ev && ev.id != null && String(ev.id) !== '') return String(ev.id);
    return str((ev && ev.ts) || '') + ':' + eventName(ev);
  }

  function topicDotClass(group) {
    var g = str(group).toLowerCase().replace(/[^a-z0-9_-]/g, '');
    return g ? 't-' + g : '';
  }

  function fmtPayloadValue(v) {
    if (v === null) return 'null';
    if (v === undefined) return 'undefined';
    if (typeof v === 'string') return v;
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    if (Array.isArray(v)) {
      if (!v.length) return '[]';
      if (v.length <= 3) {
        return v.map(fmtPayloadValue).join(', ');
      }
      return v.length + ' items';
    }
    if (typeof v === 'object') {
      try {
        var s = JSON.stringify(v);
        return s.length > 70 ? s.slice(0, 67) + '…' : s;
      } catch (e) {
        return '[object]';
      }
    }
    return String(v);
  }

  function hasKey(p, k) {
    return Object.prototype.hasOwnProperty.call(p, k) && p[k] !== undefined && p[k] !== null;
  }

  function summarizeEvent(ev) {
    var name = eventName(ev);
    var payload = ev ? ev.payload : null;
    if (typeof BH.summarizeEvent === 'function') {
      try {
        var shared = BH.summarizeEvent(name, payload);
        if (shared !== undefined && shared !== null) return String(shared);
      } catch (e) { /* fall back below */ }
    }
    if (payload === null || payload === undefined) return '';
    if (typeof payload !== 'object') return String(payload);
    if (Array.isArray(payload)) return fmtPayloadValue(payload);
    var keys = Object.keys(payload);
    if (!keys.length) return '';
    return keys.slice(0, 4).map(function (k) {
      return k + ' ' + fmtPayloadValue(payload[k]);
    }).join(' · ');
  }

  function fmtBytes(b) {
    if (typeof BH.fmtBytes === 'function') {
      try { return BH.fmtBytes(Number(b) || 0); } catch (e) { /* fall through */ }
    }
    var n = Number(b) || 0;
    if (n < 1024) return Math.round(n) + ' B';
    var units = ['KB', 'MB', 'GB', 'TB'];
    var v = n / 1024;
    var i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
    return (v >= 100 ? String(Math.round(v)) : v.toFixed(1).replace(/\.0$/, '')) + ' ' + units[i];
  }

  function jsonHtml(payload) {
    var raw;
    try {
      raw = JSON.stringify(payload === undefined ? null : payload, null, 2);
      if (raw === undefined) raw = 'null';
    } catch (e) {
      raw = String(payload);
    }
    var re = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;
    var out = '';
    var last = 0;
    var m;
    while ((m = re.exec(raw)) !== null) {
      out += esc(raw.slice(last, m.index));
      var cls = 'jn';
      if (/^"/.test(m[0])) cls = /:$/.test(m[0]) ? 'jk' : 'js';
      else if (/^(true|false|null)$/.test(m[0])) cls = 'jb';
      out += '<span class="' + cls + '">' + esc(m[0]) + '</span>';
      last = re.lastIndex;
    }
    out += esc(raw.slice(last));
    return out;
  }

  function eventsList() {
    if (BH.events && Array.isArray(BH.events.list)) return BH.events.list;
    return [];
  }

  function eventsBufferLen() {
    if (BH.events && Array.isArray(BH.events.buffer)) return BH.events.buffer.length;
    return 0;
  }

  function eventsLive() {
    if (!BH.events) return false;
    if (typeof BH.events.live === 'boolean') return BH.events.live;
    return true;
  }

  function eventsConnected() {
    if (!BH.events) return false;
    if (typeof BH.events.connected === 'boolean') return BH.events.connected;
    return true;
  }

  function eventTopics(list) {
    var counts = {};
    list.forEach(function (ev) {
      var g = eventGroup(ev);
      counts[g] = (counts[g] || 0) + 1;
    });
    var topics = Object.keys(counts).sort();
    if (st.events.topic !== 'all' && topics.indexOf(st.events.topic) === -1) topics.push(st.events.topic);
    return { counts: counts, topics: topics };
  }

  function eventChipsHtml() {
    var list = eventsList();
    var info = eventTopics(list);
    var chips = [
      '<button class="chip" type="button" data-ops-action="ev-topic" data-topic="all" aria-pressed="' + (st.events.topic === 'all') + '">All<span class="n">' + list.length + '</span></button>'
    ];
    info.topics.forEach(function (topic) {
      var cls = topicDotClass(topic);
      chips.push('<button class="chip" type="button" data-ops-action="ev-topic" data-topic="' + esc(topic) + '" aria-pressed="' + (st.events.topic === topic) + '">' +
        '<i class="tdot' + (cls ? ' ' + cls : '') + '"></i>' + esc(topic) +
        '<span class="n">' + (info.counts[topic] || 0) + '</span></button>');
    });
    return chips.join('');
  }

  function eventLiveControlsHtml() {
    var live = eventsLive();
    var buf = eventsBufferLen();
    return '<button class="ls-btn paused" type="button" data-ops-action="ev-live" data-live="0" aria-pressed="' + (!live) + '" title="Pause event stream">' + ic('pause') + 'Paused</button>' +
      '<button class="ls-btn live" type="button" data-ops-action="ev-live" data-live="1" aria-pressed="' + live + '" title="Go live — deliver buffered events">' +
        '<i class="dot ' + (live ? 'live pulse' : 'off') + '"></i>Live' +
        (!live && buf ? '<span class="ls-buf">+' + buf + '</span>' : '') +
      '</button>';
  }

  function eventsFiltered(list) {
    var counts = {};
    list.forEach(function (ev) {
      var g = eventGroup(ev);
      counts[g] = (counts[g] || 0) + 1;
    });
    var q = st.events.search.trim().toLowerCase();
    var tokens = q ? q.split(/\s+/) : [];
    var shown = list.filter(function (ev) {
      if (st.events.topic !== 'all' && eventGroup(ev) !== st.events.topic) return false;
      if (!tokens.length) return true;
      var hay = eventName(ev) + ' ' + eventGroup(ev) + ' ' + summarizeEvent(ev) + ' ' + eventTime(ev) + ' ' + safeJson(ev.payload);
      hay = hay.toLowerCase();
      return tokens.every(function (tk) { return hay.indexOf(tk) !== -1; });
    });
    return { counts: counts, shown: shown, filtered: st.events.topic !== 'all' || tokens.length > 0 };
  }

  function safeJson(v) {
    try { return JSON.stringify(v === undefined ? null : v); } catch (e) { return ''; }
  }

  function eventRowHtml(ev) {
    var key = eventKey(ev);
    var open = st.events.open.has(key);
    var name = eventName(ev);
    var group = eventGroup(ev);
    var cls = topicDotClass(group);
    var summary = summarizeEvent(ev);
    var html = '<div class="ev-item' + (open ? ' open' : '') + '">' +
      '<button class="ev-row" type="button" data-ops-action="ev-toggle" data-id="' + esc(key) + '" aria-expanded="' + open + '">' +
        '<span class="ev-time" title="' + esc(name) + '">' + esc(eventTime(ev)) + '</span>' +
        '<span class="ev-topic"><i class="tdot' + (cls ? ' ' + cls : '') + '"></i>' + esc(group) + '</span>' +
        '<span class="ev-name"><span>' + esc(name) + '</span></span>' +
        '<span class="ev-sum">' + esc(summary) + '</span>' +
        ic('chevR', 'chev') +
      '</button>';
    if (open) {
      html += '<div class="ev-body"><div class="ev-body-in">' +
        '<div class="ev-body-head"><span class="cap">Payload</span>' +
          '<button class="tt" type="button" data-ops-action="ev-copy" data-id="' + esc(key) + '">' + ic('copy', 'ico-inline') + 'Copy JSON</button>' +
        '</div>' +
        '<pre class="json">' + jsonHtml(ev.payload) + '</pre>' +
      '</div></div>';
    }
    html += '</div>';
    return html;
  }

  function eventsListHtml() {
    var list = eventsList();
    var r = eventsFiltered(list);
    var evStore = BH.events || {};
    if (!list.length) {
      if (evStore.historyLoading) {
        return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
          emptyHtml('refresh', 'Loading event history…', 'Fetching events from the last 24 hours.') + '</div>';
      }
      if (evStore.historyError) {
        return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
          emptyHtml('alert', 'Could not load event history.', evStore.historyError + ' Live events still stream here.',
            '<button class="btn btn-secondary sm" type="button" data-ops-action="ev-history-retry">' + ic('refresh') + 'Retry history</button>') + '</div>';
      }
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
        emptyHtml('events', 'No events yet.', evStore.historyLoaded
          ? 'No events were recorded in the last 24 hours. New events appear here as they happen.'
          : 'The ledger shows real events from the server as they happen.') + '</div>';
    }
    var notice = evStore.historyError
      ? '<div style="padding:8px 2px 0">' + errNoteHtml('Event history: ' + evStore.historyError, 'Retry', 'ev-history-retry') + '</div>'
      : '';
    if (!r.shown.length) {
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' + notice +
        '<div class="empty">' + ic('search') + '<b>No events match these filters.</b><span>Try another topic or clear the search.</span>' +
        '<div class="row"><button class="btn btn-secondary sm" type="button" data-ops-action="ev-clear">Clear filters</button></div></div></div>';
    }
    return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' + notice +
      r.shown.map(eventRowHtml).join('') + '</div>';
  }

  function eventsFootHtml() {
    var list = eventsList();
    var r = eventsFiltered(list);
    var live = eventsLive();
    var connected = eventsConnected();
    var buf = eventsBufferLen();
    var evStore = BH.events || {};
    var stateText;
    if (!live) stateText = 'paused' + (buf ? ' · ' + buf + ' buffered' : '');
    else stateText = connected ? 'streaming' : 'connecting…';
    var out = '<span class="mono">Showing ' + r.shown.length + ' of ' + list.length + '</span><span>·</span><span>Newest first</span>';
    if (r.filtered && r.shown.length) out += '<button class="tt" type="button" data-ops-action="ev-clear">Clear filters</button>';
    if (evStore.olderError) out += '<span class="set-err" role="alert">' + esc(evStore.olderError) + '</span>';
    if (evStore.historyLoaded) {
      if (evStore.loadingOlder) {
        out += '<button class="btn btn-secondary sm" type="button" disabled>' + ic('refresh') + 'Loading older…</button>';
      } else if (!evStore.reachedBeginning) {
        out += '<button class="btn btn-secondary sm" type="button" data-ops-action="ev-load-older">' + ic('chevD') + esc(evStore.olderError ? 'Retry older' : 'Load older') + '</button>';
      } else if (list.length) {
        out += '<span class="sl-end">Beginning of retained logs</span>';
      }
    } else if (evStore.historyLoading) {
      out += '<span class="sl-end">Loading history…</span>';
    } else if (evStore.historyError) {
      out += '<button class="btn btn-secondary sm" type="button" data-ops-action="ev-history-retry">' + ic('refresh') + 'Retry history</button>';
    }
    out += '<span style="margin-left:auto" class="mono">' + esc(stateText) + '</span>';
    return out;
  }

  /* ---------- Server log view ---------- */

  function fmtLogStamp(ms) {
    var t = toMs(ms);
    if (!isFinite(t)) return '—';
    var d = new Date(t);
    if (isNaN(d.getTime())) return '—';
    var now = new Date();
    var clock = pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
    if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()) return clock;
    return MONTHS[d.getMonth()] + ' ' + d.getDate() + ' ' + clock;
  }

  function fmtLogTitle(ms) {
    var t = toMs(ms);
    if (!isFinite(t)) return '';
    try {
      var d = new Date(t);
      return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
    } catch (e) { return fmtAbs(ms); }
  }

  function serverLevelClass(level) {
    var lv = str(level).toLowerCase();
    if (lv === 'error' || lv === 'warn' || lv === 'info' || lv === 'debug' || lv === 'trace') return lv;
    return 'other';
  }

  function normalizeServerLine(raw) {
    if (!isPlainObject(raw)) return null;
    var sl = st.events.server;
    sl.seq += 1;
    var ts = toMs(raw.ts);
    var level = str(raw.level).trim().toLowerCase() || 'info';
    var target = str(raw.target);
    var message = str(raw.message);
    var rawText = raw.raw != null ? String(raw.raw) : '';
    return {
      key: 'sl-' + sl.seq,
      ts: ts,
      level: level,
      levelLabel: level.toUpperCase(),
      target: target,
      message: message,
      raw: rawText,
      _hay: (fmtLogStamp(ts) + ' ' + level + ' ' + target + ' ' + message + ' ' + rawText).toLowerCase()
    };
  }

  function serverLineSig(line) {
    return [line.ts, line.level, line.target, line.raw || line.message].join('\u0000');
  }

  function serverLogChipsHtml() {
    var sl = st.events.server;
    var counts = {};
    var levels = [];
    sl.lines.forEach(function (line) {
      var lv = line.level || 'info';
      if (!Object.prototype.hasOwnProperty.call(counts, lv)) {
        counts[lv] = 0;
        levels.push(lv);
      }
      counts[lv] += 1;
    });
    var order = ['error', 'warn', 'info', 'debug', 'trace'];
    levels.sort(function (a, b) {
      var ia = order.indexOf(a); if (ia === -1) ia = 99;
      var ib = order.indexOf(b); if (ib === -1) ib = 99;
      if (ia !== ib) return ia - ib;
      return a.localeCompare(b);
    });
    if (sl.level !== 'all' && levels.indexOf(sl.level) === -1) levels.push(sl.level);
    var chips = ['<button class="chip" type="button" data-ops-action="srv-level" data-level="all" aria-pressed="' + (sl.level === 'all') + '">All<span class="n">' + sl.lines.length + '</span></button>'];
    levels.forEach(function (lv) {
      chips.push('<button class="chip" type="button" data-ops-action="srv-level" data-level="' + esc(lv) + '" aria-pressed="' + (sl.level === lv) + '">' +
        esc(lv.toUpperCase()) + '<span class="n">' + (counts[lv] || 0) + '</span></button>');
    });
    return chips.join('');
  }

  function serverLogFiltered() {
    var sl = st.events.server;
    var q = sl.search.trim().toLowerCase();
    var tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    var shown = sl.lines.filter(function (line) {
      if (sl.level !== 'all' && line.level !== sl.level) return false;
      if (!tokens.length) return true;
      return tokens.every(function (tk) { return line._hay.indexOf(tk) !== -1; });
    });
    return { shown: shown, filtered: sl.level !== 'all' || tokens.length > 0 };
  }

  function serverLogRowHtml(line) {
    var sl = st.events.server;
    var open = sl.open.has(line.key);
    var hasRaw = !!(line.raw && line.raw.trim());
    var lvlCls = serverLevelClass(line.level);
    var html = '<div class="ev-item' + (open ? ' open' : '') + '">' +
      '<button class="sl-row" type="button" data-ops-action="sl-toggle" data-key="' + esc(line.key) + '" aria-expanded="' + open + '">' +
        '<span class="sl-time" title="' + esc(fmtLogTitle(line.ts)) + '">' + esc(fmtLogStamp(line.ts)) + '</span>' +
        '<span class="sl-lvl ' + esc(lvlCls) + '">' + esc(line.levelLabel) + '</span>' +
        '<span class="sl-target" title="' + esc(line.target) + '">' + (line.target ? esc(line.target) : '<span class="dex">—</span>') + '</span>' +
        '<span class="sl-msg" title="' + esc(line.message) + '">' + esc(line.message || '—') + '</span>' +
        (hasRaw ? ic('chevR', 'chev') : '<span></span>') +
      '</button>';
    if (open && hasRaw) {
      html += '<div class="sl-body"><div class="sl-body-in">' +
        '<div class="sl-body-head"><span class="cap">Raw log line</span>' +
          '<button class="tt" type="button" data-ops-action="sl-copy" data-key="' + esc(line.key) + '">' + ic('copy', 'ico-inline') + 'Copy line</button>' +
        '</div>' +
        '<pre class="sl-raw">' + esc(line.raw || line.message) + '</pre>' +
      '</div></div>';
    }
    html += '</div>';
    return html;
  }

  function serverLogListHtml() {
    var sl = st.events.server;
    if (sl.loading && !sl.lines.length) {
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
        emptyHtml('refresh', 'Loading server log…', 'Reading server log files from the last 24 hours.') + '</div>';
    }
    if (sl.error && !sl.lines.length) {
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
        emptyHtml('alert', 'Could not load the server log.', sl.error,
          '<button class="btn btn-secondary sm" type="button" data-ops-action="srv-retry">' + ic('refresh') + 'Retry</button>') + '</div>';
    }
    if (!sl.lines.length) {
      var msg = sl.loaded
        ? 'Server log lines appear here as the framework writes them.'
        : 'Loading server log…';
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
        emptyHtml(sl.loaded ? 'terminal' : 'refresh', sl.loaded ? 'No server log lines yet.' : 'Loading server log…', msg) + '</div>';
    }
    var r = serverLogFiltered();
    if (!r.shown.length) {
      return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
        '<div class="empty">' + ic('search') + '<b>No log lines match these filters.</b><span>Try another level or clear the search.</span>' +
        '<div class="row"><button class="btn btn-secondary sm" type="button" data-ops-action="srv-clear">Clear filters</button></div></div></div>';
    }
    return '<div class="ev-list ev-full" style="border-top:1px solid var(--line)">' +
      r.shown.map(serverLogRowHtml).join('') + '</div>';
  }

  function serverLogFootHtml() {
    var sl = st.events.server;
    var r = serverLogFiltered();
    var out = '<span class="mono">Showing ' + r.shown.length + ' of ' + sl.lines.length + '</span><span>·</span><span>Newest first</span>';
    if (r.filtered && r.shown.length) out += '<button class="tt" type="button" data-ops-action="srv-clear">Clear filters</button>';
    if (sl.loadingOlder) {
      out += '<button class="btn btn-secondary sm" type="button" disabled>' + ic('refresh') + 'Loading older…</button>';
    } else if (sl.loaded && !sl.reachedBeginning) {
      out += '<button class="btn btn-secondary sm" type="button" data-ops-action="srv-load-older">' + ic('chevD') + esc(sl.olderError ? 'Retry older' : 'Load older') + '</button>';
    } else if (sl.loaded && sl.reachedBeginning && sl.lines.length) {
      out += '<span class="sl-end">Beginning of retained logs</span>';
    } else if (sl.loading) {
      out += '<span class="sl-end">Loading…</span>';
    }
    if (sl.olderError) out += '<span class="set-err" role="alert">' + esc(sl.olderError) + '</span>';
    return out;
  }

  function serverLogPanelHtml() {
    var sl = st.events.server;
    var chips = '<div class="chips" id="opsSrvChips" role="group" aria-label="Filter server log by level">' + serverLogChipsHtml() + '</div>';
    var search = '<label class="search ev-search">' + ic('search') +
      '<input id="srvSearch" type="search" data-ops-field="srv-search" placeholder="Search server log…" aria-label="Search server log by level, target or message" value="' + esc(sl.search) + '" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>';
    var refresh = '<button class="btn btn-secondary sm" type="button" id="srvRefresh" data-ops-action="srv-refresh"' + (sl.loading ? ' disabled' : '') + '>' + ic('refresh') + esc(sl.loading ? 'Loading…' : 'Refresh') + '</button>';
    var filterbar = '<div class="filterbar">' + chips + '<div class="fb-r">' + search + refresh + '</div></div>';
    var head = '<div class="sl-head" aria-hidden="true"><span>Time</span><span>Level</span><span class="hide-sm">Target</span><span>Message</span><span></span></div>';
    return filterbar +
      '<section class="block" aria-label="Server log">' + head +
        '<div id="opsSrvList">' + serverLogListHtml() + '</div>' +
        '<div id="opsSrvFoot" class="ev-foot">' + serverLogFootHtml() + '</div>' +
      '</section>';
  }

  function eventsSourceTabsHtml() {
    var src = st.events.source === 'server' ? 'server' : 'events';
    var sl = st.events.server;
    var slCount = sl.loaded ? String(sl.lines.length) : (sl.loading ? '…' : '—');
    return '<div class="tabs ev-src-tabs" id="evSrcTabs" role="tablist" aria-label="Log source">' +
      '<button class="tab" type="button" role="tab" id="evs-tab-events" data-ops-action="ev-source" data-source="events" aria-selected="' + (src === 'events') + '" aria-controls="evSrcPanel" tabindex="' + (src === 'events' ? '0' : '-1') + '">Events<span class="n" id="evSrcCount-events">' + eventsList().length + '</span></button>' +
      '<button class="tab" type="button" role="tab" id="evs-tab-server" data-ops-action="ev-source" data-source="server" aria-selected="' + (src === 'server') + '" aria-controls="evSrcPanel" tabindex="' + (src === 'server' ? '0' : '-1') + '">Server log<span class="n" id="evSrcCount-server">' + esc(slCount) + '</span></button>' +
    '</div>';
  }

  function eventsBusPanelHtml() {
    var chips = '<div class="chips" id="opsEvChips" role="group" aria-label="Filter by topic">' + eventChipsHtml() + '</div>';
    var search =
      '<label class="search ev-search">' + ic('search') +
      '<input id="evSearch" type="search" data-ops-field="ev-search" placeholder="Search events…" aria-label="Filter events by topic, client or payload" value="' + esc(st.events.search) + '" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>';
    var liveControls = '<div class="live-seg" id="opsEvLive" role="group" aria-label="Event stream">' + eventLiveControlsHtml() + '</div>';
    var filterbar =
      '<div class="filterbar">' + chips +
        '<div class="fb-r">' + search + liveControls + '</div>' +
      '</div>';
    var head =
      '<div class="ev-head ev-head-full" aria-hidden="true"><span>Time</span><span>Topic</span><span>Event</span><span class="hide-sm">Summary</span><span></span></div>';
    return filterbar +
      '<section class="block" aria-label="Event ledger">' + head +
        '<div id="opsEvList">' + eventsListHtml() + '</div>' +
        '<div id="opsEvFoot" class="ev-foot">' + eventsFootHtml() + '</div>' +
      '</section>';
  }

  function eventsHtml() {
    var src = st.events.source === 'server' ? 'server' : 'events';
    return '<div class="view-inner view-enter ops-events">' + eventsSourceTabsHtml() +
      '<div class="ev-src-panel" id="evSrcPanel" role="tabpanel" aria-labelledby="evs-tab-' + src + '">' +
        (src === 'server' ? serverLogPanelHtml() : eventsBusPanelHtml()) +
      '</div></div>';
  }

  function ensureEventsHistoryLoaded() {
    if (!BH.events || typeof BH.events.loadHistory !== 'function') return;
    var ev = BH.events;
    if (!ev.historyLoaded && !ev.historyLoading && !ev.historyError && !ev.historyAttempted) {
      try { ev.loadHistory(); } catch (e) { /* ignore */ }
    }
  }

  function ensureServerLogLoaded() {
    var sl = st.events.server;
    if (sl.loaded || sl.loading || sl.error) return;
    loadServerLog({ reset: false });
  }

  function renderEvents() {
    if (!isTabAlive('events')) return;
    if (st.events.source !== 'server' && st.events.source !== 'events') st.events.source = 'events';
    var host = document.getElementById('opsContent');
    if (!host) return;
    host.innerHTML = eventsHtml();
    updateOpsBarMarks();
    if (st.events.source === 'server') ensureServerLogLoaded();
    else ensureEventsHistoryLoaded();
  }

  function updateEventChips() {
    var el = document.getElementById('opsEvChips');
    if (!el) return;
    var active = document.activeElement;
    var focusedTopic = null;
    if (active && el.contains(active) && active.getAttribute && active.getAttribute('data-topic') != null) {
      focusedTopic = active.getAttribute('data-topic');
    }
    el.innerHTML = eventChipsHtml();
    if (focusedTopic != null) {
      var buttons = el.querySelectorAll('[data-ops-action="ev-topic"]');
      for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute('data-topic') === focusedTopic) {
          try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
          break;
        }
      }
    }
  }

  function updateEventsLiveControls() {
    var el = document.getElementById('opsEvLive');
    if (!el) return;
    var active = document.activeElement;
    var focusedLive = null;
    if (active && el.contains(active) && active.getAttribute && active.getAttribute('data-live') != null) {
      focusedLive = active.getAttribute('data-live');
    }
    el.innerHTML = eventLiveControlsHtml();
    if (focusedLive != null) {
      var buttons = el.querySelectorAll('[data-ops-action="ev-live"]');
      for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute('data-live') === focusedLive) {
          try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
          break;
        }
      }
    }
  }

  function updateEventsSourceTabs() {
    var el = document.getElementById('evSrcTabs');
    if (!el) return;
    var src = st.events.source === 'server' ? 'server' : 'events';
    var c1 = document.getElementById('evSrcCount-events');
    if (c1) c1.textContent = String(eventsList().length);
    var sl = st.events.server;
    var c2 = document.getElementById('evSrcCount-server');
    if (c2) c2.textContent = sl.loaded ? String(sl.lines.length) : (sl.loading ? '…' : '—');
    var tabs = el.querySelectorAll('.tab');
    for (var i = 0; i < tabs.length; i++) {
      var on = tabs[i].getAttribute('data-source') === src;
      tabs[i].setAttribute('aria-selected', String(on));
      tabs[i].setAttribute('tabindex', on ? '0' : '-1');
    }
  }

  function updateEventsResults() {
    var listEl = document.getElementById('opsEvList');
    var footEl = document.getElementById('opsEvFoot');
    if (listEl) listEl.innerHTML = eventsListHtml();
    if (footEl) footEl.innerHTML = eventsFootHtml();
    updateEventsSourceTabs();
  }

  function updateServerLogChips() {
    var el = document.getElementById('opsSrvChips');
    if (!el) return;
    var active = document.activeElement;
    var focusedLevel = null;
    if (active && el.contains(active) && active.getAttribute && active.getAttribute('data-level') != null) {
      focusedLevel = active.getAttribute('data-level');
    }
    el.innerHTML = serverLogChipsHtml();
    if (focusedLevel != null) {
      var buttons = el.querySelectorAll('[data-ops-action="srv-level"]');
      for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute('data-level') === focusedLevel) {
          try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
          break;
        }
      }
    }
  }

  function updateServerLogResults() {
    var listEl = document.getElementById('opsSrvList');
    var footEl = document.getElementById('opsSrvFoot');
    if (listEl) listEl.innerHTML = serverLogListHtml();
    if (footEl) footEl.innerHTML = serverLogFootHtml();
    updateEventsSourceTabs();
  }

  function focusEventsSourceTab(source) {
    var el = document.getElementById('evs-tab-' + source);
    if (el && typeof el.focus === 'function') {
      try { el.focus({ preventScroll: true }); } catch (e) { try { el.focus(); } catch (e2) {} }
    }
  }

  function switchEventsSource(source, focus) {
    var next = source === 'server' ? 'server' : 'events';
    if (st.events.source === next) {
      if (focus) focusEventsSourceTab(next);
      return;
    }
    st.events.source = next;
    renderEvents();
    if (focus) focusEventsSourceTab(next);
  }

  async function loadOlderEventsAction(btn) {
    if (!BH.events || typeof BH.events.loadOlder !== 'function') return;
    if (btn) btn.disabled = true;
    var res = await BH.events.loadOlder();
    if (res && res.ok === false && res.error) toast('Could not load older events: ' + res.error, 'err');
    if (st.active && st.tab === 'events' && st.events.source !== 'server') {
      var b = document.querySelector('#opsEvFoot [data-ops-action="ev-load-older"]');
      if (b && typeof b.focus === 'function') {
        try { b.focus({ preventScroll: true }); } catch (e) {}
      }
    }
  }

  async function retryEventsHistory() {
    if (!BH.events || typeof BH.events.loadHistory !== 'function') return;
    if (BH.events.historyLoading) return;
    var res = await BH.events.loadHistory();
    if (res && res.ok === false && res.error) toast('Could not load event history: ' + res.error, 'err');
  }

  /* ---------- Server log loading ---------- */

  function appendServerLines(rawLines) {
    var sl = st.events.server;
    if (!(sl._seen instanceof Set)) sl._seen = new Set(sl.lines.map(serverLineSig));
    var added = 0;
    for (var i = 0; i < rawLines.length; i++) {
      var line = normalizeServerLine(rawLines[i]);
      if (!line) continue;
      var sig = serverLineSig(line);
      if (sl._seen.has(sig)) continue;
      sl._seen.add(sig);
      sl.lines.push(line);
      added++;
    }
    return added;
  }

  async function loadServerLog(opts) {
    opts = opts || {};
    var sl = st.events.server;
    if (sl.loading) return;
    if (opts.reset) {
      sl.req += 1;
      sl.loaded = false;
      sl.error = '';
      sl.lines = [];
      sl.hasMore = false;
      sl.nextCursor = null;
      sl.reachedBeginning = false;
      sl.loadingOlder = false;
      sl.olderError = '';
      sl.open.clear();
      sl._seen = new Set();
    }
    sl.loading = true;
    sl.error = '';
    sl.req += 1;
    var seq = sl.req;
    if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
    else updateEventsSourceTabs();
    var since = Date.now() - 24 * 60 * 60 * 1000;
    var url = '/api/core/logs/server?since=' + encodeURIComponent(String(since)) + '&limit=1000';
    var res = await apiCall('GET', url);
    if (seq !== sl.req) return;
    sl.loading = false;
    if (!res || !res.ok) {
      sl.loaded = false;
      sl.error = (res && res.error) ? String(res.error) : 'Could not load the server log.';
      if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
      else updateEventsSourceTabs();
      return;
    }
    var data = (res.data && typeof res.data === 'object') ? res.data : {};
    var rawLines = Array.isArray(data.lines) ? data.lines : [];
    var lines = [];
    for (var i = 0; i < rawLines.length; i++) {
      var line = normalizeServerLine(rawLines[i]);
      if (line) lines.push(line);
    }
    sl.lines = lines;
    sl._seen = new Set(lines.map(serverLineSig));
    sl.hasMore = !!data.has_more;
    sl.nextCursor = data.next_cursor !== undefined && data.next_cursor !== null && data.next_cursor !== ''
      ? String(data.next_cursor)
      : null;
    sl.reachedBeginning = false;
    sl.loaded = true;
    sl.error = '';
    sl.loadingOlder = false;
    sl.olderError = '';
    if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
    else updateEventsSourceTabs();
  }

  async function loadOlderServerLog() {
    var sl = st.events.server;
    if (!sl.loaded || sl.loading || sl.loadingOlder || sl.reachedBeginning) return;
    sl.loadingOlder = true;
    sl.olderError = '';
    var req = sl.req;
    if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
    var url;
    if (sl.nextCursor) {
      url = '/api/core/logs/server?before=' + encodeURIComponent(sl.nextCursor) + '&limit=500';
    } else {
      url = '/api/core/logs/server?limit=1000';
    }
    var res = await apiCall('GET', url);
    if (req !== sl.req) return;
    sl.loadingOlder = false;
    if (!res || !res.ok) {
      sl.olderError = (res && res.error) ? String(res.error) : 'Could not load older log lines.';
      if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
      return;
    }
    var data = (res.data && typeof res.data === 'object') ? res.data : {};
    var rawLines = Array.isArray(data.lines) ? data.lines : [];
    appendServerLines(rawLines);
    sl.hasMore = !!data.has_more;
    sl.nextCursor = data.next_cursor !== undefined && data.next_cursor !== null && data.next_cursor !== ''
      ? String(data.next_cursor)
      : null;
    if (!sl.hasMore) sl.reachedBeginning = true;
    if (sl.hasMore && !sl.nextCursor) {
      sl.hasMore = false;
      sl.reachedBeginning = true;
    }
    if (st.active && st.tab === 'events' && st.events.source === 'server') renderEvents();
    else updateEventsSourceTabs();
  }

  function setServerLevel(level) {
    var sl = st.events.server;
    sl.level = level || 'all';
    updateServerLogChips();
    updateServerLogResults();
    var el = document.getElementById('opsSrvChips');
    if (!el) return;
    var buttons = el.querySelectorAll('[data-ops-action="srv-level"]');
    for (var i = 0; i < buttons.length; i++) {
      if (buttons[i].getAttribute('data-level') === sl.level) {
        try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
        break;
      }
    }
  }

  function clearServerFilters() {
    var sl = st.events.server;
    sl.level = 'all';
    sl.search = '';
    var inp = document.getElementById('srvSearch');
    if (inp) inp.value = '';
    updateServerLogChips();
    updateServerLogResults();
    if (inp) { try { inp.focus({ preventScroll: true }); } catch (e) {} }
  }

  function toggleServerLine(key) {
    if (!key) return;
    var sl = st.events.server;
    if (sl.open.has(key)) sl.open.delete(key);
    else sl.open.add(key);
    var listEl = document.getElementById('opsSrvList');
    if (!listEl) return;
    listEl.innerHTML = serverLogListHtml();
    var btns = listEl.querySelectorAll('[data-ops-action="sl-toggle"]');
    for (var i = 0; i < btns.length; i++) {
      if (btns[i].getAttribute('data-key') === key) {
        try { btns[i].focus({ preventScroll: true }); } catch (e) { try { btns[i].focus(); } catch (e2) {} }
        break;
      }
    }
  }

  function findServerLine(key) {
    var lines = st.events.server.lines;
    for (var i = 0; i < lines.length; i++) {
      if (lines[i].key === key) return lines[i];
    }
    return null;
  }

  async function copyServerLine(key) {
    var line = findServerLine(key);
    if (!line) return;
    var text = line.raw || line.message || '';
    if (!text) return;
    var ok = await copyText(text);
    if (!ok) toast('Could not copy log line', 'err');
  }

  function onEventsStoreChange() {
    if (!st.active) return;
    updateOpsBarMarks();
    if (st.tab !== 'events') return;
    updateEventsSourceTabs();
    if (st.events.source === 'server') return;
    updateEventsLiveControls();
    updateEventChips();
    updateEventsResults();
  }

  function subscribeEvents() {
    unsubscribeEvents();
    if (!BH.events || typeof BH.events.subscribe !== 'function') return;
    try {
      var unsub = BH.events.subscribe(function () { onEventsStoreChange(); });
      if (typeof unsub === 'function') st.events.unsub = unsub;
    } catch (e) { /* ignore */ }
  }

  function unsubscribeEvents() {
    if (st.events.unsub) {
      try { st.events.unsub(); } catch (e) { /* ignore */ }
      st.events.unsub = null;
    }
  }

  function setEventsLive(want) {
    if (!BH.events || typeof BH.events.setLive !== 'function') return;
    try { BH.events.setLive(!!want); } catch (e) { /* ignore */ }
    if (st.tab === 'events') {
      updateEventsLiveControls();
      updateEventChips();
      updateEventsResults();
    }
  }

  function toggleEventExpanded(key) {
    if (!key) return;
    if (st.events.open.has(key)) st.events.open.delete(key);
    else st.events.open.add(key);
    updateEventsResults();
    var listEl = document.getElementById('opsEvList');
    if (listEl) {
      var rows = listEl.querySelectorAll('.ev-row');
      for (var i = 0; i < rows.length; i++) {
        if (rows[i].getAttribute('data-id') === key) {
          try { rows[i].focus({ preventScroll: true }); } catch (e) { rows[i].focus(); }
          break;
        }
      }
    }
  }

  function findEvent(key) {
    var list = eventsList();
    for (var i = 0; i < list.length; i++) {
      if (eventKey(list[i]) === key) return list[i];
    }
    return null;
  }

  async function copyEventJson(key) {
    var ev = findEvent(key);
    if (!ev) return;
    var text = safeJson(ev.payload === undefined ? null : ev.payload);
    if (!text) return;
    try {
      var raw = JSON.stringify(ev.payload === undefined ? null : ev.payload, null, 2);
      if (raw !== undefined) text = raw;
    } catch (e) { /* use compact */ }
    var ok = await copyText(text);
    if (!ok) toast('Could not copy JSON', 'err');
  }

  /* ==========================================================================
     Security — data loading + panels
     ========================================================================== */
  async function loadSecurity() {
    var s = st.security;
    s.loading = true;
    s.req += 1;
    var req = s.req;
    var seq = st.seq;
    if (isTabAlive('security')) renderSecurity();
    else if (isTabAlive('users')) renderUsersGroups();

    var pClients = apiCall('GET', '/api/filesync/known-clients');
    var pUsers = apiCall('GET', '/api/core/users');
    var pGroups = apiCall('GET', '/api/core/groups');
    var pKeys = apiCall('GET', '/api/core/apikeys');
    var pHolds = fetchSpacesAndHolds();
    var results = await Promise.all([pClients, pUsers, pGroups, pKeys, pHolds]);
    if (req !== s.req) return;

    var clientsRes = results[0];
    var usersRes = results[1];
    var groupsRes = results[2];
    var keysRes = results[3];
    var holdData = results[4];

    if (clientsRes.ok && clientsRes.data) {
      s.clients = Array.isArray(clientsRes.data.clients) ? clientsRes.data.clients : [];
      s.clientsMode = str(clientsRes.data.mode);
      s.clientsNote = str(clientsRes.data.note);
      s.errors.clients = '';
    } else {
      s.errors.clients = errorText(clientsRes);
    }

    if (usersRes.ok && usersRes.data) {
      s.users = Array.isArray(usersRes.data.users) ? usersRes.data.users : [];
      s.errors.users = '';
    } else {
      s.errors.users = errorText(usersRes);
    }

    if (groupsRes.ok && groupsRes.data) {
      s.groups = Array.isArray(groupsRes.data.groups) ? groupsRes.data.groups : [];
      s.errors.groups = '';
    } else {
      s.errors.groups = errorText(groupsRes);
    }

    if (keysRes.ok && keysRes.data) {
      s.keys = Array.isArray(keysRes.data.api_keys) ? keysRes.data.api_keys : [];
      s.errors.keys = '';
    } else {
      s.errors.keys = errorText(keysRes);
    }

    s.spaces = holdData.spaces || [];
    s.holds = holdData.holds || [];
    s.holdsNote = holdData.holdsNote || '';
    s.errors.holds = holdData.spacesErr || holdData.holdErr || '';

    s.loaded = true;
    s.loading = false;

    if (st.seq === seq && isTabAlive('security')) renderSecurity();
    else if (st.seq === seq && isTabAlive('users')) renderUsersGroups();
    updateOpsBarMarks();
  }

  function secCount(id) {
    var s = st.security;
    if (!s.loaded) return '—';
    if (id === 'clients') return s.errors.clients && !s.clients.length ? '!' : String(s.clients.length);
    if (id === 'users') return s.errors.users && !s.users.length ? '!' : String(s.users.length);
    if (id === 'groups') return s.errors.groups && !s.groups.length ? '!' : String(s.groups.length);
    if (id === 'keys') return s.errors.keys && !s.keys.length ? '!' : String(s.keys.length);
    if (id === 'holds') return s.errors.holds && !s.holds.length ? '!' : String(s.holds.length);
    return '—';
  }

  function securityTabsHtml() {
    var s = st.security;
    var tabs = SEC_TAB_DEFS.map(function (t) {
      var on = st.secTab === t.id;
      var dot = '';
      if (t.id === 'clients' && s.loaded && pendingClients(s.clients).length > 0) dot = '<i class="tab-dot" aria-hidden="true"></i><span class="sr">needs attention</span>';
      if (t.id === 'holds' && s.loaded && s.holds.length > 0) dot = '<i class="tab-dot" aria-hidden="true"></i><span class="sr">needs attention</span>';
      return '<button class="tab" type="button" role="tab" id="sec-tab-' + t.id + '" data-ops-action="sec-tab" data-tab="' + t.id + '" aria-selected="' + on + '" aria-controls="secpanel" tabindex="' + (on ? '0' : '-1') + '">' +
        esc(t.label) + '<span class="n">' + esc(secCount(t.id)) + '</span>' + dot + '</button>';
    }).join('');
    return '<div class="tabs" id="secTabs" role="tablist" aria-label="Security sections">' + tabs + '</div>';
  }

  function secHeadHtml(title, metaHtml, actionsHtml) {
    return '<div class="sec-head"><h2>' + esc(title) + '</h2><span class="sec-rule"></span>' +
      '<span class="sec-meta">' + metaHtml + '</span>' + (actionsHtml || '') + '</div>';
  }

  function secRefreshBtn(loading) {
    return '<button class="tt" type="button" data-ops-action="security-refresh"' + (loading ? ' disabled' : '') + '>' + esc(loading ? 'Refreshing…' : 'Refresh') + '</button>';
  }

  function clientStatusBadge(c) {
    var stt = normClientStatus(c.status);
    if (stt === 'pending') return '<span class="st warn"><i class="dot warn pulse"></i>Pending</span>';
    if (stt === 'allowed') return '<span class="st ok"><i class="dot ok"></i>Allowed</span>';
    if (stt === 'rejected') return '<span class="st err"><i class="dot err"></i>Rejected</span>';
    return '<span class="st off"><i class="dot off"></i>' + esc(stt) + '</span>';
  }

  function secClientsPanel() {
    var s = st.security;
    var modeNote = s.clientsNote || (s.clientsMode === 'client' ? 'Known-clients management is only available in server mode.' : '');
    var head = secHeadHtml('Known clients',
      (s.loaded && !s.errors.clients ? s.clients.length + ' client' + (s.clients.length === 1 ? '' : 's') : 'unavailable') + ' ' + secRefreshBtn(s.loading),
      '');
    var note = '<p class="sec-note">' + ic('shield') + '<span>Pending clients cannot sync until they are approved. A rejected client stays blocked until it is approved again.</span></p>';
    var modeHtml = modeNote ? '<p class="sec-note">' + ic('info') + '<span>' + esc(modeNote) + '</span></p>' : '';
    if (!s.loaded) return head + (s.loading ? emptyHtml('refresh', 'Loading known clients…') : emptyHtml('shield', 'Known clients unavailable.'));
    if (s.errors.clients && !s.clients.length) {
      return head + errNoteHtml(s.errors.clients, 'Retry', 'security-refresh') + modeHtml;
    }
    if (!s.clients.length) {
      return head + '<div class="attn-list">' + emptyHtml('shield', 'No known clients yet.', 'Clients appear here after they attempt to connect.') + '</div>' + modeHtml + note;
    }
    var order = { pending: 0, allowed: 1, rejected: 2 };
    var clients = s.clients.slice().sort(function (a, b) {
      var oa = order[normClientStatus(a.status)]; if (oa === undefined) oa = 3;
      var ob = order[normClientStatus(b.status)]; if (ob === undefined) ob = 3;
      if (oa !== ob) return oa - ob;
      return (toMs(b.last_seen_ms) || 0) - (toMs(a.last_seen_ms) || 0);
    });
    var rows = clients.map(function (c) {
      var fp = str(c.fingerprint);
      var status = normClientStatus(c.status);
      var label = str(c.label) || str(c.node_id) || 'Unnamed client';
      var requested = str(c.requested_user);
      var bound = str(c.bound_user);
      var bindUser = requested || bound;
      var resync = clientResyncState(c);
      var lastSync = toMs(c.last_sync_ms);
      var nameSub = [];
      nameSub.push('fp ' + (fp ? str(fp) : '—'));
      if (c.label && c.node_id) nameSub.push('node ' + str(c.node_id));
      var busy = function (op) { return isBusy('client:' + fp + ':' + op); };
      var anyBusy = busy('approve') || busy('reject') || busy('delete') || busy('label') || busy('approve-resync');
      var approveTitle = bindUser ? ' title="Approve and bind to ' + esc(bindUser) + '"' : '';
      var acts = '';
      if (status === 'pending') {
        acts += '<button class="btn btn-ghost sm" type="button" data-ops-action="client-op" data-op="reject" data-fp="' + esc(fp) + '"' + (busy('reject') || anyBusy ? ' disabled' : '') + '>Reject</button>' +
          '<button class="btn btn-primary sm" type="button" data-ops-action="client-op" data-op="approve" data-fp="' + esc(fp) + '"' + approveTitle + (busy('approve') || anyBusy ? ' disabled' : '') + '>' + ic('check') + 'Approve</button>';
      } else if (status === 'rejected') {
        acts += '<button class="btn btn-primary sm" type="button" data-ops-action="client-op" data-op="approve" data-fp="' + esc(fp) + '"' + approveTitle + (busy('approve') || anyBusy ? ' disabled' : '') + '>' + ic('check') + 'Approve</button>';
      } else if (status === 'allowed') {
        acts += '<button class="btn btn-ghost sm" type="button" data-ops-action="client-op" data-op="reject" data-fp="' + esc(fp) + '"' + (busy('reject') || anyBusy ? ' disabled' : '') + '>Reject</button>';
      }
      acts += clientResyncActionHtml(resync, fp, anyBusy);
      acts += '<button class="tt" type="button" data-ops-action="client-label" data-fp="' + esc(fp) + '"' + (anyBusy ? ' disabled' : '') + '>Label</button>' +
        '<button class="tt danger" type="button" data-ops-action="client-delete" data-fp="' + esc(fp) + '"' + (anyBusy ? ' disabled' : '') + '>Delete</button>';
      var bindingHtml = '';
      if (requested) {
        bindingHtml += '<div class="mono" style="color:' + (status === 'pending' ? 'var(--amber)' : 'var(--t2)') + '">requested ' + esc(requested) + '</div>';
      }
      if (bound) {
        bindingHtml += '<div class="mono" style="color:var(--t2)">bound ' + esc(bound) + '</div>';
      }
      if (!bindingHtml) bindingHtml = '<span class="dex">unbound</span>';
      return '<tr class="r">' +
        '<td><span class="cellname"><b class="mono">' + esc(label) + '</b><span class="csub">' + esc(nameSub.join(' · ')) + '</span></span></td>' +
        '<td class="mono hide-sm">' + (c.addr ? esc(c.addr) : '<span class="dex">—</span>') + '</td>' +
        '<td>' + clientStatusBadge(c) + (resync ? ' ' + resync.html : '') + '</td>' +
        '<td class="hide-sm"><div class="mono" style="font-size:11px">' + esc(c.last_seen_ms ? fmtAgo(c.last_seen_ms) : '—') + '</div>' +
          '<div class="mono" style="font-size:10.5px;color:var(--t3)">first ' + esc(c.first_seen_ms ? fmtAbs(c.first_seen_ms) : '—') + '</div>' +
          (isFinite(lastSync) && lastSync > 0 ? '<div class="mono" style="font-size:10.5px;color:var(--t3)" title="' + esc('Last sync ' + fmtAbs(lastSync)) + '">last sync ' + esc(fmtAgo(lastSync)) + '</div>' : '') +
        '</td>' +
        '<td class="mono hide-sm">' + bindingHtml + '</td>' +
        '<td class="row-acts">' + acts + '</td>' +
      '</tr>';
    }).join('');
    var table = '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
      '<th>Client</th><th class="hide-sm">Address</th><th>Status</th><th class="hide-sm">Seen</th><th class="hide-sm">User binding</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    var err = s.errors.clients ? errNoteHtml(s.errors.clients, 'Retry', 'security-refresh') : '';
    return head + err + table + modeHtml + note;
  }

  function secUsersPanel() {
    var s = st.security;
    var head = secHeadHtml('Users',
      (s.loaded && !s.errors.users ? s.users.length + ' user' + (s.users.length === 1 ? '' : 's') : 'unavailable') + ' ' + secRefreshBtn(s.loading),
      '<button class="btn btn-primary sm" type="button" data-ops-action="user-add">' + ic('plus') + 'Add user</button>');
    if (!s.loaded) return head + (s.loading ? emptyHtml('refresh', 'Loading users…') : emptyHtml('users', 'Users unavailable.'));
    if (s.errors.users && !s.users.length) return head + errNoteHtml(s.errors.users, 'Retry', 'security-refresh');
    if (!s.users.length) return head + '<div class="attn-list">' + emptyHtml('users', 'No users yet.') + '</div>';

    var me = BH.user && BH.user.username ? str(BH.user.username) : '';
    var rows = s.users.map(function (u) {
      var username = str(u.username);
      var display = str(u.display_name);
      var isSelf = me && username === me;
      var groups = Array.isArray(u.groups) ? u.groups : [];
      var delBusy = isBusy('user:' + username + ':delete');
      return '<tr class="r">' +
        '<td><span class="sec-user">' + esc(display || username) + (isSelf ? '<span class="you">you</span>' : '') + '</span>' +
          (display && display !== username ? '<div class="mono" style="font-size:10.5px;color:var(--t3)">' + esc(username) + '</div>' : '') +
        '</td>' +
        '<td class="hide-sm">' + (groups.length ? groups.map(function (g) { return '<span class="gpill">' + esc(g) + '</span>'; }).join('') : '<span class="dex">none</span>') + '</td>' +
        '<td class="row-acts">' +
          '<button class="tt" type="button" data-ops-action="user-edit" data-username="' + esc(username) + '">Edit</button>' +
          '<button class="tt danger" type="button" data-ops-action="user-delete" data-username="' + esc(username) + '"' + (delBusy ? ' disabled' : '') + '>Delete</button>' +
        '</td>' +
      '</tr>';
    }).join('');
    var table = '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
      '<th>User</th><th class="hide-sm">Groups</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    var err = s.errors.users ? errNoteHtml(s.errors.users, 'Retry', 'security-refresh') : '';
    return head + err + table +
      '<p class="sec-note">' + ic('info') + '<span>Users sign in with their password and can use Files and Notes. Add them to the admin group to grant Operations access.</span></p>';
  }

  function secGroupsPanel() {
    var s = st.security;
    var head = secHeadHtml('Groups',
      (s.loaded && !s.errors.groups ? s.groups.length + ' group' + (s.groups.length === 1 ? '' : 's') : 'unavailable') + ' ' + secRefreshBtn(s.loading),
      '<button class="btn btn-primary sm" type="button" data-ops-action="group-add">' + ic('plus') + 'Add group</button>');
    if (!s.loaded) return head + (s.loading ? emptyHtml('refresh', 'Loading groups…') : emptyHtml('users', 'Groups unavailable.'));
    if (s.errors.groups && !s.groups.length) return head + errNoteHtml(s.errors.groups, 'Retry', 'security-refresh');
    if (!s.groups.length) return head + '<div class="attn-list">' + emptyHtml('users', 'No groups yet.') + '</div>';

    var rows = s.groups.map(function (g) {
      var name = str(g.name);
      var members = Array.isArray(g.members) ? g.members : [];
      var delBusy = isBusy('group:' + name + ':delete');
      var memberHtml = members.length ? members.map(function (m) {
        var mu = str(m);
        var busy = isBusy('group-member:' + name + ':' + mu);
        return '<span class="gpill">' + esc(mu) +
          '<button class="bh-ops-gpill-x" type="button" data-ops-action="group-remove-member" data-group="' + esc(name) + '" data-user="' + esc(mu) + '"' + (busy ? ' disabled' : '') +
          ' aria-label="Remove ' + esc(mu) + ' from ' + esc(name) + '">×</button></span>';
      }).join(' ') : '<span class="dex">No members</span>';
      return '<tr class="r">' +
        '<td><span class="cellname"><b class="mono">' + esc(name) + '</b>' +
          (g.description ? '<span class="csub">' + esc(g.description) + '</span>' : '') + '</span></td>' +
        '<td class="num mono">' + esc(String(members.length)) + '</td>' +
        '<td>' + memberHtml + '</td>' +
        '<td class="row-acts">' +
          '<button class="tt" type="button" data-ops-action="group-add-member" data-group="' + esc(name) + '">Add member</button>' +
          '<button class="tt danger" type="button" data-ops-action="group-delete" data-group="' + esc(name) + '"' + (delBusy ? ' disabled' : '') + '>Delete</button>' +
        '</td>' +
      '</tr>';
    }).join('');
    var table = '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
      '<th>Group</th><th class="num">Members</th><th>Who</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    var err = s.errors.groups ? errNoteHtml(s.errors.groups, 'Retry', 'security-refresh') : '';
    return head + err + table +
      '<p class="sec-note">' + ic('info') + '<span>Groups connect users to permissions. Built-in groups are protected by the server and cannot be deleted.</span></p>';
  }

  function keyExpired(k) {
    if (!k) return false;
    if (typeof k.expired === 'boolean') return k.expired;
    if (k.expires_ms != null) {
      var ms = toMs(k.expires_ms);
      return isFinite(ms) && ms <= Date.now();
    }
    return false;
  }

  function secKeysPanel() {
    var s = st.security;
    var activeN = s.keys.filter(function (k) { return !keyExpired(k); }).length;
    var head = secHeadHtml('API keys',
      (s.loaded && !s.errors.keys ? s.keys.length + ' key' + (s.keys.length === 1 ? '' : 's') + ' · ' + activeN + ' active' : 'unavailable') + ' ' + secRefreshBtn(s.loading),
      '<button class="btn btn-primary sm" type="button" data-ops-action="apikey-add">' + ic('plus') + 'Create key</button>');
    if (!s.loaded) return head + (s.loading ? emptyHtml('refresh', 'Loading API keys…') : emptyHtml('key', 'API keys unavailable.'));
    if (s.errors.keys && !s.keys.length) return head + errNoteHtml(s.errors.keys, 'Retry', 'security-refresh');
    if (!s.keys.length) {
      return head + '<div class="attn-list">' + emptyHtml('key', 'No API keys.', 'Create a static key for scripts or integrations.',
        '<button class="btn btn-primary sm" type="button" data-ops-action="apikey-add">' + ic('plus') + 'Create key</button>') + '</div>' +
        '<p class="sec-note">' + ic('key') + '<span>Keys authenticate as the selected user. The raw key is shown only once at creation.</span></p>';
    }
    var rows = s.keys.map(function (k) {
      var name = str(k.name);
      var exp = keyExpired(k);
      var expHtml = k.expires_ms == null
        ? '<span class="dex">never</span>'
        : '<span class="mono" style="color:' + (exp ? 'var(--red)' : 'var(--t2)') + '" title="' + esc(fmtAbs(k.expires_ms)) + '">' + esc(fmtAbs(k.expires_ms)) + '</span>';
      var status = exp
        ? '<span class="st err"><i class="dot err"></i>Expired</span>'
        : '<span class="st ok"><i class="dot ok"></i>Active</span>';
      var busy = isBusy('apikey:' + name + ':revoke');
      return '<tr class="r">' +
        '<td><span class="k-id">' + esc(name) + '</span></td>' +
        '<td class="mono hide-sm">' + (k.as_user ? esc(k.as_user) : '<span class="dex">—</span>') + '</td>' +
        '<td class="mono hide-sm">' + esc(k.created_at ? fmtAbs(k.created_at) : '—') + '</td>' +
        '<td>' + expHtml + '</td>' +
        '<td>' + status + '</td>' +
        '<td class="row-acts"><button class="tt danger" type="button" data-ops-action="apikey-revoke" data-name="' + esc(name) + '"' + (busy ? ' disabled' : '') + '>' + esc(exp ? 'Remove' : 'Revoke') + '</button></td>' +
      '</tr>';
    }).join('');
    var table = '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
      '<th>Key</th><th class="hide-sm">As user</th><th class="hide-sm">Created</th><th>Expires</th><th>Status</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    var err = s.errors.keys ? errNoteHtml(s.errors.keys, 'Retry', 'security-refresh') : '';
    return head + err + table +
      '<p class="sec-note">' + ic('key') + '<span>Revoked keys stop authenticating immediately. The raw key is shown only once at creation.</span></p>';
  }

  function secHoldsPanel() {
    var s = st.security;
    var head = secHeadHtml('Delete holds',
      (s.loaded && !s.errors.holds ? s.holds.length + ' hold' + (s.holds.length === 1 ? '' : 's') : 'unavailable') + ' ' + secRefreshBtn(s.loading),
      '');
    var noteText = s.holdsNote || 'Confirm delete purges the held paths; Release discards the hold and keeps the files.';
    var note = '<p class="sec-note">' + ic('info') + '<span>' + esc(noteText) + '</span></p>';
    if (!s.loaded) return head + (s.loading ? emptyHtml('refresh', 'Loading delete holds…') : emptyHtml('trash', 'Delete holds unavailable.'));
    if (s.errors.holds && !s.holds.length) return head + errNoteHtml(s.errors.holds, 'Retry', 'security-refresh') + (s.holdsNote ? '<p class="sec-note">' + ic('info') + '<span>' + esc(s.holdsNote) + '</span></p>' : '');
    if (!s.holds.length) {
      return head + '<div class="attn-list"><div class="attn-ok">' + ic('check') + '<span>No delete holds.</span></div></div>' + note;
    }
    var rows = s.holds.map(function (h) {
      var spaceId = str(h.spaceId || h.share_id);
      var holdId = str(h.hold_id);
      var count = holdCount(h);
      var sample = holdSample(h);
      var totalSamples = Array.isArray(h.sample) ? h.sample.length : 0;
      var busy = function (d) { return isBusy('hold:' + spaceId + ':' + holdId + ':' + d); };
      var anyBusy = busy('confirm') || busy('discard');
      var user = str(h.bound_user || h.user);
      var originLabel = holdOriginLabel(h.origin);
      return '<tr class="r">' +
        '<td><span class="cellname"><b class="mono">' + esc(holdLabel(h)) + '</b>' +
          '<span class="csub">' + esc(holdSpaceLabel(h)) + (totalSamples > 1 ? ' · +' + (totalSamples - 1) + ' more' : '') + '</span></span></td>' +
        '<td class="num mono hide-sm">' + esc(String(count)) + '</td>' +
        '<td class="hide-sm"><span class="mono" style="font-size:11px">' + esc(holdDevice(h)) + '</span>' +
          (user ? '<div class="mono" style="font-size:10.5px;color:var(--t3)">user ' + esc(user) + '</div>' : '') +
          (originLabel ? '<div class="mono" style="font-size:10.5px;color:var(--t3)">' + esc(originLabel) + '</div>' : '') +
        '</td>' +
        '<td class="mono hide-sm">' + esc(h.created_ms ? fmtAgo(h.created_ms) : '—') + '</td>' +
        '<td class="row-acts">' +
          '<button class="btn btn-secondary sm" type="button" data-ops-action="hold-op" data-decision="discard" data-space="' + esc(spaceId) + '" data-hold="' + esc(holdId) + '"' + (anyBusy || busy('discard') ? ' disabled' : '') + '>Release</button>' +
          '<button class="btn btn-danger sm" type="button" data-ops-action="hold-op" data-decision="confirm" data-space="' + esc(spaceId) + '" data-hold="' + esc(holdId) + '"' + (anyBusy || busy('confirm') ? ' disabled' : '') + '>' + ic('trash') + 'Confirm delete</button>' +
        '</td>' +
      '</tr>';
    }).join('');
    var table = '<div class="tbl-wrap"><table class="lg"><thead><tr>' +
      '<th>Held item</th><th class="num hide-sm">Paths</th><th class="hide-sm">Device</th><th class="hide-sm">Held</th><th class="row-acts"><span class="sr">Actions</span></th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    var err = s.errors.holds ? errNoteHtml(s.errors.holds, 'Retry', 'security-refresh') : '';
    return head + err + table + note;
  }

  function securityPanelHtml() {
    if (st.secTab === 'keys') return secKeysPanel();
    if (st.secTab === 'holds') return secHoldsPanel();
    return secClientsPanel();
  }

  function securityHtml() {
    var s = st.security;
    var tabs = securityTabsHtml();
    var panel;
    if (!s.loaded && !s.loading) {
      panel = emptyHtml('refresh', 'Loading security data…');
    } else if (!s.loaded) {
      panel = emptyHtml('refresh', 'Loading security data…');
    } else {
      panel = securityPanelHtml();
    }
    return '<div class="view-inner view-enter">' + tabs +
      '<div class="sec-panel" role="tabpanel" id="secpanel" aria-labelledby="sec-tab-' + st.secTab + '">' + panel + '</div></div>';
  }

  function renderSecurity() {
    if (!isTabAlive('security')) return;
    var host = document.getElementById('opsContent');
    if (!host) return;
    host.innerHTML = securityHtml();
    updateOpsBarMarks();
  }

  function selectSecTab(tab, focus) {
    if (SEC_TAB_IDS.indexOf(tab) === -1) return;
    var changed = st.secTab !== tab;
    st.secTab = tab;
    renderSecurity();
    if (changed) pushOpsRoute();
    if (focus) focusEl('sec-tab-' + tab);
  }

  /* ---------- Users & Groups tab ---------- */

  function securitySurfaceAlive() {
    return isTabAlive('security') || isTabAlive('users');
  }

  function usersGroupsCount(id) {
    var s = st.security;
    if (!s.loaded) return '—';
    if (id === 'users') return s.errors.users && !s.users.length ? '!' : String(s.users.length);
    if (id === 'groups') return s.errors.groups && !s.groups.length ? '!' : String(s.groups.length);
    return '—';
  }

  function usersGroupsTabsHtml() {
    var tabs = USERS_TAB_DEFS.map(function (t) {
      var on = st.usersTab === t.id;
      return '<button class="tab" type="button" role="tab" id="ug-tab-' + t.id + '" data-ops-action="ug-tab" data-tab="' + t.id + '" aria-selected="' + on + '" aria-controls="ugpanel" tabindex="' + (on ? '0' : '-1') + '">' +
        esc(t.label) + '<span class="n">' + esc(usersGroupsCount(t.id)) + '</span></button>';
    }).join('');
    return '<div class="tabs" id="ugTabs" role="tablist" aria-label="Users and groups sections">' + tabs + '</div>';
  }

  function usersGroupsPanelHtml() {
    if (st.usersTab === 'groups') return secGroupsPanel();
    return secUsersPanel();
  }

  function usersGroupsHtml() {
    var s = st.security;
    var panel;
    if (!s.loaded) {
      panel = s.loading ? emptyHtml('refresh', 'Loading users and groups…') : emptyHtml('users', 'Users and groups unavailable.');
    } else {
      panel = usersGroupsPanelHtml();
    }
    return '<div class="view-inner view-enter ug-view">' + usersGroupsTabsHtml() +
      '<div class="sec-panel ug-panel" role="tabpanel" id="ugpanel" aria-labelledby="ug-tab-' + st.usersTab + '">' + panel + '</div></div>';
  }

  function renderUsersGroups() {
    if (!isTabAlive('users')) return;
    var host = document.getElementById('opsContent');
    if (!host) return;
    host.innerHTML = usersGroupsHtml();
    updateOpsBarMarks();
  }

  function selectUsersTab(tab, focus) {
    if (USERS_TAB_IDS.indexOf(tab) === -1) return;
    var changed = st.usersTab !== tab;
    st.usersTab = tab;
    renderUsersGroups();
    if (changed) pushOpsRoute();
    if (focus) focusEl('ug-tab-' + tab);
  }

  /* ---------- Security actions ---------- */

  async function userDeleteOp(username, btn) {
    if (!username) return;
    var me = BH.user && BH.user.username ? str(BH.user.username) : '';
    var body = 'Delete user <code>' + esc(username) + '</code>? Their files and notes are not deleted, but group memberships and owned shares may be reassigned.' +
      (me && username === me ? ' This is the account you are signed in with.' : '');
    var ok = await askConfirm({
      title: 'Delete user?',
      body: body,
      confirmLabel: 'Delete user',
      danger: true
    });
    if (!ok) return;
    var key = 'user:' + username + ':delete';
    var res = await pendingCall(key, btn, function () {
      return apiCall('DELETE', '/api/core/users/' + encodeURIComponent(username));
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('User ' + username + ' deleted');
      if (securitySurfaceAlive()) await loadSecurity();
    } else {
      toast(res.error, 'err');
    }
  }

  async function groupDeleteOp(name, btn) {
    if (!name) return;
    var ok = await askConfirm({
      title: 'Delete group?',
      body: 'Delete group <code>' + esc(name) + '</code>? Members keep their accounts but lose this group\'s permissions.',
      confirmLabel: 'Delete group',
      danger: true
    });
    if (!ok) return;
    var key = 'group:' + name + ':delete';
    var res = await pendingCall(key, btn, function () {
      return apiCall('DELETE', '/api/core/groups/' + encodeURIComponent(name));
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('Group ' + name + ' deleted');
      if (securitySurfaceAlive()) await loadSecurity();
    } else {
      toast(res.error, 'err');
    }
  }

  async function groupRemoveMemberOp(group, user, btn) {
    if (!group || !user) return;
    var ok = await askConfirm({
      title: 'Remove group member?',
      body: 'Remove <code>' + esc(user) + '</code> from <code>' + esc(group) + '</code>?',
      confirmLabel: 'Remove member'
    });
    if (!ok) return;
    var key = 'group-member:' + group + ':' + user;
    var res = await pendingCall(key, btn, function () {
      return apiCall('DELETE', '/api/core/groups/' + encodeURIComponent(group) + '/members/' + encodeURIComponent(user));
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('Removed ' + user + ' from ' + group);
      if (securitySurfaceAlive()) await loadSecurity();
    } else {
      toast(res.error, 'err');
    }
  }

  async function keyRevokeOp(name, btn) {
    if (!name) return;
    var keyInfo = (st.security.keys || []).find(function (k) { return str(k.name) === name; });
    var expired = keyExpired(keyInfo);
    var ok = await askConfirm({
      title: expired ? 'Remove expired API key?' : 'Revoke API key?',
      body: (expired ? 'Remove' : 'Revoke') + ' API key <code>' + esc(name) + '</code>? ' +
        (expired ? 'It can no longer authenticate.' : 'Any client using it will stop authenticating immediately.'),
      confirmLabel: expired ? 'Remove key' : 'Revoke key',
      danger: true
    });
    if (!ok) return;
    var pkey = 'apikey:' + name + ':revoke';
    var res = await pendingCall(pkey, btn, function () {
      return apiCall('DELETE', '/api/core/apikeys/' + encodeURIComponent(name));
    });
    if (!res || res.skipped) return;
    if (res.ok) {
      toast('API key ' + name + (expired ? ' removed' : ' revoked'));
      if (securitySurfaceAlive()) await loadSecurity();
    } else {
      toast(res.error, 'err');
    }
  }

  /* ---------- Security modals ---------- */

  function formError(errId, msg, focusId) {
    var el = document.getElementById(errId);
    if (el) {
      el.textContent = msg || '';
      el.hidden = !msg;
    }
    if (focusId) focusEl(focusId);
  }

  function openUserAddModal() {
    var html =
      '<form data-ops-form="user-add" novalidate>' +
        '<div class="modal-head"><h2>Add user</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body">' +
          '<label class="lbl" for="opsUserAddUsername">Username<input class="inp" id="opsUserAddUsername" name="username" type="text" autocomplete="off" spellcheck="false" required></label>' +
          '<label class="lbl" for="opsUserAddDisplay">Display name<input class="inp" id="opsUserAddDisplay" name="display_name" type="text" autocomplete="off"></label>' +
          '<label class="lbl" for="opsUserAddPassword">Password<input class="inp" id="opsUserAddPassword" name="password" type="password" autocomplete="new-password" required></label>' +
          '<p class="hint">New users are added to the <code>user</code> group. Passwords must be at least 8 characters.</p>' +
          '<p class="set-err" id="opsUserAddErr" role="alert" hidden></p>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Cancel</button>' +
          '<button class="btn btn-primary" type="submit" id="opsUserAddSubmit">Add user</button>' +
        '</div>' +
      '</form>';
    openOpsModal(html, { onOpen: function () { focusEl('opsUserAddUsername'); } });
  }

  async function submitUserAdd(form) {
    var errId = 'opsUserAddErr';
    var username = trim(formValue('opsUserAddUsername'));
    var display = trim(formValue('opsUserAddDisplay'));
    var password = formValue('opsUserAddPassword');
    if (!username) { formError(errId, 'Username is required.', 'opsUserAddUsername'); return; }
    if (username.length > 64) { formError(errId, 'Username must be 64 characters or fewer.', 'opsUserAddUsername'); return; }
    if (/[\s\/\\]/.test(username) || CONTROL_RE.test(username)) { formError(errId, 'Username must not contain spaces, slashes, or control characters.', 'opsUserAddUsername'); return; }
    if (!password) { formError(errId, 'Password is required.', 'opsUserAddPassword'); return; }
    if (password.length < 8) { formError(errId, 'Password must be at least 8 characters.', 'opsUserAddPassword'); return; }
    formError(errId, '');
    var btn = document.getElementById('opsUserAddSubmit');
    if (btn) btn.disabled = true;
    var key = 'user:add';
    if (isBusy(key)) { if (btn) btn.disabled = false; return; }
    st.pending.add(key);
    var res = await apiCall('POST', '/api/core/users', {
      username: username,
      password: password,
      display_name: display,
      groups: ['user']
    });
    st.pending.delete(key);
    if (!res.ok) {
      if (btn) btn.disabled = false;
      formError(errId, res.error);
      return;
    }
    closeOpsModal();
    toast('User ' + username + ' added');
    if (securitySurfaceAlive()) await loadSecurity();
  }

  function openUserEditModal(username) {
    var u = (st.security.users || []).find(function (x) { return str(x.username) === username; });
    if (!u) { toast('User not found in the current list.', 'err'); return; }
    var html =
      '<form data-ops-form="user-edit" data-username="' + esc(username) + '" novalidate>' +
        '<div class="modal-head"><h2>Edit user</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body">' +
          '<div class="kv"><span class="k">Username</span><span class="v">' + esc(username) + '</span></div>' +
          '<label class="lbl" for="opsUserEditDisplay">Display name<input class="inp" id="opsUserEditDisplay" type="text" autocomplete="off" value="' + esc(str(u.display_name)) + '"></label>' +
          '<label class="lbl" for="opsUserEditPassword">New password<input class="inp" id="opsUserEditPassword" type="password" autocomplete="new-password" placeholder="Leave blank to keep current password"></label>' +
          '<p class="hint">Leave a field blank to keep the current value. New passwords must be at least 8 characters.</p>' +
          '<p class="set-err" id="opsUserEditErr" role="alert" hidden></p>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Cancel</button>' +
          '<button class="btn btn-primary" type="submit" id="opsUserEditSubmit">Save changes</button>' +
        '</div>' +
      '</form>';
    openOpsModal(html, { onOpen: function () { focusEl('opsUserEditDisplay'); } });
  }

  async function submitUserEdit(form) {
    var errId = 'opsUserEditErr';
    var username = str(form.getAttribute('data-username'));
    if (!username) return;
    var u = (st.security.users || []).find(function (x) { return str(x.username) === username; });
    var display = trim(formValue('opsUserEditDisplay'));
    var password = formValue('opsUserEditPassword');
    var body = {};
    var originalDisplay = u ? str(u.display_name) : '';
    if (display && display !== originalDisplay) body.display_name = display;
    if (password) {
      if (password.length < 8) { formError(errId, 'Password must be at least 8 characters.', 'opsUserEditPassword'); return; }
      body.password = password;
    }
    if (!Object.keys(body).length) {
      formError(errId, 'Enter a new display name or password to update.', 'opsUserEditDisplay');
      return;
    }
    formError(errId, '');
    var btn = document.getElementById('opsUserEditSubmit');
    if (btn) btn.disabled = true;
    var key = 'user:' + username + ':edit';
    if (isBusy(key)) { if (btn) btn.disabled = false; return; }
    st.pending.add(key);
    var res = await apiCall('PUT', '/api/core/users/' + encodeURIComponent(username), body);
    st.pending.delete(key);
    if (!res.ok) {
      if (btn) btn.disabled = false;
      formError(errId, res.error);
      return;
    }
    closeOpsModal();
    toast('User ' + username + ' updated');
    if (securitySurfaceAlive()) await loadSecurity();
  }

  function openGroupAddModal() {
    var users = Array.isArray(st.security.users) ? st.security.users : [];
    var checks = users.length
      ? '<div class="bh-ops-checks">' + users.map(function (u) {
          var uname = str(u.username);
          return '<label class="bh-ops-check-row"><input class="cb" type="checkbox" data-ops-group-member value="' + esc(uname) + '"><span>' +
            esc(str(u.display_name) || uname) + (u.display_name && str(u.display_name) !== uname ? ' <span class="dex">(' + esc(uname) + ')</span>' : '') + '</span></label>';
        }).join('') + '</div>'
      : '<p class="hint">No users yet; create users first to add members.</p>';
    var html =
      '<form data-ops-form="group-add" novalidate>' +
        '<div class="modal-head"><h2>Add group</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body">' +
          '<label class="lbl" for="opsGroupAddName">Group name<input class="inp" id="opsGroupAddName" type="text" autocomplete="off" spellcheck="false" required></label>' +
          '<label class="lbl" for="opsGroupAddDesc">Description<input class="inp" id="opsGroupAddDesc" type="text" autocomplete="off"></label>' +
          '<div><label class="lbl" style="margin-bottom:7px">Members</label>' + checks + '</div>' +
          '<p class="set-err" id="opsGroupAddErr" role="alert" hidden></p>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Cancel</button>' +
          '<button class="btn btn-primary" type="submit" id="opsGroupAddSubmit">Create group</button>' +
        '</div>' +
      '</form>';
    openOpsModal(html, { onOpen: function () { focusEl('opsGroupAddName'); } });
  }

  async function submitGroupAdd(form) {
    var errId = 'opsGroupAddErr';
    var name = trim(formValue('opsGroupAddName'));
    var desc = trim(formValue('opsGroupAddDesc'));
    if (!name) { formError(errId, 'Group name is required.', 'opsGroupAddName'); return; }
    if (name.length > 64) { formError(errId, 'Group name must be 64 characters or fewer.', 'opsGroupAddName'); return; }
    if (/[\/\\]/.test(name) || CONTROL_RE.test(name)) { formError(errId, 'Group name must not contain slashes or control characters.', 'opsGroupAddName'); return; }
    var members = [];
    var checks = form.querySelectorAll('input[data-ops-group-member]');
    for (var i = 0; i < checks.length; i++) {
      if (checks[i].checked) members.push(checks[i].value);
    }
    formError(errId, '');
    var btn = document.getElementById('opsGroupAddSubmit');
    if (btn) btn.disabled = true;
    var key = 'group:add';
    if (isBusy(key)) { if (btn) btn.disabled = false; return; }
    st.pending.add(key);
    var res = await apiCall('POST', '/api/core/groups', { name: name, description: desc, members: members });
    st.pending.delete(key);
    if (!res.ok) {
      if (btn) btn.disabled = false;
      formError(errId, res.error);
      return;
    }
    closeOpsModal();
    toast('Group ' + name + ' created');
    if (securitySurfaceAlive()) await loadSecurity();
  }

  function openGroupAddMemberModal(groupName) {
    var g = (st.security.groups || []).find(function (x) { return str(x.name) === groupName; });
    if (!g) { toast('Group not found in the current list.', 'err'); return; }
    var members = Array.isArray(g.members) ? g.members.map(String) : [];
    var users = (st.security.users || []).filter(function (u) {
      return members.indexOf(str(u.username)) === -1;
    });
    var errId = 'opsGroupMemberErr';
    if (!users.length) {
      var empty =
        '<div class="modal-head"><h2>Add member</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body"><p>Every existing user is already in <code>' + esc(groupName) + '</code>.</p></div>' +
        '<div class="modal-foot"><button class="btn btn-secondary" type="button" data-ops-action="modal-close">Close</button></div>';
      openOpsModal(empty);
      return;
    }
    var options = users.map(function (u) {
      var uname = str(u.username);
      var label = str(u.display_name) || uname;
      if (label !== uname) label += ' (' + uname + ')';
      return '<option value="' + esc(uname) + '">' + esc(label) + '</option>';
    }).join('');
    var html =
      '<form data-ops-form="group-add-member" data-group="' + esc(groupName) + '" novalidate>' +
        '<div class="modal-head"><h2>Add member</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body">' +
          '<p>Add a user to <code>' + esc(groupName) + '</code>.</p>' +
          '<label class="lbl" for="opsGroupAddMemberSelect">User<select class="inp set-select" id="opsGroupAddMemberSelect">' + options + '</select></label>' +
          '<p class="set-err" id="' + errId + '" role="alert" hidden></p>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Cancel</button>' +
          '<button class="btn btn-primary" type="submit" id="opsGroupMemberSubmit">Add member</button>' +
        '</div>' +
      '</form>';
    openOpsModal(html, { onOpen: function () { focusEl('opsGroupAddMemberSelect'); } });
  }

  async function submitGroupAddMember(form) {
    var errId = 'opsGroupMemberErr';
    var groupName = str(form.getAttribute('data-group'));
    var username = trim(formValue('opsGroupAddMemberSelect'));
    if (!groupName || !username) { formError(errId, 'Choose a user to add.', 'opsGroupAddMemberSelect'); return; }
    formError(errId, '');
    var btn = document.getElementById('opsGroupMemberSubmit');
    if (btn) btn.disabled = true;
    var key = 'group-member-add:' + groupName;
    if (isBusy(key)) { if (btn) btn.disabled = false; return; }
    st.pending.add(key);
    var res = await apiCall('POST', '/api/core/groups/' + encodeURIComponent(groupName) + '/members/' + encodeURIComponent(username));
    st.pending.delete(key);
    if (!res.ok) {
      if (btn) btn.disabled = false;
      formError(errId, res.error);
      return;
    }
    closeOpsModal();
    toast('Added ' + username + ' to ' + groupName);
    if (securitySurfaceAlive()) await loadSecurity();
  }

  function openApiKeyAddModal() {
    var me = BH.user && BH.user.username ? str(BH.user.username) : '';
    var html =
      '<form data-ops-form="apikey-add" novalidate>' +
        '<div class="modal-head"><h2>Create API key</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
        '<div class="modal-body">' +
          '<label class="lbl" for="opsKeyAddName">Key name<input class="inp" id="opsKeyAddName" type="text" autocomplete="off" spellcheck="false" required></label>' +
          '<label class="lbl" for="opsKeyAddUser">Act as user<input class="inp" id="opsKeyAddUser" type="text" autocomplete="off" spellcheck="false" value="' + esc(me) + '" placeholder="username or label" required></label>' +
          '<label class="lbl" for="opsKeyAddHours">Expires in hours <span class="dex" style="text-transform:none;letter-spacing:0">(optional)</span><input class="inp" id="opsKeyAddHours" type="number" min="1" step="1" inputmode="numeric" autocomplete="off" placeholder="Leave blank for no expiry"></label>' +
          '<p class="hint">The key is shown once after creation. Copy it and store it safely.</p>' +
          '<p class="set-err" id="opsKeyAddErr" role="alert" hidden></p>' +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Cancel</button>' +
          '<button class="btn btn-primary" type="submit" id="opsKeyAddSubmit">Create key</button>' +
        '</div>' +
      '</form>';
    openOpsModal(html, { onOpen: function () { focusEl('opsKeyAddName'); } });
  }

  function openApiKeyOnceModal(key, note) {
    var html =
      '<div class="modal-head"><h2>API key created</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
      '<div class="modal-body">' +
        '<p>' + esc(note || 'Store this value — it will not be shown again.') + '</p>' +
        '<label class="lbl" for="opsNewApiKey">Key<input class="inp mono" id="opsNewApiKey" type="text" readonly value="' + esc(key) + '" autocomplete="off" spellcheck="false"></label>' +
        '<p class="hint">This is the only time the raw key is displayed. Copy it now.</p>' +
      '</div>' +
      '<div class="modal-foot">' +
        '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Done</button>' +
        '<button class="btn btn-primary" type="button" data-ops-action="apikey-copy">' + ic('copy') + 'Copy key</button>' +
      '</div>';
    openOpsModal(html, {
      onOpen: function () {
        var inp = document.getElementById('opsNewApiKey');
        if (inp && inp.select) {
          try { inp.focus({ preventScroll: true }); inp.select(); } catch (e) { inp.focus(); }
        }
      }
    });
  }

  async function submitApiKeyAdd(form) {
    var errId = 'opsKeyAddErr';
    var name = trim(formValue('opsKeyAddName'));
    var asUser = trim(formValue('opsKeyAddUser'));
    var hoursRaw = trim(formValue('opsKeyAddHours'));
    if (!name) { formError(errId, 'Key name is required.', 'opsKeyAddName'); return; }
    if (name.length > 128) { formError(errId, 'Key name must be 128 characters or fewer.', 'opsKeyAddName'); return; }
    if (/[\/\\]/.test(name) || CONTROL_RE.test(name)) { formError(errId, 'Key name must not contain slashes or control characters.', 'opsKeyAddName'); return; }
    if (!asUser) { formError(errId, 'Act-as user is required.', 'opsKeyAddUser'); return; }
    var body = { name: name, as_user: asUser };
    if (hoursRaw) {
      if (!isPositiveWhole(hoursRaw)) { formError(errId, 'Expiry must be a whole number of hours greater than 0.', 'opsKeyAddHours'); return; }
      var hours = Number(hoursRaw);
      var ms = Date.now() + hours * 3600 * 1000;
      if (!isFinite(ms) || ms > Number.MAX_SAFE_INTEGER) { formError(errId, 'Expiry is too far in the future.', 'opsKeyAddHours'); return; }
      body.expires_ms = Math.round(ms);
    }
    formError(errId, '');
    var btn = document.getElementById('opsKeyAddSubmit');
    if (btn) btn.disabled = true;
    var key = 'apikey:add';
    if (isBusy(key)) { if (btn) btn.disabled = false; return; }
    st.pending.add(key);
    var res = await apiCall('POST', '/api/core/apikeys', body);
    st.pending.delete(key);
    if (!res.ok) {
      if (btn) btn.disabled = false;
      formError(errId, res.error);
      return;
    }
    var rawKey = res.data && res.data.key != null ? String(res.data.key) : '';
    if (!rawKey) {
      if (btn) btn.disabled = false;
      formError(errId, 'The server did not return a key.');
      return;
    }
    var note = res.data && res.data.note != null ? String(res.data.note) : '';
    closeOpsModal();
    openApiKeyOnceModal(rawKey, note);
    toast('API key ' + name + ' created');
    if (securitySurfaceAlive()) await loadSecurity();
  }

  async function copyNewApiKey() {
    var inp = document.getElementById('opsNewApiKey');
    if (!inp) return;
    var key = inp.value;
    if (!key) { toast('No key to copy', 'warn'); return; }
    var ok = await copyText(key);
    if (!ok) toast('Could not copy key', 'err');
  }

  function formValue(id) {
    var el = document.getElementById(id);
    if (!el) return '';
    return el.value == null ? '' : String(el.value);
  }

  /* ==========================================================================
     Settings — validation, drafts, serialization
     ========================================================================== */
  function scopeDef(id) {
    for (var i = 0; i < SCOPE_DEFS.length; i++) {
      if (SCOPE_DEFS[i].id === id) return SCOPE_DEFS[i];
    }
    return SCOPE_DEFS[0];
  }

  function getSettingsStatus() {
    if (st.settings.status) return st.settings.status;
    if (st.overview.statusLoaded) return { framework: st.overview.framework, apps: st.overview.apps };
    return null;
  }

  function settingsScopeMeta(id) {
    var def = scopeDef(id);
    var status = getSettingsStatus();
    if (id === 'framework') {
      if (!status) {
        return {
          id: id, label: def.label, tag: def.tag, icon: def.icon, web: def.web, desc: def.desc, key: 'checking',
          statusLabel: st.settings.metaError ? 'Unknown' : 'Checking', stCls: 'off', version: '—'
        };
      }
      return {
        id: id, label: def.label, tag: def.tag, icon: def.icon, web: def.web, desc: def.desc, key: 'running',
        statusLabel: 'Running', stCls: 'ok', version: status.framework ? str(status.framework) : '—'
      };
    }
    if (!status) {
      return {
        id: id, label: def.label, tag: def.tag, icon: def.icon, web: def.web, desc: def.desc, key: 'checking',
        statusLabel: st.settings.metaError ? 'Unknown' : 'Checking', stCls: 'off', version: '—'
      };
    }
    var app = (status.apps || []).find(function (a) { return str(a.name) === id; });
    if (!app) {
      return {
        id: id, label: def.label, tag: def.tag, icon: def.icon, web: def.web, desc: def.desc, key: 'missing',
        statusLabel: 'Not registered', stCls: 'off', version: '—'
      };
    }
    var info = appStatusInfo(app.status);
    return {
      id: id, label: def.label, tag: def.tag, icon: def.icon, web: def.web, desc: def.desc, key: info.key,
      statusLabel: info.label, stCls: info.cls, version: app.version ? str(app.version) : '—'
    };
  }

  function metaVersionHtml(version) {
    if (!version || version === '—') return '<span class="scope-ver">—</span>';
    return '<span class="scope-ver">v' + esc(version) + '</span>';
  }

  function parseConfigJson(v) {
    if (typeof v === 'string') {
      try { v = JSON.parse(v); } catch (e) { return null; }
    }
    return isPlainObject(v) ? v : null;
  }

  function frameworkDraftFromConfig(cfg) {
    cfg = isPlainObject(cfg) ? cfg : {};
    return {
      http_addr: cfg.http_addr != null ? String(cfg.http_addr) : '',
      log_level: cfg.log_level != null ? String(cfg.log_level) : 'info'
    };
  }

  /* ---------- Share / space helpers (shared by Settings and wizard) ---------- */

  var SHARE_NAME_BAD_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;

  function normalizeLiveShares(list) {
    if (!Array.isArray(list)) return [];
    return list.filter(isPlainObject).map(function (s) {
      return {
        id: str(s.id != null ? s.id : s.share_id),
        name: str(s.name),
        path: str(s.path),
        owner: str(s.owner)
      };
    }).filter(function (s) { return s.id || s.name; });
  }

  function normalizeBaseDirsData(list) {
    if (!Array.isArray(list)) return [];
    return list.filter(function (v) { return typeof v === 'string' || typeof v === 'number'; }).map(String);
  }

  function validateShareName(raw) {
    var name = trim(raw);
    if (!name) return 'Share name is required.';
    if (SHARE_NAME_BAD_RE.test(name)) return 'Share name must not contain control characters.';
    if (Array.from(name).length > 64) return 'Share name must be at most 64 characters.';
    if (name.indexOf('/') !== -1 || name.indexOf('\\') !== -1) return 'Share name must not contain / or \\.';
    if (name.indexOf('..') !== -1) return 'Share name must not contain "..".';
    if (name.charAt(0) === '.') return 'Share name must not start with ".".';
    return '';
  }

  function normalizeAbsPath(raw) {
    var s = trim(raw);
    if (!s) return { ok: false, error: 'Path is required.' };
    if (CONTROL_RE.test(s) || s.indexOf('\0') !== -1) return { ok: false, error: 'Path must not contain control characters.' };
    if (s.charAt(0) !== '/') return { ok: false, error: 'Path must be absolute (start with /).' };
    var parts = s.split('/');
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      if (!part) continue;
      if (part === '.' || part === '..') return { ok: false, error: 'Path must be normalized (no "." or ".." components).' };
      if (part === '.bh_filesync') return { ok: false, error: 'Path must not contain .bh_filesync.' };
      out.push(part);
    }
    return { ok: true, path: out.length ? '/' + out.join('/') : '/', root: out.length === 0 };
  }

  function pathIsUnder(child, parent) {
    if (child === parent) return true;
    if (parent === '/') return child.charAt(0) === '/';
    return child.indexOf(parent + '/') === 0;
  }

  function pathsOverlap(a, b) {
    return pathIsUnder(a, b) || pathIsUnder(b, a);
  }

  function parentDirOf(normPath) {
    if (!normPath || normPath === '/') return '/';
    var i = normPath.lastIndexOf('/');
    return i <= 0 ? '/' : normPath.slice(0, i);
  }

  function findShareRef(ref, shares) {
    var s = trim(ref);
    if (!s) return null;
    var list = Array.isArray(shares) ? shares : [];
    var i;
    for (i = 0; i < list.length; i++) {
      if (str(list[i].id) === s) return list[i];
    }
    for (i = 0; i < list.length; i++) {
      if (str(list[i].name) === s) return list[i];
    }
    var lower = s.toLowerCase();
    for (i = 0; i < list.length; i++) {
      if (str(list[i].name).toLowerCase() === lower) return list[i];
    }
    return null;
  }

  function shareOptionValue(current, shares) {
    var m = findShareRef(current, shares);
    if (m && m.id) return str(m.id);
    return current == null ? '' : String(current);
  }

  function shareLabelFor(ref, shares) {
    var m = findShareRef(ref, shares);
    if (m) return m.name || m.id || str(ref);
    return trim(ref);
  }

  function normalizeShareSelectionInDraft(scope, draft, shares) {
    if (scope !== 'notes' || !draft || !trim(draft.share_id)) return;
    var m = findShareRef(draft.share_id, shares);
    if (m && m.id) draft.share_id = str(m.id);
  }

  function normalizeNotesShareDraftPair(s, shares) {
    if (!s) return;
    var list = Array.isArray(shares) ? shares : (Array.isArray(st.settings.shares) ? st.settings.shares : []);
    if (s.draft) normalizeShareSelectionInDraft('notes', s.draft, list);
    if (s.saved) normalizeShareSelectionInDraft('notes', s.saved, list);
  }

  function normalizeNotesSettingsShareRefs() {
    normalizeNotesShareDraftPair(st.settings.scopes.notes, st.settings.shares);
  }

  function serverRowsFromShares(shares) {
    var list = Array.isArray(shares) ? shares : [];
    return list.map(function (s) {
      return {
        id: str(s.id),
        name: str(s.name),
        path: str(s.path),
        owner: str(s.owner),
        existing: true,
        removed: false
      };
    });
  }

  function fsServerDraftSnapshot(holder) {
    holder = holder || {};
    var bases = (holder.baseDirs || []).map(function (raw) {
      var r = normalizeAbsPath(raw);
      return r.ok ? r.path : '!' + trim(raw);
    });
    var rows = (holder.serverShares || []).map(function (r) {
      if (!r) return null;
      return {
        id: str(r.id),
        name: trim(r.name),
        path: trim(r.path),
        existing: !!r.existing,
        removed: !!r.removed
      };
    });
    return JSON.stringify({ baseDirs: bases, serverShares: rows });
  }

  function validateFilesyncServerShares(baseDirs, serverRows, opts) {
    opts = opts || {};
    var e = {};
    if (opts.loadError) e.fs_server = 'Could not load existing shares or base directories: ' + opts.loadError;
    var seenBase = {};
    var validBases = [];
    (baseDirs || []).forEach(function (raw, i) {
      var r = normalizeAbsPath(raw);
      if (!r.ok) { e['base_dirs.' + i] = r.error; return; }
      if (!seenBase[r.path]) {
        seenBase[r.path] = true;
        validBases.push(r.path);
      }
    });
    var active = [];
    (serverRows || []).forEach(function (row, i) {
      if (!row || row.removed) return;
      var nameErr = validateShareName(row.name);
      if (nameErr) e['server_shares.' + i + '.name'] = nameErr;
      var np = normalizeAbsPath(row.path);
      var pathErr = '';
      if (!np.ok) pathErr = np.error;
      else if (np.root) pathErr = 'Share path must not be /.';
      if (pathErr) e['server_shares.' + i + '.path'] = pathErr;
      active.push({ index: i, name: trim(row.name), nameOk: !nameErr, path: np.ok && !np.root ? np.path : '', pathOk: !pathErr });
    });
    if (opts.requireShare && !active.length) {
      e.server_shares = 'Add at least one share so FileSync has something to serve.';
    }
    var seenNames = {};
    active.forEach(function (item) {
      if (!item.nameOk) return;
      var key = item.name.toLowerCase();
      if (seenNames[key]) e['server_shares.' + item.index + '.name'] = 'Share name "' + item.name + '" is already used.';
      else seenNames[key] = true;
    });
    var placed = [];
    active.forEach(function (item) {
      if (!item.pathOk) return;
      var covered = validBases.some(function (b) { return pathIsUnder(item.path, b); });
      if (!covered) e['server_shares.' + item.index + '.path'] = 'Share path must be under an allowed base directory.';
      for (var k = 0; k < placed.length; k++) {
        if (pathsOverlap(item.path, placed[k].path)) {
          e['server_shares.' + item.index + '.path'] = 'Share path overlaps share "' + (placed[k].name || ('row ' + (placed[k].index + 1))) + '".';
          break;
        }
      }
      placed.push({ path: item.path, name: item.name, index: item.index });
    });
    return e;
  }

  function validateFilesyncClientShares(shares) {
    var e = {};
    var rows = Array.isArray(shares) ? shares : [];
    if (!rows.length) e.shares = 'Add at least one client share binding.';
    var seenNames = {};
    var locals = [];
    rows.forEach(function (row, i) {
      row = isPlainObject(row) ? row : {};
      var nameErr = validateShareName(row.name);
      if (nameErr) e['shares.' + i + '.name'] = nameErr;
      else {
        var key = trim(row.name).toLowerCase();
        if (seenNames[key]) e['shares.' + i + '.name'] = 'Duplicate client share name.';
        else seenNames[key] = true;
      }
      if (!trim(row.server_addr)) e['shares.' + i + '.server_addr'] = 'Server address is required.';
      var lp = normalizeAbsPath(row.local);
      if (!lp.ok) {
        e['shares.' + i + '.local'] = lp.error;
      } else {
        for (var k = 0; k < locals.length; k++) {
          if (pathsOverlap(lp.path, locals[k].path)) {
            e['shares.' + i + '.local'] = 'Local folder overlaps "' + (locals[k].name || ('binding ' + (locals[k].index + 1))) + '".';
            break;
          }
        }
        locals.push({ path: lp.path, name: trim(row.name), index: i });
      }
    });
    return e;
  }

  function initScopeDraft(scope, raw) {
    var cfg = isPlainObject(raw) ? raw : {};
    if (scope === 'framework') return frameworkDraftFromConfig(cfg);
    if (scope === 'filesync') {
      return {
        mode: cfg.mode === 'client' ? 'client' : (cfg.mode === 'server' || cfg.mode == null ? 'server' : String(cfg.mode)),
        bind_addr: cfg.bind_addr != null ? String(cfg.bind_addr) : '',
        exclude_patterns: arrToLines(cfg.exclude_patterns),
        exclude_regex: arrToLines(cfg.exclude_regex),
        trash_expiry_days: cfg.trash_expiry_days != null ? String(cfg.trash_expiry_days) : '0',
        full_scan_interval_secs: cfg.full_scan_interval_secs != null ? String(cfg.full_scan_interval_secs) : '3600',
        shares: (Array.isArray(cfg.shares) ? cfg.shares : []).filter(isPlainObject).map(function (row) {
          return {
            name: row.name != null ? String(row.name) : '',
            server_addr: row.server_addr != null ? String(row.server_addr) : '',
            local: row.local != null ? String(row.local) : '',
            share_id: row.share_id != null ? String(row.share_id) : '',
            adopt: !!row.adopt
          };
        })
      };
    }
    if (scope === 'filebrowser') {
      return {
        max_upload_mb: cfg.max_upload_mb != null ? String(cfg.max_upload_mb) : '200',
        allow_delete: typeof cfg.allow_delete === 'boolean' ? cfg.allow_delete : true
      };
    }
    var shareId = cfg.share_id != null ? String(cfg.share_id) : '';
    return {
      storage_mode: trim(shareId) ? 'share' : 'cloud',
      share_id: shareId,
      folder: cfg.folder != null ? String(cfg.folder) : 'Notes',
      max_note_bytes: cfg.max_note_bytes != null ? String(cfg.max_note_bytes) : '1000000'
    };
  }

  function normalizeDraft(scope, d) {
    if (!d) return d;
    if (scope === 'framework') {
      return {
        http_addr: trim(d.http_addr),
        log_level: trim(d.log_level)
      };
    }
    if (scope === 'filesync') {
      return {
        mode: trim(d.mode),
        bind_addr: trim(d.bind_addr),
        exclude_patterns: cleanLines(d.exclude_patterns),
        exclude_regex: cleanLines(d.exclude_regex),
        trash_expiry_days: trim(d.trash_expiry_days),
        full_scan_interval_secs: trim(d.full_scan_interval_secs),
        shares: (Array.isArray(d.shares) ? d.shares : []).filter(isPlainObject).map(function (row) {
          return {
            name: trim(row.name),
            server_addr: trim(row.server_addr),
            local: trim(row.local),
            share_id: trim(row.share_id),
            adopt: !!row.adopt
          };
        })
      };
    }
    if (scope === 'filebrowser') {
      return {
        max_upload_mb: trim(d.max_upload_mb),
        allow_delete: !!d.allow_delete
      };
    }
    return {
      storage_mode: trim(d.storage_mode),
      share_id: trim(d.storage_mode) === 'share' ? trim(d.share_id) : '',
      folder: trim(d.folder),
      max_note_bytes: trim(d.max_note_bytes)
    };
  }

  function mergeErrors(dst, src) {
    if (!src) return;
    Object.keys(src).forEach(function (k) { dst[k] = src[k]; });
  }

  function settingsValidationCtx(scope) {
    if (scope === 'filesync') {
      var sf = st.settings.scopes.filesync || {};
      return {
        baseDirs: sf.baseDirs || [],
        serverShares: sf.serverShares || [],
        serverLoadError: sf.fsServerError || '',
        requireServerShare: false
      };
    }
    return { shares: st.settings.shares || [] };
  }

  function settingsValidate(scope, draft) {
    return validateSettings(scope, draft, settingsValidationCtx(scope));
  }

  function validateSettings(scope, draft, ctx) {
    var e = {};
    var d = draft || {};
    var c = ctx || {};
    var liveShares = Array.isArray(c.shares) ? c.shares : (Array.isArray(st.settings.shares) ? st.settings.shares : []);
    if (scope === 'framework') {
      var addr = trim(d.http_addr);
      if (!addr) e.http_addr = 'HTTP listen address is required.';
      else if (!isValidHostPort(addr)) e.http_addr = 'Enter a valid host:port, e.g. 0.0.0.0:9000.';
      if (['trace', 'debug', 'info', 'warn', 'error'].indexOf(trim(d.log_level)) === -1) e.log_level = 'Choose trace, debug, info, warn, or error.';
    } else if (scope === 'filesync') {
      var fsMode = trim(d.mode);
      if (['server', 'client'].indexOf(fsMode) === -1) e.mode = 'Choose server or client.';
      if (fsMode === 'server') {
        var bind = trim(d.bind_addr);
        if (!bind) e.bind_addr = 'Bind address is required in server mode.';
        else if (!isValidHostPort(bind)) e.bind_addr = 'Enter a valid host:port, e.g. 0.0.0.0:7878.';
        var sf = st.settings.scopes.filesync || {};
        var serverRows = Array.isArray(c.serverShares) ? c.serverShares : (sf.serverShares || []);
        var baseDirs = Array.isArray(c.baseDirs) ? c.baseDirs : (sf.baseDirs || []);
        var loadErr = c.serverLoadError != null ? c.serverLoadError : (sf.fsServerError || '');
        mergeErrors(e, validateFilesyncServerShares(baseDirs, serverRows, {
          requireShare: c.requireServerShare === true,
          loadError: loadErr
        }));
      } else if (fsMode === 'client') {
        mergeErrors(e, validateFilesyncClientShares(d.shares));
      }
      if (!isWholeNumber(d.trash_expiry_days) || Number(trim(d.trash_expiry_days)) < 0) e.trash_expiry_days = 'Enter a whole number of days (0 or more).';
      if (!isPositiveWhole(d.full_scan_interval_secs)) e.full_scan_interval_secs = 'Enter a whole number of seconds greater than 0.';
    } else if (scope === 'filebrowser') {
      if (!liveShares.length) {
        e.shares = 'File Browser serves configured shares. Add at least one server share in FileSync first.';
      }
      if (!isPositiveWhole(d.max_upload_mb)) e.max_upload_mb = 'Enter a whole number greater than 0.';
    } else if (scope === 'notes') {
      var mode = trim(d.storage_mode);
      if (['cloud', 'share'].indexOf(mode) === -1) e.storage_mode = 'Choose Cloud or Share-backed.';
      if (mode === 'share') {
        var sel = trim(d.share_id);
        if (!sel) e.share_id = 'Choose a share for Share-backed notes.';
        else if (!findShareRef(sel, liveShares)) e.share_id = 'Share "' + sel + '" was not found. Choose an existing share.';
        var folder = trim(d.folder);
        if (folder) {
          if (folder.charAt(0) === '/') e.folder = 'Enter a path relative to the share root.';
          else if (folder.split('/').indexOf('..') !== -1) e.folder = 'Enter a path relative to the share root.';
          else if (folder.split('/').indexOf('.bh_filesync') !== -1) e.folder = 'Folder must not reference .bh_filesync.';
          else if (CONTROL_RE.test(folder)) e.folder = 'Folder must not contain control characters or newlines.';
        }
      }
      if (!isPositiveWhole(d.max_note_bytes)) e.max_note_bytes = 'Enter a whole number greater than 0.';
    }
    return e;
  }

  function settingsDirty(scope) {
    var s = st.settings.scopes[scope];
    if (!s || !s.saved || !s.draft) return false;
    var a = normalizeDraft(scope, s.draft);
    var b = normalizeDraft(scope, s.saved);
    if (scope === 'framework') {
      return a.http_addr !== b.http_addr || a.log_level !== b.log_level;
    }
    if (scope === 'filesync') {
      var aApp = cloneJson(a);
      var bApp = cloneJson(b);
      if (aApp.mode !== 'client') delete aApp.shares;
      if (bApp.mode !== 'client') delete bApp.shares;
      if (JSON.stringify(aApp) !== JSON.stringify(bApp)) return true;
      if (a.mode === 'client') return false;
      return fsServerDraftSnapshot({ baseDirs: s.baseDirs, serverShares: s.serverShares }) !==
        fsServerDraftSnapshot({ baseDirs: s.savedBaseDirs || [], serverShares: s.savedServerShares || [] });
    }
    return JSON.stringify(a) !== JSON.stringify(b);
  }

  function settingsHelp(scope, field, draft, shares) {
    var s = st.settings.scopes[scope];
    var d = draft || (s && s.draft ? s.draft : {});
    var shareList = Array.isArray(shares) ? shares : (Array.isArray(st.settings.shares) ? st.settings.shares : []);
    if (scope === 'filesync' && field === 'bind_addr') {
      return trim(d.mode) === 'client' ? 'Ignored in client mode — the client connects out to a server.' : SETTINGS_HELP['filesync.bind_addr'];
    }
    if (scope === 'filesync' && field === 'mode') {
      return 'Server mode serves the framework shares listed below. Client mode ignores them and syncs the client bindings below to a remote server.';
    }
    if (scope === 'filebrowser' && field === 'shares') {
      if (shareList.length) {
        var names = shareList.slice(0, 5).map(function (sh) { return str(sh.name || sh.id); }).filter(Boolean);
        return 'File Browser serves the framework shares configured in FileSync: <code>' +
          esc(names.join(', ')) + (shareList.length > 5 ? ', …' : '') +
          '</code>. Manage shares from the FileSync scope.';
      }
      return 'No shares configured. Add at least one server share in FileSync first — File Browser serves shares only.';
    }
    if (scope === 'notes' && field === 'storage_mode') {
      return trim(d.storage_mode) === 'share'
        ? 'Notes are stored under the selected framework share and folder.'
        : 'Notes are kept in <code>notes.json</code> next to <code>config.toml</code>.';
    }
    if (scope === 'notes' && field === 'share_id') {
      return trim(d.storage_mode) === 'share' ? 'Choose an existing framework share (from FileSync server shares) to hold the notes folder.' : 'Only used with Share-backed storage. Ignored in Cloud mode.';
    }
    if (scope === 'notes' && field === 'folder') {
      return trim(d.storage_mode) === 'share' ? SETTINGS_HELP['notes.folder'] : 'Only used with Share-backed storage. Ignored in Cloud mode.';
    }
    return SETTINGS_HELP[scope + '.' + field] || '';
  }

  /* ---------- TOML serialization (adapted from the proven dashboard serializer) ---------- */

  function tomlString(s) {
    var out = '"';
    var strVal = String(s);
    for (var i = 0; i < strVal.length; i++) {
      var ch = strVal.charAt(i);
      var code = strVal.charCodeAt(i);
      if (ch === '\\') out += '\\\\';
      else if (ch === '"') out += '\\"';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (ch === '\b') out += '\\b';
      else if (ch === '\f') out += '\\f';
      else if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) out += '\\u' + code.toString(16).padStart(4, '0');
      else out += ch;
    }
    return out + '"';
  }

  function tomlKey(k) {
    return /^[A-Za-z0-9_-]+$/.test(String(k)) ? String(k) : tomlString(k);
  }

  function tomlInlineValue(v) {
    if (typeof v === 'string') return tomlString(v);
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') {
      if (!isFinite(v)) return null;
      if (Number.isInteger(v)) return String(v === 0 ? 0 : v);
      return String(v);
    }
    if (Array.isArray(v)) {
      var parts = [];
      for (var i = 0; i < v.length; i++) {
        var s = tomlInlineValue(v[i]);
        if (s !== null) parts.push(s);
      }
      return '[' + parts.join(', ') + ']';
    }
    if (isPlainObject(v)) {
      var entries = [];
      Object.keys(v).forEach(function (k) {
        var val = v[k];
        var out = tomlInlineValue(val);
        if (out !== null && out !== undefined) entries.push(tomlKey(k) + ' = ' + out);
      });
      return '{ ' + entries.join(', ') + ' }';
    }
    return null;
  }

  function tomlArrayLines(arr) {
    var parts = [];
    for (var i = 0; i < arr.length; i++) {
      var s = tomlInlineValue(arr[i]);
      if (s !== null && s !== undefined) parts.push(s);
    }
    if (!parts.length) return '[]';
    var inline = '[' + parts.join(', ') + ']';
    if (inline.length <= 76) return inline;
    return '[\n' + parts.map(function (p, idx) {
      return '  ' + p + (idx < parts.length - 1 ? ',' : '');
    }).join('\n') + '\n]';
  }

  function tomlWriteTableBodyLines(lines, obj) {
    Object.keys(obj).forEach(function (k) {
      var v = obj[k];
      if (v === undefined || v === null) return;
      if (isPlainObject(v)) {
        var rendered = tomlInlineValue(v);
        if (rendered !== null && rendered !== undefined) lines.push(tomlKey(k) + ' = ' + rendered);
        return;
      }
      if (Array.isArray(v) && v.length && v.every(isPlainObject)) {
        var renderedArr = tomlInlineValue(v);
        if (renderedArr !== null && renderedArr !== undefined) lines.push(tomlKey(k) + ' = ' + renderedArr);
        return;
      }
      var val = Array.isArray(v) ? tomlArrayLines(v) : tomlInlineValue(v);
      if (val !== null && val !== undefined) lines.push(tomlKey(k) + ' = ' + val);
    });
  }

  function tomlWriteArrayTable(lines, path, rows) {
    rows.forEach(function (row) {
      if (!isPlainObject(row)) return;
      lines.push('[[' + path.map(tomlKey).join('.') + ']]');
      tomlWriteTableBodyLines(lines, row);
    });
  }

  function tomlWriteTable(lines, path, obj) {
    lines.push('[' + path.map(tomlKey).join('.') + ']');
    var subs = [];
    var arrs = [];
    Object.keys(obj).forEach(function (k) {
      var v = obj[k];
      if (v === undefined || v === null) return;
      if (isPlainObject(v)) { subs.push([k, v]); return; }
      if (Array.isArray(v) && v.length && v.every(isPlainObject)) { arrs.push([k, v]); return; }
      var rendered = Array.isArray(v) ? tomlArrayLines(v) : tomlInlineValue(v);
      if (rendered !== null && rendered !== undefined) lines.push(tomlKey(k) + ' = ' + rendered);
    });
    subs.forEach(function (item) {
      lines.push('');
      tomlWriteTable(lines, path.concat([item[0]]), item[1]);
    });
    arrs.forEach(function (item) {
      lines.push('');
      tomlWriteArrayTable(lines, path.concat([item[0]]), item[1]);
    });
  }

  function serializeWithExtra(knownObj, shareRows, extra) {
    var rootEntries = [];
    Object.keys(knownObj).forEach(function (k) {
      var v = knownObj[k];
      if (v !== undefined && v !== null) rootEntries.push([k, v]);
    });
    var extraTables = [];
    var extraArrayTables = [];
    var extraRoot = isPlainObject(extra) ? extra : {};
    Object.keys(extraRoot).forEach(function (k) {
      if (Object.prototype.hasOwnProperty.call(knownObj, k)) return;
      var v = extraRoot[k];
      if (v === null || v === undefined) return;
      if (isPlainObject(v)) { extraTables.push([k, v]); return; }
      if (Array.isArray(v) && v.length && v.every(isPlainObject)) { extraArrayTables.push([k, v]); return; }
      rootEntries.push([k, v]);
    });

    var lines = [];
    rootEntries.forEach(function (entry) {
      var k = entry[0];
      var v = entry[1];
      var rendered = Array.isArray(v) ? tomlArrayLines(v) : tomlInlineValue(v);
      if (rendered !== null && rendered !== undefined) lines.push(tomlKey(k) + ' = ' + rendered);
    });
    if (shareRows && shareRows.length) {
      if (lines.length) lines.push('');
      shareRows.forEach(function (row, idx) {
        if (idx > 0) lines.push('');
        lines.push('[[shares]]');
        tomlWriteTableBodyLines(lines, row);
      });
    }
    extraArrayTables.forEach(function (entry) {
      if (lines.length) lines.push('');
      tomlWriteArrayTable(lines, [entry[0]], entry[1]);
    });
    extraTables.forEach(function (entry) {
      if (lines.length) lines.push('');
      tomlWriteTable(lines, [entry[0]], entry[1]);
    });
    return lines.join('\n') + (lines.length ? '\n' : '');
  }

  function buildAppToml(scope, draft, rawConfig) {
    var raw = isPlainObject(rawConfig) ? rawConfig : {};
    var norm = normalizeDraft(scope, draft);
    var knownKeys;
    var knownObj = {};
    if (scope === 'filesync') {
      knownKeys = ['mode', 'bind_addr', 'shares', 'exclude_patterns', 'exclude_regex', 'trash_expiry_days', 'full_scan_interval_secs'];
      knownObj.mode = norm.mode === 'client' ? 'client' : 'server';
      if (knownObj.mode === 'server' && norm.bind_addr) knownObj.bind_addr = norm.bind_addr;
      var patterns = linesToArray(norm.exclude_patterns);
      if (patterns.length) knownObj.exclude_patterns = patterns;
      var regexes = linesToArray(norm.exclude_regex);
      if (regexes.length) knownObj.exclude_regex = regexes;
      if (isWholeNumber(norm.trash_expiry_days)) knownObj.trash_expiry_days = Number(norm.trash_expiry_days);
      if (isPositiveWhole(norm.full_scan_interval_secs)) knownObj.full_scan_interval_secs = Number(norm.full_scan_interval_secs);
    } else if (scope === 'filebrowser') {
      // Keep legacy 'root' in knownKeys so old config values are dropped on save.
      knownKeys = ['root', 'max_upload_mb', 'allow_delete'];
      if (isPositiveWhole(norm.max_upload_mb)) knownObj.max_upload_mb = Number(norm.max_upload_mb);
      knownObj.allow_delete = !!norm.allow_delete;
    } else if (scope === 'notes') {
      knownKeys = ['share_id', 'folder', 'max_note_bytes'];
      if (norm.storage_mode === 'share') {
        if (norm.share_id) knownObj.share_id = norm.share_id;
        knownObj.folder = norm.folder;
      }
      if (isPositiveWhole(norm.max_note_bytes)) knownObj.max_note_bytes = Number(norm.max_note_bytes);
    } else {
      return '';
    }

    var extra = {};
    Object.keys(raw).forEach(function (k) {
      if (knownKeys.indexOf(k) === -1) extra[k] = cloneJson(raw[k]);
    });
    var shareRows = [];
    if (scope === 'filesync' && norm.mode === 'client' && Array.isArray(norm.shares)) {
      shareRows = norm.shares.map(function (row) {
        var out = {
          name: row.name,
          server_addr: row.server_addr,
          local: row.local
        };
        if (row.share_id) out.share_id = row.share_id;
        if (row.adopt) out.adopt = true;
        return out;
      });
    }
    return serializeWithExtra(knownObj, shareRows, extra);
  }

  /* ---------- Settings meta / scope loading ---------- */
  function isSettingsActive() {
    return !!(st.active && st.tab === 'settings' && st.host && st.host.isConnected);
  }

  function buildLiveFromResponses(sharesRes, spacesRes) {
    var sharesOk = !!(sharesRes && sharesRes.ok && sharesRes.data);
    var spacesOk = !!(spacesRes && spacesRes.ok && spacesRes.data);
    var live = {
      sharesOk: sharesOk,
      spacesOk: spacesOk,
      shares: sharesOk ? normalizeLiveShares(sharesRes.data.shares) : null,
      baseDirs: spacesOk ? normalizeBaseDirsData(spacesRes.data.base_dirs) : null,
      sharesErr: sharesOk ? '' : (sharesRes ? errorText(sharesRes) : 'Shares request failed.'),
      spacesErr: spacesOk ? '' : (spacesRes ? errorText(spacesRes) : 'Spaces request failed.'),
      ok: sharesOk && spacesOk,
      error: ''
    };
    live.error = live.sharesErr || live.spacesErr || '';
    return live;
  }

  function storeLiveShares(live) {
    if (!live) return;
    if (live.sharesOk && Array.isArray(live.shares)) st.settings.shares = normalizeLiveShares(live.shares);
    if (typeof live.sharesErr === 'string' && (live.sharesOk || live.sharesErr)) st.settings.sharesError = live.sharesErr;
    if (live.spacesOk && Array.isArray(live.baseDirs)) st.settings.base_dirs = normalizeBaseDirsData(live.baseDirs);
    if (typeof live.spacesErr === 'string' && (live.spacesOk || live.spacesErr)) st.settings.spacesError = live.spacesErr;
  }

  async function fetchSharesAndSpaces() {
    var results = await Promise.all([
      apiCall('GET', '/api/core/shares'),
      apiCall('GET', '/api/core/spaces')
    ]);
    return buildLiveFromResponses(results[0], results[1]);
  }

  async function reconcileServerShares(holder) {
    holder = holder || {};
    if (!Array.isArray(holder.baseDirs)) holder.baseDirs = [];
    if (!Array.isArray(holder.serverShares)) holder.serverShares = [];
    function snap(ok, error, live) {
      return {
        ok: !!ok,
        error: error || '',
        baseDirs: holder.baseDirs.slice(),
        serverShares: cloneJson(holder.serverShares),
        live: live || null
      };
    }
    var normBase = [];
    holder.baseDirs.forEach(function (raw) {
      var r = normalizeAbsPath(raw);
      if (r.ok && normBase.indexOf(r.path) === -1) normBase.push(r.path);
    });
    // Delete removed existing shares first (so paths/names are freed before creates).
    for (var i = holder.serverShares.length - 1; i >= 0; i--) {
      var row = holder.serverShares[i];
      if (!row || !row.existing || !row.removed) continue;
      var delId = str(row.id || row.name);
      if (!delId) { holder.serverShares.splice(i, 1); continue; }
      var del = await apiCall('DELETE', '/api/core/shares/' + encodeURIComponent(delId));
      if (!del.ok) return snap(false, del.error || 'Could not remove share.', null);
      holder.serverShares.splice(i, 1);
    }
    // Persist base directories (created on the server if missing).
    var putSpaces = await apiCall('PUT', '/api/core/spaces', { base_dirs: normBase });
    if (!putSpaces.ok) return snap(false, putSpaces.error || 'Could not save base directories.', null);
    holder.baseDirs = putSpaces.data && Array.isArray(putSpaces.data.base_dirs)
      ? normalizeBaseDirsData(putSpaces.data.base_dirs)
      : normBase.slice();
    // Create new shares in order.
    for (var j = 0; j < holder.serverShares.length; j++) {
      var r2 = holder.serverShares[j];
      if (!r2 || r2.existing || r2.removed) continue;
      var np = normalizeAbsPath(r2.path);
      var post = await apiCall('POST', '/api/core/shares', {
        name: trim(r2.name),
        path: np.ok ? np.path : trim(r2.path)
      });
      if (!post.ok) return snap(false, post.error || 'Could not create share.', null);
      var sh = post.data && post.data.share ? post.data.share : null;
      r2.existing = true;
      r2.removed = false;
      if (sh) {
        r2.id = str(sh.id || r2.id);
        r2.name = str(sh.name || r2.name);
        r2.path = str(sh.path || r2.path);
        r2.owner = str(sh.owner || r2.owner);
      }
    }
    var live = await fetchSharesAndSpaces();
    if (!live.ok) return snap(false, live.error || 'Could not refresh shares.', live);
    holder.baseDirs = live.baseDirs.slice();
    holder.serverShares = serverRowsFromShares(live.shares);
    return snap(true, '', live);
  }

  async function ensureSettingsMeta(force) {
    var m = st.settings;
    if (m.metaLoading) return;
    if (m.metaLoaded && !force && !m.metaError && !m.sharesError && !m.spacesError) return;
    m.metaLoading = true;
    if (isSettingsActive()) {
      updateSettingsHead();
      updateSettingsNav();
    }
    var seq = st.seq;
    var results = await Promise.all([
      apiCall('GET', '/api/core/status'),
      apiCall('GET', '/api/core/shares'),
      apiCall('GET', '/api/core/spaces')
    ]);
    var statusRes = results[0];
    var sharesRes = results[1];
    var spacesRes = results[2];

    if (statusRes.ok && statusRes.data) {
      m.status = {
        framework: str(statusRes.data.framework),
        apps: Array.isArray(statusRes.data.apps) ? statusRes.data.apps : []
      };
      m.metaError = '';
    } else {
      m.metaError = errorText(statusRes);
    }
    var live = buildLiveFromResponses(sharesRes, spacesRes);
    storeLiveShares(live);
    m.shares = st.settings.shares;
    m.base_dirs = st.settings.base_dirs;
    m.sharesError = live.sharesErr;
    m.spacesError = live.spacesErr;
    m.metaLoaded = true;
    m.metaLoading = false;

    normalizeNotesSettingsShareRefs();

    if (isSettingsActive()) {
      updateSettingsNav();
      updateSettingsHead();
      updateNotesShareSelect();
      if (st.settings.scope === 'filesync') {
        var sf = st.settings.scopes.filesync;
        if (sf && sf.loaded) {
          var loadErr = [m.sharesError, m.spacesError].filter(Boolean).join(' · ');
          sf.fsServerError = loadErr;
          if (!loadErr && !settingsDirty('filesync')) {
            var bases = cloneJson(m.base_dirs || []);
            var rows = serverRowsFromShares(m.shares || []);
            if (fsServerDraftSnapshot({ baseDirs: sf.baseDirs, serverShares: sf.serverShares }) !==
                fsServerDraftSnapshot({ baseDirs: bases, serverShares: rows })) {
              sf.baseDirs = bases;
              sf.savedBaseDirs = cloneJson(bases);
              sf.serverShares = rows;
              sf.savedServerShares = cloneJson(rows);
              fsReplaceBlocks('set');
            }
          }
        }
      }
      if (st.settings.scope === 'notes' || st.settings.scope === 'filebrowser') {
        normalizeNotesSettingsShareRefs();
      }
      if (!st.settings.saving && st.settings.scopes[st.settings.scope] && st.settings.scopes[st.settings.scope].loaded) {
        if (st.settings.scope === 'filebrowser') renderSettings();
        else refreshSettingsUI();
      }
    } else if (st.seq === seq) {
      // Keep cached scope metadata coherent for the next Settings visit.
      var sf2 = st.settings.scopes.filesync;
      if (sf2 && sf2.loaded && !settingsDirty('filesync')) {
        var loadErr2 = [m.sharesError, m.spacesError].filter(Boolean).join(' · ');
        sf2.fsServerError = loadErr2;
        if (!loadErr2) {
          sf2.baseDirs = cloneJson(m.base_dirs || []);
          sf2.savedBaseDirs = cloneJson(m.base_dirs || []);
          sf2.serverShares = serverRowsFromShares(m.shares || []);
          sf2.savedServerShares = cloneJson(sf2.serverShares);
        }
      }
    }
  }

  async function ensureScope(scope, force) {
    var s = st.settings.scopes[scope];
    if (!s) return;
    if (s.loading) return;
    if (s.loaded && !force) return;
    s.loading = true;
    s.error = '';
    if (isSettingsActive() && st.settings.scope === scope) renderSettings();

    if (scope === 'framework') {
      var res = await apiCall('GET', '/api/core/framework/config');
      s.loading = false;
      if (res.ok && res.data && isPlainObject(res.data.config)) {
        var cfg = cloneJson(res.data.config);
        s.raw = cfg;
        var d = frameworkDraftFromConfig(cfg);
        s.saved = cloneJson(d);
        s.draft = cloneJson(d);
        s.loaded = true;
        s.error = '';
        s.saveError = '';
      } else {
        s.loaded = false;
        s.error = res.ok ? 'Unexpected framework config response.' : res.error;
      }
    } else {
      var reqs = [
        apiCall('GET', '/api/core/apps/' + encodeURIComponent(scope)),
        apiCall('GET', '/api/core/shares')
      ];
      if (scope === 'filesync') reqs.push(apiCall('GET', '/api/core/spaces'));
      var results = await Promise.all(reqs);
      var r = results[0];
      var sharesRes = results[1];
      var spacesRes = results[2] || null;
      var live = buildLiveFromResponses(sharesRes, spacesRes);
      storeLiveShares(live);
      s.loading = false;
      if (r.ok && r.data) {
        var rawCfg = parseConfigJson(r.data.config_json);
        if (!rawCfg) {
          s.loaded = false;
          s.error = 'The app returned an unreadable configuration.';
        } else {
          s.raw = cloneJson(rawCfg);
          var draft = initScopeDraft(scope, rawCfg);
          s.saved = cloneJson(draft);
          s.draft = cloneJson(draft);
          s.loaded = true;
          s.error = '';
          s.saveError = '';
          s.notice = false;
          if (scope === 'notes') normalizeNotesShareDraftPair(s, st.settings.shares);
          if (scope === 'filesync') {
            var baseForFs = live.spacesOk ? live.baseDirs : (st.settings.base_dirs || []);
            var sharesForFs = live.sharesOk ? live.shares : (st.settings.shares || []);
            s.baseDirs = cloneJson(baseForFs);
            s.savedBaseDirs = cloneJson(baseForFs);
            s.serverShares = serverRowsFromShares(sharesForFs);
            s.savedServerShares = cloneJson(s.serverShares);
            s.fsServerError = live.ok ? '' : (live.error || 'Could not load shares or base directories.');
          }
          updateMetaAppFromInfo(r.data);
        }
      } else {
        s.loaded = false;
        s.error = errorText(r);
      }
    }

    if (isSettingsActive()) {
      if (st.settings.scope === scope) renderSettings();
      else updateSettingsNav();
    }
  }

  function updateMetaAppFromInfo(info) {
    if (!info || !info.name) return;
    var m = st.settings.status;
    if (!m || !Array.isArray(m.apps)) return;
    var idx = -1;
    for (var i = 0; i < m.apps.length; i++) {
      if (str(m.apps[i].name) === str(info.name)) { idx = i; break; }
    }
    var row = idx >= 0 ? m.apps[idx] : { name: info.name };
    ['version', 'description', 'status', 'status_detail', 'uptime_secs', 'http_prefix', 'ui_prefix', 'nav_label', 'nav_icon', 'show_in_nav'].forEach(function (k) {
      if (info[k] !== undefined) row[k] = info[k];
    });
    if (idx >= 0) m.apps[idx] = row;
    else m.apps.push(row);
  }

  /* ---------- Settings markup ---------- */
  function fieldIds(scope, field, ctx) {
    var p = ctx && ctx.idp ? String(ctx.idp) + '-' : '';
    if (p) {
      var base = p + scope + '-' + field;
      return { ctrl: base, help: 'help-' + base, err: 'err-' + base, label: 'lbl-' + base };
    }
    return {
      ctrl: 'set-' + scope + '-' + field,
      help: 'help-' + scope + '-' + field,
      err: 'err-' + scope + '-' + field,
      label: 'lbl-' + scope + '-' + field
    };
  }

  function sRow(scope, field, label, helperHtml, controlHtml, opts, ctx) {
    opts = opts || {};
    var ids = fieldIds(scope, field, ctx);
    var rowAttr = (ctx && ctx.rowAttr) ? ctx.rowAttr : 'data-set-row';
    var key = opts.labelledBy
      ? '<span class="set-key mono" id="' + esc(opts.labelledBy) + '">' + esc(label) + '</span>'
      : '<label class="set-key mono" for="' + esc(ids.ctrl) + '">' + esc(label) + '</label>';
    return '<div class="set-row' + (opts.rowCls ? ' ' + opts.rowCls : '') + '" ' + rowAttr + '="' + esc(field) + '">' +
      '<div class="set-label"><div class="set-key-row">' + key + (opts.tag ? '<span class="set-mini">' + esc(opts.tag) + '</span>' : '') + '</div>' +
        '<p class="set-help" id="' + esc(ids.help) + '">' + helperHtml + '</p></div>' +
      '<div class="set-control' + (opts.ctrlCls ? ' ' + opts.ctrlCls : '') + '">' + controlHtml +
        '<p class="set-err" id="' + esc(ids.err) + '" role="alert" hidden></p></div>' +
    '</div>';
  }

  function sInput(scope, field, val, opts, ctx) {
    opts = opts || {};
    var ids = fieldIds(scope, field, ctx);
    var fieldAttr = (ctx && ctx.fieldAttr) || 'data-ops-setting';
    var type = opts.type || 'text';
    return '<input class="inp set-inp" id="' + esc(ids.ctrl) + '" ' + fieldAttr + '="' + esc(field) + '" type="' + type + '" value="' + esc(val == null ? '' : val) + '"' +
      (opts.placeholder ? ' placeholder="' + esc(opts.placeholder) + '"' : '') +
      (opts.min !== undefined ? ' min="' + opts.min + '"' : '') +
      (opts.step !== undefined ? ' step="' + opts.step + '"' : '') +
      (opts.inputmode ? ' inputmode="' + esc(opts.inputmode) + '"' : '') +
      ' autocomplete="' + esc(opts.autocomplete || 'off') + '"' + (type === 'password' ? '' : ' spellcheck="false"') +
      (opts.disabled ? ' disabled' : '') +
      ' aria-describedby="' + esc(ids.help + ' ' + ids.err) + '">';
  }

  function sSelect(scope, field, val, options, opts, ctx) {
    opts = opts || {};
    var ids = fieldIds(scope, field, ctx);
    var fieldAttr = (ctx && ctx.fieldAttr) || 'data-ops-setting';
    return '<select class="inp set-select" id="' + esc(ids.ctrl) + '" ' + fieldAttr + '="' + esc(field) + '"' +
      (opts.disabled ? ' disabled' : '') + ' aria-describedby="' + esc(ids.help + ' ' + ids.err) + '">' +
      options.map(function (o) {
        return '<option value="' + esc(o[0]) + '"' + (String(val) === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
      }).join('') +
    '</select>';
  }

  function sTextarea(scope, field, val, cls, rows, ctx) {
    var ids = fieldIds(scope, field, ctx);
    var fieldAttr = (ctx && ctx.fieldAttr) || 'data-ops-setting';
    return '<textarea class="inp set-inp set-textarea ' + cls + '" id="' + esc(ids.ctrl) + '" ' + fieldAttr + '="' + esc(field) + '" rows="' + rows + '" spellcheck="false" autocomplete="off" aria-describedby="' + esc(ids.help + ' ' + ids.err) + '">' + esc(val == null ? '' : val) + '</textarea>';
  }

  function shareOptions(current, shareList) {
    var out = [['', 'Select a share…']];
    var list = Array.isArray(shareList) ? shareList : (Array.isArray(st.settings.shares) ? st.settings.shares : []);
    list.forEach(function (s) {
      var id = str(s.id || s.share_id);
      if (!id) return;
      var name = str(s.name);
      var label = name ? (name !== id ? name + ' (' + id + ')' : name) : id;
      out.push([id, label]);
    });
    if (current && !findShareRef(current, list) && !out.some(function (o) { return String(o[0]) === String(current); })) {
      out.push([String(current), String(current) + ' (not found)']);
    }
    return out;
  }

  function shareOptionsHtml(current, shareList) {
    var list = Array.isArray(shareList) ? shareList : (Array.isArray(st.settings.shares) ? st.settings.shares : []);
    var sel = shareOptionValue(current, list);
    return shareOptions(current, list).map(function (o) {
      return '<option value="' + esc(o[0]) + '"' + (String(sel) === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
    }).join('');
  }

  function refreshNotesSelectEl(el, draft, shares, extraDisabled) {
    if (!el || !draft) return;
    var cur = draft.share_id || '';
    el.innerHTML = shareOptionsHtml(cur, shares);
    el.value = shareOptionValue(cur, shares);
    el.disabled = !!extraDisabled;
  }

  /* ---------- FileSync share UI (server spaces/shares + client bindings) ---------- */

  var fsAutoBaseTimers = { set: null, wiz: null };

  function fsIdp(kind) { return kind === 'wiz' ? 'wiz' : 'set'; }
  function fsActionAttr(kind) { return kind === 'wiz' ? 'data-wiz-action' : 'data-ops-action'; }
  function fsFsAttr(kind) { return kind === 'wiz' ? 'data-wiz-fs' : 'data-ops-fs'; }

  function fsFormRoot(kind) {
    return document.getElementById(kind === 'wiz' ? 'wizRoot' : 'settingsForm');
  }

  function fsDraft(kind) {
    if (kind === 'wiz') return wiz && wiz.drafts ? wiz.drafts.filesync : null;
    var s = st.settings.scopes.filesync;
    return s ? s.draft : null;
  }

  function fsArrays(kind) {
    if (kind === 'wiz') {
      if (!wiz || !wiz.drafts || !wiz.drafts.filesync) return { baseDirs: [], serverShares: [], clientShares: [] };
      if (!Array.isArray(wiz.baseDirs)) wiz.baseDirs = [];
      if (!Array.isArray(wiz.serverShares)) wiz.serverShares = [];
      if (!Array.isArray(wiz.drafts.filesync.shares)) wiz.drafts.filesync.shares = [];
      return { baseDirs: wiz.baseDirs, serverShares: wiz.serverShares, clientShares: wiz.drafts.filesync.shares };
    }
    var s = st.settings.scopes.filesync;
    if (!s) return { baseDirs: [], serverShares: [], clientShares: [] };
    if (!Array.isArray(s.baseDirs)) s.baseDirs = [];
    if (!Array.isArray(s.serverShares)) s.serverShares = [];
    if (s.draft && !Array.isArray(s.draft.shares)) s.draft.shares = [];
    return {
      baseDirs: s.baseDirs,
      serverShares: s.serverShares,
      clientShares: s.draft ? s.draft.shares : []
    };
  }

  function fsSetServerState(kind, baseDirs, serverShares) {
    if (kind === 'wiz') {
      wiz.baseDirs = Array.isArray(baseDirs) ? baseDirs : [];
      wiz.serverShares = Array.isArray(serverShares) ? serverShares : [];
      return;
    }
    var s = st.settings.scopes.filesync;
    if (!s) return;
    s.baseDirs = Array.isArray(baseDirs) ? baseDirs : [];
    s.serverShares = Array.isArray(serverShares) ? serverShares : [];
  }

  function fsClearSaveError(kind) {
    if (kind === 'set') {
      var s = st.settings.scopes.filesync;
      if (s) s.saveError = '';
    }
  }

  function fsClearAutoTimer(kind) {
    var t = fsAutoBaseTimers[kind];
    if (t) {
      clearTimeout(t);
      fsAutoBaseTimers[kind] = null;
    }
  }

  function fsBaseDirsInnerHtml(kind) {
    var idp = fsIdp(kind);
    var actionAttr = fsActionAttr(kind);
    var fsAttr = fsFsAttr(kind);
    var rows = fsArrays(kind).baseDirs;
    if (!rows.length) {
      return '<div class="bh-fs-empty">No base directories yet. Add one, or type a share path below and its parent directory will be added automatically.</div>';
    }
    return rows.map(function (raw, i) {
      return '<div class="bh-fs-base-row" data-fs-base-row="' + i + '">' +
        '<input class="inp set-inp" id="' + idp + '-filesync-base-' + i + '" type="text" ' + fsAttr + '="base" data-index="' + i + '" value="' + esc(raw == null ? '' : raw) + '" placeholder="/srv/bytehive" autocomplete="off" spellcheck="false" aria-label="Allowed base directory ' + (i + 1) + '">' +
        '<button class="icon-btn" type="button" ' + actionAttr + '="fs-base-remove" data-index="' + i + '" aria-label="Remove base directory ' + (i + 1) + '" title="Remove base directory">' + ic('x') + '</button>' +
        '<p class="set-err" role="alert" data-fs-err-key="base_dirs.' + i + '" hidden></p>' +
      '</div>';
    }).join('');
  }

  function fsServerSharesInnerHtml(kind) {
    var idp = fsIdp(kind);
    var actionAttr = fsActionAttr(kind);
    var fsAttr = fsFsAttr(kind);
    var rows = fsArrays(kind).serverShares;
    if (!rows.length) {
      return '<div class="bh-fs-empty">No server shares yet. Add a share with a name and an absolute path under a base directory.</div>';
    }
    return rows.map(function (row, i) {
      row = row || {};
      if (row.existing) {
        var removed = !!row.removed;
        var rowActs = '';
        if (kind === 'set' && row.id && !removed) {
          rowActs += '<button class="btn btn-secondary sm" type="button" ' + actionAttr + '="share-access" data-share="' + esc(row.id) + '" title="Manage local access for this share">' + ic('users') + 'Access</button>';
        }
        rowActs += removed
          ? '<button class="btn btn-secondary sm" type="button" ' + actionAttr + '="fs-share-restore" data-index="' + i + '">Undo</button>'
          : '<button class="btn btn-ghost sm danger" type="button" ' + actionAttr + '="fs-share-remove" data-index="' + i + '">Remove</button>';
        return '<div class="bh-fs-share-row' + (removed ? ' is-removed' : '') + '" data-fs-server-row="' + i + '">' +
          '<div class="bh-fs-existing">' +
            '<div class="bh-fs-existing-main">' +
              '<div class="bh-fs-existing-name"><b>' + esc(row.name || '(unnamed share)') + '</b>' +
                (row.owner ? '<span class="pill">' + esc(row.owner) + '</span>' : '') +
                (removed ? '<span class="pill err">Removed on save</span>' : '') +
                (row.id ? '<span class="mono" style="color:var(--t3);font-size:10px">' + esc(row.id) + '</span>' : '') +
              '</div>' +
              '<span class="bh-fs-existing-meta">' + esc(row.path || '') + '</span>' +
            '</div>' +
            '<div class="bh-fs-existing-acts">' + rowActs + '</div>' +
          '</div>' +
          '<p class="set-err" role="alert" data-fs-err-key="server_shares.' + i + '.name" hidden></p>' +
          '<p class="set-err" role="alert" data-fs-err-key="server_shares.' + i + '.path" hidden></p>' +
        '</div>';
      }
      return '<div class="bh-fs-share-row" data-fs-server-row="' + i + '">' +
        '<div class="bh-fs-share-grid">' +
          '<label class="bh-fs-field"><span class="cap">Name</span>' +
            '<input class="inp set-inp" id="' + idp + '-filesync-share-' + i + '-name" type="text" ' + fsAttr + '="server-name" data-index="' + i + '" value="' + esc(row.name == null ? '' : row.name) + '" placeholder="Docs" autocomplete="off" spellcheck="false">' +
            '<span class="set-err" role="alert" data-fs-err-key="server_shares.' + i + '.name" hidden></span></label>' +
          '<label class="bh-fs-field"><span class="cap">Path</span>' +
            '<input class="inp set-inp" id="' + idp + '-filesync-share-' + i + '-path" type="text" ' + fsAttr + '="server-path" data-index="' + i + '" value="' + esc(row.path == null ? '' : row.path) + '" placeholder="/srv/bytehive/docs" autocomplete="off" spellcheck="false">' +
            '<span class="set-err" role="alert" data-fs-err-key="server_shares.' + i + '.path" hidden></span></label>' +
          '<button class="icon-btn bh-fs-rowbtn" type="button" ' + actionAttr + '="fs-share-remove" data-index="' + i + '" aria-label="Remove share row ' + (i + 1) + '" title="Remove share">' + ic('x') + '</button>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  function fsClientSharesInnerHtml(kind) {
    var idp = fsIdp(kind);
    var actionAttr = fsActionAttr(kind);
    var fsAttr = fsFsAttr(kind);
    var rows = fsArrays(kind).clientShares;
    if (!rows.length) {
      return '<div class="bh-fs-empty">No client bindings yet. Add at least one to sync a local folder with a remote ByteHive FileSync server.</div>';
    }
    return rows.map(function (row, i) {
      row = row || {};
      function field(cap, name, value, ph, errKey) {
        return '<label class="bh-fs-field"><span class="cap">' + esc(cap) + '</span>' +
          '<input class="inp set-inp" id="' + idp + '-filesync-client-' + i + '-' + name + '" type="text" ' + fsAttr + '="client-' + name + '" data-index="' + i + '" value="' + esc(value == null ? '' : value) + '" placeholder="' + esc(ph || '') + '" autocomplete="off" spellcheck="false">' +
          '<span class="set-err" role="alert" data-fs-err-key="' + errKey + '" hidden></span></label>';
      }
      return '<div class="bh-fs-share-row" data-fs-client-row="' + i + '">' +
        '<div class="bh-fs-client-grid">' +
          field('Name', 'name', row.name, 'docs', 'shares.' + i + '.name') +
          field('Server address', 'server_addr', row.server_addr, 'server.example:7878', 'shares.' + i + '.server_addr') +
          field('Local folder', 'local', row.local, '/srv/bytehive/sync', 'shares.' + i + '.local') +
          field('Share ID (optional)', 'share_id', row.share_id, 'cached id', 'shares.' + i + '.share_id') +
          '<label class="bh-fs-check"><span class="cap">Adopt</span><input class="cb" type="checkbox" id="' + idp + '-filesync-client-' + i + '-adopt" ' + fsAttr + '="client-adopt" data-index="' + i + '"' + (row.adopt ? ' checked' : '') + ' aria-label="Adopt existing local state for binding ' + (i + 1) + '"></label>' +
          '<button class="icon-btn bh-fs-rowbtn" type="button" ' + actionAttr + '="fs-client-remove" data-index="' + i + '" aria-label="Remove client binding ' + (i + 1) + '" title="Remove binding">' + ic('x') + '</button>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  function filesyncShareBlocksHtml(kind, draft) {
    kind = kind === 'wiz' ? 'wiz' : 'set';
    draft = draft || fsDraft(kind) || {};
    var idp = fsIdp(kind);
    var actionAttr = fsActionAttr(kind);
    var mode = trim(draft.mode);
    var serverHidden = mode === 'client';
    var clientHidden = mode !== 'client';
    var arrays = fsArrays(kind);
    var activeCount = (arrays.serverShares || []).filter(function (r) { return r && !r.removed; }).length;
    var zeroWarn = kind === 'set' && activeCount === 0;
    return '<div class="bh-fs-blocks" id="' + idp + '-filesync-share-blocks" data-fs-blocks="' + kind + '">' +
      '<div class="bh-fs-block" data-fs-block="server"' + (serverHidden ? ' hidden' : '') + '>' +
        '<div class="bh-fs-block-head"><div class="bh-fs-block-title"><b>Server shares</b><span>FileSync serves these framework shares. Share paths must live under an allowed base directory.</span></div></div>' +
        '<p class="set-err bh-fs-sec-err" role="alert" data-fs-err-key="fs_server" hidden></p>' +
        '<div class="bh-fs-subhead"><span class="cap">Allowed base directories</span><button class="btn btn-secondary sm" type="button" ' + actionAttr + '="fs-base-add">' + ic('plus') + 'Add base directory</button></div>' +
        '<div class="bh-fs-list" id="' + idp + '-filesync-base-dirs">' + fsBaseDirsInnerHtml(kind) + '</div>' +
        '<p class="set-help">Directories are created on save if missing. Share paths must live under one of these roots.</p>' +
        '<div class="bh-fs-subhead"><span class="cap">Shares</span><button class="btn btn-secondary sm" type="button" ' + actionAttr + '="fs-share-add">' + ic('plus') + 'Add share</button></div>' +
        '<div class="bh-fs-list" id="' + idp + '-filesync-server-shares">' + fsServerSharesInnerHtml(kind) + '</div>' +
        '<p class="set-err bh-fs-sec-err" role="alert" data-fs-err-key="server_shares" hidden></p>' +
        (kind === 'set' ? '<div class="bh-fs-warn" data-fs-zero-warn' + (zeroWarn ? '' : ' hidden') + '>' + ic('info') + '<span>No server shares yet. FileSync will not serve anything until you add and save at least one share.</span></div>' : '') +
      '</div>' +
      '<div class="bh-fs-block" data-fs-block="client"' + (clientHidden ? ' hidden' : '') + '>' +
        '<div class="bh-fs-block-head"><div class="bh-fs-block-title"><b>Client share bindings</b><span>Each binding syncs a local folder on this server to a share on a remote ByteHive FileSync server.</span></div>' +
          '<button class="btn btn-secondary sm" type="button" ' + actionAttr + '="fs-client-add">' + ic('plus') + 'Add binding</button></div>' +
        '<p class="set-err bh-fs-sec-err" role="alert" data-fs-err-key="shares" hidden></p>' +
        '<div class="bh-fs-list" id="' + idp + '-filesync-client-shares">' + fsClientSharesInnerHtml(kind) + '</div>' +
      '</div>' +
    '</div>';
  }

  function fsSyncModeVisibility(kind, mode, rootOpt) {
    var root = rootOpt || fsFormRoot(kind);
    if (!root) return;
    var serverBlock = root.querySelector('[data-fs-blocks="' + kind + '"] [data-fs-block="server"]');
    if (serverBlock) serverBlock.hidden = trim(mode) === 'client';
    var clientBlock = root.querySelector('[data-fs-blocks="' + kind + '"] [data-fs-block="client"]');
    if (clientBlock) clientBlock.hidden = trim(mode) !== 'client';
  }

  function fsUpdateZeroWarning(kind, rootOpt) {
    if (kind !== 'set') return;
    var root = rootOpt || fsFormRoot('set');
    if (!root) return;
    var el = root.querySelector('[data-fs-zero-warn]');
    if (!el) return;
    var rows = fsArrays('set').serverShares || [];
    var n = rows.filter(function (r) { return r && !r.removed; }).length;
    el.hidden = n > 0;
  }

  function fsApplyErrors(kind, errors, rootOpt) {
    var root = rootOpt || fsFormRoot(kind);
    if (!root) return;
    var blocks = root.querySelector('[data-fs-blocks="' + kind + '"]');
    if (!blocks) return;
    var nodes = blocks.querySelectorAll('[data-fs-err-key]');
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      var key = node.getAttribute('data-fs-err-key');
      var msg = (errors && errors[key]) ? errors[key] : '';
      node.textContent = msg;
      node.hidden = !msg;
      var wrap = node.closest ? node.closest('.bh-fs-field, .bh-fs-base-row') : null;
      if (wrap) {
        var ctrl = wrap.querySelector('input, select, textarea');
        if (ctrl) {
          if (msg) ctrl.setAttribute('aria-invalid', 'true');
          else ctrl.removeAttribute('aria-invalid');
        }
      }
    }
  }

  function fsUpdateBaseDirsDom(kind) {
    var el = document.getElementById(fsIdp(kind) + '-filesync-base-dirs');
    if (el) el.innerHTML = fsBaseDirsInnerHtml(kind);
  }

  function fsUpdateServerListDom(kind) {
    var el = document.getElementById(fsIdp(kind) + '-filesync-server-shares');
    if (el) el.innerHTML = fsServerSharesInnerHtml(kind);
  }

  function fsUpdateClientListDom(kind) {
    var el = document.getElementById(fsIdp(kind) + '-filesync-client-shares');
    if (el) el.innerHTML = fsClientSharesInnerHtml(kind);
  }

  function fsReplaceBlocks(kind) {
    var root = fsFormRoot(kind);
    if (!root) return;
    var old = root.querySelector('[data-fs-blocks="' + kind + '"]');
    if (!old || !old.parentNode) return;
    var tmp = document.createElement('div');
    tmp.innerHTML = filesyncShareBlocksHtml(kind, fsDraft(kind));
    if (tmp.firstChild) old.parentNode.replaceChild(tmp.firstChild, old);
  }

  function fsAutoAddBaseDir(kind, index) {
    var arrays = fsArrays(kind);
    var row = arrays.serverShares[index];
    if (!row || row.existing || row.removed) return false;
    var np = normalizeAbsPath(row.path);
    if (!np.ok || np.root) return false;
    var covered = (arrays.baseDirs || []).some(function (raw) {
      var bn = normalizeAbsPath(raw);
      return bn.ok && pathIsUnder(np.path, bn.path);
    });
    if (covered) return false;
    var parent = parentDirOf(np.path);
    if (parent === '/') return false;
    var exists = (arrays.baseDirs || []).some(function (raw) {
      var bn = normalizeAbsPath(raw);
      return bn.ok && bn.path === parent;
    });
    if (exists) return false;
    arrays.baseDirs.push(parent);
    fsUpdateBaseDirsDom(kind);
    return true;
  }

  function fsHandleInput(kind, el, fromChange) {
    if (!el || !el.getAttribute) return false;
    var field = el.getAttribute(fsFsAttr(kind));
    if (!field) return false;
    var idx = parseInt(el.getAttribute('data-index') || '', 10);
    var arrays = fsArrays(kind);
    var draft = fsDraft(kind);
    if (!draft) return true;
    var val = el.value == null ? '' : String(el.value);
    if (field === 'base') {
      if (idx >= 0) arrays.baseDirs[idx] = val;
      return true;
    }
    if (field === 'server-name') {
      if (arrays.serverShares[idx]) arrays.serverShares[idx].name = val;
      return true;
    }
    if (field === 'server-path') {
      if (arrays.serverShares[idx]) arrays.serverShares[idx].path = val;
      fsClearAutoTimer(kind);
      if (fromChange) {
        fsAutoAddBaseDir(kind, idx);
      } else {
        fsAutoBaseTimers[kind] = setTimeout(function () {
          fsAutoBaseTimers[kind] = null;
          if (kind === 'wiz') {
            if (!wiz.open || wizCurrentFormScope() !== 'filesync') return;
          } else if (!isSettingsActive() || st.settings.scope !== 'filesync') {
            return;
          }
          if (fsAutoAddBaseDir(kind, idx)) {
            if (kind === 'wiz') refreshWizardUI();
            else refreshSettingsUI();
          }
        }, 260);
      }
      return true;
    }
    if (field.indexOf('client-') === 0) {
      var cf = field.slice(7);
      var row = arrays.clientShares[idx];
      if (!row) return true;
      if (cf === 'adopt') row.adopt = !!el.checked;
      else row[cf] = val;
      return true;
    }
    return true;
  }

  function fsRowAction(kind, action, el) {
    var arrays = fsArrays(kind);
    var draft = fsDraft(kind);
    if (!draft) return;
    var idx = parseInt(el.getAttribute('data-index') || '', 10);
    var idp = fsIdp(kind);
    var focusId = '';
    if (action === 'fs-base-add') {
      arrays.baseDirs.push('');
      fsUpdateBaseDirsDom(kind);
      focusId = idp + '-filesync-base-' + (arrays.baseDirs.length - 1);
    } else if (action === 'fs-base-remove') {
      if (idx >= 0 && idx < arrays.baseDirs.length) arrays.baseDirs.splice(idx, 1);
      fsUpdateBaseDirsDom(kind);
      if (arrays.baseDirs.length) focusId = idp + '-filesync-base-' + Math.min(idx, arrays.baseDirs.length - 1);
    } else if (action === 'fs-share-add') {
      arrays.serverShares.push({ id: '', name: '', path: '', owner: '', existing: false, removed: false });
      fsUpdateServerListDom(kind);
      focusId = idp + '-filesync-share-' + (arrays.serverShares.length - 1) + '-name';
    } else if (action === 'fs-share-remove') {
      var row = arrays.serverShares[idx];
      if (!row) return;
      if (row.existing) row.removed = true;
      else arrays.serverShares.splice(idx, 1);
      fsUpdateServerListDom(kind);
    } else if (action === 'fs-share-restore') {
      var r2 = arrays.serverShares[idx];
      if (r2) r2.removed = false;
      fsUpdateServerListDom(kind);
    } else if (action === 'fs-client-add') {
      arrays.clientShares.push({ name: '', server_addr: '', local: '', share_id: '', adopt: false });
      fsUpdateClientListDom(kind);
      focusId = idp + '-filesync-client-' + (arrays.clientShares.length - 1) + '-name';
    } else if (action === 'fs-client-remove') {
      if (idx >= 0 && idx < arrays.clientShares.length) arrays.clientShares.splice(idx, 1);
      fsUpdateClientListDom(kind);
    } else {
      return;
    }
    fsClearSaveError(kind);
    if (kind === 'wiz') {
      wizTouchScope('filesync');
      wizClearActionError();
      refreshWizardUI();
    } else if (isSettingsActive()) {
      refreshSettingsUI();
      updateSettingsNav();
    }
    if (focusId) {
      var f = document.getElementById(focusId);
      if (f && typeof f.focus === 'function') {
        try { f.focus({ preventScroll: true }); } catch (e) { try { f.focus(); } catch (e2) {} }
        if (typeof f.scrollIntoView === 'function') {
          try { f.scrollIntoView({ block: 'nearest' }); } catch (e3) {}
        }
      }
    }
  }

  function settingsFieldsHtml(scope, ctx) {
    var s = st.settings.scopes[scope] || {};
    var d = (ctx && ctx.draft) ? ctx.draft : (s.draft || {});
    var shareList = ctx && ctx.shares !== undefined ? ctx.shares : st.settings.shares;
    var actionAttr = (ctx && ctx.actionAttr) || 'data-ops-action';
    var storageAction = (ctx && ctx.storageAction) || 'settings-storage';
    var toggleAction = (ctx && ctx.toggleAction) || 'settings-toggle';
    var idsFor = function (field) { return fieldIds(scope, field, ctx); };
    var help = function (field) { return settingsHelp(scope, field, d, shareList); };
    if (scope === 'framework') {
      return sRow('framework', 'http_addr', 'http_addr', help('http_addr'), sInput('framework', 'http_addr', d.http_addr, { placeholder: '0.0.0.0:9000' }, ctx), { tag: 'restart', ctrlCls: 'is-mid' }, ctx) +
        sRow('framework', 'log_level', 'log_level', help('log_level'), sSelect('framework', 'log_level', d.log_level, [['trace', 'trace'], ['debug', 'debug'], ['info', 'info'], ['warn', 'warn'], ['error', 'error']], {}, ctx), { ctrlCls: 'is-narrow' }, ctx);
    }
    if (scope === 'filesync') {
      var client = trim(d.mode) === 'client';
      var fsKind = (ctx && ctx.fsKind) ? ctx.fsKind : (ctx && ctx.idp === 'wiz' ? 'wiz' : 'set');
      return sRow('filesync', 'mode', 'mode', help('mode'), sSelect('filesync', 'mode', d.mode, [['server', 'server'], ['client', 'client']], {}, ctx), { ctrlCls: 'is-narrow' }, ctx) +
        sRow('filesync', 'bind_addr', 'bind_addr', help('bind_addr'), sInput('filesync', 'bind_addr', d.bind_addr, { placeholder: '0.0.0.0:7878', disabled: client }, ctx), { ctrlCls: 'is-mid', rowCls: client ? 'is-disabled' : '' }, ctx) +
        sRow('filesync', 'exclude_patterns', 'exclude_patterns', help('exclude_patterns'), sTextarea('filesync', 'exclude_patterns', d.exclude_patterns, 'set-patterns', 8, ctx), {}, ctx) +
        sRow('filesync', 'exclude_regex', 'exclude_regex', help('exclude_regex'), sTextarea('filesync', 'exclude_regex', d.exclude_regex, 'set-regex', 3, ctx), {}, ctx) +
        sRow('filesync', 'trash_expiry_days', 'trash_expiry_days', help('trash_expiry_days'), sInput('filesync', 'trash_expiry_days', d.trash_expiry_days, { type: 'number', min: 0, step: 1, inputmode: 'numeric' }, ctx), { ctrlCls: 'is-narrow' }, ctx) +
        sRow('filesync', 'full_scan_interval_secs', 'full_scan_interval_secs', help('full_scan_interval_secs'), sInput('filesync', 'full_scan_interval_secs', d.full_scan_interval_secs, { type: 'number', min: 1, step: 1, inputmode: 'numeric' }, ctx), { ctrlCls: 'is-narrow' }, ctx) +
        filesyncShareBlocksHtml(fsKind, d);
    }
    if (scope === 'filebrowser') {
      var swIds = idsFor('allow_delete');
      var sw = '<button class="set-switch" type="button" role="switch" id="' + esc(swIds.ctrl) + '" ' + actionAttr + '="' + esc(toggleAction) + '" data-field="allow_delete" aria-checked="' + (d.allow_delete ? 'true' : 'false') + '" aria-labelledby="' + esc(swIds.label) + '" aria-describedby="' + esc(swIds.help) + '">' +
        '<span class="set-switch-track" aria-hidden="true"><span class="set-switch-thumb"></span></span>' +
        '<span class="set-switch-text">' + (d.allow_delete ? 'On' : 'Off') + '</span></button>';
      var fbShareList = Array.isArray(shareList) ? shareList : [];
      var fbNames = fbShareList.map(function (sh) { return str(sh && (sh.name || sh.id)); }).filter(Boolean);
      var fbPills = fbNames.length
        ? fbNames.map(function (n) { return '<span class="gpill">' + esc(n) + '</span>'; }).join('')
        : '<span class="dex">No shares configured</span>';
      var fbShareIds = idsFor('shares');
      var fbIsWiz = !!(ctx && ctx.idp === 'wiz');
      var fbRowId = fbIsWiz ? 'wiz-filebrowser-shares' : 'set-filebrowser-shares-row';
      var fbShareRow = '<div class="set-row" id="' + esc(fbRowId) + '" tabindex="-1" ' + ((ctx && ctx.rowAttr) || 'data-set-row') + '="shares">' +
        '<div class="set-label"><div class="set-key-row"><span class="set-key mono" id="' + esc(fbShareIds.label) + '">shares</span></div>' +
          '<p class="set-help" id="' + esc(fbShareIds.help) + '">' + help('shares') + '</p></div>' +
        '<div class="set-control"><div class="bh-ops-inline" style="gap:5px">' + fbPills +
          (fbIsWiz
            ? '<button class="link" type="button" data-wiz-action="refresh-shares">Reload shares</button>'
            : (fbShareList.length ? '' : '<button class="btn btn-secondary sm" type="button" data-ops-action="settings-scope" data-scope="filesync">Open FileSync settings</button>')) +
        '</div>' +
        '<p class="set-err" id="' + esc(fbShareIds.err) + '" role="alert" hidden></p></div>' +
      '</div>';
      return fbShareRow +
        sRow('filebrowser', 'max_upload_mb', 'max_upload_mb', help('max_upload_mb'), sInput('filebrowser', 'max_upload_mb', d.max_upload_mb, { type: 'number', min: 1, step: 1, inputmode: 'numeric' }, ctx), { ctrlCls: 'is-narrow' }, ctx) +
        sRow('filebrowser', 'allow_delete', 'allow_delete', help('allow_delete'), sw, { labelledBy: swIds.label }, ctx);
    }
    var cloud = trim(d.storage_mode) === 'cloud';
    var modeIds = idsFor('storage_mode');
    var seg = '<div class="seg set-seg" role="group" id="' + esc(modeIds.ctrl) + '" aria-labelledby="' + esc(modeIds.label) + '" aria-describedby="' + esc(modeIds.help) + '">' +
      '<button class="seg-btn" type="button" ' + actionAttr + '="' + esc(storageAction) + '" data-value="cloud" aria-pressed="' + (cloud ? 'true' : 'false') + '">Cloud (local JSON)</button>' +
      '<button class="seg-btn" type="button" ' + actionAttr + '="' + esc(storageAction) + '" data-value="share" aria-pressed="' + (cloud ? 'false' : 'true') + '">Share-backed</button>' +
    '</div>';
    return sRow('notes', 'storage_mode', 'storage_mode', help('storage_mode'), seg, { labelledBy: modeIds.label, ctrlCls: 'is-mid' }, ctx) +
      sRow('notes', 'share_id', 'share_id', help('share_id'), sSelect('notes', 'share_id', shareOptionValue(d.share_id, shareList), shareOptions(d.share_id, shareList), { disabled: cloud }, ctx), { ctrlCls: 'is-narrow', rowCls: cloud ? 'is-disabled' : '' }, ctx) +
      sRow('notes', 'folder', 'folder', help('folder'), sInput('notes', 'folder', d.folder, { placeholder: 'Notes', disabled: cloud }, ctx), { ctrlCls: 'is-mid', rowCls: cloud ? 'is-disabled' : '' }, ctx) +
      sRow('notes', 'max_note_bytes', 'max_note_bytes', help('max_note_bytes'), sInput('notes', 'max_note_bytes', d.max_note_bytes, { type: 'number', min: 1, step: 1, inputmode: 'numeric' }, ctx), { ctrlCls: 'is-narrow' }, ctx);
  }

  function settingsFootInnerHtml(scope) {
    var s = st.settings.scopes[scope];
    var dirty = settingsDirty(scope);
    var errors = settingsValidate(scope, s.draft);
    var invalid = Object.keys(errors).length > 0;
    var notice = !!s.notice;
    var saving = !!st.settings.saving;
    var left = '';
    if (s.saveError) left += '<span class="set-state-note err" role="alert">' + esc(s.saveError) + '</span>';
    if (dirty) {
      left += '<span class="set-state dirty"><i class="set-state-dot" aria-hidden="true"></i>Unsaved changes</span>';
      left += invalid
        ? '<span class="set-state-note err">Resolve errors before saving.</span>'
        : (s.saveError ? '' : '<span class="set-state-note">Kept while you switch scopes.</span>');
    } else if (notice) {
      left += '<span class="set-state">' + ic('check') + 'Saved</span>';
      left += '<span class="set-state-note">Saved to config.toml · restart ' + esc(RESTART_LABEL[scope]) + ' to apply</span>';
    } else {
      left += '<span class="set-state">' + ic('check') + 'Saved</span><span class="set-state-note">Matches config.toml</span>';
    }
    return '<div class="set-foot-status" id="settingsFootStatus">' + left + '</div>' +
      '<div class="set-foot-acts">' +
        '<button class="btn btn-secondary" type="button" id="settingsDiscard" data-ops-action="settings-discard"' + ((dirty && !saving) ? '' : ' disabled') + '>Discard</button>' +
        '<button class="btn btn-primary" type="button" id="settingsSave" data-ops-action="settings-save"' + ((dirty && !invalid && !saving) ? '' : ' disabled') + '>' + (saving ? 'Saving…' : 'Save changes') + '</button>' +
      '</div>';
  }

  function settingsScopeItemHtml(def) {
    var meta = settingsScopeMeta(def.id);
    var on = st.settings.scope === def.id;
    var dirty = settingsDirty(def.id);
    return '<button class="scope-item' + (on ? ' active' : '') + '" type="button" data-ops-action="settings-scope" data-scope="' + esc(def.id) + '"' + (on ? ' aria-current="true"' : '') + '>' +
      '<span class="scope-top"><span class="scope-name">' + esc(def.label) + '</span>' +
        '<span class="scope-dirty-wrap"' + (dirty ? '' : ' hidden') + '><i class="scope-dirty" aria-hidden="true"></i><span class="sr">unsaved changes</span></span>' +
      '</span>' +
      '<span class="scope-tag">' + esc(def.tag) + '</span>' +
      '<span class="scope-meta"><span class="st ' + meta.stCls + '"><i class="dot ' + meta.stCls + '"></i>' + esc(meta.statusLabel) + '</span>' +
        metaVersionHtml(meta.version) +
        (def.web ? '<span class="scope-web">web app</span>' : '') +
      '</span>' +
    '</button>';
  }

  function settingsScopeNavHtml() {
    return SCOPE_DEFS.map(settingsScopeItemHtml).join('');
  }

  function settingsHeadInnerHtml(scope) {
    var meta = settingsScopeMeta(scope);
    var s = st.settings.scopes[scope];
    var problems = [];
    if (st.settings.metaError) problems.push('Status: ' + st.settings.metaError);
    if (scope !== 'framework' && st.settings.sharesError) problems.push('Shares: ' + st.settings.sharesError);
    if (scope === 'filesync' && st.settings.spacesError) problems.push('Base dirs: ' + st.settings.spacesError);
    var errHtml = problems.length
      ? '<p class="set-err" role="alert">' + esc(problems.join(' · ')) + ' <button class="tt" type="button" data-ops-action="settings-retry-meta">Retry</button></p>'
      : '';
    var side = '';
    if (scope !== 'framework' && meta.key !== 'checking' && meta.key !== 'missing') {
      if (meta.key === 'running') {
        side += '<button class="btn btn-secondary sm" type="button" data-ops-action="app-wizard" data-app="' + esc(scope) + '">' + ic('edit') + 'Reconfigure</button>';
      } else {
        side += '<button class="btn btn-primary sm" type="button" data-ops-action="app-wizard" data-app="' + esc(scope) + '">' + ic('settings') + 'Setup wizard</button>';
      }
    }
    return '<div>' +
      '<div class="set-title-row"><h2 id="settingsScopeTitle">' + esc(meta.label) + '</h2>' +
        '<span class="set-tag">' + esc(meta.tag) + '</span>' +
        '<span class="st ' + meta.stCls + '"><i class="dot ' + meta.stCls + '"></i>' + esc(meta.statusLabel) + '</span>' +
        metaVersionHtml(meta.version) +
      '</div>' +
      '<p class="set-desc">' + esc(meta.desc) + '</p>' +
      errHtml +
    '</div>' +
    '<div class="set-head-side">' + side + '<span class="pill hold" id="settingsRestartPill"' + (s.notice ? '' : ' hidden') + '>Restart required</span></div>';
  }

  function settingsPaneBodyHtml(scope) {
    var s = st.settings.scopes[scope];
    var def = scopeDef(scope);
    if (s.loaded && s.draft) {
      return '<div class="set-form" id="settingsForm">' + settingsFieldsHtml(scope) + '</div>' +
        '<div class="set-foot" id="settingsFoot">' + settingsFootInnerHtml(scope) + '</div>';
    }
    if (s.loading) {
      return '<div class="set-form" id="settingsFormState">' + emptyHtml('refresh', 'Loading ' + def.label + ' settings…') + '</div>';
    }
    if (s.error) {
      return '<div class="set-form" id="settingsFormState">' +
        emptyHtml('alert', 'Could not load ' + def.label + ' settings.', s.error,
          '<button class="btn btn-secondary sm" type="button" data-ops-action="settings-retry" data-scope="' + esc(scope) + '">' + ic('refresh') + 'Retry</button>') +
        '</div>';
    }
    return '<div class="set-form" id="settingsFormState">' + emptyHtml('settings', 'Loading ' + def.label + ' settings…') + '</div>';
  }

  function settingsHtml() {
    var scope = st.settings.scope;
    return '<div class="view-inner view-enter settings-view">' +
      '<div class="settings-wrap">' +
        '<aside class="scope-nav" aria-label="Settings scopes">' +
          '<div class="scope-head"><span class="cap">Scopes</span><span class="mono">' + SCOPE_DEFS.length + '</span></div>' +
          '<div class="scope-list" id="settingsScopeNav">' + settingsScopeNavHtml() + '</div>' +
          '<p class="scope-note">Changes are written to <code>config.toml</code>. Restart the scope to apply them.</p>' +
        '</aside>' +
        '<section class="settings-pane" aria-labelledby="settingsScopeTitle">' +
          '<div class="set-head" id="settingsHead">' + settingsHeadInnerHtml(scope) + '</div>' +
          settingsPaneBodyHtml(scope) +
        '</section>' +
      '</div>' +
    '</div>';
  }

  function renderSettings() {
    if (!isSettingsActive()) return;
    var host = document.getElementById('opsContent');
    if (!host) return;
    host.innerHTML = settingsHtml();
  }

  function updateSettingsNav() {
    var el = document.getElementById('settingsScopeNav');
    if (!el) return;
    var active = document.activeElement;
    var focusedScope = null;
    if (active && el.contains(active) && active.getAttribute && active.getAttribute('data-scope')) {
      focusedScope = active.getAttribute('data-scope');
    }
    el.innerHTML = settingsScopeNavHtml();
    if (focusedScope) {
      var buttons = el.querySelectorAll('[data-ops-action="settings-scope"]');
      for (var i = 0; i < buttons.length; i++) {
        if (buttons[i].getAttribute('data-scope') === focusedScope) {
          try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
          break;
        }
      }
    }
  }

  function updateSettingsHead() {
    var el = document.getElementById('settingsHead');
    if (!el) return;
    el.innerHTML = settingsHeadInnerHtml(st.settings.scope);
  }

  function updateNotesShareSelect() {
    var el = document.getElementById('set-notes-share_id');
    if (!el) return;
    var s = st.settings.scopes.notes;
    if (!s || !s.draft) return;
    refreshNotesSelectEl(el, s.draft, st.settings.shares, trim(s.draft.storage_mode) === 'cloud');
  }

  function refreshSettingsUI() {
    if (!isSettingsActive()) return;
    var scope = st.settings.scope;
    var s = st.settings.scopes[scope];
    if (!s || !s.draft) return;
    var form = document.getElementById('settingsForm');
    if (!form) return;
    var d = s.draft;

    if (scope === 'filesync') {
      var bind = document.getElementById('set-filesync-bind_addr');
      if (bind) {
        var client = trim(d.mode) === 'client';
        bind.disabled = client;
        var bindRow = bind.closest('.set-row');
        if (bindRow) bindRow.classList.toggle('is-disabled', client);
      }
      fsSyncModeVisibility('set', d.mode, form);
      fsUpdateZeroWarning('set', form);
    } else if (scope === 'notes') {
      var cloud = trim(d.storage_mode) === 'cloud';
      var shareSel = document.getElementById('set-notes-share_id');
      var folder = document.getElementById('set-notes-folder');
      if (shareSel) {
        refreshNotesSelectEl(shareSel, d, st.settings.shares, cloud);
        var sr = shareSel.closest('.set-row');
        if (sr) sr.classList.toggle('is-disabled', cloud);
      }
      if (folder) {
        folder.disabled = cloud;
        var fr = folder.closest('.set-row');
        if (fr) fr.classList.toggle('is-disabled', cloud);
      }
      var segBtns = form.querySelectorAll('[data-ops-action="settings-storage"]');
      for (var i = 0; i < segBtns.length; i++) {
        segBtns[i].setAttribute('aria-pressed', String(segBtns[i].getAttribute('data-value') === trim(d.storage_mode)));
      }
    } else if (scope === 'filebrowser') {
      var sw = document.getElementById('set-filebrowser-allow_delete');
      if (sw) {
        sw.setAttribute('aria-checked', String(!!d.allow_delete));
        var txt = sw.querySelector('.set-switch-text');
        if (txt) txt.textContent = d.allow_delete ? 'On' : 'Off';
      }
    }

    var rows = form.querySelectorAll('.set-row');
    for (var r = 0; r < rows.length; r++) {
      var row = rows[r];
      var f = row.getAttribute('data-set-row');
      if (!f) continue;
      var help = row.querySelector('.set-help');
      if (help) help.innerHTML = settingsHelp(scope, f, d, st.settings.shares);
    }

    var errors = settingsValidate(scope, d);
    for (var k = 0; k < rows.length; k++) {
      var row2 = rows[k];
      var field = row2.getAttribute('data-set-row');
      if (!field) continue;
      var errEl = document.getElementById('err-' + scope + '-' + field);
      if (!errEl) continue;
      var msg = errors[field] || '';
      errEl.textContent = msg;
      errEl.hidden = !msg;
      var ctrl = row2.querySelector('[data-ops-setting]');
      if (ctrl) {
        if (msg) ctrl.setAttribute('aria-invalid', 'true');
        else ctrl.removeAttribute('aria-invalid');
      }
    }
    fsApplyErrors('set', errors, form);

    var nav = document.getElementById('settingsScopeNav');
    if (nav) {
      var navBtns = nav.querySelectorAll('[data-ops-action="settings-scope"]');
      for (var n = 0; n < navBtns.length; n++) {
        var sc = navBtns[n].getAttribute('data-scope');
        var wrap = navBtns[n].querySelector('.scope-dirty-wrap');
        if (wrap) wrap.hidden = !settingsDirty(sc);
      }
    }
    var pill = document.getElementById('settingsRestartPill');
    if (pill) pill.hidden = !s.notice;
    var foot = document.getElementById('settingsFoot');
    if (foot) foot.innerHTML = settingsFootInnerHtml(scope);
  }

  function selectSettingScope(scope, focus) {
    if (SCOPE_IDS.indexOf(scope) === -1) return;
    if (st.settings.scope === scope) {
      if (focus) focusScopeButton(scope);
      return;
    }
    fsClearAutoTimer('set');
    st.settings.scope = scope;
    renderSettings();
    pushOpsRoute();
    ensureSettingsMeta();
    ensureScope(scope);
    var view = document.getElementById('view');
    if (view) view.scrollTop = 0;
    if (focus) focusScopeButton(scope);
  }

  function focusScopeButton(scope) {
    var nav = document.getElementById('settingsScopeNav');
    if (!nav) return;
    var buttons = nav.querySelectorAll('[data-ops-action="settings-scope"]');
    for (var i = 0; i < buttons.length; i++) {
      if (buttons[i].getAttribute('data-scope') === scope) {
        try { buttons[i].focus({ preventScroll: true }); } catch (e) { buttons[i].focus(); }
        return;
      }
    }
  }

  function updateSettingDraft(field, value, opts) {
    if (!st.active || st.tab !== 'settings') return;
    var scope = st.settings.scope;
    var s = st.settings.scopes[scope];
    if (!s || !s.draft) return;
    opts = opts || {};
    s.saveError = '';
    s.draft[field] = value;
    refreshSettingsUI();
  }

  function handleSettingControl(el, fromChange) {
    if (!el || !el.getAttribute) return;
    var field = el.getAttribute('data-ops-setting');
    if (!field) return;
    if (!st.active || st.tab !== 'settings') return;
    var scope = st.settings.scope;
    var s = st.settings.scopes[scope];
    if (!s || !s.draft) return;
    var value = el.value;
    if (!fromChange && (s.draft[field] === value)) return;
    updateSettingDraft(field, value, { change: !!fromChange });
  }

  function handleSettingsFsField(el, fromChange) {
    if (!st.active || st.tab !== 'settings' || st.settings.scope !== 'filesync') return;
    var s = st.settings.scopes.filesync;
    if (!s || !s.loaded || !s.draft) return;
    var changed = fsHandleInput('set', el, fromChange);
    if (!changed) return;
    s.saveError = '';
    refreshSettingsUI();
  }

  function setSettingStorage(value) {
    if (!st.active || st.tab !== 'settings' || st.settings.scope !== 'notes') return;
    if (value !== 'cloud' && value !== 'share') return;
    var s = st.settings.scopes.notes;
    if (!s || !s.draft) return;
    s.draft.storage_mode = value;
    s.saveError = '';
    refreshSettingsUI();
  }

  function toggleSettingBoolean(field) {
    if (!st.active || st.tab !== 'settings' || st.settings.scope !== 'filebrowser') return;
    if (field !== 'allow_delete') return;
    var s = st.settings.scopes.filebrowser;
    if (!s || !s.draft) return;
    s.draft.allow_delete = !s.draft.allow_delete;
    s.saveError = '';
    refreshSettingsUI();
  }

  function frameworkPayloadFromDraft(d) {
    var norm = normalizeDraft('framework', d);
    return {
      http_addr: norm.http_addr,
      log_level: norm.log_level
    };
  }

  function fallbackSaveLocal(scope, s) {
    var norm = normalizeDraft(scope, s.draft);
    s.saved = cloneJson(norm);
    s.draft = cloneJson(norm);
    s.loaded = true;
  }

  async function saveSettings() {
    if (!isSettingsActive()) return;
    if (st.settings.saving) return;
    var scope = st.settings.scope;
    var s = st.settings.scopes[scope];
    if (!s || !s.loaded || !s.draft) return;
    var errors = settingsValidate(scope, s.draft);
    if (Object.keys(errors).length) { refreshSettingsUI(); return; }
    if (!settingsDirty(scope)) return;

    st.settings.saving = true;
    s.saveError = '';
    refreshSettingsUI();

    var savedOk = false;
    try {
      if (scope === 'framework') {
        var payload = frameworkPayloadFromDraft(s.draft);
        var res = await apiCall('PUT', '/api/core/framework/config', payload);
        if (!res.ok) {
          s.saveError = res.error;
          toast(res.error, 'err');
          return;
        }
        s.notice = true;
        var cfgRes = await apiCall('GET', '/api/core/framework/config');
        if (cfgRes.ok && cfgRes.data && isPlainObject(cfgRes.data.config)) {
          var cfg = cloneJson(cfgRes.data.config);
          s.raw = cfg;
          var fresh = frameworkDraftFromConfig(cfg);
          s.saved = cloneJson(fresh);
          s.draft = cloneJson(fresh);
          s.loaded = true;
          s.error = '';
        } else {
          var fallback = normalizeDraft('framework', s.draft);
          s.saved = cloneJson(fallback);
          s.draft = cloneJson(fallback);
        }
        savedOk = true;
        toast('Framework settings saved · restart the server to apply');
      } else {
        if (scope === 'notes') normalizeShareSelectionInDraft('notes', s.draft, st.settings.shares);

        if (scope === 'filesync' && trim(s.draft.mode) === 'server') {
          if (s.fsServerError) {
            s.saveError = 'Could not load existing shares or base directories: ' + s.fsServerError;
            toast(s.saveError, 'err');
            return;
          }
          var rec = await reconcileServerShares({
            baseDirs: cloneJson(s.baseDirs || []),
            serverShares: cloneJson(s.serverShares || [])
          });
          s.baseDirs = cloneJson(rec.baseDirs);
          s.serverShares = cloneJson(rec.serverShares);
          if (rec.live) storeLiveShares(rec.live);
          if (!rec.ok) {
            s.saveError = rec.error || 'Could not save server shares.';
            toast(s.saveError, 'err');
            return;
          }
          s.savedBaseDirs = cloneJson(rec.baseDirs);
          s.savedServerShares = cloneJson(rec.serverShares);
          s.baseDirs = cloneJson(rec.baseDirs);
          s.serverShares = cloneJson(rec.serverShares);
          s.fsServerError = '';
        }

        var toml;
        try {
          toml = buildAppToml(scope, s.draft, s.raw);
        } catch (errToml) {
          s.saveError = (errToml && errToml.message) ? errToml.message : 'Could not serialize configuration.';
          toast(s.saveError, 'err');
          return;
        }
        var putRes = await apiCall('PUT', '/api/core/apps/' + encodeURIComponent(scope) + '/config', { toml: toml });
        if (!putRes.ok) {
          s.saveError = putRes.error;
          toast(putRes.error, 'err');
          return;
        }
        s.notice = true;
        var infoRes = await apiCall('GET', '/api/core/apps/' + encodeURIComponent(scope));
        if (infoRes.ok && infoRes.data) {
          var rawCfg = parseConfigJson(infoRes.data.config_json);
          if (rawCfg) {
            s.raw = cloneJson(rawCfg);
            var freshDraft = initScopeDraft(scope, rawCfg);
            s.saved = cloneJson(freshDraft);
            s.draft = cloneJson(freshDraft);
            s.loaded = true;
            s.error = '';
            updateMetaAppFromInfo(infoRes.data);
          } else {
            fallbackSaveLocal(scope, s);
          }
        } else {
          fallbackSaveLocal(scope, s);
        }
        // Refresh shares/spaces + status meta so Notes/FileBrowser see new shares.
        await ensureSettingsMeta(true);
        if (scope === 'filesync') {
          if (trim(s.draft && s.draft.mode) === 'server') {
            s.baseDirs = cloneJson(st.settings.base_dirs || []);
            s.savedBaseDirs = cloneJson(st.settings.base_dirs || []);
            s.serverShares = serverRowsFromShares(st.settings.shares || []);
            s.savedServerShares = cloneJson(s.serverShares);
            s.fsServerError = '';
          }
        }
        if (scope === 'notes') {
          normalizeNotesSettingsShareRefs();
          updateNotesShareSelect();
        }
        savedOk = true;
        toast(scopeDef(scope).label + ' settings saved · restart ' + RESTART_LABEL[scope] + ' to apply');
      }
    } finally {
      st.settings.saving = false;
      if (scope === 'filesync' && st.settings.scope === scope) {
        if (!savedOk) {
          // Rebuild dynamic share rows after partial reconcile/failure state changes.
          fsReplaceBlocks('set');
        }
      }
      if (savedOk && isSettingsActive()) {
        if (st.settings.scope === scope) renderSettings();
        else { updateSettingsNav(); updateSettingsHead(); }
      } else if (isSettingsActive()) {
        if (st.settings.scope === scope) refreshSettingsUI();
        updateSettingsNav();
      }
    }
  }

  function discardSettings() {
    if (!isSettingsActive()) return;
    if (st.settings.saving) return;
    var scope = st.settings.scope;
    var s = st.settings.scopes[scope];
    if (!s || !s.saved || !settingsDirty(scope)) return;
    s.draft = cloneJson(s.saved);
    if (scope === 'filesync') {
      s.baseDirs = cloneJson(s.savedBaseDirs || []);
      s.serverShares = cloneJson(s.savedServerShares || []);
    }
    s.saveError = '';
    renderSettings();
    toast('Changes discarded · ' + scopeDef(scope).label + ' reverted to saved values');
  }

  /* ==========================================================================
     Setup wizard — first-run onboarding + per-app setup
     ========================================================================== */
  var WIZ_SCOPES = ['filesync', 'filebrowser', 'notes'];

  var WIZ_APP_TIPS = {
    filesync: 'Server mode serves the framework shares you configure below. Client mode syncs local folders to a remote ByteHive FileSync server.',
    filebrowser: 'File Browser serves the shares configured in FileSync. Add at least one server share first; public links and local access are managed per folder in Files.',
    notes: 'Cloud mode stores notes on the server and works immediately. Share-backed mode stores notes inside a configured share.'
  };

  var FS_CSS =
    '.bh-fs-blocks{display:flex;flex-direction:column;gap:18px;margin-top:18px}' +
    '.bh-fs-block{border-top:1px solid var(--line);padding-top:14px;display:flex;flex-direction:column;gap:9px;min-width:0}' +
    '.bh-fs-block[hidden]{display:none!important}' +
    '.bh-fs-block-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px 14px;flex-wrap:wrap}' +
    '.bh-fs-block-title{display:flex;flex-direction:column;gap:4px;min-width:0}' +
    '.bh-fs-block-title b{font:600 12.5px/1.2 var(--sans);color:var(--t1);letter-spacing:-.005em}' +
    '.bh-fs-block-title span{font-size:11.5px;line-height:1.5;color:var(--t3);max-width:68ch}' +
    '.bh-fs-subhead{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:2px}' +
    '.bh-fs-list{display:flex;flex-direction:column;gap:6px;min-width:0}' +
    '.bh-fs-base-row{display:grid;grid-template-columns:minmax(0,1fr) 26px;gap:4px 6px;align-items:center}' +
    '.bh-fs-base-row .set-err{grid-column:1 / -1;margin:0}' +
    '.bh-fs-share-row{display:flex;flex-direction:column;gap:5px;border:1px solid var(--line-soft);border-radius:var(--r);padding:8px 9px;background:rgba(255,255,255,.012);min-width:0}' +
    '.bh-fs-share-row.is-removed{opacity:.66;border-color:var(--red-line);background:var(--red-wash)}' +
    '.bh-fs-share-row.is-removed .bh-fs-existing-name b{text-decoration:line-through;color:var(--t2)}' +
    '.bh-fs-share-grid{display:grid;grid-template-columns:minmax(120px,190px) minmax(0,1fr) 26px;gap:7px 8px;align-items:start}' +
    '.bh-fs-client-grid{display:grid;grid-template-columns:minmax(105px,1.05fr) minmax(115px,1fr) minmax(140px,1.3fr) minmax(90px,.8fr) auto 26px;gap:7px 8px;align-items:start}' +
    '.bh-fs-field{display:flex;flex-direction:column;gap:4px;min-width:0;margin:0}' +
    '.bh-fs-field>.cap{font-size:8.5px;letter-spacing:.09em;line-height:1.1}' +
    '.bh-fs-field .set-err{margin:0}' +
    '.bh-fs-check{display:flex;flex-direction:column;gap:4px;align-items:flex-start;min-width:0;margin:0;font:600 8.5px/1.1 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--t3)}' +
    '.bh-fs-check .cb{margin-top:5px}' +
    '.bh-fs-rowbtn{align-self:end;margin-bottom:1px}' +
    '.bh-fs-existing{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;min-width:0}' +
    '.bh-fs-existing-acts{display:flex;align-items:center;justify-content:flex-end;gap:6px;flex-wrap:wrap;flex:none}' +
    '.bh-fs-existing-main{display:flex;flex-direction:column;gap:3px;min-width:0;flex:1}' +
    '.bh-fs-existing-name{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0}' +
    '.bh-fs-existing-name b{font:600 12px/1.25 var(--mono);color:var(--t1);word-break:break-word}' +
    '.bh-fs-existing-meta{font:400 11px/1.45 var(--mono);color:var(--t3);word-break:break-all}' +
    '.bh-fs-empty{font-size:11.5px;line-height:1.5;color:var(--t3);padding:9px 10px;border:1px dashed var(--line);border-radius:var(--r);background:rgba(255,255,255,.01)}' +
    '.bh-fs-warn{display:flex;align-items:flex-start;gap:7px;padding:8px 9px;border:1px solid var(--amber-line);border-radius:var(--r);background:var(--amber-wash);font-size:11.5px;line-height:1.5;color:var(--t2)}' +
    '.bh-fs-warn .ic{flex:none;width:13px;height:13px;margin-top:2px;color:var(--amber)}' +
    '.bh-fs-sec-err{margin:0}' +
    '@media (max-width:1000px){' +
      '.bh-fs-client-grid{grid-template-columns:repeat(2,minmax(0,1fr)) 26px}' +
      '.bh-fs-client-grid .bh-fs-rowbtn{grid-column:3;grid-row:1 / span 5}' +
    '}' +
    '@media (max-width:720px){' +
      '.bh-fs-share-grid{grid-template-columns:minmax(0,1fr) 26px}' +
      '.bh-fs-share-grid .bh-fs-field{grid-column:1}' +
      '.bh-fs-share-grid .bh-fs-rowbtn{grid-column:2;grid-row:1 / span 2}' +
      '.bh-fs-client-grid{grid-template-columns:minmax(0,1fr) 26px}' +
      '.bh-fs-client-grid .bh-fs-field,.bh-fs-client-grid .bh-fs-check{grid-column:1}' +
      '.bh-fs-client-grid .bh-fs-rowbtn{grid-column:2;grid-row:1 / span 5}' +
      '.bh-fs-block-title span{font-size:11px}' +
    '}';

  var WIZ_CSS =
    '.wiz-modal{width:min(760px,100%);max-width:760px}' +
    '.wiz-shell{display:flex;flex-direction:column;max-height:calc(100dvh - 10vh - 48px);min-height:0;outline:none}' +
    '.wiz-head{flex:none;display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:16px 12px 14px 20px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,rgba(255,172,28,.055),rgba(255,172,28,0) 78%)}' +
    '.wiz-head-main{min-width:0}' +
    '.wiz-kicker{display:flex;align-items:center;gap:7px;margin-bottom:7px;font:600 9.5px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--accent)}' +
    '.wiz-kicker::before{content:"";width:14px;height:1px;background:var(--accent);display:inline-block}' +
    '.wiz-head h2{margin:0;font:600 20px/1.15 var(--sans);letter-spacing:-.015em;color:var(--t1);outline:none}' +
    '.wiz-sub{margin:6px 0 0;max-width:58ch;font-size:12px;line-height:1.5;color:var(--t2)}' +
    '.wiz-close{flex:none}' +
    '.wiz-close:disabled{opacity:.4;cursor:not-allowed}' +
    '.wiz-steps{flex:none;display:flex;align-items:center;overflow-x:auto;padding:8px 20px;border-bottom:1px solid var(--line-soft);background:#14191d;scrollbar-width:none}' +
    '.wiz-steps::-webkit-scrollbar{display:none}' +
    '.wiz-step{display:inline-flex;align-items:center;gap:6px;flex:none;padding:3px 0;font:500 10.5px/1 var(--mono);letter-spacing:.03em;color:var(--t3);white-space:nowrap}' +
    '.wiz-step-n{display:grid;place-items:center;width:17px;height:17px;border:1px solid var(--line-strong);border-radius:50%;background:var(--panel);color:var(--t3);font:600 9px/1 var(--mono);flex:none}' +
    '.wiz-step-n .ic{width:10px;height:10px}' +
    '.wiz-step.active{color:var(--t1)}' +
    '.wiz-step.active .wiz-step-n{border-color:var(--accent);background:var(--accent);color:var(--accent-ink)}' +
    '.wiz-step.done{color:var(--t2)}' +
    '.wiz-step.done .wiz-step-n{border-color:var(--accent-line);background:var(--accent-wash);color:var(--accent)}' +
    '.wiz-step.saved{color:var(--t2)}' +
    '.wiz-step.saved .wiz-step-n{border-color:var(--ok-line);background:var(--ok-wash);color:var(--ok)}' +
    '.wiz-step.fail{color:var(--red)}' +
    '.wiz-step.fail .wiz-step-n{border-color:var(--red-line);background:var(--red-wash);color:var(--red)}' +
    '.wiz-step-sep{flex:none;width:14px;height:1px;margin:0 5px;background:var(--line)}' +
    '.wiz-body{flex:1;min-height:0;overflow:auto;padding:18px 20px 20px;display:flex;flex-direction:column;gap:14px}' +
    '.wiz-body .set-form{padding:0}' +
    '.wiz-body .set-row:last-child{border-bottom:0;padding-bottom:0}' +
    '.wiz-foot{flex:none;display:flex;align-items:center;justify-content:space-between;gap:10px 12px;flex-wrap:wrap;padding:11px 20px 12px;border-top:1px solid var(--line);background:#14191d}' +
    '.wiz-foot-l{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}' +
    '.wiz-foot-r{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto}' +
    '.wiz-foot-note{font-size:11px;line-height:1.4;color:var(--red)}' +
    '.wiz-skip{color:var(--t3)}' +
    '.wiz-skip:hover{color:var(--t1);background:var(--hover)}' +
    '.wiz-apps{display:flex;flex-direction:column;gap:8px}' +
    '.wiz-app{position:relative;display:flex;align-items:flex-start;gap:12px;padding:12px 13px;border:1px solid var(--line);border-radius:var(--r);background:var(--panel);cursor:pointer;transition:border-color var(--tr),background var(--tr)}' +
    '.wiz-app:hover{border-color:var(--line-strong);background:var(--panel-2)}' +
    '.wiz-app.on{border-color:var(--accent-line);background:var(--accent-wash)}' +
    '.wiz-app:focus-within{border-color:var(--accent-line)}' +
    '.wiz-app-ic{flex:none;width:30px;height:30px;display:grid;place-items:center;border:1px solid var(--line);border-radius:var(--r);background:var(--panel-2);color:var(--t2)}' +
    '.wiz-app-ic .ic{width:15px;height:15px}' +
    '.wiz-app.on .wiz-app-ic{border-color:var(--accent-line);background:var(--accent-wash);color:var(--accent)}' +
    '.wiz-app-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:4px}' +
    '.wiz-app-name{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0}' +
    '.wiz-app-name b{font:600 13px/1.2 var(--sans);color:var(--t1);letter-spacing:-.005em}' +
    '.wiz-app-desc{font-size:11.5px;line-height:1.5;color:var(--t2)}' +
    '.wiz-app-tip{font-size:11px;line-height:1.45;color:var(--t3)}' +
    '.wiz-app-cb{flex:none;margin:1px 2px 0 2px}' +
    '.wiz-app-cb:focus-visible{outline:2px solid var(--accent);outline-offset:2px}' +
    '.wiz-note{display:flex;align-items:flex-start;gap:8px;padding:9px 10px;border:1px solid var(--line);border-radius:var(--r);background:rgba(255,255,255,.018);font-size:11.5px;line-height:1.5;color:var(--t2)}' +
    '.wiz-note .ic{flex:none;width:13px;height:13px;margin-top:2px;color:var(--t3)}' +
    '.wiz-note.warn{border-color:var(--amber-line);background:var(--amber-wash);color:var(--t2)}' +
    '.wiz-note.warn .ic{color:var(--amber)}' +
    '.wiz-alert{display:flex;align-items:flex-start;gap:8px;padding:9px 10px;border:1px solid var(--red-line);border-radius:var(--r);background:var(--red-wash);font-size:11.5px;line-height:1.5;color:var(--red);overflow-wrap:anywhere}' +
    '.wiz-alert .ic{flex:none;width:13px;height:13px;margin-top:2px}' +
    '.wiz-alert b{font-weight:600;color:var(--t1);margin-right:4px}' +
    '.wiz-app-head{display:flex;align-items:flex-start;gap:11px;padding:1px 0 0}' +
    '.wiz-app-head .wiz-app-ic{width:34px;height:34px}' +
    '.wiz-app-head .wiz-app-ic .ic{width:17px;height:17px}' +
    '.wiz-app-headmain{flex:1;min-width:0;display:flex;flex-direction:column;gap:4px}' +
    '.wiz-detail{color:var(--t3)}' +
    '.wiz-body .set-tag{font:400 11px/1.3 var(--mono);color:var(--t3)}' +
    '.wiz-review{display:flex;flex-direction:column;gap:8px}' +
    '.wiz-rev{border:1px solid var(--line);border-radius:var(--r);background:var(--panel);padding:11px 12px;display:flex;flex-direction:column;gap:9px}' +
    '.wiz-rev.ok{border-color:var(--ok-line)}' +
    '.wiz-rev.err{border-color:var(--red-line);background:rgba(255,107,87,.035)}' +
    '.wiz-rev-top{display:flex;align-items:center;gap:9px;flex-wrap:wrap;min-width:0}' +
    '.wiz-rev-ic{flex:none;width:26px;height:26px;display:grid;place-items:center;border:1px solid var(--line);border-radius:var(--r);background:var(--panel-2);color:var(--t2)}' +
    '.wiz-rev-ic .ic{width:14px;height:14px}' +
    '.wiz-rev-name{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0}' +
    '.wiz-rev-name b{font:600 12.5px/1.2 var(--sans);color:var(--t1)}' +
    '.wiz-rev-top .spacer{flex:1}' +
    '.wiz-rev .kv-grid{gap:6px 18px}' +
    '.wiz-rev .kv .k{font-size:8.5px}' +
    '.wiz-rev .kv .v{font-size:11px;line-height:1.4}' +
    '.wiz-rev-err{display:flex;align-items:flex-start;gap:7px;padding:8px 9px;border:1px solid var(--red-line);border-radius:2px;background:var(--red-wash);font-size:11.5px;line-height:1.5;color:var(--red);overflow-wrap:anywhere}' +
    '.wiz-rev-err .ic{flex:none;width:13px;height:13px;margin-top:2px}' +
    '.wiz-rev-err b{color:var(--t1);font-weight:600}' +
    '.wiz-none{display:flex;flex-direction:column;align-items:center;gap:7px;padding:22px 14px;border:1px dashed var(--line-strong);border-radius:var(--r);text-align:center;color:var(--t3);font-size:11.5px;line-height:1.5}' +
    '.wiz-none .ic{width:20px;height:20px;color:var(--t3)}' +
    '.wiz-none b{font:600 13px/1.2 var(--sans);color:var(--t1)}' +
    '.pill.ok{color:var(--ok);border-color:var(--ok-line);background:var(--ok-wash)}' +
    '.pill .dot{width:5px;height:5px}' +
    '.wiz-foot .btn .dot{width:5px;height:5px}' +
    '@media (max-width:720px){' +
      '.wiz-shell{max-height:calc(100dvh - 7vh - 24px)}' +
      '.wiz-head{padding:14px 10px 12px 14px}' +
      '.wiz-head h2{font-size:18px}' +
      '.wiz-steps{padding:8px 14px}' +
      '.wiz-body{padding:14px}' +
      '.wiz-foot{padding:10px 14px 11px}' +
      '.wiz-foot-l{flex:1 1 100%}' +
      '.wiz-foot-r{flex:1 1 100%;margin-left:0}' +
      '.wiz-foot-r .btn{flex:1 1 auto}' +
      '.wiz-foot-l .btn{flex:0 1 auto}' +
      '.wiz-app{padding:11px 10px;gap:10px}' +
      '.wiz-body .set-row{grid-template-columns:1fr;gap:7px;padding:12px 0 13px}' +
    '}';

  var wiz = {
    open: false,
    _sharesPromise: null,
    launching: false,
    listenerBound: false,
    mode: '',
    scope: '',
    step: 0,
    apps: {},
    selected: {},
    drafts: {},
    raw: {},
    shares: [],
    sharesErr: '',
    baseDirs: [],
    spacesErr: '',
    serverLoadError: '',
    serverShares: [],
    savedScopes: {},
    results: {},
    touched: {},
    initialRunning: false,
    initialStatus: '',
    busy: false,
    phase: '',
    actionError: '',
    completeError: '',
    confirmClose: false,
    session: 0,
    observer: null,
    captureAttached: false,
    autoChecked: false,
    autoCheckInFlight: false,
    autoDefer: 0,
    autoDeferTimer: null
  };

  function wizIsAdmin() {
    return typeof BH.isAdmin === 'function' && !!BH.isAdmin();
  }

  function wizDraftFor(scope, rawCfg) {
    var d = initScopeDraft(scope, isPlainObject(rawCfg) ? rawCfg : {});
    if (scope === 'filesync' && !trim(d.bind_addr)) d.bind_addr = '0.0.0.0:7878';
    return d;
  }

  function wizEnabledScopes() {
    return WIZ_SCOPES.filter(function (s) { return !!wiz.selected[s]; });
  }

  function wizAppInfo(scope) {
    return wiz.apps && wiz.apps[scope] ? wiz.apps[scope] : null;
  }

  function wizAppDesc(scope) {
    var def = scopeDef(scope);
    var info = wizAppInfo(scope);
    var d = info && info.description ? str(info.description) : '';
    return d || def.desc;
  }

  function wizStatusPillHtml(status, detail) {
    var s = str(status).toLowerCase();
    if (!s) return '';
    var info = appStatusInfo(s);
    var cls = info.key === 'running' ? ' ok' : (info.key === 'failed' ? ' err' : '');
    return '<span class="pill' + cls + '"' + (detail ? ' title="' + esc(detail) + '"' : '') + '>' + esc(info.label) + '</span>';
  }

  function wizFieldCtx(scope) {
    return {
      idp: 'wiz',
      fsKind: 'wiz',
      draft: wiz.drafts[scope],
      saved: null,
      shares: wiz.shares || [],
      fieldAttr: 'data-wiz-setting',
      actionAttr: 'data-wiz-action',
      storageAction: 'storage',
      toggleAction: 'toggle',
      rowAttr: 'data-wiz-row'
    };
  }

  function wizValidationCtx(scope) {
    if (scope === 'filesync') {
      return {
        baseDirs: wiz.baseDirs || [],
        serverShares: wiz.serverShares || [],
        serverLoadError: wiz.serverLoadError || '',
        requireServerShare: true
      };
    }
    return { shares: wiz.shares || [] };
  }

  function wizValidateDraft(scope, draft) {
    return validateSettings(scope, draft || {}, wizValidationCtx(scope));
  }

  function wizAppTip(scope) {
    if (scope === 'filebrowser') {
      var shares = wiz.shares || [];
      if (shares.length) {
        var names = shares.slice(0, 5).map(function (sh) { return str(sh.name || sh.id); }).filter(Boolean);
        return 'Serves the configured shares: ' + names.join(', ') + (shares.length > 5 ? ', …' : '') + '. Add or adopt shares in the FileSync step.';
      }
      return 'Needs at least one configured share. Add a server share in the FileSync step before setting up File Browser.';
    }
    return WIZ_APP_TIPS[scope] || '';
  }

  function wizStepList() {
    if (wiz.mode === 'app') {
      return [{ type: 'app', key: wiz.scope, scope: wiz.scope, label: scopeDef(wiz.scope).label }];
    }
    var steps = [{ type: 'choose', key: 'choose', label: 'Apps' }];
    wizEnabledScopes().forEach(function (scope) {
      steps.push({ type: 'app', key: scope, scope: scope, label: scopeDef(scope).label });
    });
    steps.push({ type: 'review', key: 'review', label: 'Review' });
    return steps;
  }

  function wizCurStep() {
    var steps = wizStepList();
    var idx = Math.max(0, Math.min(wiz.step, steps.length - 1));
    return steps[idx] || { type: 'choose', key: 'choose', label: 'Apps' };
  }

  function wizCurrentFormScope() {
    var step = wizCurStep();
    return step && step.type === 'app' ? step.scope : '';
  }

  function wizInitState(mode, scope, appsList, sharesRes, spacesRes) {
    fsClearAutoTimer('wiz');
    wiz.mode = mode;
    wiz.scope = scope || '';
    wiz.step = 0;
    wiz.apps = {};
    wiz.selected = {};
    wiz.drafts = {};
    wiz.raw = {};
    wiz.results = {};
    wiz.touched = {};
    wiz.savedScopes = {};
    wiz.baseDirs = [];
    wiz.spacesErr = '';
    wiz.serverShares = [];
    wiz.serverLoadError = '';
    wiz.initialRunning = false;
    wiz.initialStatus = '';
    wiz.busy = false;
    wiz.phase = '';
    wiz.actionError = '';
    wiz.completeError = '';
    wiz.confirmClose = false;
    WIZ_SCOPES.forEach(function (s) {
      var info = null;
      (appsList || []).forEach(function (a) {
        if (a && str(a.name) === s) info = a;
      });
      wiz.apps[s] = info || null;
      var rawCfg = parseConfigJson(info && info.config_json);
      wiz.raw[s] = rawCfg ? cloneJson(rawCfg) : {};
      wiz.drafts[s] = wizDraftFor(s, rawCfg || {});
      wiz.selected[s] = false;
    });
    var sharesOk = !!(sharesRes && sharesRes.ok && sharesRes.data);
    wiz.shares = sharesOk ? normalizeLiveShares(sharesRes.data.shares) : [];
    wiz.sharesErr = sharesOk ? '' : (sharesRes ? errorText(sharesRes) : '');
    var spacesOk = !!(spacesRes && spacesRes.ok && spacesRes.data);
    wiz.baseDirs = spacesOk ? normalizeBaseDirsData(spacesRes.data.base_dirs) : [];
    wiz.spacesErr = spacesOk ? '' : (spacesRes ? errorText(spacesRes) : '');
    wiz.serverLoadError = [wiz.sharesErr, wiz.spacesErr].filter(Boolean).join(' · ');
    wiz.serverShares = serverRowsFromShares(wiz.shares);
    normalizeShareSelectionInDraft('notes', wiz.drafts.notes, wiz.shares);
    wiz._sharesPromise = null;
    if (mode === 'app' && scope) {
      var info = wiz.apps[scope];
      wiz.selected[scope] = true;
      wiz.initialStatus = info ? str(info.status).toLowerCase() : '';
      wiz.initialRunning = wiz.initialStatus === 'running';
    }
    wiz.session += 1;
  }

  async function openOnboardingWizard() {
    if (!wizIsAdmin() || wiz.open || wiz.launching) return false;
    wiz.launching = true;
    var results = await Promise.all([
      apiCall('GET', '/api/core/apps'),
      apiCall('GET', '/api/core/shares'),
      apiCall('GET', '/api/core/spaces')
    ]);
    wiz.launching = false;
    if (!wizIsAdmin() || wiz.open) return false;
    var appsRes = results[0];
    var sharesRes = results[1];
    var spacesRes = results[2];
    if (!appsRes || !appsRes.ok || !appsRes.data || !Array.isArray(appsRes.data.apps)) {
      toast('Could not load apps for setup' + (appsRes ? ': ' + errorText(appsRes) : '.'), 'err');
      return false;
    }
    wizInitState('onboarding', '', appsRes.data.apps, sharesRes, spacesRes);
    WIZ_SCOPES.forEach(function (scope) {
      var info = wiz.apps[scope];
      var running = info && str(info.status).toLowerCase() === 'running';
      wiz.selected[scope] = (scope === 'filesync' || scope === 'notes' || running);
      if (wiz.selected[scope]) wiz.results[scope] = { state: 'pending', error: '' };
    });
    return wizOpenModal();
  }

  async function openAppWizard(name, btn) {
    if (!wizIsAdmin() || !name || SCOPE_IDS.indexOf(name) === -1 || name === 'framework') return;
    if (wiz.open || wiz.launching) return;
    wiz.launching = true;
    var results = await pendingCall('wizard:open:' + name, btn, function () {
      return Promise.all([
        apiCall('GET', '/api/core/apps/' + encodeURIComponent(name)),
        apiCall('GET', '/api/core/shares'),
        apiCall('GET', '/api/core/spaces')
      ]);
    });
    wiz.launching = false;
    if (!wizIsAdmin() || wiz.open) return;
    if (!results || results.skipped) return;
    if (!results[0] || !results[1] || !results[2]) {
      toast('Could not load ' + scopeDef(name).label + ' settings.', 'err');
      return;
    }
    var infoRes = results[0];
    var sharesRes = results[1];
    var spacesRes = results[2];
    if (!infoRes.ok || !infoRes.data) {
      toast('Could not load ' + scopeDef(name).label + ' settings: ' + errorText(infoRes), 'err');
      return;
    }
    wizInitState('app', name, [infoRes.data], sharesRes, spacesRes);
    wizOpenModal();
  }

  async function maybeStartOnboarding() {
    if (!wizIsAdmin() || wiz.open || wiz.launching || wiz.autoCheckInFlight) return;
    if (wiz.autoChecked) return;
    wiz.autoCheckInFlight = true;
    var res = await apiCall('GET', '/api/core/onboarding');
    wiz.autoCheckInFlight = false;
    if (!wizIsAdmin() || wiz.open) return;
    if (!res || !res.ok || !res.data || typeof res.data.completed === 'undefined') return;
    if (res.data.completed !== false) { wiz.autoChecked = true; return; }
    var modalRoot = document.getElementById('modalRoot');
    if (modalRoot && !modalRoot.hidden) {
      if (wiz.autoDefer < 8) {
        wiz.autoDefer += 1;
        wiz.autoDeferTimer = setTimeout(function () { maybeStartOnboarding(); }, 650);
      }
      return;
    }
    wiz.autoChecked = true;
    var opened = await openOnboardingWizard();
    if (!opened) wiz.autoChecked = false;
  }

  function resetSetupState() {
    wiz.autoChecked = false;
    wiz.autoCheckInFlight = false;
    wiz.autoDefer = 0;
    if (wiz.autoDeferTimer) {
      clearTimeout(wiz.autoDeferTimer);
      wiz.autoDeferTimer = null;
    }
  }

  function wizModalLabel() {
    if (wiz.mode === 'app') return (wiz.initialRunning ? 'Reconfigure ' : 'Set up ') + scopeDef(wiz.scope).label + ' — setup wizard';
    return 'ByteHive setup wizard';
  }

  function wizOpenModal() {
    if (!wizIsAdmin()) return false;
    wiz.open = true;
    wiz.confirmClose = false;
    wizAttachCapture();
    try {
      if (typeof BH.openModal !== 'function') throw new Error('Modal unavailable');
      BH.openModal('<div class="wiz-shell" id="wizRoot"></div>', {
        label: wizModalLabel(),
        kind: 'wizard',
        className: 'wiz-modal',
        focus: '#wizTitle',
        onOpen: function () {
          renderWizard('#wizTitle');
          wizObserveModal();
        }
      });
      return true;
    } catch (e) {
      wiz.open = false;
      wizCleanupDom();
      toast('Could not open the setup wizard', 'err');
      return false;
    }
  }

  function wizObserveModal() {
    var root = document.getElementById('modalRoot');
    if (!root || typeof MutationObserver === 'undefined') return;
    if (wiz.observer) { try { wiz.observer.disconnect(); } catch (e) {} }
    wiz.observer = new MutationObserver(function () {
      if (!wiz.open) return;
      if (document.getElementById('wizRoot')) return;
      var touched = Object.keys(wiz.touched || {});
      wiz.open = false;
      wiz.busy = false;
      wiz.phase = '';
      wiz.session += 1;
      wizCleanupDom();
      refreshAfterWizard(touched);
    });
    wiz.observer.observe(root, { childList: true });
  }

  function wizOnDocKeydownCapture(e) {
    if (!wiz.open) return;
    if (e.key === 'Escape') {
      if (e.preventDefault) e.preventDefault();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      else if (e.stopPropagation) e.stopPropagation();
      wizRequestClose();
    }
  }

  function wizOnDocClickCapture(e) {
    if (!wiz.open) return;
    var t = e.target;
    if (!t || !t.closest) return;
    if (t.classList && t.classList.contains('scrim') && t.closest('#modalRoot')) {
      if (e.preventDefault) e.preventDefault();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      else if (e.stopPropagation) e.stopPropagation();
      wizRequestClose();
    }
  }

  function wizAttachCapture() {
    if (wiz.captureAttached) return;
    document.addEventListener('keydown', wizOnDocKeydownCapture, true);
    document.addEventListener('click', wizOnDocClickCapture, true);
    wiz.captureAttached = true;
  }

  function wizCleanupDom() {
    fsClearAutoTimer('wiz');
    if (wiz.captureAttached) {
      document.removeEventListener('keydown', wizOnDocKeydownCapture, true);
      document.removeEventListener('click', wizOnDocClickCapture, true);
      wiz.captureAttached = false;
    }
    if (wiz.observer) {
      try { wiz.observer.disconnect(); } catch (e) {}
      wiz.observer = null;
    }
  }

  function wizStepBarInnerHtml() {
    var steps = wizStepList();
    return steps.map(function (st, idx) {
      var cls = 'wiz-step';
      var num = String(idx + 1);
      var rs = st.type === 'app' && wiz.results[st.scope] ? wiz.results[st.scope].state : '';
      if (rs === 'ok') { cls += ' done'; num = ic('check'); }
      else if (rs === 'saved') { cls += ' saved'; num = ic('check'); }
      else if (rs === 'err') { cls += ' fail'; num = '!'; }
      if (idx === wiz.step) cls += ' active';
      else if (idx < wiz.step && cls.indexOf('done') === -1 && cls.indexOf('fail') === -1) { cls += ' done'; num = ic('check'); }
      return '<span class="' + cls + '" role="listitem"' + (idx === wiz.step ? ' aria-current="step"' : '') + '><span class="wiz-step-n" aria-hidden="true">' + num + '</span>' + esc(st.label) + '</span>';
    }).join('<span class="wiz-step-sep" aria-hidden="true"></span>');
  }

  function wizStepBarHtml() {
    if (wiz.mode !== 'onboarding' || wiz.confirmClose) return '';
    return '<div class="wiz-steps" id="wizSteps" role="list" aria-label="Setup steps">' + wizStepBarInnerHtml() + '</div>';
  }

  function wizHeaderHtml() {
    var kicker = 'ByteHive / Setup';
    var title = 'Setup wizard';
    var sub = '';
    if (wiz.confirmClose) {
      kicker = 'ByteHive / First-run setup';
      title = 'Skip setup?';
      sub = 'No apps will be configured or started. You can set them up anytime from Operations.';
    } else if (wiz.mode === 'app') {
      var def = scopeDef(wiz.scope);
      kicker = 'ByteHive / App setup';
      title = (wiz.initialRunning ? 'Reconfigure ' : 'Set up ') + def.label;
      sub = 'Updates ' + def.tag + ' in config.toml, then ' + (wiz.initialRunning ? 'restarts' : 'starts') + ' the app.';
    } else {
      var step = wizCurStep();
      kicker = 'ByteHive / First-run setup';
      if (step.type === 'choose') {
        title = 'Set up ByteHive';
        sub = 'Choose which built-in apps to run. We will save their settings and start them for you.';
      } else if (step.type === 'app') {
        title = 'Configure ' + scopeDef(step.scope).label;
        sub = 'These values are written to ' + scopeDef(step.scope).tag + ' in config.toml.';
      } else {
        title = 'Review & finish';
        sub = 'Selected apps are saved and started one at a time. You can go back and edit before applying.';
      }
    }
    var closeAction = wiz.confirmClose ? 'skip-cancel' : 'close';
    var closeLabel = wiz.confirmClose ? 'Keep setting up' : 'Close setup wizard';
    return '<div class="wiz-head-main">' +
        '<div class="wiz-kicker">' + esc(kicker) + '</div>' +
        '<h2 id="wizTitle" tabindex="-1">' + esc(title) + '</h2>' +
        '<p class="wiz-sub">' + esc(sub) + '</p>' +
      '</div>' +
      '<button class="icon-btn wiz-close" type="button" data-wiz-action="' + closeAction + '" aria-label="' + esc(closeLabel) + '"' + (wiz.busy ? ' disabled' : '') + '>' + ic('x') + '</button>';
  }

  function wizAlertHtml(message, heading) {
    if (!message) return '';
    return '<div class="wiz-alert" role="alert" data-wiz-action-error>' + ic('alert') + '<span>' + (heading ? '<b>' + esc(heading) + '</b> ' : '') + esc(message) + '</span></div>';
  }

  function wizChooseNoteHtml() {
    var selected = wizEnabledScopes();
    var prefix = selected.length ? (selected.length + ' app' + (selected.length === 1 ? '' : 's') + ' selected. ') : 'No apps selected. ';
    return ic('info') + '<span>' + esc(prefix + 'Unselected apps stay off. You can set any app up later from Operations → Overview or Settings.') + '</span>';
  }

  function wizAppCardHtml(scope) {
    var def = scopeDef(scope);
    var info = wizAppInfo(scope);
    var on = !!wiz.selected[scope];
    var status = info ? info.status : '';
    var detail = info ? trim(info.status_detail) : '';
    var pill = status ? wizStatusPillHtml(status, detail) : '';
    return '<label class="wiz-app' + (on ? ' on' : '') + '" data-wiz-app-card="' + esc(scope) + '">' +
      '<span class="wiz-app-ic" aria-hidden="true">' + ic(def.icon) + '</span>' +
      '<span class="wiz-app-main">' +
        '<span class="wiz-app-name"><b>' + esc(def.label) + '</b>' + pill + '</span>' +
        '<span class="wiz-app-desc">' + esc(wizAppDesc(scope)) + '</span>' +
        '<span class="wiz-app-tip">' + esc(wizAppTip(scope)) + '</span>' +
      '</span>' +
      '<input class="cb wiz-app-cb" type="checkbox" data-wiz-app="' + esc(scope) + '"' + (on ? ' checked' : '') + ' aria-label="' + esc('Run ' + def.label) + '">' +
    '</label>';
  }

  function wizChooseBodyHtml() {
    return '<div class="wiz-body">' +
      (wiz.completeError ? wizAlertHtml(wiz.completeError, 'Could not save your choice.') : '') +
      '<div class="wiz-apps" role="group" aria-label="Built-in apps">' + WIZ_SCOPES.map(wizAppCardHtml).join('') + '</div>' +
      '<div class="wiz-note" id="wizChooseNote">' + wizChooseNoteHtml() + '</div>' +
    '</div>';
  }

  function wizAppStepBodyHtml(scope) {
    var def = scopeDef(scope);
    var info = wizAppInfo(scope);
    var statusRaw = info ? str(info.status) : '';
    var detail = info ? trim(info.status_detail) : '';
    var statusInfo = appStatusInfo(statusRaw);
    var showDetail = detail && detail.toLowerCase() !== statusInfo.label.toLowerCase();
    var alert = '';
    if (wiz.actionError) {
      var alertHeading = wiz.mode === 'app'
        ? (wiz.initialRunning ? 'Apply & restart failed.' : 'Save & start failed.')
        : ('Could not save ' + def.label + '.');
      alert = wizAlertHtml(wiz.actionError, alertHeading);
    }
    var sharesNote = '';
    if (scope === 'notes') {
      if (wiz.sharesErr) {
        sharesNote = '<div class="wiz-note warn">' + ic('alert') + '<span>Could not load shares: ' + esc(wiz.sharesErr) + ' Share-backed notes need a share; Cloud mode still works.</span></div>';
      } else if (!(wiz.shares || []).length) {
        sharesNote = '<div class="wiz-note">' + ic('info') + '<span>No shares exist yet. Cloud mode works without one; add a server share in FileSync to use Share-backed notes.</span></div>';
      }
    } else if (scope === 'filebrowser') {
      if (wiz.sharesErr) {
        sharesNote = '<div class="wiz-note warn" role="alert">' + ic('alert') + '<span>Could not load shares: ' + esc(wiz.sharesErr) + ' Add shares from the FileSync step, then reload.</span></div>';
      } else if (!(wiz.shares || []).length) {
        sharesNote = '<div class="wiz-note warn" role="alert">' + ic('alert') + '<span>File Browser serves configured shares. Go back to the FileSync step (or enable FileSync in Apps) and add at least one server share first, or skip File Browser in setup.</span></div>';
      }
    }
    return '<div class="wiz-body">' +
      alert +
      '<div class="wiz-app-head">' +
        '<span class="wiz-app-ic" aria-hidden="true">' + ic(def.icon) + '</span>' +
        '<div class="wiz-app-headmain">' +
          '<div class="wiz-app-name"><b>' + esc(def.label) + '</b>' +
            (statusRaw ? wizStatusPillHtml(statusRaw, detail) : '') +
            '<span class="set-tag">' + esc(def.tag) + '</span>' +
          '</div>' +
          '<p class="wiz-app-desc">' + esc(wizAppDesc(scope)) +
            (showDetail ? ' <span class="wiz-detail">' + esc(detail) + '</span>' : '') +
          '</p>' +
        '</div>' +
      '</div>' +
      '<div class="wiz-note">' + ic('info') + '<span>' + esc(wizAppTip(scope)) + '</span></div>' +
      '<div class="set-form wiz-form" id="wizForm">' + settingsFieldsHtml(scope, wizFieldCtx(scope)) + '</div>' +
      sharesNote +
    '</div>';
  }

  function wizReviewFacts(scope) {
    var d = normalizeDraft(scope, wiz.drafts[scope] || {});
    if (scope === 'filesync') {
      var facts = [['mode', d.mode]];
      if (d.mode === 'client') {
        var bindings = d.shares || [];
        facts.push(['client_bindings', bindings.length ? bindings.map(function (r) {
          var txt = (trim(r.name) || '(unnamed)') + ' → ' + trim(r.local) + ' @ ' + trim(r.server_addr);
          if (trim(r.share_id)) txt += ' · share ' + trim(r.share_id);
          if (r.adopt) txt += ' · adopt';
          return txt;
        }).join(' · ') : '(none)']);
      } else {
        facts.push(['bind_addr', d.bind_addr]);
        var srows = (wiz.serverShares || []).filter(function (r) { return r && !r.removed; });
        facts.push(['server_shares', srows.length ? srows.map(function (r) {
          return (trim(r.name) || '(unnamed)') + ' → ' + trim(r.path);
        }).join(' · ') : '(none)']);
        var bases = (wiz.baseDirs || []).map(function (x) { return trim(x); }).filter(Boolean);
        facts.push(['base_dirs', bases.length ? bases.join(' · ') : '(none)']);
      }
      facts.push(['trash_expiry_days', d.trash_expiry_days]);
      facts.push(['full_scan_interval_secs', d.full_scan_interval_secs]);
      var pat = linesToArray(d.exclude_patterns).length;
      var rx = linesToArray(d.exclude_regex).length;
      if (pat || rx) {
        facts.push(['excludes', (pat ? pat + ' pattern' + (pat === 1 ? '' : 's') : '') +
          (pat && rx ? ' · ' : '') + (rx ? rx + ' regex' + (rx === 1 ? '' : 'es') : '')]);
      }
      return facts;
    }
    if (scope === 'filebrowser') {
      var shares = wiz.shares || [];
      var names = shares.map(function (s) { return str(s.name || s.id); }).filter(Boolean);
      return [
        ['shares', names.length ? names.join(', ') : '(none — add a share in FileSync first)'],
        ['max_upload_mb', d.max_upload_mb + ' MiB'],
        ['allow_delete', d.allow_delete ? 'On' : 'Off']
      ];
    }
    if (d.storage_mode === 'share') {
      var sel = d.share_id;
      var sm = findShareRef(sel, wiz.shares || []);
      var shareFact = sm ? (str(sm.name || sm.id) + (sm.name && sm.id && sm.name !== sm.id ? ' (' + sm.id + ')' : '')) : (sel || '(none)');
      return [
        ['storage', 'Share-backed'],
        ['share_id', shareFact],
        ['folder', d.folder || '(share root)'],
        ['max_note_bytes', d.max_note_bytes + ' bytes']
      ];
    }
    return [
      ['storage', 'Cloud (local JSON)'],
      ['max_note_bytes', d.max_note_bytes + ' bytes']
    ];
  }

  function wizResultBadgeHtml(result) {
    var stt = result && result.state ? result.state : 'pending';
    if (stt === 'saving') return '<span class="pill hold"><i class="dot warn pulse" aria-hidden="true"></i>Saving…</span>';
    if (stt === 'starting') return '<span class="pill hold"><i class="dot warn pulse" aria-hidden="true"></i>Starting…</span>';
    if (stt === 'ok') return '<span class="pill ok">' + ic('check') + 'Started</span>';
    if (stt === 'saved') return '<span class="pill">' + ic('check') + 'Saved — not started</span>';
    if (stt === 'err') return '<span class="pill err">' + ic('alert') + 'Failed</span>';
    return '<span class="pill">Ready to apply</span>';
  }

  function wizReviewCardHtml(scope) {
    var def = scopeDef(scope);
    var result = wiz.results[scope] || { state: 'pending', error: '' };
    var stt = result.state || 'pending';
    var facts = wizReviewFacts(scope);
    var editBtn = wiz.busy
      ? ''
      : '<button class="btn btn-ghost sm" type="button" data-wiz-action="edit" data-scope="' + esc(scope) + '">' + ic('edit') + 'Edit</button>';
    return '<div class="wiz-rev' + (stt === 'err' ? ' err' : '') + (stt === 'ok' ? ' ok' : '') + '" data-wiz-rev="' + esc(scope) + '">' +
      '<div class="wiz-rev-top">' +
        '<span class="wiz-rev-ic" aria-hidden="true">' + ic(def.icon) + '</span>' +
        '<span class="wiz-rev-name"><b>' + esc(def.label) + '</b><span class="set-tag">' + esc(def.tag) + '</span></span>' +
        wizResultBadgeHtml(result) +
        '<span class="spacer"></span>' +
        editBtn +
      '</div>' +
      '<div class="kv-grid wiz-kv">' + facts.map(function (item) {
        return '<div class="kv"><span class="k">' + esc(item[0]) + '</span><span class="v">' + esc(item[1]) + '</span></div>';
      }).join('') + '</div>' +
      (result.error ? '<div class="wiz-rev-err" role="alert">' + ic('alert') + '<span><b>Could not start ' + esc(def.label) + '.</b> ' + esc(result.error) + '</span></div>' : '') +
    '</div>';
  }

  function wizReviewBodyHtml() {
    var selected = wizEnabledScopes();
    var alert = wiz.completeError ? wizAlertHtml(wiz.completeError, 'Setup could not be completed.') : '';
    if (!selected.length) {
      return '<div class="wiz-body">' + alert +
        '<div class="wiz-none">' + ic('grid') + '<b>No apps selected</b><span>Nothing will be started. You can set up apps later from Operations → Overview or Settings.</span></div>' +
        '<div class="wiz-note">' + ic('info') + '<span>Finish setup to close this wizard. No app configuration will be written.</span></div>' +
      '</div>';
    }
    return '<div class="wiz-body">' + alert +
      '<div class="wiz-review">' + selected.map(wizReviewCardHtml).join('') + '</div>' +
    '</div>';
  }

  function wizConfirmBodyHtml() {
    return '<div class="wiz-body">' +
      (wiz.completeError ? wizAlertHtml(wiz.completeError, 'Could not skip setup.') : '') +
      '<div class="wiz-note warn">' + ic('alert') + '<span>No apps will be configured or started. You can run setup later from Operations → Overview (Setup wizard) or Settings for each app.</span></div>' +
    '</div>';
  }

  function wizBodyHtml() {
    if (wiz.confirmClose) return wizConfirmBodyHtml();
    var step = wizCurStep();
    if (step.type === 'choose') return wizChooseBodyHtml();
    if (step.type === 'app') return wizAppStepBodyHtml(step.scope);
    return wizReviewBodyHtml();
  }

  function wizFootHtml() {
    var left = '';
    var right = '';
    var note = '';
    var busy = !!wiz.busy;
    var dis = busy ? ' disabled' : '';
    if (wiz.confirmClose) {
      var skipLabel = busy && wiz.phase === 'skipping' ? 'Skipping…' : 'Skip setup';
      left = '<button class="btn btn-ghost sm wiz-skip" type="button" data-wiz-action="skip-confirm"' + dis + '>' + esc(skipLabel) + '</button>';
      right = '<button class="btn btn-primary" type="button" data-wiz-action="skip-cancel"' + dis + '>Keep setting up</button>';
    } else if (wiz.mode === 'app') {
      var scope = wiz.scope;
      var errors = wizValidateDraft(scope, wiz.drafts[scope] || {});
      var invalid = Object.keys(errors).length > 0;
      left = '<button class="btn btn-secondary" type="button" data-wiz-action="cancel"' + dis + '>Cancel</button>';
      var label = wiz.initialRunning ? 'Apply & restart' : 'Save & start';
      var iconName = wiz.initialRunning ? 'refresh' : 'play';
      if (busy) {
        label = wiz.phase === 'starting' ? 'Starting…' : 'Saving…';
        iconName = '';
      }
      right = '<button class="btn btn-primary" type="button" data-wiz-action="apply"' + ((invalid || busy) ? ' disabled' : '') + '>' +
        (busy ? '<span class="dot warn pulse" aria-hidden="true"></span>' : ic(iconName)) + esc(label) + '</button>';
      if (invalid && !busy) note = 'Resolve errors to continue.';
    } else {
      var step = wizCurStep();
      var steps = wizStepList();
      if (step.type === 'choose') {
        var skipText = busy && wiz.phase === 'skipping' ? 'Skipping…' : 'Skip setup';
        left = '<button class="btn btn-ghost sm wiz-skip" type="button" data-wiz-action="skip"' + dis + '>' + esc(skipText) + '</button>';
        right = '<button class="btn btn-primary" type="button" data-wiz-action="next"' + dis + '>Continue' + ic('arrowRight') + '</button>';
      } else if (step.type === 'app') {
        var appErrors = wizValidateDraft(step.scope, wiz.drafts[step.scope] || {});
        var bad = Object.keys(appErrors).length > 0;
        var appIdx = -1;
        steps.forEach(function (s, i) { if (s.type === 'app' && s.scope === step.scope) appIdx = i; });
        var nextIsReview = appIdx >= 0 && appIdx === steps.length - 2;
        left = '<button class="btn btn-secondary" type="button" data-wiz-action="back"' + dis + '>Back</button>';
        var nextLabel = nextIsReview ? 'Review' : 'Next';
        right = '<button class="btn btn-primary" type="button" data-wiz-action="next"' + ((bad || busy) ? ' disabled' : '') + '>' +
          (busy ? '<span class="dot warn pulse" aria-hidden="true"></span>' + esc(wiz.phase === 'removing' ? 'Removing…' : 'Saving…') : esc(nextLabel) + ic('arrowRight')) + '</button>';
        if (bad) note = 'Resolve errors to continue.';
      } else {
        left = '<button class="btn btn-secondary" type="button" data-wiz-action="back"' + dis + '>Back</button>' +
          '<button class="btn btn-ghost" type="button" data-wiz-action="change-apps"' + dis + '>Change apps</button>';
        var selected = wizEnabledScopes();
        var need = selected.filter(function (s) { var r = wiz.results[s]; return !r || r.state !== 'ok'; });
        var failures = selected.filter(function (s) { var r = wiz.results[s]; return r && r.state === 'err'; }).length;
        var btnLabel = 'Finish setup';
        var btnIcon = 'check';
        if (busy) {
          btnLabel = wiz.phase === 'completing' ? 'Finishing…' : 'Applying…';
          btnIcon = '';
        } else if (failures > 0) {
          btnLabel = 'Retry failed';
          btnIcon = 'refresh';
        } else if (selected.length && need.length > 0) {
          btnLabel = 'Finish & start';
          btnIcon = 'play';
        }
        right = '<button class="btn btn-primary" type="button" data-wiz-action="finish"' + dis + '>' +
          (busy ? '<span class="dot warn pulse" aria-hidden="true"></span>' : ic(btnIcon)) + esc(btnLabel) + '</button>';
        if (failures > 0 && !busy) note = failures + ' failed';
      }
    }
    return '<div class="wiz-foot-l">' + left + '</div>' +
      '<div class="wiz-foot-r">' + (note ? '<span class="wiz-foot-note">' + esc(note) + '</span>' : '') + right + '</div>';
  }

  function wizShellHtml() {
    return '<div class="wiz-head">' + wizHeaderHtml() + '</div>' +
      wizStepBarHtml() +
      wizBodyHtml() +
      '<div class="wiz-foot" id="wizFoot">' + wizFootHtml() + '</div>';
  }

  function wizSetBodyDisabled(disabled) {
    var root = document.getElementById('wizRoot');
    if (!root) return;
    var els = root.querySelectorAll('.wiz-body input, .wiz-body select, .wiz-body textarea, .wiz-body button');
    for (var i = 0; i < els.length; i++) els[i].disabled = !!disabled;
    var close = root.querySelector('.wiz-close');
    if (close) close.disabled = !!disabled;
  }

  function renderWizard(focusSel) {
    if (!wiz.open) return;
    var root = document.getElementById('wizRoot');
    if (!root) return;
    var oldBody = root.querySelector('.wiz-body');
    var scrollTop = oldBody ? oldBody.scrollTop : 0;
    root.innerHTML = wizShellHtml();
    var body = root.querySelector('.wiz-body');
    if (body && scrollTop) body.scrollTop = scrollTop;
    if (wiz.busy) wizSetBodyDisabled(true);
    if (!wiz.confirmClose && wizCurrentFormScope()) refreshWizardUI();
    if (focusSel) {
      var f = root.querySelector(focusSel);
      if (f && typeof f.focus === 'function') {
        try { f.focus({ preventScroll: true }); } catch (e) { try { f.focus(); } catch (e2) {} }
      }
    }
  }

  function updateWizStepper() {
    if (!wiz.open) return;
    var el = document.getElementById('wizSteps');
    if (!el || wiz.mode !== 'onboarding' || wiz.confirmClose) return;
    el.innerHTML = wizStepBarInnerHtml();
  }

  function updateWizFoot() {
    if (!wiz.open) return;
    var el = document.getElementById('wizFoot');
    if (el) el.innerHTML = wizFootHtml();
  }

  function updateWizChooseNote() {
    var el = document.getElementById('wizChooseNote');
    if (el) el.innerHTML = wizChooseNoteHtml();
  }

  function refreshWizardUI() {
    if (!wiz.open) return;
    updateWizFoot();
    updateWizStepper();
    var scope = wizCurrentFormScope();
    if (!scope) return;
    var root = document.getElementById('wizRoot');
    var form = root ? root.querySelector('#wizForm') : null;
    var d = wiz.drafts[scope];
    if (!root || !form || !d) return;
    if (scope === 'filesync') {
      var bind = document.getElementById('wiz-filesync-bind_addr');
      if (bind) {
        var clientMode = trim(d.mode) === 'client';
        bind.disabled = clientMode || wiz.busy;
        var bindRow = bind.closest('.set-row');
        if (bindRow) bindRow.classList.toggle('is-disabled', clientMode);
      }
      fsSyncModeVisibility('wiz', d.mode, form);
    } else if (scope === 'filebrowser') {
      var sw = document.getElementById('wiz-filebrowser-allow_delete');
      if (sw) {
        sw.setAttribute('aria-checked', String(!!d.allow_delete));
        var txt = sw.querySelector('.set-switch-text');
        if (txt) txt.textContent = d.allow_delete ? 'On' : 'Off';
      }
    } else if (scope === 'notes') {
      var cloud = trim(d.storage_mode) === 'cloud';
      var shareSel = document.getElementById('wiz-notes-share_id');
      if (shareSel) {
        refreshNotesSelectEl(shareSel, d, wiz.shares, cloud || wiz.busy);
        var sr = shareSel.closest('.set-row');
        if (sr) sr.classList.toggle('is-disabled', cloud);
      }
      var folder = document.getElementById('wiz-notes-folder');
      if (folder) {
        folder.disabled = cloud || wiz.busy;
        var fr = folder.closest('.set-row');
        if (fr) fr.classList.toggle('is-disabled', cloud);
      }
      var segBtns = form.querySelectorAll('[data-wiz-action="storage"]');
      for (var i = 0; i < segBtns.length; i++) {
        segBtns[i].setAttribute('aria-pressed', String(segBtns[i].getAttribute('data-value') === trim(d.storage_mode)));
      }
    }
    var rows = form.querySelectorAll('.set-row');
    var errors = wizValidateDraft(scope, d);
    for (var r = 0; r < rows.length; r++) {
      var row = rows[r];
      var field = row.getAttribute('data-wiz-row');
      if (!field) continue;
      var help = row.querySelector('.set-help');
      if (help) help.innerHTML = settingsHelp(scope, field, d, wiz.shares);
      var errEl = row.querySelector('.set-err');
      var msg = errors[field] || '';
      if (errEl) { errEl.textContent = msg; errEl.hidden = !msg; }
      var ctrl = row.querySelector('[data-wiz-setting]');
      if (ctrl) {
        if (msg) ctrl.setAttribute('aria-invalid', 'true');
        else ctrl.removeAttribute('aria-invalid');
      }
    }
    fsApplyErrors('wiz', errors, form);
  }

  function wizFocusFirstInvalid(scope) {
    var errors = wizValidateDraft(scope, wiz.drafts[scope] || {});
    var keys = Object.keys(errors);
    if (!keys.length) return false;
    var root = document.getElementById('wizRoot');
    if (!root) return false;
    function findEl(key) {
      var m;
      if (/^[a-z_]+$/.test(key)) return document.getElementById('wiz-' + scope + '-' + key);
      if ((m = /^base_dirs\.(\d+)$/.exec(key)) && scope === 'filesync') return document.getElementById('wiz-filesync-base-' + m[1]);
      if ((m = /^server_shares\.(\d+)\.(name|path)$/.exec(key)) && scope === 'filesync') return document.getElementById('wiz-filesync-share-' + m[1] + '-' + m[2]);
      if ((m = /^shares\.(\d+)\.(name|server_addr|local)$/.exec(key)) && scope === 'filesync') return document.getElementById('wiz-filesync-client-' + m[1] + '-' + m[2]);
      return null;
    }
    for (var i = 0; i < keys.length; i++) {
      var el = findEl(keys[i]);
      if (!el || el.disabled) continue;
      if (typeof el.focus === 'function') {
        try { el.focus({ preventScroll: true }); } catch (e) { try { el.focus(); } catch (e2) {} }
        if (typeof el.scrollIntoView === 'function') {
          try { el.scrollIntoView({ block: 'nearest' }); } catch (e3) {}
        }
        return true;
      }
    }
    return false;
  }

  function wizClearActionError() {
    wiz.actionError = '';
    var root = document.getElementById('wizRoot');
    if (!root) return;
    var alerts = root.querySelectorAll('.wiz-body .wiz-alert[data-wiz-action-error]');
    for (var i = 0; i < alerts.length; i++) {
      if (alerts[i].parentNode) alerts[i].parentNode.removeChild(alerts[i]);
    }
  }

  function wizTouchScope(scope) {
    if (scope && wiz.results[scope] && wiz.results[scope].state !== 'pending') {
      wiz.results[scope] = { state: 'pending', error: '' };
    }
  }

  function wizApplySelection(scope, on) {
    wiz.selected[scope] = on;
    if (on) {
      if (!wiz.results[scope]) wiz.results[scope] = { state: 'pending', error: '' };
    } else {
      delete wiz.results[scope];
      delete wiz.savedScopes[scope];
    }
    var card = document.querySelector('#wizRoot [data-wiz-app-card="' + scope + '"]');
    if (card) card.classList.toggle('on', on);
    updateWizStepper();
    updateWizChooseNote();
    updateWizFoot();
  }

  async function wizRemoveSavedScopeThenDeselect(scope) {
    if (!wiz.open || wiz.busy) return;
    var session = wiz.session;
    var def = scopeDef(scope);
    wiz.busy = true;
    wiz.phase = 'removing';
    renderWizard();
    var res = await apiCall('DELETE', '/api/core/apps/' + encodeURIComponent(scope) + '/config');
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    if (!res.ok) {
      toast(res.error || 'Could not remove saved ' + def.label + ' configuration', 'err');
      renderWizard('#wizTitle');
      return;
    }
    wiz.touched[scope] = true;
    wizApplySelection(scope, false);
    renderWizard('#wizTitle');
    toast(def.label + ' configuration removed');
  }

  function wizSetSelected(scope, on) {
    if (!wiz.open || wiz.busy) return;
    if (WIZ_SCOPES.indexOf(scope) === -1) return;
    on = !!on;
    if (!on && wiz.savedScopes[scope]) {
      wizRemoveSavedScopeThenDeselect(scope);
      return;
    }
    wizApplySelection(scope, on);
  }

  function wizHandleFsField(el, fromChange) {
    if (!wiz.open || wiz.busy) return;
    var changed = fsHandleInput('wiz', el, fromChange);
    if (!changed) return;
    wizTouchScope('filesync');
    wizClearActionError();
    refreshWizardUI();
  }

  function wizHandleSettingChange(el, fromChange) {
    if (!wiz.open || wiz.busy) return;
    var field = el.getAttribute('data-wiz-setting');
    if (!field) return;
    var scope = wizCurrentFormScope();
    if (!scope) return;
    var d = wiz.drafts[scope];
    if (!d) return;
    var type = String(el.type || '').toLowerCase();
    var value = (type === 'checkbox' || type === 'radio') ? !!el.checked : (el.value == null ? '' : String(el.value));
    if (d[field] === value) return;
    d[field] = value;
    wizTouchScope(scope);
    wizClearActionError();
    refreshWizardUI();
  }

  function wizSetStorageValue(value) {
    if (!wiz.open || wiz.busy || (value !== 'cloud' && value !== 'share')) return;
    var scope = wizCurrentFormScope();
    if (scope !== 'notes') return;
    var d = wiz.drafts.notes;
    if (!d || d.storage_mode === value) return;
    d.storage_mode = value;
    wizTouchScope(scope);
    wizClearActionError();
    refreshWizardUI();
  }

  function wizToggleAllowDelete() {
    if (!wiz.open || wiz.busy) return;
    var scope = wizCurrentFormScope();
    if (scope !== 'filebrowser') return;
    var d = wiz.drafts.filebrowser;
    if (!d) return;
    d.allow_delete = !d.allow_delete;
    wizTouchScope(scope);
    wizClearActionError();
    refreshWizardUI();
  }

  async function wizRefreshLiveShares() {
    if (!wiz.open) return false;
    if (wiz._sharesPromise) return wiz._sharesPromise;
    var session = wiz.session;
    var p = (async function () {
      var res = await apiCall('GET', '/api/core/shares');
      if (!wiz.open || session !== wiz.session) return false;
      if (res && res.ok && res.data) {
        wiz.shares = normalizeLiveShares(res.data.shares);
        wiz.sharesErr = '';
        wiz.serverLoadError = '';
        normalizeShareSelectionInDraft('notes', wiz.drafts.notes, wiz.shares);
      } else {
        wiz.sharesErr = (res && res.error) ? String(res.error) : 'Could not load shares.';
      }
      wiz._sharesPromise = null;
      renderWizard();
      var reload = document.querySelector('#wizRoot [data-wiz-action="refresh-shares"]');
      if (reload && typeof reload.focus === 'function') {
        try { reload.focus({ preventScroll: true }); } catch (e) {}
      }
      return !!(res && res.ok);
    })();
    wiz._sharesPromise = p;
    return p;
  }

  async function wizNext() {
    if (!wiz.open || wiz.busy) return;
    var step = wizCurStep();
    if (step.type === 'choose') {
      wiz.step = 1;
      renderWizard('#wizTitle');
      return;
    }
    if (step.type === 'app') {
      if (step.scope === 'filebrowser') {
        await wizRefreshLiveShares();
        if (!wiz.open || wiz.busy) return;
      }
      var errors = wizValidateDraft(step.scope, wiz.drafts[step.scope] || {});
      if (Object.keys(errors).length) {
        refreshWizardUI();
        wizFocusFirstInvalid(step.scope);
        if (step.scope === 'filebrowser' && errors.shares) toast(errors.shares, 'warn');
        return;
      }
      if (wiz.mode === 'onboarding') {
        wizSaveStepAndAdvance(step.scope);
      } else {
        wiz.step += 1;
        renderWizard('#wizTitle');
      }
      return;
    }
    wizFinishOnboarding();
  }

  async function wizSaveScopeConfig(scope, session) {
    var draft = wiz.drafts[scope];
    if (!draft) return { ok: false, error: 'No settings draft.' };
    if (scope === 'filesync' && trim(draft.mode) === 'server') {
      var rec = await reconcileServerShares({
        baseDirs: cloneJson(wiz.baseDirs || []),
        serverShares: cloneJson(wiz.serverShares || [])
      });
      if (!wiz.open || session !== wiz.session) return { ok: false, cancelled: true, error: '' };
      wiz.baseDirs = cloneJson(rec.baseDirs);
      wiz.serverShares = cloneJson(rec.serverShares);
      if (rec.live && rec.live.sharesOk) {
        wiz.shares = normalizeLiveShares(rec.live.shares || []);
        wiz.sharesErr = '';
      }
      if (rec.live && rec.live.spacesOk) {
        wiz.baseDirs = normalizeBaseDirsData(rec.live.baseDirs || []);
        wiz.spacesErr = '';
      }
      wiz.serverLoadError = '';
      normalizeShareSelectionInDraft('notes', wiz.drafts.notes, wiz.shares);
      if (!rec.ok) return { ok: false, error: rec.error || 'Could not save server shares.' };
    }
    if (scope === 'notes') normalizeShareSelectionInDraft('notes', draft, wiz.shares);
    var toml;
    try {
      toml = buildAppToml(scope, draft, wiz.raw[scope] || {});
    } catch (err) {
      return { ok: false, error: (err && err.message) ? err.message : 'Could not serialize configuration.' };
    }
    var put = await apiCall('PUT', '/api/core/apps/' + encodeURIComponent(scope) + '/config', { toml: toml });
    if (!wiz.open || session !== wiz.session) return { ok: false, cancelled: true, error: '' };
    if (!put.ok) return { ok: false, error: put.error || 'Could not save configuration.' };
    wiz.touched[scope] = true;
    var results = await Promise.all([
      apiCall('GET', '/api/core/apps/' + encodeURIComponent(scope)),
      fetchSharesAndSpaces(),
      apiCall('GET', '/api/core/status')
    ]);
    if (!wiz.open || session !== wiz.session) return { ok: false, cancelled: true, error: '' };
    var infoRes = results[0];
    var live = results[1];
    var statusRes = results[2];
    if (statusRes && statusRes.ok && statusRes.data && Array.isArray(statusRes.data.apps)) {
      statusRes.data.apps.forEach(function (info) {
        var n = str(info && info.name);
        if (!n || !wiz.apps[n]) return;
        ['version', 'description', 'status', 'status_detail', 'uptime_secs', 'config_toml', 'config_json'].forEach(function (k) {
          if (info[k] !== undefined) wiz.apps[n][k] = info[k];
        });
      });
    }
    if (infoRes && infoRes.ok && infoRes.data) {
      wiz.apps[scope] = Object.assign({}, wiz.apps[scope] || {}, infoRes.data);
      var rawCfg = parseConfigJson(infoRes.data.config_json);
      if (rawCfg) {
        wiz.raw[scope] = cloneJson(rawCfg);
        wiz.drafts[scope] = wizDraftFor(scope, rawCfg);
      }
    }
    if (live) {
      if (live.sharesOk) {
        wiz.shares = normalizeLiveShares(live.shares || []);
        wiz.sharesErr = '';
        wiz.serverShares = serverRowsFromShares(wiz.shares);
      } else {
        wiz.sharesErr = live.sharesErr || 'Could not load shares.';
      }
      if (live.spacesOk) {
        wiz.baseDirs = normalizeBaseDirsData(live.baseDirs || []);
        wiz.spacesErr = '';
      } else {
        wiz.spacesErr = live.spacesErr || 'Could not load base directories.';
      }
      wiz.serverLoadError = [wiz.sharesErr, wiz.spacesErr].filter(Boolean).join(' · ');
    }
    normalizeShareSelectionInDraft('notes', wiz.drafts.notes, wiz.shares);
    return { ok: true };
  }

  async function wizSaveStepAndAdvance(scope) {
    if (!wiz.open || wiz.mode !== 'onboarding' || wiz.busy) return;
    var session = wiz.session;
    var r = wiz.results[scope] || { state: 'pending', error: '' };
    wiz.busy = true;
    wiz.phase = 'saving';
    wiz.actionError = '';
    r.state = 'saving';
    r.error = '';
    wiz.results[scope] = r;
    renderWizard();
    var res = await wizSaveScopeConfig(scope, session);
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    if (!res || res.cancelled) return;
    if (!res.ok) {
      r.state = 'err';
      r.error = res.error || 'Could not save configuration.';
      wiz.results[scope] = r;
      wiz.actionError = r.error;
      renderWizard('#wizTitle');
      return;
    }
    r.state = 'saved';
    r.error = '';
    wiz.results[scope] = r;
    wiz.savedScopes[scope] = true;
    wiz.actionError = '';
    wiz.step += 1;
    renderWizard('#wizTitle');
  }

  function wizBack() {
    if (!wiz.open || wiz.busy) return;
    fsClearAutoTimer('wiz');
    if (wiz.step > 0) wiz.step -= 1;
    renderWizard('#wizTitle');
  }

  function wizChangeApps() {
    if (!wiz.open || wiz.busy) return;
    fsClearAutoTimer('wiz');
    wiz.step = 0;
    wiz.completeError = '';
    renderWizard('#wizTitle');
  }

  function wizEditScope(scope) {
    if (!wiz.open || wiz.busy) return;
    fsClearAutoTimer('wiz');
    var steps = wizStepList();
    for (var i = 0; i < steps.length; i++) {
      if (steps[i].type === 'app' && steps[i].scope === scope) {
        wiz.step = i;
        renderWizard('#wizTitle');
        return;
      }
    }
  }

  function wizCancelSkipConfirm() {
    if (!wiz.open || wiz.busy) return;
    wiz.confirmClose = false;
    wiz.completeError = '';
    renderWizard('#wizTitle');
  }

  function wizRequestClose() {
    if (!wiz.open || wiz.busy) return;
    if (wiz.confirmClose) { wizCancelSkipConfirm(); return; }
    if (wiz.mode === 'onboarding') {
      wiz.confirmClose = true;
      wiz.completeError = '';
      renderWizard('#wizTitle');
      return;
    }
    wizCancelApp();
  }

  function wizCancelApp() {
    if (!wiz.open || wiz.busy) return;
    var touched = Object.keys(wiz.touched || {});
    wizCloseAndRefresh({ touched: touched, toastMsg: 'Setup cancelled', toastKind: 'warn' });
  }

  function wizCloseAndRefresh(opts) {
    opts = opts || {};
    if (!wiz.open) return;
    var touched = opts.touched || Object.keys(wiz.touched || {});
    wiz.open = false;
    wiz.busy = false;
    wiz.phase = '';
    wiz.session += 1;
    wizCleanupDom();
    try {
      if (typeof BH.closeModal === 'function') BH.closeModal();
    } catch (e) { /* ignore */ }
    if (opts.toastMsg) toast(opts.toastMsg, opts.toastKind || 'ok');
    refreshAfterWizard(touched);
  }

  async function refreshSettingsScopeAfterWizard(scope) {
    if (SCOPE_IDS.indexOf(scope) === -1 || scope === 'framework') return;
    var s = st.settings.scopes[scope];
    if (!s || !s.loaded || s.loading) return;
    var reqs = [
      apiCall('GET', '/api/core/apps/' + encodeURIComponent(scope)),
      apiCall('GET', '/api/core/shares')
    ];
    if (scope === 'filesync') reqs.push(apiCall('GET', '/api/core/spaces'));
    var results = await Promise.all(reqs);
    var r = results[0];
    var sharesRes = results[1];
    var spacesRes = results[2] || null;
    var live;
    if (scope === 'filesync') {
      live = buildLiveFromResponses(sharesRes, spacesRes);
    } else {
      var sOk = !!(sharesRes && sharesRes.ok && sharesRes.data);
      live = {
        sharesOk: sOk,
        spacesOk: true,
        shares: sOk ? normalizeLiveShares(sharesRes.data.shares) : null,
        baseDirs: null,
        sharesErr: sOk ? '' : (sharesRes ? errorText(sharesRes) : 'Shares request failed.'),
        spacesErr: '',
        ok: sOk,
        error: sOk ? '' : (sharesRes ? errorText(sharesRes) : 'Shares request failed.')
      };
    }
    storeLiveShares(live);
    if (!r.ok || !r.data) return;
    var rawCfg = parseConfigJson(r.data.config_json);
    if (!rawCfg) return;
    var wasDirty = settingsDirty(scope);
    s.raw = cloneJson(rawCfg);
    var fresh = initScopeDraft(scope, rawCfg);
    s.saved = cloneJson(fresh);
    if (!wasDirty) s.draft = cloneJson(fresh);
    s.loaded = true;
    s.error = '';
    s.saveError = '';
    s.notice = false;
    updateMetaAppFromInfo(r.data);
    if (scope === 'notes') normalizeNotesSettingsShareRefs();
    if (scope === 'filesync') {
      var bases = cloneJson(live.spacesOk ? (live.baseDirs || []) : (st.settings.base_dirs || []));
      var rows = serverRowsFromShares(live.sharesOk ? (live.shares || []) : (st.settings.shares || []));
      s.savedBaseDirs = cloneJson(bases);
      s.savedServerShares = cloneJson(rows);
      if (!wasDirty) {
        s.baseDirs = cloneJson(bases);
        s.serverShares = cloneJson(rows);
      }
      s.fsServerError = live.ok ? '' : (live.error || [live.sharesErr, live.spacesErr].filter(Boolean).join(' · '));
    }
    if (isSettingsActive()) {
      if (st.settings.scope === scope) renderSettings();
      else updateSettingsNav();
    }
  }

  function refreshAfterWizard(touchedScopes) {
    if (!wizIsAdmin()) return;
    var touched = Array.isArray(touchedScopes) ? touchedScopes.slice() : [];
    try {
      if (typeof BH.refreshAdminStatus === 'function') {
        var p = BH.refreshAdminStatus();
        if (p && typeof p.catch === 'function') p.catch(function () {});
      }
    } catch (e) { /* ignore */ }
    try {
      if (typeof BH.refreshAttentionBadge === 'function') {
        var a = BH.refreshAttentionBadge();
        if (a && typeof a.catch === 'function') a.catch(function () {});
      }
    } catch (e2) { /* ignore */ }
    try {
      if (BH.state && BH.state.currentView === 'home' && typeof BH.rerender === 'function') {
        var rr = BH.rerender();
        if (rr && typeof rr.catch === 'function') rr.catch(function () {});
      }
    } catch (e3) { /* ignore */ }
    if (isTabAlive('overview')) {
      try {
        var lo = loadOverview();
        if (lo && typeof lo.catch === 'function') lo.catch(function () {});
      } catch (e4) { /* ignore */ }
    }
    Promise.resolve()
      .then(function () { return ensureSettingsMeta(true); })
      .then(function () {
        return Promise.all(touched.map(function (scope) {
          return refreshSettingsScopeAfterWizard(scope);
        }));
      })
      .then(function () {
        storeLiveShares({ sharesOk: true, spacesOk: true, shares: st.settings.shares, baseDirs: st.settings.base_dirs, sharesErr: st.settings.sharesError || '', spacesErr: st.settings.spacesError || '' });
        normalizeNotesSettingsShareRefs();
        if (!isSettingsActive()) return;
        updateSettingsNav();
        updateSettingsHead();
        updateNotesShareSelect();
        var cs = st.settings.scope;
        if (st.settings.scopes[cs] && st.settings.scopes[cs].loaded) refreshSettingsUI();
        var active = document.activeElement;
        if (!active || active === document.body) {
          var btn = document.querySelector('#settingsHead [data-ops-action="app-wizard"]');
          if (btn && typeof btn.focus === 'function') {
            try { btn.focus({ preventScroll: true }); } catch (e5) {}
          } else {
            focusScopeButton(cs);
          }
        }
      })
      .catch(function () {});
  }

  async function wizApplyAppScope(scope, session, onPhase) {
    if (typeof onPhase === 'function') onPhase('saving');
    var saved = await wizSaveScopeConfig(scope, session);
    if (!wiz.open || session !== wiz.session) return { ok: false, cancelled: true, error: '' };
    if (!saved || saved.cancelled) return { ok: false, cancelled: true, error: '' };
    if (!saved.ok) return { ok: false, error: saved.error || 'Could not save configuration.' };
    if (typeof onPhase === 'function') onPhase('starting');
    var restart = await apiCall('POST', '/api/core/apps/' + encodeURIComponent(scope) + '/restart');
    if (!wiz.open || session !== wiz.session) return { ok: false, cancelled: true, error: '' };
    if (!restart.ok) return { ok: false, error: restart.error || 'Could not start app.' };
    return { ok: true };
  }

  async function wizApplyApp() {
    if (!wiz.open || wiz.mode !== 'app' || wiz.busy) return;
    var scope = wiz.scope;
    if (scope === 'filebrowser') {
      await wizRefreshLiveShares();
      if (!wiz.open || wiz.busy) return;
    }
    var errors = wizValidateDraft(scope, wiz.drafts[scope] || {});
    if (Object.keys(errors).length) {
      refreshWizardUI();
      wizFocusFirstInvalid(scope);
      return;
    }
    var session = wiz.session;
    wiz.busy = true;
    wiz.phase = 'saving';
    wiz.actionError = '';
    renderWizard();
    var res = await wizApplyAppScope(scope, session, function (phase) {
      if (!wiz.open || session !== wiz.session) return;
      wiz.phase = phase;
      updateWizFoot();
    });
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    if (!res || res.cancelled) return;
    if (!res.ok) {
      wiz.actionError = res.error || 'Could not save and start the app.';
      renderWizard('#wizTitle');
      return;
    }
    var label = scopeDef(scope).label + (wiz.initialRunning ? ' restarted' : ' started');
    wizCloseAndRefresh({ touched: Object.keys(wiz.touched || {}), toastMsg: label });
  }

  async function wizSkipOnboarding() {
    if (!wiz.open || wiz.mode !== 'onboarding' || wiz.busy) return;
    var session = wiz.session;
    wiz.busy = true;
    wiz.phase = 'skipping';
    wiz.completeError = '';
    renderWizard();
    // Remove configs saved earlier in this wizard run so skipping really leaves apps off.
    var saved = Object.keys(wiz.savedScopes || {});
    for (var i = 0; i < saved.length; i++) {
      var scope = saved[i];
      if (!wiz.savedScopes[scope]) continue;
      var del = await apiCall('DELETE', '/api/core/apps/' + encodeURIComponent(scope) + '/config');
      if (!wiz.open || session !== wiz.session) return;
      if (!del.ok) {
        wiz.busy = false;
        wiz.phase = '';
        wiz.completeError = del.error || ('Could not remove saved ' + scopeDef(scope).label + ' configuration.');
        renderWizard('#wizTitle');
        return;
      }
      delete wiz.savedScopes[scope];
      wiz.touched[scope] = true;
    }
    var res = await apiCall('POST', '/api/core/onboarding/complete', {});
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    if (!res.ok) {
      wiz.completeError = res.error || 'Could not complete setup.';
      renderWizard('#wizTitle');
      return;
    }
    wizCloseAndRefresh({
      touched: Object.keys(wiz.touched || {}),
      toastMsg: 'Setup skipped — configure apps anytime from Operations'
    });
  }

  async function wizCompleteOnboarding(session) {
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = true;
    wiz.phase = 'completing';
    wiz.completeError = '';
    renderWizard();
    var res = await apiCall('POST', '/api/core/onboarding/complete', {});
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    if (!res.ok) {
      wiz.completeError = res.error || 'Could not complete setup.';
      renderWizard('#wizTitle');
      return;
    }
    var selected = wizEnabledScopes();
    var started = selected.filter(function (s) { var r = wiz.results[s]; return r && r.state === 'ok'; }).length;
    var msg = selected.length
      ? ('Setup complete · ' + started + ' app' + (started === 1 ? '' : 's') + ' started')
      : 'Setup complete — no apps selected';
    wizCloseAndRefresh({ touched: Object.keys(wiz.touched || {}), toastMsg: msg });
  }

  async function wizFinishOnboarding() {
    if (!wiz.open || wiz.mode !== 'onboarding' || wiz.busy) return;
    var selected = wizEnabledScopes();
    if (selected.indexOf('filebrowser') !== -1) {
      await wizRefreshLiveShares();
      if (!wiz.open || wiz.busy) return;
    }
    for (var v = 0; v < selected.length; v++) {
      var vErrs = wizValidateDraft(selected[v], wiz.drafts[selected[v]] || {});
      if (Object.keys(vErrs).length) {
        var steps = wizStepList();
        for (var si = 0; si < steps.length; si++) {
          if (steps[si].type === 'app' && steps[si].scope === selected[v]) { wiz.step = si; break; }
        }
        renderWizard('#wizTitle');
        wizFocusFirstInvalid(selected[v]);
        return;
      }
    }
    selected.forEach(function (scope) {
      if (!wiz.results[scope]) wiz.results[scope] = { state: 'pending', error: '' };
    });
    var session = wiz.session;
    wiz.busy = true;
    wiz.phase = 'applying';
    wiz.completeError = '';
    if (!selected.length) {
      await wizCompleteOnboarding(session);
      return;
    }
    renderWizard();
    for (var i = 0; i < selected.length; i++) {
      var scope = selected[i];
      var r = wiz.results[scope] || { state: 'pending', error: '' };
      if (r.state === 'ok') continue;
      r.state = 'saving';
      r.error = '';
      wiz.results[scope] = r;
      renderWizard();
      var res = await wizApplyAppScope(scope, session, function (phase) {
        if (!wiz.open || session !== wiz.session) return;
        r.state = phase;
        renderWizard();
      });
      if (!wiz.open || session !== wiz.session) return;
      if (!res || res.cancelled) return;
      if (res.ok) { r.state = 'ok'; r.error = ''; }
      else { r.state = 'err'; r.error = res.error || 'Could not start app.'; }
      wiz.results[scope] = r;
      renderWizard();
    }
    if (!wiz.open || session !== wiz.session) return;
    wiz.busy = false;
    wiz.phase = '';
    var failed = selected.filter(function (s) { var rr = wiz.results[s]; return rr && rr.state === 'err'; });
    if (failed.length) {
      renderWizard('#wizTitle');
      toast(failed.length + ' app' + (failed.length === 1 ? '' : 's') + ' failed to start — review and retry', 'err');
      return;
    }
    await wizCompleteOnboarding(session);
  }

  function wizOnClick(e) {
    if (!wiz.open) return;
    var root = document.getElementById('wizRoot');
    if (!root) return;
    var t = e.target;
    if (!t || !t.closest) return;
    var el = t.closest('[data-wiz-action]');
    if (!el || !root.contains(el)) return;
    if (el.disabled) return;
    var action = el.getAttribute('data-wiz-action');
    switch (action) {
      case 'close': e.preventDefault(); wizRequestClose(); break;
      case 'cancel': e.preventDefault(); wizCancelApp(); break;
      case 'next': e.preventDefault(); wizNext(); break;
      case 'back': e.preventDefault(); wizBack(); break;
      case 'finish': e.preventDefault(); wizFinishOnboarding(); break;
      case 'skip': e.preventDefault(); wizSkipOnboarding(); break;
      case 'skip-confirm': e.preventDefault(); wizSkipOnboarding(); break;
      case 'skip-cancel': e.preventDefault(); wizCancelSkipConfirm(); break;
      case 'change-apps': e.preventDefault(); wizChangeApps(); break;
      case 'edit': e.preventDefault(); wizEditScope(el.getAttribute('data-scope') || ''); break;
      case 'apply': e.preventDefault(); wizApplyApp(); break;
      case 'storage': e.preventDefault(); wizSetStorageValue(el.getAttribute('data-value') || ''); break;
      case 'toggle': e.preventDefault(); wizToggleAllowDelete(); break;
      case 'refresh-shares': {
        e.preventDefault();
        if (wizCurrentFormScope() === 'filebrowser') wizRefreshLiveShares();
        break;
      }
      case 'fs-base-add':
      case 'fs-base-remove':
      case 'fs-share-add':
      case 'fs-share-remove':
      case 'fs-share-restore':
      case 'fs-client-add':
      case 'fs-client-remove': {
        e.preventDefault();
        if (wizCurrentFormScope() !== 'filesync') break;
        fsRowAction('wiz', action, el);
        break;
      }
      default: break;
    }
  }

  function wizOnInput(e) {
    if (!wiz.open) return;
    var t = e.target;
    if (!t || !t.getAttribute) return;
    if (t.getAttribute('data-wiz-fs')) {
      var fsType = String(t.type || '').toLowerCase();
      var fsTag = String(t.tagName || '').toUpperCase();
      if (fsType === 'checkbox' || fsType === 'radio' || fsTag === 'SELECT') return;
      wizHandleFsField(t, false);
      return;
    }
    if (!t.getAttribute('data-wiz-setting')) return;
    var type = String(t.type || '').toLowerCase();
    if (type === 'checkbox' || type === 'radio' || String(t.tagName || '').toUpperCase() === 'SELECT') return;
    wizHandleSettingChange(t, false);
  }

  function wizOnChange(e) {
    if (!wiz.open) return;
    var t = e.target;
    if (!t || !t.getAttribute) return;
    if (t.getAttribute('data-wiz-app')) {
      wizSetSelected(t.getAttribute('data-wiz-app'), !!t.checked);
      return;
    }
    if (t.getAttribute('data-wiz-fs')) {
      wizHandleFsField(t, true);
      return;
    }
    if (!t.getAttribute('data-wiz-setting')) return;
    var type = String(t.type || '').toLowerCase();
    var tag = String(t.tagName || '').toUpperCase();
    if (tag === 'SELECT' || type === 'checkbox' || type === 'radio') {
      wizHandleSettingChange(t, true);
    }
  }

  function injectWizardStyle() {
    try {
      if (typeof BH.addStyle === 'function') BH.addStyle(WIZ_CSS, 'bh-ops-wizard-css');
    } catch (e) { /* ignore */ }
  }

  function injectFsStyle() {
    try {
      if (typeof BH.addStyle === 'function') BH.addStyle(FS_CSS, 'bh-ops-fs-css');
    } catch (e) { /* ignore */ }
  }

  function initWizard() {
    if (wiz.listenerBound) return;
    document.addEventListener('click', wizOnClick);
    document.addEventListener('input', wizOnInput);
    document.addEventListener('change', wizOnChange);
    wiz.listenerBound = true;
  }

  /* ==========================================================================
     Local access modal (Settings > FileSync share rows)
     ========================================================================== */
  function findSettingsShareById(id) {
    var list = Array.isArray(st.settings.shares) ? st.settings.shares : [];
    for (var i = 0; i < list.length; i++) {
      if (!list[i]) continue;
      if (str(list[i].id) === str(id) || str(list[i].share_id) === str(id)) return list[i];
    }
    return null;
  }

  function normGrantPrefix(v) {
    return str(v).replace(/^\/+|\/+$/g, '');
  }

  function grantPrincipalTypeLabel(pt) {
    return str(pt).toLowerCase() === 'group' ? 'group' : 'user';
  }

  function grantRoleLabel(role) {
    var r = str(role).toLowerCase();
    if (r === 'editor') return 'Editor';
    if (r === 'viewer') return 'Viewer';
    if (r === 'none') return 'None';
    return r ? r.charAt(0).toUpperCase() + r.slice(1) : '—';
  }

  function grantRoleHelp(role) {
    var r = str(role).toLowerCase();
    if (r === 'editor') return 'read & write';
    if (r === 'viewer') return 'read only';
    return 'no access';
  }

  function validateGrantPrefixInput(raw) {
    var s = trim(raw);
    if (!s) return { ok: true, prefix: '', error: '' };
    if (CONTROL_RE.test(s) || s.indexOf('\0') !== -1) return { ok: false, prefix: '', error: 'Folder prefix must not contain control characters.' };
    if (s.charAt(0) === '/') return { ok: false, prefix: '', error: 'Enter a relative folder path (no leading /).' };
    var parts = s.split('/');
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (!p || p === '.') continue;
      if (p === '..') return { ok: false, prefix: '', error: 'Folder prefix must not contain "..".' };
      if (p === '.bh_filesync') return { ok: false, prefix: '', error: 'Folder prefix must not reference .bh_filesync.' };
      out.push(p);
    }
    return { ok: true, prefix: out.join('/'), error: '' };
  }

  function grantPrincipalOptionsHtml(ctx) {
    var users = (ctx.principals && Array.isArray(ctx.principals.users)) ? ctx.principals.users : [];
    var groups = (ctx.principals && Array.isArray(ctx.principals.groups)) ? ctx.principals.groups : [];
    var html = '';
    if (users.length) {
      html += '<optgroup label="Users">';
      users.forEach(function (u) {
        if (!isPlainObject(u)) return;
        var uname = str(u.username);
        if (!uname) return;
        var disp = str(u.display_name);
        var label = disp && disp !== uname ? disp + ' (' + uname + ')' : (disp || uname);
        html += '<option value="user:' + esc(uname) + '" data-ptype="user" data-principal="' + esc(uname) + '">' + esc(label) + '</option>';
      });
      html += '</optgroup>';
    }
    if (groups.length) {
      html += '<optgroup label="Groups">';
      groups.forEach(function (g) {
        if (!isPlainObject(g)) return;
        var name = str(g.name);
        if (!name) return;
        var desc = str(g.description);
        if (desc.length > 42) desc = desc.slice(0, 41) + '…';
        var label = name + (desc ? ' — ' + desc : '');
        html += '<option value="group:' + esc(name) + '" data-ptype="group" data-principal="' + esc(name) + '">' + esc(label) + '</option>';
      });
      html += '</optgroup>';
    }
    if (!html) html = '<option value="">No users or groups available</option>';
    return html;
  }

  function grantListHtml(ctx) {
    if (!ctx.grantsLoaded) {
      if (ctx.grantsLoading) return emptyHtml('refresh', 'Loading access grants…');
      if (ctx.grantsError) {
        return emptyHtml('alert', 'Could not load access grants.', ctx.grantsError,
          '<button class="btn btn-secondary sm" type="button" data-ops-action="grant-retry">' + ic('refresh') + 'Retry</button>');
      }
      return emptyHtml('users', 'No local access grants yet.');
    }
    var err = ctx.grantsError ? errNoteHtml(ctx.grantsError, 'Retry', 'grant-retry') : '';
    var grants = (Array.isArray(ctx.grants) ? ctx.grants.slice() : []).sort(function (a, b) {
      var pa = normGrantPrefix(a && a.prefix);
      var pb = normGrantPrefix(b && b.prefix);
      if (pa !== pb) return pa < pb ? -1 : 1;
      var ta = grantPrincipalTypeLabel(a && a.principal_type);
      var tb = grantPrincipalTypeLabel(b && b.principal_type);
      if (ta !== tb) return ta === 'group' ? -1 : 1;
      var na = str(a && a.principal);
      var nb = str(b && b.principal);
      return na.localeCompare(nb);
    });
    if (!grants.length) {
      return err + '<div class="attn-list">' + emptyHtml('users', 'No local access grants yet.', 'Only the share owner and admins can open this share until you add a user or group.') + '</div>';
    }
    var rows = grants.map(function (g) {
      if (!g) return '';
      var pt = grantPrincipalTypeLabel(g.principal_type);
      var principal = str(g.principal) || '—';
      var role = str(g.role).toLowerCase();
      var prefix = normGrantPrefix(g.prefix);
      var busyKey = 'grant-remove:' + ctx.shareId + ':' + pt + ':' + principal + ':' + prefix;
      var busy = isBusy(busyKey);
      return '<div class="sm-row">' +
        '<span class="sm-ic">' + ic(pt === 'group' ? 'users' : 'user') + '</span>' +
        '<div class="sm-main">' +
          '<div class="sm-name">' + esc(principal) +
            '<span class="pill">' + esc(pt) + '</span>' +
            '<span class="pill' + (role === 'editor' ? ' share' : '') + '">' + esc(grantRoleLabel(role)) + '</span>' +
          '</div>' +
          '<div class="sm-meta">' + (prefix ? 'Folder <code>' + esc(prefix) + '</code>' : 'Whole share') + ' · ' + esc(grantRoleHelp(role)) + '</div>' +
          '<div class="sm-acts">' +
            '<button class="btn btn-danger sm" type="button" data-ops-action="grant-remove" data-ptype="' + esc(pt) + '" data-principal="' + esc(principal) + '" data-prefix="' + esc(prefix) + '"' + (busy ? ' disabled' : '') + '>' + ic('trash') + 'Revoke</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    }).join('');
    return err + '<div class="share-m">' + rows + '</div>';
  }

  function grantModalHtml(ctx) {
    return '<div class="modal-head"><h2>Local access</h2><button class="icon-btn" type="button" data-ops-action="modal-close" aria-label="Close dialog">' + ic('x') + '</button></div>' +
      '<div class="modal-body">' +
        '<div>' +
          '<p>Manage local access for <code>' + esc(ctx.shareName) + '</code>' + (ctx.sharePath ? ' <span class="mono" style="color:var(--t3);font-size:11px;overflow-wrap:anywhere">' + esc(ctx.sharePath) + '</span>' : '') + '.</p>' +
          '<p class="hint">Viewer can read; Editor can read and write. Grants apply to this server only and do not create public links.</p>' +
        '</div>' +
        '<div id="opsGrantList" aria-live="polite">' + grantListHtml(ctx) + '</div>' +
        '<form data-ops-form="share-grant-add" novalidate id="opsGrantForm" class="bh-ops-grant-form">' +
          '<div class="bh-ops-grant-grid">' +
            '<label class="lbl" for="opsGrantPrincipal">User or group<select class="inp set-select" id="opsGrantPrincipal" disabled><option value="">Loading users and groups…</option></select></label>' +
            '<label class="lbl" for="opsGrantRole">Role<select class="inp set-select" id="opsGrantRole"><option value="viewer">Viewer — read only</option><option value="editor">Editor — read &amp; write</option></select></label>' +
          '</div>' +
          '<div id="opsGrantPrincipalsMsg" class="hint" role="status"></div>' +
          '<label class="lbl" for="opsGrantPrefix">Folder prefix <span style="font-weight:400;letter-spacing:0;text-transform:none;color:var(--t3)">(optional)</span><input class="inp" id="opsGrantPrefix" type="text" placeholder="Whole share" autocomplete="off" spellcheck="false"></label>' +
          '<p class="hint">Leave the prefix blank for the whole share, or enter a relative folder path such as <code>sub/folder</code>.</p>' +
          '<p class="set-err" id="opsGrantErr" role="alert" hidden></p>' +
        '</form>' +
      '</div>' +
      '<div class="modal-foot">' +
        '<button class="btn btn-secondary" type="button" data-ops-action="modal-close">Done</button>' +
        '<button class="btn btn-primary" type="submit" form="opsGrantForm" id="opsGrantSubmit" disabled>Grant access</button>' +
      '</div>';
  }

  function updateGrantModalDom(ctx) {
    if (st.grantModal !== ctx) return;
    var listEl = document.getElementById('opsGrantList');
    if (listEl) listEl.innerHTML = grantListHtml(ctx);
  }

  function updateGrantPrincipalsDom(ctx) {
    if (st.grantModal !== ctx) return;
    var sel = document.getElementById('opsGrantPrincipal');
    var msg = document.getElementById('opsGrantPrincipalsMsg');
    var btn = document.getElementById('opsGrantSubmit');
    var users = (ctx.principals && Array.isArray(ctx.principals.users)) ? ctx.principals.users : [];
    var groups = (ctx.principals && Array.isArray(ctx.principals.groups)) ? ctx.principals.groups : [];
    var hasAny = !ctx.principalsLoading && !ctx.principalsError && (users.length > 0 || groups.length > 0);
    if (sel) {
      if (ctx.principalsLoading) {
        sel.innerHTML = '<option value="">Loading users and groups…</option>';
        sel.disabled = true;
      } else if (ctx.principalsError) {
        sel.innerHTML = '<option value="">Users and groups unavailable</option>';
        sel.disabled = true;
      } else {
        var prev = sel.value;
        sel.innerHTML = grantPrincipalOptionsHtml(ctx);
        sel.disabled = !hasAny;
        if (prev) {
          var opts = sel.options;
          for (var i = 0; i < opts.length; i++) {
            if (opts[i].value === prev) { sel.value = prev; break; }
          }
        }
      }
    }
    if (msg) {
      if (ctx.principalsLoading) msg.innerHTML = 'Loading users and groups…';
      else if (ctx.principalsError) msg.innerHTML = '<span style="color:var(--red)">' + esc(ctx.principalsError) + '</span> <button class="tt" type="button" data-ops-action="grant-principals-retry">Retry</button>';
      else if (!hasAny) msg.innerHTML = 'No users or groups are available to grant.';
      else msg.innerHTML = '';
    }
    if (btn) btn.disabled = !hasAny || !!ctx.addBusy;
  }

  async function loadGrantGrants(ctx) {
    if (!ctx) return;
    ctx.grantsLoading = true;
    ctx.grantsError = '';
    updateGrantModalDom(ctx);
    var res = await apiCall('GET', '/api/filebrowser/space-grants?share_id=' + encodeURIComponent(ctx.shareId));
    if (st.grantModal !== ctx) return;
    ctx.grantsLoading = false;
    if (!res || !res.ok) {
      ctx.grantsError = errorText(res);
      updateGrantModalDom(ctx);
      return;
    }
    var data = (res.data && typeof res.data === 'object') ? res.data : {};
    ctx.grants = Array.isArray(data.grants) ? data.grants.filter(isPlainObject) : [];
    ctx.grantsLoaded = true;
    ctx.grantsError = '';
    updateGrantModalDom(ctx);
  }

  async function loadGrantPrincipals(ctx) {
    if (!ctx) return;
    ctx.principalsLoading = true;
    ctx.principalsError = '';
    updateGrantPrincipalsDom(ctx);
    var res = await apiCall('GET', '/api/filebrowser/principals');
    if (st.grantModal !== ctx) return;
    ctx.principalsLoading = false;
    if (!res || !res.ok) {
      ctx.principalsError = errorText(res);
      ctx.principalsLoaded = false;
      updateGrantPrincipalsDom(ctx);
      return;
    }
    var data = (res.data && typeof res.data === 'object') ? res.data : {};
    ctx.principals = {
      users: Array.isArray(data.users) ? data.users : [],
      groups: Array.isArray(data.groups) ? data.groups : []
    };
    ctx.principalsLoaded = true;
    ctx.principalsError = '';
    updateGrantPrincipalsDom(ctx);
  }

  function openShareAccessModal(shareId) {
    if (!shareId) return;
    if (typeof BH.isAdmin === 'function' && !BH.isAdmin()) return;
    var sh = findSettingsShareById(shareId);
    var ctx = {
      shareId: str(shareId),
      shareName: sh ? str(sh.name || sh.id) : str(shareId),
      sharePath: sh ? str(sh.path) : '',
      grants: [],
      grantsLoaded: false,
      grantsLoading: true,
      grantsError: '',
      principals: { users: [], groups: [] },
      principalsLoading: true,
      principalsLoaded: false,
      principalsError: '',
      addBusy: false
    };
    st.grantModal = ctx;
    openOpsModal(grantModalHtml(ctx), { onOpen: function () { focusEl('opsGrantPrincipal'); } });
    updateGrantPrincipalsDom(ctx);
    loadGrantGrants(ctx);
    loadGrantPrincipals(ctx);
  }

  async function submitGrantAdd(form) {
    var ctx = st.grantModal;
    if (!ctx || ctx.addBusy) return;
    var errId = 'opsGrantErr';
    var sel = document.getElementById('opsGrantPrincipal');
    var opt = (sel && sel.options && sel.selectedIndex >= 0) ? sel.options[sel.selectedIndex] : null;
    var ptype = opt ? str(opt.getAttribute('data-ptype')) : '';
    var principal = opt ? str(opt.getAttribute('data-principal')) : '';
    var role = trim(formValue('opsGrantRole')).toLowerCase();
    var prefixRes = validateGrantPrefixInput(formValue('opsGrantPrefix'));
    if (!sel || sel.disabled || !ptype || !principal) {
      formError(errId, 'Choose a user or group to grant access.', 'opsGrantPrincipal');
      return;
    }
    if (role !== 'viewer' && role !== 'editor') {
      formError(errId, 'Choose Viewer or Editor.', 'opsGrantRole');
      return;
    }
    if (!prefixRes.ok) {
      formError(errId, prefixRes.error, 'opsGrantPrefix');
      return;
    }
    formError(errId, '');
    ctx.addBusy = true;
    var btn = document.getElementById('opsGrantSubmit');
    if (btn) { btn.disabled = true; btn.textContent = 'Granting…'; }
    var res = await apiCall('POST', '/api/filebrowser/space-grants', {
      share_id: ctx.shareId,
      principal_type: ptype,
      principal: principal,
      role: role,
      prefix: prefixRes.prefix
    });
    if (st.grantModal !== ctx || !document.getElementById('opsGrantList')) return;
    ctx.addBusy = false;
    if (btn && btn.isConnected) btn.textContent = 'Grant access';
    updateGrantPrincipalsDom(ctx);
    if (!res || !res.ok) {
      formError(errId, errorText(res));
      return;
    }
    var prefixEl = document.getElementById('opsGrantPrefix');
    if (prefixEl) prefixEl.value = '';
    var roleEl = document.getElementById('opsGrantRole');
    if (roleEl) roleEl.value = 'viewer';
    formError(errId, '');
    toast('Access granted to ' + principal + (prefixRes.prefix ? ' on ' + prefixRes.prefix : ''));
    await loadGrantGrants(ctx);
  }

  async function grantRemoveOp(el) {
    var ctx = st.grantModal;
    if (!ctx || !el) return;
    var shareId = ctx.shareId;
    var ptype = grantPrincipalTypeLabel(el.getAttribute('data-ptype'));
    var principal = str(el.getAttribute('data-principal'));
    var prefix = str(el.getAttribute('data-prefix'));
    if (!principal) return;
    var key = 'grant-remove:' + shareId + ':' + ptype + ':' + principal + ':' + prefix;
    if (isBusy(key)) return;
    var modalAlive = function () { return st.grantModal === ctx && !!document.getElementById('opsGrantList'); };
    var scopeText = prefix ? 'folder <code>' + esc(prefix) + '</code>' : 'the whole share';
    var ok = await askConfirm({
      title: 'Revoke local access?',
      body: 'Remove access for <code>' + esc(principal) + '</code> (' + esc(ptype) + ') on ' + scopeText + ' of <code>' + esc(ctx.shareName) + '</code>? Their files and shares are not changed.',
      confirmLabel: 'Revoke access',
      danger: true
    });
    if (!ok) {
      if (!modalAlive() && st.active) openShareAccessModal(shareId);
      return;
    }
    var alive = modalAlive();
    var url = '/api/filebrowser/space-grants?share_id=' + encodeURIComponent(shareId) +
      '&principal_type=' + encodeURIComponent(ptype) +
      '&principal=' + encodeURIComponent(principal) +
      '&prefix=' + encodeURIComponent(prefix);
    var res = await pendingCall(key, alive ? el : null, function () {
      return apiCall('DELETE', url);
    });
    if (!res || res.skipped) return;
    if (!res.ok) {
      toast(res.error || 'Could not revoke access', 'err');
      if (alive && modalAlive()) updateGrantModalDom(ctx);
      else if (st.active) openShareAccessModal(shareId);
      return;
    }
    toast('Access revoked for ' + principal);
    if (alive && modalAlive()) await loadGrantGrants(ctx);
    else if (st.active) openShareAccessModal(shareId);
  }

  /* ==========================================================================
     Delegated events
     ========================================================================== */
  function onDocClick(e) {
    if (!st.active) return;
    var target = e.target;
    if (!target || !target.closest) return;
    var el = target.closest('[data-ops-action]');
    if (!el) return;
    var action = el.getAttribute('data-ops-action');
    if (!action) return;
    handleAction(action, el, e);
  }

  function onDocSubmit(e) {
    if (!st.active) return;
    var form = e.target;
    if (!form || !form.matches || !form.matches('form[data-ops-form]')) return;
    e.preventDefault();
    if (e.stopPropagation) e.stopPropagation();
    var kind = form.getAttribute('data-ops-form');
    if (kind === 'user-add') submitUserAdd(form);
    else if (kind === 'user-edit') submitUserEdit(form);
    else if (kind === 'group-add') submitGroupAdd(form);
    else if (kind === 'group-add-member') submitGroupAddMember(form);
    else if (kind === 'apikey-add') submitApiKeyAdd(form);
    else if (kind === 'share-grant-add') submitGrantAdd(form);
  }

  function onDocInput(e) {
    if (!st.active) return;
    var el = e.target;
    if (!el || !el.getAttribute) return;
    if (el.getAttribute('data-ops-field') === 'ev-search') {
      st.events.search = el.value == null ? '' : String(el.value);
      if (st.tab === 'events' && st.events.source !== 'server') updateEventsResults();
      return;
    }
    if (el.getAttribute('data-ops-field') === 'srv-search') {
      st.events.server.search = el.value == null ? '' : String(el.value);
      if (st.tab === 'events' && st.events.source === 'server') updateServerLogResults();
      return;
    }
    if (el.hasAttribute && el.hasAttribute('data-ops-fs')) {
      var fsType = String(el.type || '').toLowerCase();
      var fsTag = String(el.tagName || '').toUpperCase();
      if (fsType === 'checkbox' || fsType === 'radio' || fsTag === 'SELECT') return;
      handleSettingsFsField(el, false);
      return;
    }
    if (el.hasAttribute && el.hasAttribute('data-ops-setting')) {
      var type = String(el.type || '').toLowerCase();
      if (type === 'checkbox' || type === 'radio' || el.tagName === 'SELECT') return;
      handleSettingControl(el, false);
    }
  }

  function onDocChange(e) {
    if (!st.active) return;
    var el = e.target;
    if (!el || !el.getAttribute) return;
    if (el.getAttribute('data-ops-field') === 'ev-search') {
      st.events.search = el.value == null ? '' : String(el.value);
      if (st.tab === 'events' && st.events.source !== 'server') updateEventsResults();
      return;
    }
    if (el.getAttribute('data-ops-field') === 'srv-search') {
      st.events.server.search = el.value == null ? '' : String(el.value);
      if (st.tab === 'events' && st.events.source === 'server') updateServerLogResults();
      return;
    }
    if (el.hasAttribute && el.hasAttribute('data-ops-fs')) {
      handleSettingsFsField(el, true);
      return;
    }
    if (el.hasAttribute && el.hasAttribute('data-ops-setting')) {
      handleSettingControl(el, true);
    }
  }

  function onDocKeydown(e) {
    if (!st.active) return;
    if (e.key !== 'Enter' && e.key !== ' ') return;
    var target = e.target;
    if (!target || !target.closest) return;
    var tr = target.closest('tr[data-ops-action="toggle-app"]');
    if (!tr) return;
    if (target.closest('button, a, input, select, textarea')) return;
    e.preventDefault();
    var app = tr.getAttribute('data-app');
    if (app) toggleApp(app);
  }

  function attachDoc() {
    if (st.docAttached) return;
    document.addEventListener('click', onDocClick);
    document.addEventListener('submit', onDocSubmit);
    document.addEventListener('input', onDocInput);
    document.addEventListener('change', onDocChange);
    document.addEventListener('keydown', onDocKeydown);
    st.docAttached = true;
  }

  function detachDoc() {
    if (!st.docAttached) return;
    fsClearAutoTimer('set');
    document.removeEventListener('click', onDocClick);
    document.removeEventListener('submit', onDocSubmit);
    document.removeEventListener('input', onDocInput);
    document.removeEventListener('change', onDocChange);
    document.removeEventListener('keydown', onDocKeydown);
    st.docAttached = false;
  }

  function toggleApp(name) {
    if (!name) return;
    var set = st.overview.expanded;
    if (set.has(name)) set.delete(name);
    else set.add(name);
    renderOverview();
  }

  function handleAction(action, el, e) {
    if (!st.active) return;
    switch (action) {
      /* shell */
      case 'ops-tab': {
        if (e) e.preventDefault();
        gotoOpsTab(el.getAttribute('data-tab') || '', true);
        break;
      }
      case 'ops-home': {
        if (e) e.preventDefault();
        if (typeof BH.go === 'function') BH.go('home');
        break;
      }
      case 'modal-close': {
        if (e) e.preventDefault();
        st.grantModal = null;
        closeOpsModal();
        break;
      }

      /* overview */
      case 'jump-attention': {
        if (e) e.preventDefault();
        var attn = document.getElementById('attention');
        if (attn && attn.scrollIntoView) attn.scrollIntoView({ block: 'start' });
        break;
      }
      case 'jump-security': {
        if (e) e.preventDefault();
        st.secTab = 'clients';
        gotoOpsTab('security', true);
        break;
      }
      case 'overview-refresh': {
        if (e) e.preventDefault();
        if (!st.overview.loading) loadOverview();
        break;
      }
      case 'toggle-app': {
        if (e) e.preventDefault();
        toggleApp(el.getAttribute('data-app') || '');
        break;
      }
      case 'app-op': {
        if (e) e.preventDefault();
        appOp(el.getAttribute('data-app') || '', el.getAttribute('data-op') || '', el);
        break;
      }
      case 'app-wizard': {
        if (e) e.preventDefault();
        openAppWizard(el.getAttribute('data-app') || '', el);
        break;
      }
      case 'copy-app-config': {
        if (e) e.preventDefault();
        copyAppConfig(el.getAttribute('data-app') || '');
        break;
      }
      case 'open-view': {
        if (e) e.preventDefault();
        var view = el.getAttribute('data-view');
        if ((view === 'files' || view === 'notes') && typeof BH.go === 'function') BH.go(view);
        break;
      }
      case 'client-op': {
        if (e) e.preventDefault();
        var fp = el.getAttribute('data-fp') || '';
        var op = el.getAttribute('data-op') || '';
        var client = findClient(fp);
        clientOp(fp, op, el, client);
        break;
      }
      case 'client-label': {
        if (e) e.preventDefault();
        var lfp = el.getAttribute('data-fp') || '';
        clientLabelOp(lfp, findClient(lfp), el);
        break;
      }
      case 'client-delete': {
        if (e) e.preventDefault();
        var dfp = el.getAttribute('data-fp') || '';
        clientDeleteOp(dfp, findClient(dfp), el);
        break;
      }
      case 'hold-op': {
        if (e) e.preventDefault();
        holdOp(el.getAttribute('data-space') || '', el.getAttribute('data-hold') || '', el.getAttribute('data-decision') || '', el);
        break;
      }
      case 'share-copy': {
        if (e) e.preventDefault();
        copyShareLink(el.getAttribute('data-token') || '');
        break;
      }
      case 'share-revoke': {
        if (e) e.preventDefault();
        shareRevokeOp(el.getAttribute('data-token') || '', el);
        break;
      }

      /* events */
      case 'ev-source': {
        if (e) e.preventDefault();
        switchEventsSource(el.getAttribute('data-source') || 'events', true);
        break;
      }
      case 'ev-topic': {
        if (e) e.preventDefault();
        var topic = el.getAttribute('data-topic') || 'all';
        st.events.topic = topic || 'all';
        var chips = document.querySelectorAll('#opsEvChips [data-ops-action="ev-topic"]');
        for (var i = 0; i < chips.length; i++) {
          chips[i].setAttribute('aria-pressed', String(chips[i].getAttribute('data-topic') === st.events.topic));
        }
        updateEventsResults();
        break;
      }
      case 'ev-live': {
        if (e) e.preventDefault();
        setEventsLive(el.getAttribute('data-live') === '1');
        break;
      }
      case 'ev-toggle': {
        if (e) e.preventDefault();
        toggleEventExpanded(el.getAttribute('data-id') || '');
        break;
      }
      case 'ev-copy': {
        if (e) e.preventDefault();
        copyEventJson(el.getAttribute('data-id') || '');
        break;
      }
      case 'ev-clear': {
        if (e) e.preventDefault();
        st.events.topic = 'all';
        st.events.search = '';
        var inp = document.getElementById('evSearch');
        if (inp) inp.value = '';
        updateEventChips();
        updateEventsResults();
        if (inp) inp.focus();
        break;
      }
      case 'ev-load-older': {
        if (e) e.preventDefault();
        loadOlderEventsAction(el);
        break;
      }
      case 'ev-history-retry': {
        if (e) e.preventDefault();
        retryEventsHistory();
        break;
      }
      case 'srv-refresh': {
        if (e) e.preventDefault();
        loadServerLog({ reset: true });
        break;
      }
      case 'srv-retry': {
        if (e) e.preventDefault();
        loadServerLog({ reset: true });
        break;
      }
      case 'srv-load-older': {
        if (e) e.preventDefault();
        loadOlderServerLog();
        break;
      }
      case 'srv-level': {
        if (e) e.preventDefault();
        setServerLevel(el.getAttribute('data-level') || 'all');
        break;
      }
      case 'srv-clear': {
        if (e) e.preventDefault();
        clearServerFilters();
        break;
      }
      case 'sl-toggle': {
        if (e) e.preventDefault();
        toggleServerLine(el.getAttribute('data-key') || '');
        break;
      }
      case 'sl-copy': {
        if (e) e.preventDefault();
        copyServerLine(el.getAttribute('data-key') || '');
        break;
      }

      /* security */
      case 'sec-tab': {
        if (e) e.preventDefault();
        selectSecTab(el.getAttribute('data-tab') || '', true);
        break;
      }
      case 'ug-tab': {
        if (e) e.preventDefault();
        selectUsersTab(el.getAttribute('data-tab') || '', true);
        break;
      }
      case 'security-refresh': {
        if (e) e.preventDefault();
        if (!st.security.loading) loadSecurity();
        break;
      }
      case 'user-add': {
        if (e) e.preventDefault();
        openUserAddModal();
        break;
      }
      case 'user-edit': {
        if (e) e.preventDefault();
        openUserEditModal(el.getAttribute('data-username') || '');
        break;
      }
      case 'user-delete': {
        if (e) e.preventDefault();
        userDeleteOp(el.getAttribute('data-username') || '', el);
        break;
      }
      case 'group-add': {
        if (e) e.preventDefault();
        openGroupAddModal();
        break;
      }
      case 'group-add-member': {
        if (e) e.preventDefault();
        openGroupAddMemberModal(el.getAttribute('data-group') || '');
        break;
      }
      case 'group-remove-member': {
        if (e) e.preventDefault();
        groupRemoveMemberOp(el.getAttribute('data-group') || '', el.getAttribute('data-user') || '', el);
        break;
      }
      case 'group-delete': {
        if (e) e.preventDefault();
        groupDeleteOp(el.getAttribute('data-group') || '', el);
        break;
      }
      case 'apikey-add': {
        if (e) e.preventDefault();
        openApiKeyAddModal();
        break;
      }
      case 'apikey-revoke': {
        if (e) e.preventDefault();
        keyRevokeOp(el.getAttribute('data-name') || '', el);
        break;
      }
      case 'apikey-copy': {
        if (e) e.preventDefault();
        copyNewApiKey();
        break;
      }

      /* settings */
      case 'settings-scope': {
        if (e) e.preventDefault();
        selectSettingScope(el.getAttribute('data-scope') || '', true);
        break;
      }
      case 'settings-storage': {
        if (e) e.preventDefault();
        setSettingStorage(el.getAttribute('data-value') || '');
        break;
      }
      case 'settings-toggle': {
        if (e) e.preventDefault();
        toggleSettingBoolean(el.getAttribute('data-field') || '');
        break;
      }
      case 'fs-base-add':
      case 'fs-base-remove':
      case 'fs-share-add':
      case 'fs-share-remove':
      case 'fs-share-restore':
      case 'fs-client-add':
      case 'fs-client-remove': {
        if (e) e.preventDefault();
        if (st.settings.scope !== 'filesync') break;
        fsRowAction('set', action, el);
        break;
      }
      case 'settings-save': {
        if (e) e.preventDefault();
        saveSettings();
        break;
      }
      case 'settings-discard': {
        if (e) e.preventDefault();
        discardSettings();
        break;
      }
      case 'settings-retry': {
        if (e) e.preventDefault();
        var rscope = el.getAttribute('data-scope') || st.settings.scope;
        ensureScope(rscope, true);
        break;
      }
      case 'settings-retry-meta': {
        if (e) e.preventDefault();
        ensureSettingsMeta(true);
        break;
      }
      case 'share-access': {
        if (e) e.preventDefault();
        openShareAccessModal(el.getAttribute('data-share') || '');
        break;
      }
      case 'grant-retry': {
        if (e) e.preventDefault();
        if (st.grantModal) loadGrantGrants(st.grantModal);
        break;
      }
      case 'grant-principals-retry': {
        if (e) e.preventDefault();
        if (st.grantModal) loadGrantPrincipals(st.grantModal);
        break;
      }
      case 'grant-remove': {
        if (e) e.preventDefault();
        grantRemoveOp(el);
        break;
      }
      default:
        break;
    }
  }

  function findClient(fp) {
    if (!fp) return null;
    var lists = [st.overview.clients, st.security.clients];
    for (var i = 0; i < lists.length; i++) {
      var list = Array.isArray(lists[i]) ? lists[i] : [];
      for (var j = 0; j < list.length; j++) {
        if (str(list[j].fingerprint) === str(fp)) return list[j];
      }
    }
    return null;
  }

  /* ==========================================================================
     Init
     ========================================================================== */
  injectStyle();
  injectFsStyle();
  injectWizardStyle();
  initWizard();
  BH.maybeStartOnboarding = maybeStartOnboarding;
  BH.resetSetupState = resetSetupState;
  // Settings scope entries are already provided by app-core's admin palette;
  // keeping this registration would duplicate them.
  if (typeof BH.registerView === 'function') {
    BH.registerView('ops', { render: renderOps, cleanup: cleanupOps });
  }
})();
