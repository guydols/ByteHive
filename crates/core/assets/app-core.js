/* ByteHive — production core module.
 * Owns helpers, API client, auth/login, shell chrome, hash router, Home,
 * shared SSE event store + Console, command palette, menus, modals, toasts,
 * help and global keyboard shortcuts. Real APIs only, no sample data or synthetic events.
 */
(function () {
  'use strict';

  /* ==========================================================================
     Helpers
     ========================================================================== */
  const $ = function (sel, root) { return (root || document).querySelector(sel); };
  const $$ = function (sel, root) { return Array.from((root || document).querySelectorAll(sel)); };
  const esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  };
  const pad2 = function (n) { return (n < 10 ? '0' : '') + n; };

  function toMs(v) {
    if (v === null || v === undefined || v === '') return null;
    if (v instanceof Date) {
      const t = v.getTime();
      return isFinite(t) ? t : null;
    }
    if (typeof v === 'number') {
      if (!isFinite(v)) return null;
      let t = v;
      if (t > 0 && t < 1e11) t *= 1000;
      return t;
    }
    if (typeof v === 'string') {
      const s = v.trim();
      if (!s) return null;
      const n = Number(s);
      if (isFinite(n)) return toMs(n);
      const t = Date.parse(s);
      return isFinite(t) ? t : null;
    }
    return null;
  }

  function fmtBytes(b) {
    let n = Number(b);
    if (!isFinite(n) || n < 0) n = 0;
    if (n < 1024) return Math.round(n) + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    let s;
    if (v >= 100) s = String(Math.round(v));
    else if (v >= 10) {
      s = v.toFixed(1);
      if (s.slice(-2) === '.0') s = s.slice(0, -2);
    } else {
      s = v.toFixed(2).replace(/0+$/, '').replace(/\.$/, '');
    }
    return s + ' ' + units[i];
  }

  function fmtDuration(secs) {
    const n = Number(secs);
    if (!isFinite(n) || n < 0) return '—';
    const s = Math.floor(n);
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (d > 0) return d + 'd ' + pad2(h) + 'h ' + pad2(m) + 'm';
    if (h > 0) return h + 'h ' + pad2(m) + 'm';
    if (m > 0) return m + 'm ' + pad2(sec) + 's';
    return sec + 's';
  }

  function fmtUptime(secs) { return fmtDuration(secs); }

  function fmtTime(ms) {
    const t = toMs(ms);
    if (t === null) return '--:--:--';
    const d = new Date(t);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtDate(ms) {
    const t = toMs(ms);
    if (t === null) return '—';
    const now = Date.now();
    const diff = now - t;
    const abs = Math.abs(diff);
    if (abs < 60000) return diff >= 0 ? 'just now' : 'in <1m';
    if (diff > 0) {
      if (diff < 3600000) return Math.floor(diff / 60000) + 'm ago';
      if (diff < 86400000) return Math.floor(diff / 3600000) + 'h ago';
      if (diff < 7 * 86400000) return Math.floor(diff / 86400000) + 'd ago';
    } else {
      if (abs < 3600000) return 'in ' + Math.floor(abs / 60000) + 'm';
      if (abs < 86400000) return 'in ' + Math.floor(abs / 3600000) + 'h';
      if (abs < 7 * 86400000) return 'in ' + Math.floor(abs / 86400000) + 'd';
    }
    const d = new Date(t);
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    let out = months[d.getMonth()] + ' ' + d.getDate();
    if (d.getFullYear() !== new Date(now).getFullYear()) out += ' ' + d.getFullYear();
    return out;
  }

  /* ==========================================================================
     Icons (inline stroke, same set as R3 + aliases)
     ========================================================================== */
  const IC = {
    home: '<path d="M4 11.2 12 4.5l8 6.7v8.3h-5.5v-5.5h-5v5.5H4z"/>',
    ops: '<path d="M4.5 6.5h15M4.5 12h15M4.5 17.5h9"/><circle cx="18.2" cy="17.5" r="1.5" fill="currentColor" stroke="none"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    terminal: '<path d="m4.5 7 4.5 4.5L4.5 16M11.5 16.5h8"/>',
    arrowLeft: '<path d="M19.5 12h-15M10 6l-6 6 6 6"/>',
    arrowRight: '<path d="M4.5 12h15M14 6l6 6-6 6"/>',
    overview: '<path d="M8.5 5.5h11.5M8.5 12h11.5M8.5 18.5h7"/><circle cx="4.4" cy="5.5" r="1" fill="currentColor" stroke="none"/><circle cx="4.4" cy="12" r="1" fill="currentColor" stroke="none"/><circle cx="4.4" cy="18.5" r="1" fill="currentColor" stroke="none"/>',
    files: '<path d="M3.5 6.5A1.5 1.5 0 0 1 5 5h4l2 2.2h8a1.5 1.5 0 0 1 1.5 1.5v8.8a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5z"/>',
    folder: '<path d="M3.5 6.5A1.5 1.5 0 0 1 5 5h4l2 2.2h8a1.5 1.5 0 0 1 1.5 1.5v8.8a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5z"/>',
    notes: '<path d="M6.5 3.5h7L18 8v12.5H6.5z"/><path d="M13.5 3.5V8H18M9.2 12h5.6M9.2 15.5h5.6"/>',
    events: '<path d="M3 12h4l2.5-6.5 5 13 2.5-6.5h4"/>',
    shield: '<path d="M12 3.5 5 6v5.5c0 4.3 2.9 7.4 7 9 4.1-1.6 7-4.7 7-9V6z"/><path d="m9 12 2.2 2.2L15.2 10"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
    chevR: '<path d="m9.5 5.5 6.5 6.5-6.5 6.5"/>',
    chevD: '<path d="m5.5 9 6.5 6.5L18.5 9"/>',
    chevL: '<path d="m14.5 5.5-6.5 6.5 6.5 6.5"/>',
    chevron: '<path d="m9.5 5.5 6.5 6.5-6.5 6.5"/>',
    chevronRight: '<path d="m9.5 5.5 6.5 6.5-6.5 6.5"/>',
    chevronDown: '<path d="m5.5 9 6.5 6.5L18.5 9"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    upload: '<path d="M12 16V4.5M7.5 9 12 4.5 16.5 9M4.5 19.5h15"/>',
    folderPlus: '<path d="M3.5 6.5A1.5 1.5 0 0 1 5 5h4l2 2.2h8a1.5 1.5 0 0 1 1.5 1.5v8.8a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5z"/><path d="M12 10.5v5M9.5 13h5"/>',
    more: '<circle cx="5.5" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="18.5" cy="12" r="1.4" fill="currentColor" stroke="none"/>',
    x: '<path d="m6 6 12 12M18 6 6 18"/>',
    check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    pause: '<path d="M8.5 5.5v13M15.5 5.5v13"/>',
    play: '<path d="M7.5 5.5v13l11-6.5z"/>',
    stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="1.2"/>',
    trash: '<path d="M4.5 6.5h15M9.5 6.5v-2h5v2M6.5 6.5l.9 13h9.2l.9-13M10 10.5v6M14 10.5v6"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.4 3.6 5.2 3.6 8.5s-1.2 6.1-3.6 8.5c-2.4-2.4-3.6-5.2-3.6-8.5S9.6 5.9 12 3.5z"/>',
    lock: '<rect x="5.5" y="10.5" width="13" height="9.5" rx="1.5"/><path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 7 0v2.7"/>',
    key: '<circle cx="8" cy="15.5" r="3.5"/><path d="m10.7 12.8 8-8M16.2 7.3l2.4 2.4M13.5 10l2 2"/>',
    user: '<circle cx="12" cy="8.2" r="3.4"/><path d="M4.5 20c.4-3.7 3.1-6 7.5-6s7.1 2.3 7.5 6"/>',
    users: '<circle cx="9" cy="8.5" r="3.2"/><path d="M3.5 19.5c.4-3.1 2.6-5 5.5-5s5.1 1.9 5.5 5M16 5.6a3.2 3.2 0 0 1 0 6M17 14.8c2 .5 3.2 2.2 3.5 4.7"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    download: '<path d="M12 4.5V16M7.5 11.5 12 16l4.5-4.5M4.5 19.5h15"/>',
    upload2: '<path d="M12 16V4.5M7.5 9 12 4.5 16.5 9M4.5 19.5h15"/>',
    copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="1.5"/><path d="M5 15.5V6a1.5 1.5 0 0 1 1.5-1.5H15"/>',
    refresh: '<path d="M19.5 12a7.5 7.5 0 0 1-13 5.1M4.5 12a7.5 7.5 0 0 1 13-5.1"/><path d="M17.5 3.6v3.6h-3.6M6.5 20.4v-3.6h3.6"/>',
    braces: '<path d="M9 4.5c-2 0-2.8 1-2.8 2.8v2.3c0 1.4-.9 2.4-2.2 2.4 1.3 0 2.2 1 2.2 2.4v2.3c0 1.8.8 2.8 2.8 2.8M15 4.5c2 0 2.8 1 2.8 2.8v2.3c0 1.4.9 2.4 2.2 2.4-1.3 0-2.2 1-2.2 2.4v2.3c0 1.8-.8 2.8-2.8 2.8"/>',
    edit: '<path d="M4.5 19.5h4l10.2-10.2a1.6 1.6 0 0 0 0-2.3l-1.7-1.7a1.6 1.6 0 0 0-2.3 0L4.5 15.5z"/><path d="m13.5 6.5 4 4"/>',
    save: '<path d="M5 4.5h11l3.5 3.5v11.5H5z"/><path d="M8 4.5v5h7v-5M8 19.5V14h8v5.5"/>',
    logout: '<path d="M10 4.8H5.2v14.4H10M14.6 8l4 4-4 4M9.4 12h9"/>',
    panel: '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M9.5 4.5v15"/>',
    link: '<path d="M10.2 13.8a3.5 3.5 0 0 0 5 0l3.2-3.2a3.5 3.5 0 0 0-5-5l-1.6 1.6"/><path d="M13.8 10.2a3.5 3.5 0 0 0-5 0l-3.2 3.2a3.5 3.5 0 0 0 5 5l1.6-1.6"/>',
    share: '<path d="M12 15.5V4.5M8 8l4-4 4 4M5 12.5v6.5h14v-6.5"/>',
    rows: '<path d="M4.5 5.5h15M4.5 9.5h15M4.5 13.5h15M4.5 17.5h15"/>',
    list: '<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1.1" fill="currentColor" stroke="none"/><circle cx="4.5" cy="12" r="1.1" fill="currentColor" stroke="none"/><circle cx="4.5" cy="18" r="1.1" fill="currentColor" stroke="none"/>',
    grid: '<rect x="4" y="4" width="6.5" height="6.5" rx="1"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1"/>',
    external: '<path d="M13.5 5H19v5.5M19 5l-8 8M17 13.5V19H5V7h5.5"/>',
    alert: '<path d="M12 4.2 3.2 19.5h17.6z"/><path d="M12 10v4.2"/><circle cx="12" cy="16.8" r=".8" fill="currentColor" stroke="none"/>',
    file: '<path d="M6.5 3.5h7L18 8v12.5H6.5z"/><path d="M13.5 3.5V8H18"/>',
    eye: '<path d="M2.8 12S6.2 5.8 12 5.8 21.2 12 21.2 12 17.8 18.2 12 18.2 2.8 12 2.8 12z"/><circle cx="12" cy="12" r="2.8"/>',
    eyeOff: '<path d="M3 3l18 18M10.6 6.1A9.3 9.3 0 0 1 12 6c5.8 0 9.2 6 9.2 6a15.3 15.3 0 0 1-2.7 3.4M6.2 7.6A15 15 0 0 0 2.8 12s3.4 6.2 9.2 6.2c1.4 0 2.7-.3 3.8-.8"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
    help: '<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9.6a2.5 2.5 0 1 1 3.7 2.2c-.8.5-1.3 1-1.3 2"/><circle cx="12" cy="16.9" r=".9" fill="currentColor" stroke="none"/>',
    info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11.2V16.5"/><circle cx="12" cy="7.9" r=".9" fill="currentColor" stroke="none"/>'
  };
  IC.chevronLeft = IC.chevL;

  function icon(name, cls) {
    const key = String(name == null ? '' : name);
    const body = Object.prototype.hasOwnProperty.call(IC, key) ? IC[key] : '';
    return '<svg class="ic' + (cls ? ' ' + esc(cls) : '') + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + body + '</svg>';
  }

  /* ==========================================================================
     Core CSS additions (login/boot + missing production states)
     ========================================================================== */
  const CORE_CSS =
    '.boot-screen{position:fixed;inset:0;z-index:400;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;background:var(--bg);color:var(--t2);font:500 11px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase}' +
    '.boot-logo{width:34px;height:auto;filter:drop-shadow(0 0 10px rgba(255,172,28,.18));animation:pulse 1.8s ease-in-out infinite}' +
    '.login-screen{position:fixed;inset:0;z-index:390;display:flex;align-items:center;justify-content:center;padding:24px 16px;overflow:auto;background:radial-gradient(900px 460px at 50% -10%,rgba(255,172,28,.055),transparent 65%),var(--bg)}' +
    '.login-screen::before{content:"";position:absolute;inset:0;pointer-events:none;background:repeating-linear-gradient(90deg,rgba(150,170,190,.02) 0 1px,transparent 1px 96px)}' +
    '.login-card{position:relative;width:min(368px,100%);background:#171c21;border:1px solid #38444f;border-radius:3px;padding:26px 24px 22px;box-shadow:0 26px 70px rgba(0,0,0,.55),0 0 0 1px rgba(255,255,255,.02);display:flex;flex-direction:column;gap:14px;animation:modalIn .18s ease-out both}' +
    '.login-brand{display:flex;align-items:center;gap:9px;font:600 13px/1 var(--sans);letter-spacing:.01em;color:var(--t1)}' +
    '.login-logo{width:20px;height:auto;display:block}' +
    '.kicker{display:flex;align-items:center;gap:7px;font:500 9.5px/1 var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--t3)}' +
    '.kicker .k-strong{color:var(--t2)}.kicker .k-sep{color:#57636e}' +
    '.login-title{font:500 25px/1.12 var(--sans);letter-spacing:-.028em;color:var(--t1);margin:2px 0 -6px}' +
    '#loginForm{display:flex;flex-direction:column;gap:12px}' +
    '.field{display:flex;flex-direction:column;gap:6px}' +
    '.login-inp{height:34px;padding:0 10px;font-size:13px}' +
    '.login-btn{height:34px;margin-top:2px;font-size:12.5px}' +
    '.login-err{margin:0}' +
    '.toast.err{border-left-color:var(--red)}.toast.err .ic{color:var(--red)}' +
    '.menu-item:disabled{opacity:.45;cursor:not-allowed}.menu-item:disabled:hover{background:none}' +
    '.menu-item:disabled:hover .ic{color:var(--t3)}' +
    '.h-app[disabled]{cursor:not-allowed;opacity:.62}.h-app[disabled]::after{display:none}' +
    '.h-app[disabled]:hover{background:none}' +
    '.h-app[disabled]:hover .h-app-ic{color:var(--t2);border-color:var(--line);background:var(--panel)}' +
    '.h-app[disabled] .h-open{color:var(--t3)}' +
    '.tdot.t-notes{background:var(--ok)}.tdot.t-share{background:var(--accent)}' +
    '.tdot.t-grant,.tdot.t-grant_added,.tdot.t-grant_revoked{background:var(--blue)}' +
    '@media (max-width:720px){.login-card{padding:22px 18px 18px}}';

  function addStyle(css, id) {
    if (id && document.getElementById(id)) return;
    const style = document.createElement('style');
    if (id) style.id = id;
    style.textContent = css;
    document.head.appendChild(style);
  }

  /* ==========================================================================
     Shared state, identity and view registry
     ========================================================================== */
  const OPS_TABS = ['overview', 'events', 'security', 'users', 'settings'];
  const OPS_SETTINGS_SCOPES = ['framework', 'filesync', 'filebrowser', 'notes'];
  const OPS_SEC_TABS = ['clients', 'keys', 'holds'];
  const OPS_USERS_TABS = ['users', 'groups'];
  const NAV = [
    { id: 'home', label: 'Home', icon: 'home', key: 'h', folio: '01' },
    { id: 'files', label: 'Files', icon: 'files', key: 'f', folio: '02' },
    { id: 'notes', label: 'Notes', icon: 'notes', key: 'n', folio: '03' }
  ];
  const VIEW_META = {
    home: { title: 'Home', folio: '01', label: 'Home' },
    files: { title: 'Files', folio: '02', label: 'Files' },
    notes: { title: 'Notes', folio: '03', label: 'Notes' },
    ops: { title: 'Operations', folio: 'OPS', label: 'Operations' }
  };
  const MAX_EVENTS = 5000;
  const EVENT_HISTORY_WINDOW_MS = 24 * 60 * 60 * 1000;
  const EVENT_HISTORY_LIMIT = 1000;
  const EVENT_OLDER_LIMIT = 500;

  const state = {
    density: 'compact',
    view: 'home',
    currentView: 'home',
    viewOpts: {},
    opts: {},
    opsTab: 'overview',
    console: { open: false, topic: 'all', search: '', openEvents: new Set() },
    pal: { q: '', idx: 0, items: [] },
    home: { apps: [], facts: { shareFact: '', noteFact: '' } },
    flashConsole: null
  };

  let currentUser = null;
  let bootStarted = false;
  let lastAppliedHash = '';
  let loginRedirect = null;
  let loginBusy = false;
  let attentionCount = 0;
  let attentionSeq = 0;
  let frameworkVersion = null;
  let healthState = 'nominal';
  let sseFailed = false;

  const views = Object.create(null);
  let activeViewEntry = null;
  let activeCleanup = null;
  let viewEpoch = 0;
  let lastObservedView = '';
  let lastObservedOpsTab = '';

  function isAdmin() {
    return !!(currentUser && Array.isArray(currentUser.groups) && currentUser.groups.indexOf('admin') !== -1);
  }

  function setUser(u) {
    if (!u || typeof u !== 'object') {
      currentUser = null;
    } else {
      currentUser = {
        username: String(u.username == null ? '' : u.username),
        display_name: String(u.display_name == null ? '' : u.display_name),
        groups: Array.isArray(u.groups) ? u.groups.map(function (g) { return String(g); }) : []
      };
    }
    if (BH) BH.user = currentUser;
  }

  /* ==========================================================================
     Shared event store
     ========================================================================== */
  const hiddenIds = new Set();
  const subscribers = new Set();
  const eventMap = new Map();
  let localEventSeq = 0;
  let eventSource = null;
  let eventsEpoch = 0;

  function eventIdKey(id) { return String(id == null ? '' : id); }

  function indexEvent(ev) {
    if (!ev) return;
    const id = eventIdKey(ev.id);
    eventMap.set(id, ev);
  }

  function unindexEvent(ev) {
    if (!ev) return;
    eventMap.delete(eventIdKey(ev.id));
  }

  function compareEventIds(a, b) {
    const as = eventIdKey(a);
    const bs = eventIdKey(b);
    if (/^\d+$/.test(as) && /^\d+$/.test(bs)) {
      if (as.length !== bs.length) return as.length < bs.length ? -1 : 1;
    }
    return as < bs ? -1 : (as > bs ? 1 : 0);
  }

  function sortEventList() {
    eventStore.list.sort(function (a, b) {
      const byId = compareEventIds(b.id, a.id);
      if (byId !== 0) return byId;
      return (Number(b.ts) || 0) - (Number(a.ts) || 0);
    });
  }

  function oldestIdOf(events) {
    let oldest = null;
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (!ev || ev.id === null || ev.id === undefined || ev.id === '') continue;
      if (oldest === null || compareEventIds(ev.id, oldest) < 0) oldest = eventIdKey(ev.id);
    }
    return oldest;
  }

  const eventStore = {
    list: [],
    buffer: [],
    live: true,
    connected: false,
    historyLoaded: false,
    historyLoading: false,
    historyError: '',
    historyAttempted: false,
    hasMoreOlder: false,
    reachedBeginning: false,
    nextBeforeId: null,
    loadingOlder: false,
    olderError: '',
    subscribe: function (fn) {
      if (typeof fn !== 'function') return function () {};
      subscribers.add(fn);
      return function () { subscribers.delete(fn); };
    },
    setLive: function (v) { setLiveInternal(v, {}); },
    clearConsole: function () { clearConsoleStore(); },
    restoreConsole: function () { restoreConsoleStore(); },
    loadHistory: function () { return loadEventHistory(); },
    loadOlder: function () { return loadOlderEvents(); }
  };
  Object.defineProperty(eventStore, 'consoleClearedHiddenCount', {
    enumerable: true,
    get: function () { return hiddenIds.size; }
  });

  function notifyEvents() {
    const subs = Array.from(subscribers);
    for (let i = 0; i < subs.length; i++) {
      try { subs[i](eventStore, eventStore.list); } catch (e) {}
    }
  }

  function normalizeEvent(raw, fallbackId) {
    if (!raw || typeof raw !== 'object') return null;
    const topic = String(raw.topic != null ? raw.topic : (raw.name != null ? raw.name : '')).trim();
    if (!topic) return null;
    let ts = raw.ts;
    if (typeof ts === 'string') {
      const n = Number(ts);
      ts = isFinite(n) && ts.trim() !== '' ? n : Date.parse(ts);
    }
    if (typeof ts !== 'number' || !isFinite(ts)) ts = Date.now();
    if (ts > 0 && ts < 1e11) ts *= 1000;
    let id;
    if (raw.id !== undefined && raw.id !== null && raw.id !== '') id = String(raw.id);
    else if (fallbackId) id = String(fallbackId);
    else id = 'evt-' + (++localEventSeq) + '-' + ts;
    const payload = raw.payload === undefined ? {} : raw.payload;
    return {
      id: id,
      ts: ts,
      time: fmtTime(ts),
      source: raw.source == null ? '' : String(raw.source),
      topic: topic,
      group: topic.split('.')[0],
      name: topic,
      payload: payload
    };
  }

  function findEventById(id) {
    const key = eventIdKey(id);
    return eventMap.get(key) || null;
  }

  function trimEvents() {
    if (eventStore.list.length > MAX_EVENTS) {
      const removed = eventStore.list.splice(MAX_EVENTS);
      for (let i = 0; i < removed.length; i++) {
        const id = eventIdKey(removed[i].id);
        unindexEvent(removed[i]);
        hiddenIds.delete(id);
        state.console.openEvents.delete(id);
      }
    }
  }

  function trimBuffer() {
    if (eventStore.buffer.length > MAX_EVENTS) {
      const removed = eventStore.buffer.splice(MAX_EVENTS);
      for (let i = 0; i < removed.length; i++) unindexEvent(removed[i]);
    }
  }

  function mergeHistoryEvents(events) {
    let added = 0;
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (!ev) continue;
      const id = eventIdKey(ev.id);
      if (!id || eventMap.has(id)) continue;
      eventStore.list.push(ev);
      indexEvent(ev);
      added++;
    }
    if (added) {
      sortEventList();
      trimEvents();
    }
    return added;
  }

  function resetEventsForSession() {
    stopEventSource();
    eventsEpoch++;
    eventStore.list.length = 0;
    eventStore.buffer.length = 0;
    eventStore.live = true;
    eventStore.connected = false;
    eventStore.historyLoaded = false;
    eventStore.historyLoading = false;
    eventStore.historyError = '';
    eventStore.historyAttempted = false;
    eventStore.hasMoreOlder = false;
    eventStore.reachedBeginning = false;
    eventStore.nextBeforeId = null;
    eventStore.loadingOlder = false;
    eventStore.olderError = '';
    eventMap.clear();
    hiddenIds.clear();
    subscribers.clear();
    sseFailed = false;
    state.flashConsole = null;
  }

  function handleSseMessage(e) {
    let raw;
    try { raw = JSON.parse(e.data); } catch (err) { return; }
    const ev = normalizeEvent(raw, e.lastEventId || null);
    if (!ev) return;
    const id = eventIdKey(ev.id);
    if (findEventById(id) || hiddenIds.has(id)) return;
    if (eventStore.live) {
      eventStore.list.unshift(ev);
      indexEvent(ev);
      trimEvents();
      state.flashConsole = consoleIsVisible() ? ev.id : null;
    } else {
      eventStore.buffer.unshift(ev);
      indexEvent(ev);
      trimBuffer();
    }
    notifyEvents();
    updateChrome();
    if (consoleIsVisible()) renderConsole();
  }

  function eventsStoreChanged(includeConsole) {
    notifyEvents();
    updateChrome();
    if (includeConsole && consoleIsVisible()) renderConsole();
  }

  async function loadEventHistory() {
    if (!isAdmin()) return { ok: false, skipped: true };
    if (eventStore.historyLoading || eventStore.historyLoaded) {
      return { ok: eventStore.historyLoaded, skipped: true };
    }
    const epoch = eventsEpoch;
    eventStore.historyAttempted = true;
    eventStore.historyLoading = true;
    eventStore.historyError = '';
    notifyEvents();
    const since = Date.now() - EVENT_HISTORY_WINDOW_MS;
    let res;
    try {
      res = await api('GET', '/api/core/logs/events?since=' + encodeURIComponent(String(since)) + '&limit=' + EVENT_HISTORY_LIMIT);
    } catch (err) {
      res = { ok: false, status: 0, data: null, error: err && err.message ? err.message : 'Could not load event history.' };
    }
    if (epoch !== eventsEpoch) return { ok: false, cancelled: true };
    eventStore.historyLoading = false;
    if (!res || !res.ok) {
      eventStore.historyError = (res && res.error) ? String(res.error) : 'Could not load event history.';
      notifyEvents();
      if (consoleIsVisible()) renderConsole();
      return { ok: false, error: eventStore.historyError };
    }
    const data = (res.data && typeof res.data === 'object') ? res.data : {};
    const rawEvents = Array.isArray(data.events) ? data.events : [];
    const fresh = [];
    for (let i = 0; i < rawEvents.length; i++) {
      const ev = normalizeEvent(rawEvents[i], null);
      if (ev) fresh.push(ev);
    }
    mergeHistoryEvents(fresh);
    eventStore.historyLoaded = true;
    eventStore.historyError = '';
    eventStore.hasMoreOlder = !!data.has_more;
    eventStore.reachedBeginning = false;
    const nextId = data.next_before_id !== undefined && data.next_before_id !== null && data.next_before_id !== ''
      ? eventIdKey(data.next_before_id)
      : oldestIdOf(fresh);
    eventStore.nextBeforeId = nextId || null;
    if (eventStore.hasMoreOlder && !eventStore.nextBeforeId) eventStore.hasMoreOlder = false;
    eventsStoreChanged(true);
    return { ok: true, count: fresh.length, hasMore: eventStore.hasMoreOlder };
  }

  async function loadOlderEvents() {
    if (!isAdmin()) return { ok: false, skipped: true };
    if (eventStore.loadingOlder) return { ok: false, skipped: true };
    if (!eventStore.historyLoaded) {
      return { ok: false, error: eventStore.historyError || 'Event history has not loaded yet.' };
    }
    if (eventStore.reachedBeginning) return { ok: true, done: true, added: 0 };
    const epoch = eventsEpoch;
    eventStore.loadingOlder = true;
    eventStore.olderError = '';
    notifyEvents();
    let before = eventStore.nextBeforeId;
    if (before === null || before === undefined || before === '') before = oldestIdOf(eventStore.list);
    let url = '/api/core/logs/events?limit=' + EVENT_OLDER_LIMIT;
    if (before !== null && before !== undefined && before !== '') {
      url += '&before_id=' + encodeURIComponent(String(before));
    }
    let res;
    try {
      res = await api('GET', url);
    } catch (err) {
      res = { ok: false, status: 0, data: null, error: err && err.message ? err.message : 'Could not load older events.' };
    }
    if (epoch !== eventsEpoch) return { ok: false, cancelled: true };
    eventStore.loadingOlder = false;
    if (!res || !res.ok) {
      eventStore.olderError = (res && res.error) ? String(res.error) : 'Could not load older events.';
      notifyEvents();
      return { ok: false, error: eventStore.olderError };
    }
    const data = (res.data && typeof res.data === 'object') ? res.data : {};
    const rawEvents = Array.isArray(data.events) ? data.events : [];
    const fresh = [];
    for (let i = 0; i < rawEvents.length; i++) {
      const ev = normalizeEvent(rawEvents[i], null);
      if (ev) fresh.push(ev);
    }
    const added = mergeHistoryEvents(fresh);
    const hasMore = !!data.has_more;
    eventStore.hasMoreOlder = hasMore;
    if (data.next_before_id !== undefined && data.next_before_id !== null && data.next_before_id !== '') {
      eventStore.nextBeforeId = eventIdKey(data.next_before_id);
    } else {
      const oldestNew = oldestIdOf(fresh);
      if (oldestNew) eventStore.nextBeforeId = oldestNew;
    }
    if (!hasMore) eventStore.reachedBeginning = true;
    eventsStoreChanged(true);
    return { ok: true, added: added, count: fresh.length, hasMore: hasMore, reachedBeginning: eventStore.reachedBeginning };
  }

  function startEventSource() {
    if (!isAdmin() || !currentUser) return;
    if (eventSource) return;
    if (typeof EventSource === 'undefined') {
      eventStore.connected = false;
      sseFailed = true;
      updateChrome();
      return;
    }
    eventStore.connected = false;
    sseFailed = false;
    let es;
    try { es = new EventSource('/api/core/events'); }
    catch (err) { sseFailed = true; updateChrome(); return; }
    eventSource = es;
    es.onopen = function () {
      if (eventSource !== es) return;
      eventStore.connected = true;
      sseFailed = false;
      notifyEvents();
      updateChrome();
      if (consoleIsVisible()) renderConsole();
    };
    es.onerror = function () {
      if (eventSource !== es) return;
      eventStore.connected = false;
      sseFailed = true;
      notifyEvents();
      updateChrome();
      if (consoleIsVisible()) renderConsole();
    };
    es.onmessage = function (e) {
      if (eventSource !== es) return;
      handleSseMessage(e);
    };
  }

  function stopEventSource() {
    if (eventSource) {
      const es = eventSource;
      eventSource = null;
      try { es.close(); } catch (e) {}
    }
    eventStore.connected = false;
  }

  function setLiveInternal(v, opts) {
    opts = opts || {};
    if (!isAdmin()) return;
    v = !!v;
    if (eventStore.live === v) return;
    eventStore.live = v;
    let flushed = 0;
    if (v && eventStore.buffer.length) {
      const b = eventStore.buffer.splice(0, eventStore.buffer.length);
      flushed = b.length;
      eventStore.list.unshift.apply(eventStore.list, b);
      trimEvents();
      if (consoleIsVisible() && b.length) state.flashConsole = b[0].id;
    }
    if (!opts.silent) {
      if (v) toast(flushed ? 'Stream resumed · ' + flushed + ' buffered event' + (flushed === 1 ? '' : 's') + ' delivered' : 'Event stream resumed');
      else toast('Event stream paused — new events are buffered', 'warn');
    }
    notifyEvents();
    updateChrome();
    if (consoleIsVisible()) renderConsole();
    if (opts.focus === 'console') {
      const b = document.getElementById('clive-' + (v ? '1' : '0'));
      if (b) b.focus({ preventScroll: true });
    } else if (opts.focus === 'ledger') {
      const lb = document.querySelector('#view .ls-btn[data-live="' + (v ? '1' : '0') + '"]');
      if (lb) lb.focus({ preventScroll: true });
    }
    updateChrome();
  }

  function clearConsoleStore() {
    hiddenIds.clear();
    for (let i = 0; i < eventStore.list.length; i++) hiddenIds.add(eventStore.list[i].id);
    state.console.openEvents.clear();
    state.flashConsole = null;
    notifyEvents();
    if (consoleIsVisible()) renderConsole();
    updateChrome();
  }

  function restoreConsoleStore() {
    if (!hiddenIds.size) return;
    hiddenIds.clear();
    state.flashConsole = null;
    notifyEvents();
    if (consoleIsVisible()) renderConsole();
    updateChrome();
  }

  /* ==========================================================================
     API client
     ========================================================================== */
  async function api(method, path, opts) {
    opts = opts || {};
    const m = String(method || 'GET').toUpperCase();
    const headers = {};
    if (opts.headers && typeof opts.headers === 'object') {
      Object.keys(opts.headers).forEach(function (k) { headers[k] = opts.headers[k]; });
    }
    const init = {
      method: m,
      credentials: 'same-origin',
      headers: headers
    };
    if (opts.body !== undefined) {
      const b = opts.body;
      const isRaw = opts.rawBody === true ||
        typeof b === 'string' ||
        (typeof Blob !== 'undefined' && b instanceof Blob) ||
        (typeof FormData !== 'undefined' && b instanceof FormData) ||
        (typeof ArrayBuffer !== 'undefined' && b instanceof ArrayBuffer) ||
        (typeof URLSearchParams !== 'undefined' && b instanceof URLSearchParams);
      try {
        if (isRaw) {
          init.body = b;
        } else {
          if (!headers['Content-Type'] && !headers['content-type']) headers['Content-Type'] = 'application/json';
          init.body = JSON.stringify(b);
        }
      } catch (err) {
        return { ok: false, status: 0, data: null, error: 'Could not serialize request body' };
      }
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (err) {
      return { ok: false, status: 0, data: null, error: err && err.message ? err.message : 'Network error' };
    }
    const status = res.status;
    let data = null;
    try {
      const text = await res.text();
      if (text) {
        const ct = res.headers.get('content-type') || '';
        const trimmed = text.trim();
        if (ct.indexOf('json') !== -1 || trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[') {
          try { data = JSON.parse(text); } catch (e) { data = text; }
        } else {
          data = text;
        }
      }
    } catch (err) {
      data = null;
    }
    const ok = !!res.ok;
    let error = '';
    if (!ok) {
      if (data && typeof data === 'object') {
        error = data.error || data.message || '';
        if (typeof error !== 'string') error = String(error);
      } else if (typeof data === 'string') {
        error = data.trim().slice(0, 240);
      }
      if (!error) error = 'HTTP ' + status;
    }
    if (status === 401 && !opts.noAuthRedirect) {
      if (currentUser || !$('#appShell').hidden) showLogin();
    }
    return { ok: ok, status: status, data: data, error: error };
  }

  /* ==========================================================================
     Small UI helpers: toasts, clipboard
     ========================================================================== */
  function toast(msg, kind) {
    const root = $('#toastRoot');
    if (!root) return;
    while (root.children.length >= 3) root.removeChild(root.firstChild);
    const el = document.createElement('div');
    const k = kind || 'ok';
    el.className = 'toast' + (k === 'ok' ? '' : ' ' + k);
    const icName = k === 'err' ? 'alert' : (k === 'warn' ? 'clock' : 'check');
    el.innerHTML = icon(icName) + '<span>' + esc(msg) + '</span>';
    root.appendChild(el);
    setTimeout(function () {
      el.classList.add('out');
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 220);
    }, 3200);
  }

  function copyText(text, msg) {
    const value = String(text == null ? '' : text);
    return new Promise(function (resolve) {
      const done = function () {
        toast(msg || 'Copied to clipboard');
        resolve(true);
      };
      const fail = function () {
        toast('Copy failed — select the text and copy manually', 'warn');
        resolve(false);
      };
      const fallback = function () {
        try {
          const ta = document.createElement('textarea');
          ta.value = value;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.top = '-1000px';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          const ok = document.execCommand('copy');
          ta.remove();
          if (ok) done(); else fail();
        } catch (e) { fail(); }
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done, fallback);
      } else {
        fallback();
      }
    });
  }

  function copyShareUrl(token) {
    const url = location.origin + '/s/' + encodeURIComponent(String(token == null ? '' : token));
    return copyText(url, 'Share link copied · ' + url);
  }

  /* ==========================================================================
     Floating menu
     ========================================================================== */
  let menuTrigger = null;
  let menuItems = [];
  let menuFresh = false;

  function closeMenu(restoreFocus) {
    const root = $('#menuRoot');
    if (!root) return;
    if (!menuTrigger && !root.firstChild) return;
    root.innerHTML = '';
    menuItems = [];
    menuFresh = false;
    const t = menuTrigger;
    menuTrigger = null;
    if (t) {
      t.setAttribute('aria-expanded', 'false');
      if (restoreFocus !== false && document.contains(t) && typeof t.focus === 'function') {
        t.focus({ preventScroll: true });
      }
    }
  }

  function openMenu(trigger, itemsOrHtml, align) {
    if (!trigger) return;
    closeMenu(false);
    const root = $('#menuRoot');
    if (!root) return;
    let html = '';
    menuItems = [];
    if (Array.isArray(itemsOrHtml)) {
      const parts = [];
      itemsOrHtml.forEach(function (it) {
        if (it === 'sep' || it === '-' || it === null || it === undefined) {
          parts.push('<div class="menu-sep" role="separator"></div>');
          return;
        }
        if (!it || typeof it !== 'object') return;
        const idx = menuItems.length;
        menuItems.push(it);
        parts.push(
          '<button class="menu-item' + (it.danger ? ' danger' : '') + '" type="button" role="menuitem" data-menu-idx="' + idx + '"' +
          (it.disabled ? ' disabled aria-disabled="true"' : '') + '>' +
          (it.icon ? icon(it.icon) : '') +
          '<span>' + esc(it.label == null ? '' : it.label) + '</span>' +
          (it.hint ? '<span class="mi-r">' + esc(it.hint) + '</span>' : '') +
          '</button>'
        );
      });
      html = parts.join('');
    } else {
      html = String(itemsOrHtml == null ? '' : itemsOrHtml);
    }
    root.innerHTML = '<div class="menu" role="menu">' + html + '</div>';
    const m = root.firstChild;
    if (!m) return;
    const r = trigger.getBoundingClientRect();
    const mw = m.offsetWidth;
    const mh = m.offsetHeight;
    let left = align === 'right' ? r.right - mw : r.left;
    left = Math.max(8, Math.min(left, window.innerWidth - mw - 8));
    let top = r.bottom + 4;
    if (top + mh > window.innerHeight - 34) top = Math.max(8, r.top - mh - 4);
    m.style.left = Math.max(8, left) + 'px';
    m.style.top = Math.max(8, top) + 'px';
    menuTrigger = trigger;
    menuFresh = true;
    setTimeout(function () { menuFresh = false; }, 0);
    trigger.setAttribute('aria-expanded', 'true');
    const first = m.querySelector('.menu-item:not([disabled])');
    if (first) first.focus({ preventScroll: true });
  }

  function menuItemHtml(items) {
    return items.map(function (it) {
      if (it === 'sep') return '<div class="menu-sep" role="separator"></div>';
      return '<button class="menu-item' + (it.danger ? ' danger' : '') + '" type="button" role="menuitem" data-action="' + esc(it.action) + '">' +
        icon(it.icon) + '<span>' + esc(it.label) + '</span>' +
        (it.right ? '<span class="mi-r">' + esc(it.right) + '</span>' : '') + '</button>';
    }).join('');
  }

  function userMenu(el) {
    if (!currentUser) return;
    const name = currentUser.display_name || currentUser.username || 'Account';
    const username = currentUser.username || '';
    const role = isAdmin() ? 'admin' : 'member';
    const groups = Array.isArray(currentUser.groups) && currentUser.groups.length ? currentUser.groups.join(' · ') : '';
    openMenu(el,
      '<div class="menu-id"><b>' + esc(name) + '</b><span>' + esc(username) +
      ' · ' + esc(role) + (groups ? ' · ' + esc(groups) : '') + '</span></div>' +
      '<div class="menu-sep" role="separator"></div>' +
      menuItemHtml([
        { action: 'help', icon: 'help', label: 'Keyboard shortcuts', right: '?' },
        { action: 'signout', icon: 'logout', label: 'Sign out' }
      ]),
      'right');
  }

  /* ==========================================================================
     Modals: open/close, confirm, prompt, focus trap
     ========================================================================== */
  const modalState = { lastFocus: null, kind: '', pending: null, open: false };

  function resolvePending(value) {
    const p = modalState.pending;
    modalState.pending = null;
    if (p && typeof p.resolve === 'function') {
      try { p.resolve(value); } catch (e) {}
    }
  }

  function openModal(html, opts) {
    opts = opts || {};
    const root = $('#modalRoot');
    if (!root) return null;
    if (!root.hidden) {
      // resolve any previous pending dialog before replacing
      const p = modalState.pending;
      modalState.pending = null;
      if (p) { try { p.resolve(p.cancelValue); } catch (e) {} }
      root.hidden = true;
      root.innerHTML = '';
    }
    modalState.lastFocus = document.activeElement;
    modalState.kind = opts.kind || 'dialog';
    const cls = opts.className || opts.cls || '';
    const label = opts.label || 'Dialog';
    root.innerHTML =
      '<div class="scrim" data-action="modal-backdrop">' +
        '<div class="modal ' + esc(cls) + '" role="dialog" aria-modal="true" aria-label="' + esc(label) + '" tabindex="-1">' +
          html +
        '</div>' +
      '</div>';
    root.hidden = false;
    modalState.open = true;
    const modalEl = root.querySelector('.modal');
    if (modalEl && typeof opts.onOpen === 'function') {
      try { opts.onOpen(modalEl, root); } catch (e) {}
    }
    let f = null;
    if (opts.focus) {
      try { f = $(opts.focus, root); } catch (e) { f = null; }
    }
    if (!f) f = root.querySelector('.modal [autofocus]');
    if (!f) f = root.querySelector('.modal input:not([type="hidden"]), .modal textarea, .modal select, .modal .btn-primary, .modal .btn, .modal button');
    if (!f) f = modalEl;
    if (f && typeof f.focus === 'function') f.focus({ preventScroll: true });
    return modalEl;
  }

  function closeModal() {
    const root = $('#modalRoot');
    if (!root || root.hidden) return;
    const p = modalState.pending;
    modalState.pending = null;
    if (p) { try { p.resolve(p.cancelValue); } catch (e) {} }
    root.hidden = true;
    root.innerHTML = '';
    modalState.kind = '';
    modalState.open = false;
    const lf = modalState.lastFocus;
    modalState.lastFocus = null;
    if (lf && document.contains(lf) && typeof lf.focus === 'function') {
      try { lf.focus({ preventScroll: true }); } catch (e) {}
    }
  }

  function trapTab(e) {
    const modal = $('#modalRoot .modal');
    if (!modal) return;
    const f = $$('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])', modal)
      .filter(function (el) { return !el.disabled && el.getClientRects().length > 0; });
    if (!f.length) { e.preventDefault(); return; }
    const first = f[0];
    const last = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === first || !modal.contains(document.activeElement))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !modal.contains(document.activeElement))) {
      e.preventDefault();
      first.focus();
    }
  }

  function confirmModal(opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      const title = opts.title || 'Confirm';
      const confirmLabel = opts.confirmLabel || 'Confirm';
      const cancelLabel = opts.cancelLabel || 'Cancel';
      const body = opts.body == null ? '' : String(opts.body);
      const html =
        '<div class="modal-head"><h2>' + esc(title) + '</h2>' +
          '<button class="icon-btn" type="button" data-action="modal-close" aria-label="Close dialog">' + icon('x') + '</button></div>' +
        '<div class="modal-body"><p>' + body + '</p></div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-action="modal-close">' + esc(cancelLabel) + '</button>' +
          '<button class="btn ' + (opts.danger ? 'btn-danger-solid' : 'btn-primary') + '" type="button" data-action="modal-confirm">' + esc(confirmLabel) + '</button>' +
        '</div>';
      openModal(html, { label: title, kind: 'confirm', focus: '.modal-foot .btn-secondary' });
      modalState.pending = { type: 'confirm', resolve: resolve, cancelValue: false };
    });
  }

  function promptModal(opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      const title = opts.title || 'Enter a value';
      const type = opts.type === 'password' ? 'password' : 'text';
      const html =
        '<div class="modal-head"><h2>' + esc(title) + '</h2>' +
          '<button class="icon-btn" type="button" data-action="modal-close" aria-label="Close dialog">' + icon('x') + '</button></div>' +
        '<div class="modal-body">' +
          (opts.label ? '<label class="lbl" for="modalInput">' + esc(opts.label) + '</label>' : '') +
          '<input class="inp" id="modalInput" type="' + type + '" value="' + esc(opts.value == null ? '' : opts.value) +
            '" placeholder="' + esc(opts.placeholder == null ? '' : opts.placeholder) +
            '" autocomplete="off" spellcheck="false" aria-describedby="modalErr">' +
          '<p class="hint" id="modalErr" hidden style="color:var(--red)"></p>' +
          (opts.hint ? '<p class="hint">' + opts.hint + '</p>' : '') +
        '</div>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-secondary" type="button" data-action="modal-close">' + esc(opts.cancelLabel || 'Cancel') + '</button>' +
          '<button class="btn btn-primary" type="button" data-action="modal-confirm">' + esc(opts.confirmLabel || 'OK') + '</button>' +
        '</div>';
      openModal(html, { label: title, kind: 'prompt', focus: '#modalInput' });
      modalState.pending = {
        type: 'prompt',
        resolve: resolve,
        cancelValue: null,
        validate: opts.validate,
        trim: opts.trim !== false,
        allowEmpty: opts.allowEmpty === true
      };
      const inp = document.getElementById('modalInput');
      if (inp) { inp.focus(); inp.select(); }
    });
  }

  function confirmModalAction() {
    const p = modalState.pending;
    if (!p) { closeModal(); return; }
    if (p.type === 'confirm') {
      modalState.pending = null;
      closeModal();
      try { p.resolve(true); } catch (e) {}
      return;
    }
    if (p.type === 'prompt') {
      const inp = document.getElementById('modalInput');
      if (!inp) { closeModal(); return; }
      const err = document.getElementById('modalErr');
      let v = inp.value;
      if (p.trim) v = v.trim();
      let problem = '';
      if (!v && !p.allowEmpty) problem = 'Enter a value.';
      if (!problem && typeof p.validate === 'function') {
        try { problem = p.validate(v) || ''; } catch (e) { problem = 'Invalid value.'; }
      }
      if (problem) {
        if (err) { err.textContent = String(problem); err.hidden = false; }
        inp.focus();
        return;
      }
      modalState.pending = null;
      closeModal();
      try { p.resolve(v); } catch (e) {}
    }
  }

  /* ==========================================================================
     Command palette
     ========================================================================== */
  const paletteProviders = [];

  function paletteItems() {
    const admin = isAdmin();
    const items = [];
    NAV.forEach(function (n) {
      items.push({ group: 'Go to', label: n.label, icon: n.icon, hint: 'view', kbd: 'g ' + n.key, run: function () { goView(n.id, {}); } });
    });
    if (admin) {
      items.push({ group: 'Operations', label: 'Ops › Overview', icon: 'overview', hint: 'ledger', kbd: 'g o', run: function () { goView('ops', { tab: 'overview' }); } });
      items.push({ group: 'Operations', label: 'Ops › Events', icon: 'events', hint: 'ledger', kbd: 'g e', run: function () { goView('ops', { tab: 'events' }); } });
      items.push({ group: 'Operations', label: 'Ops › Security', icon: 'shield', hint: 'ledger', kbd: 'g s', run: function () { goView('ops', { tab: 'security' }); } });
      items.push({ group: 'Operations', label: 'Ops › Users & Groups', icon: 'users', hint: 'access', kbd: 'g u', run: function () { goView('ops', { tab: 'users' }); } });
      items.push({ group: 'Operations', label: 'Ops › Settings', icon: 'settings', hint: 'config', kbd: 'g t', run: function () { goView('ops', { tab: 'settings' }); } });
      [
        { id: 'framework', label: 'Framework', icon: 'ops' },
        { id: 'filesync', label: 'FileSync', icon: 'refresh' },
        { id: 'filebrowser', label: 'File Browser', icon: 'files' },
        { id: 'notes', label: 'Notes', icon: 'notes' }
      ].forEach(function (s) {
        items.push({ group: 'Settings', label: 'Settings › ' + s.label, icon: s.icon, hint: 'scope', kbd: '', run: function () { goView('ops', { tab: 'settings', scope: s.id }); } });
      });
      items.push({ group: 'Stream & layout', label: consoleIsVisible() ? 'Close events console' : 'Open events console', icon: 'terminal', hint: consoleIsVisible() ? 'open' : (eventStore.live ? 'live' : 'paused'), kbd: 'c', run: function () { toggleConsole(); } });
    }
    for (let i = 0; i < paletteProviders.length; i++) {
      let extra = null;
      try { extra = paletteProviders[i](); } catch (e) { extra = null; }
      if (!Array.isArray(extra)) continue;
      for (let j = 0; j < extra.length; j++) {
        const it = extra[j];
        if (!it || typeof it !== 'object' || !it.label || typeof it.run !== 'function') continue;
        if (!admin) {
          const grp = String(it.group || '');
          if (it.admin === true || it.adminOnly === true || grp === 'Operations' || grp === 'Settings' || /^Ops\b/i.test(String(it.label))) continue;
        }
        items.push(it);
      }
    }
    items.push({ group: 'Stream & layout', label: 'Switch density to ' + (state.density === 'compact' ? 'Comfy' : 'Compact'), icon: 'rows', hint: '', kbd: 'd', run: function () { toggleDensity(); } });
    items.push({ group: 'Session', label: 'Keyboard shortcuts', icon: 'help', hint: '', kbd: '?', run: function () { openHelp(); } });
    items.push({ group: 'Session', label: 'Sign out', icon: 'logout', hint: '', kbd: '', run: function () { doLogout(); } });
    return items;
  }

  function openPalette() {
    closeMenu(false);
    state.pal = { q: '', idx: 0, items: [] };
    const admin = isAdmin();
    const foot = admin ? 'admin' : 'member';
    openModal(
      '<div class="pal-input">' + icon('search') +
        '<input id="palInput" type="text" placeholder="' + (admin ? 'Search views, actions, settings…' : 'Search views and actions…') +
        '" aria-label="Command palette" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="palList" aria-autocomplete="list">' +
        '<kbd>Esc</kbd></div>' +
      '<div class="pal-list" id="palList" role="listbox" aria-label="Commands"></div>' +
      '<div class="pal-foot"><span><kbd>↑</kbd><kbd>↓</kbd> navigate</span><span><kbd>↵</kbd> run</span><span><kbd>esc</kbd> close</span><span class="r">' + esc(foot) + '</span></div>',
      { className: 'palette', label: 'Command palette', kind: 'palette', focus: '#palInput' }
    );
    renderPalList();
  }

  function renderPalList() {
    const list = $('#palList');
    if (!list) return;
    const q = state.pal.q.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const items = paletteItems().filter(function (it) {
      if (!tokens.length) return true;
      const hay = (String(it.label || '') + ' ' + String(it.hint || '') + ' ' + String(it.group || '')).toLowerCase();
      return tokens.every(function (t) { return hay.indexOf(t) !== -1; });
    });
    state.pal.items = items;
    if (state.pal.idx >= items.length) state.pal.idx = Math.max(0, items.length - 1);
    const inp = $('#palInput');
    if (!items.length) {
      list.innerHTML = '<div class="pal-empty">No commands match “' + esc(state.pal.q) + '”.</div>';
      if (inp) inp.removeAttribute('aria-activedescendant');
      return;
    }
    let html = '';
    let lastGroup = null;
    items.forEach(function (it, i) {
      if (it.group !== lastGroup) {
        html += '<div class="pal-group">' + esc(it.group || 'Commands') + '</div>';
        lastGroup = it.group;
      }
      const on = i === state.pal.idx;
      html += '<button type="button" role="option" aria-selected="' + (on ? 'true' : 'false') + '" id="pal-' + i +
        '" class="pal-item' + (on ? ' active' : '') + '" data-pal="' + i + '">' +
        icon(it.icon || 'chevR') + '<span>' + esc(it.label) + '</span>' +
        '<span class="pi-r">' + (it.hint ? esc(it.hint) : '') + (it.kbd ? '<kbd>' + esc(it.kbd) + '</kbd>' : '') + '</span></button>';
    });
    list.innerHTML = html;
    if (inp) inp.setAttribute('aria-activedescendant', 'pal-' + state.pal.idx);
    const active = list.querySelector('.pal-item.active');
    if (active && active.scrollIntoView) active.scrollIntoView({ block: 'nearest' });
  }

  function palMove(d) {
    const n = state.pal.items.length;
    if (!n) return;
    state.pal.idx = (state.pal.idx + d + n) % n;
    renderPalList();
  }

  function palRun() {
    const it = state.pal.items[state.pal.idx];
    if (!it) return;
    closeModal();
    if (typeof it.run !== 'function') return;
    try {
      const r = it.run();
      if (r && typeof r.catch === 'function') {
        r.catch(function (err) { toast(err && err.message ? err.message : 'Command failed', 'err'); });
      }
    } catch (err) {
      toast(err && err.message ? err.message : 'Command failed', 'err');
    }
  }

  function openHelp() {
    const admin = isAdmin();
    const rows = [];
    rows.push(['Open the command palette', '<kbd>Ctrl</kbd><kbd>K</kbd> <i>or</i> <kbd>⌘</kbd><kbd>K</kbd>']);
    rows.push(['Show this shortcut sheet', '<kbd>?</kbd>']);
    rows.push(['Go to Home, Files or Notes', '<kbd>g</kbd> <i>then</i> <kbd>h</kbd> <kbd>f</kbd> <kbd>n</kbd>']);
    if (admin) rows.push(['Go to Operations or a tab', '<kbd>g</kbd> <i>then</i> <kbd>o</kbd> <kbd>e</kbd> <kbd>s</kbd> <kbd>u</kbd> <kbd>t</kbd>']);
    rows.push(['Focus the active search or open the palette', '<kbd>/</kbd>']);
    if (admin) rows.push(['Toggle the events console', '<kbd>c</kbd>']);
    rows.push(['Toggle row density (Compact / Comfy)', '<kbd>d</kbd>']);
    if (admin) rows.push(['Pause or resume the event stream', '<kbd>p</kbd>']);
    rows.push(['Expand a focused row or open a focused item', '<kbd>Enter</kbd>']);
    rows.push(['Close a dialog, menu, console or overlay', '<kbd>Esc</kbd>']);
    rows.push(['Move through palette results, then run', '<kbd>↑</kbd><kbd>↓</kbd> <i>then</i> <kbd>↵</kbd>']);
    openModal(
      '<div class="modal-head"><h2>Keyboard shortcuts</h2><button class="icon-btn" type="button" data-action="modal-close" aria-label="Close dialog">' + icon('x') + '</button></div>' +
      '<div class="modal-body"><div class="help-grid">' + rows.map(function (r) {
        return '<div class="help-row"><span>' + r[0] + '</span><span class="hk">' + r[1] + '</span></div>';
      }).join('') +
      '<p class="hint">Shortcuts pause while you are typing in a field. Esc always closes the topmost layer first.</p></div>' +
      '<div class="modal-foot"><button class="btn btn-secondary" type="button" data-action="modal-close">Close</button></div>',
      { label: 'Keyboard shortcuts', className: 'wide', kind: 'dialog', focus: '.modal .btn' }
    );
  }

  /* ==========================================================================
     Events console (admin only)
     ========================================================================== */
  const FIXED_TOPICS = ['filesync', 'filebrowser', 'notes', 'core', 'auth', 'security'];

  function topicClass(topic) {
    return String(topic == null ? '' : topic).toLowerCase().replace(/[^a-z0-9_-]/g, '');
  }

  function topicDot(topic) {
    return '<i class="tdot t-' + topicClass(topic) + '"></i>';
  }

  function shortIdText(v) {
    const s = String(v == null ? '' : v);
    return s.length > 16 ? s.slice(0, 16) + '…' : s;
  }

  function summarize(name, p) {
    const n = String(name == null ? '' : name);
    if (p === null || p === undefined) return '';
    if (typeof p !== 'object') return String(p);
    if (Array.isArray(p)) {
      try { return JSON.stringify(p); } catch (e) { return String(p); }
    }
    const get = function (k) {
      const v = p[k];
      return v === undefined || v === null ? '' : v;
    };
    const hasKey = function (k) {
      return Object.prototype.hasOwnProperty.call(p, k) && p[k] !== undefined && p[k] !== null;
    };
    const bytes = function (v) {
      const num = Number(v);
      return isFinite(num) ? fmtBytes(num) : String(v);
    };
    const join = function () {
      const out = [];
      for (let i = 0; i < arguments.length; i++) {
        const x = arguments[i];
        if (x !== '' && x !== null && x !== undefined) out.push(String(x));
      }
      return out.join(' · ');
    };
    const filesPart = function () {
      const f = get('files');
      return f === '' ? '' : f + ' file' + (Number(f) === 1 ? '' : 's');
    };
    const msPart = function () {
      const ms = get('ms');
      return ms === '' ? '' : ms + ' ms';
    };
    const actor = get('actor') || get('by');
    const clientRef = function () {
      const label = get('label') || get('client');
      if (label) return String(label);
      const node = get('node_id');
      if (node) return String(node);
      const fp = get('fingerprint');
      return fp ? shortIdText(fp) : '';
    };
    const expiryText = function (ms) {
      if (ms === '' || ms === null || ms === undefined) return '';
      const t = Number(ms);
      if (!isFinite(t)) return '';
      return 'expires ' + fmtDate(t);
    };
    switch (n) {
      case 'filesync.sync.complete':
      case 'filesync.sync_complete':
        return join(get('share'), filesPart(), get('bytes') !== '' ? bytes(get('bytes')) : '', msPart());
      case 'filesync.client.connected':
        return join(get('client') || get('node_id'), get('addr') !== '' ? 'at ' + get('addr') : '');
      case 'filesync.client.heartbeat':
        return join(get('client') || get('node_id'), get('rtt_ms') !== '' ? 'rtt ' + get('rtt_ms') + ' ms' : '');
      case 'filesync.client.joined':
      case 'filesync.client_joined':
        return join(get('client') || get('node_id'), get('addr') !== '' ? 'at ' + get('addr') : '');
      case 'filesync.client_approval_needed':
      case 'filesync.client_approved':
      case 'filesync.client_rejected': {
        const out = [];
        const ref = get('client') || get('node_id') || (get('fingerprint') ? shortIdText(get('fingerprint')) : '');
        if (ref) out.push(ref);
        if (get('addr')) out.push('from ' + get('addr'));
        if (get('bound_user')) out.push('bound to ' + get('bound_user'));
        if (get('by') || get('actor')) out.push('by ' + (get('by') || get('actor')));
        if (n === 'filesync.client_approval_needed') out.push('awaiting approval');
        if (out.length) return out.join(' · ');
        break;
      }
      case 'filesync.trash.purge':
      case 'filesync.trash_purge':
        return join(get('entries') !== '' ? get('entries') + ' entries' : '', get('bytes') !== '' ? bytes(get('bytes')) + ' reclaimed' : '');
      case 'filebrowser.upload':
      case 'filebrowser.download': {
        const fb = [];
        if (hasKey('path')) fb.push(String(get('path')));
        if (hasKey('bytes')) fb.push(bytes(get('bytes')));
        if (hasKey('count') && Number(get('count')) > 1) fb.push(get('count') + ' items');
        if (get('user') || get('actor') || get('by')) fb.push('by ' + (get('user') || get('actor') || get('by')));
        if (fb.length) return fb.join(' · ');
        break;
      }
      case 'filebrowser.mkdir':
        return join(get('path'), actor ? 'by ' + actor : '');
      case 'filebrowser.rename':
        if (get('from') !== '' || get('to') !== '') return join(get('from') + ' → ' + get('to'), actor ? 'by ' + actor : '');
        return join(get('path'), actor ? 'by ' + actor : '');
      case 'filebrowser.delete': {
        const fd = [];
        if (get('count') !== '') fd.push(get('count') + ' item' + (Number(get('count')) === 1 ? '' : 's'));
        if (hasKey('path')) fd.push(String(get('path')));
        if (actor) fd.push('by ' + actor);
        if (fd.length) return fd.join(' · ');
        break;
      }
      case 'filebrowser.trash.purge':
      case 'filebrowser.trash.extended': {
        const ft = [];
        if (hasKey('path')) ft.push(String(get('path')));
        if (hasKey('expires_in_h')) ft.push('hold expires in ' + get('expires_in_h') + 'h');
        if (hasKey('bytes')) ft.push(bytes(get('bytes')) + ' freed');
        if (actor) ft.push('by ' + actor);
        if (ft.length) return ft.join(' · ');
        break;
      }
      case 'share.created':
      case 'share.deleted': {
        const sp = [];
        if (get('name')) sp.push(String(get('name')));
        if (get('path')) sp.push(String(get('path')));
        if (get('owner')) sp.push('owner ' + get('owner'));
        if (get('share_id') || get('id')) sp.push('share ' + (get('share_id') || get('id')));
        if (sp.length) return sp.join(' · ');
        break;
      }
      case 'grant_added':
      case 'grant_revoked':
      case 'filebrowser.grant_added':
      case 'filebrowser.grant_revoked': {
        const gr = [];
        if (get('principal_type') || get('principal')) {
          gr.push((get('principal_type') ? String(get('principal_type')) + ' ' : '') + (get('principal') ? String(get('principal')) : ''));
        }
        if (get('role')) gr.push(String(get('role')));
        const prefix = get('prefix');
        gr.push(prefix ? 'on ' + prefix : 'whole share');
        if (get('share_id')) gr.push('share ' + get('share_id'));
        if (actor) gr.push('by ' + actor);
        if (gr.length) return gr.join(' · ');
        break;
      }
      case 'auth.login':
        return join(get('username') || get('user'), get('method') ? 'via ' + get('method') : '', get('ip') ? 'from ' + get('ip') : '');
      case 'auth.login_failed':
        return join(get('username') || get('user'), get('reason') ? String(get('reason')).replace(/_/g, ' ') : '', get('ip') ? 'from ' + get('ip') : '');
      case 'auth.logout':
        return join(get('username') || get('user'));
      case 'auth.setup_completed':
        return join(get('username') || get('user') || 'admin', 'setup complete');
      case 'core.app.started':
      case 'core.app.stopped':
      case 'core.app.restarted':
        return join(get('app'), get('version'));
      case 'core.app.failed':
        return join(get('app'), get('error') ? String(get('error')) : '', get('version'));
      case 'core.app.config_updated':
      case 'core.app.config_removed':
        return join(get('app'), n === 'core.app.config_removed' ? 'configuration removed' : 'configuration saved');
      case 'core.framework.config_updated': {
        const fw = [];
        if (get('http_addr')) fw.push(get('http_addr'));
        if (get('web_root')) fw.push('web ' + get('web_root'));
        if (get('log_level')) fw.push('log ' + get('log_level'));
        if (p.http_token_changed === true) fw.push('token changed');
        if (fw.length) return fw.join(' · ');
        break;
      }
      case 'core.onboarding.completed':
        return 'onboarding complete';
      case 'core.settings.updated':
        if (Array.isArray(p.keys)) return p.keys.length ? 'updated ' + p.keys.join(', ') : 'settings updated';
        return 'settings updated';
      case 'core.user.created': {
        const uc = [];
        if (get('username')) uc.push(String(get('username')));
        if (get('display_name')) uc.push('(' + get('display_name') + ')');
        if (Array.isArray(p.groups) && p.groups.length) uc.push('groups ' + p.groups.join(', '));
        if (uc.length) return uc.join(' ');
        break;
      }
      case 'core.user.updated': {
        const uu = [];
        if (get('username') || get('user')) uu.push(get('username') || get('user'));
        if (p.display_name_changed === true) uu.push('display name changed');
        if (p.password_changed === true) uu.push('password changed');
        if (uu.length) return uu.join(' · ');
        break;
      }
      case 'core.user.deleted':
        return join(get('username') || get('user'));
      case 'core.group.created': {
        const gc = [];
        if (get('name')) gc.push(String(get('name')));
        if (get('description')) gc.push(String(get('description')));
        if (Array.isArray(p.members) && p.members.length) gc.push(p.members.length + ' member' + (p.members.length === 1 ? '' : 's'));
        if (gc.length) return gc.join(' · ');
        break;
      }
      case 'core.group.deleted':
        return join(get('name') || get('group'));
      case 'core.group.member_added':
      case 'core.group.member_removed':
        return join(get('username') || get('user'), (n === 'core.group.member_added' ? 'added to ' : 'removed from ') + (get('group') || get('name')));
      case 'core.spaces.updated': {
        if (Array.isArray(p.base_dirs)) {
          const bd = p.base_dirs.map(String);
          if (!bd.length) return 'no base directories';
          return bd.length + ' base director' + (bd.length === 1 ? 'y' : 'ies') + ' · ' + bd.slice(0, 3).join(', ') + (bd.length > 3 ? ', …' : '');
        }
        break;
      }
      case 'security.apikey.created':
        return join(get('name') || get('key') ? 'API key ' + (get('name') || get('key')) : '', get('as_user') ? 'as ' + get('as_user') : '', expiryText(get('expires_ms')));
      case 'security.apikey.revoked': {
        const ak = [];
        if (get('name') || get('key')) ak.push('API key ' + (get('name') || get('key')));
        if (get('as_user')) ak.push('as ' + get('as_user'));
        if (actor) ak.push('by ' + actor);
        if (ak.length) return ak.join(' · ');
        break;
      }
      case 'security.known_client.pending':
      case 'security.known_client.approved':
      case 'security.known_client.rejected':
      case 'security.known_client.revoked':
      case 'security.known_client.updated': {
        const kc = [];
        const ref = clientRef();
        if (ref) kc.push(ref);
        if (n === 'security.known_client.pending') {
          if (get('requested_user')) kc.push('requested ' + get('requested_user'));
          if (get('addr')) kc.push('from ' + get('addr'));
          kc.push('awaiting approval');
        } else if (n === 'security.known_client.approved') {
          if (get('bound_user')) kc.push('bound to ' + get('bound_user'));
          if (get('requested_user') && get('requested_user') !== get('bound_user')) kc.push('requested ' + get('requested_user'));
          if (actor) kc.push('by ' + actor);
        } else if (n === 'security.known_client.updated') {
          if (hasKey('label')) kc.push(get('label') ? 'label "' + get('label') + '"' : 'label cleared');
          if (actor) kc.push('by ' + actor);
        } else {
          if (actor) kc.push('by ' + actor);
          if (get('reason')) kc.push(String(get('reason')));
        }
        if (kc.length) return kc.join(' · ');
        break;
      }
      case 'security.share.created': {
        const sc = [];
        if (get('path')) sc.push(String(get('path')));
        else if (get('name')) sc.push(String(get('name')));
        else if (get('prefix')) sc.push(String(get('prefix')));
        if (p.is_dir === true) sc.push('folder');
        if (p.password_protected === true) sc.push('password');
        else sc.push('public');
        if (get('expires_ms') !== '') sc.push(expiryText(get('expires_ms')));
        if (get('actor')) sc.push('by ' + get('actor'));
        if (sc.length) return sc.join(' · ');
        break;
      }
      case 'security.share.revoked':
      case 'share.revoked': {
        const sr = [];
        if (get('path')) sr.push(String(get('path')));
        else if (get('prefix')) sr.push(String(get('prefix')));
        else if (get('share')) sr.push('share ' + get('share'));
        if (get('share_id')) sr.push('share ' + get('share_id'));
        if (get('token_prefix')) sr.push('token ' + get('token_prefix') + '…');
        if (get('actor') || get('by')) sr.push('by ' + (get('actor') || get('by')));
        if (sr.length) return sr.join(' · ');
        break;
      }
      case 'notes.created':
      case 'notes.updated':
        return join(get('path'), hasKey('size') ? bytes(get('size')) : '', (get('user') || get('actor')) ? 'by ' + (get('user') || get('actor')) : '');
      case 'notes.deleted':
        return join(get('path'), (get('user') || get('actor')) ? 'by ' + (get('user') || get('actor')) : '');
      case 'notes.renamed':
        return join((get('old_path') ? get('old_path') + ' → ' : '') + get('path'), (get('user') || get('actor')) ? 'by ' + (get('user') || get('actor')) : '');
      default:
        break;
    }
    const keys = Object.keys(p);
    if (!keys.length) return '';
    return keys.slice(0, 5).map(function (k) {
      const v = p[k];
      if (v === null || v === undefined) return k + ' —';
      if (typeof v === 'object') {
        try { return k + ' ' + JSON.stringify(v); } catch (e) { return k; }
      }
      return k + ' ' + String(v);
    }).join(' · ');
  }

  function jsonHtml(obj) {
    let raw;
    try { raw = JSON.stringify(obj, null, 2); } catch (e) { raw = String(obj); }
    if (raw === undefined) raw = String(obj);
    const re = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(raw)) !== null) {
      if (m.index > last) out += esc(raw.slice(last, m.index));
      const tok = m[0];
      let cls = 'jn';
      if (tok.charAt(0) === '"') cls = /:\s*$/.test(tok) ? 'jk' : 'js';
      else if (tok === 'true' || tok === 'false' || tok === 'null') cls = 'jb';
      out += '<span class="' + cls + '">' + esc(tok) + '</span>';
      last = re.lastIndex;
    }
    if (last < raw.length) out += esc(raw.slice(last));
    return out;
  }

  function eventSearchText(ev) {
    let payload = '';
    try { payload = JSON.stringify(ev.payload); } catch (e) { payload = ''; }
    return (String(ev.name || '') + ' ' + String(ev.time || '') + ' ' + String(ev.topic || '') + ' ' +
      String(ev.source || '') + ' ' + summarize(ev.name, ev.payload) + ' ' + payload).toLowerCase();
  }

  function consoleIsVisible() {
    if (!currentUser || !isAdmin()) return false;
    if (!state.console.open) return false;
    if (state.currentView === 'ops' && detectOpsTab() === 'events') return false;
    return true;
  }

  function updateConsoleButton() {
    const b = $('#railConsole');
    if (!b) return;
    const admin = isAdmin();
    b.hidden = !admin;
    if (!admin) return;
    const on = consoleIsVisible();
    b.classList.toggle('console-on', on);
    b.classList.toggle('console-paused', !eventStore.live);
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
    b.setAttribute('aria-label', on ? 'Close events console' : 'Open events console');
    b.title = on ? 'Close events console · c' : 'Events console · c';
  }

  function consoleTopics(base) {
    const topics = ['all'];
    const seen = { all: true };
    FIXED_TOPICS.forEach(function (t) {
      if (!seen[t]) { seen[t] = true; topics.push(t); }
    });
    base.forEach(function (e) {
      const g = e.group || String(e.topic || '').split('.')[0];
      if (g && !seen[g]) { seen[g] = true; topics.push(g); }
    });
    return topics;
  }

  function consoleResults() {
    const base = eventStore.list.filter(function (e) { return !hiddenIds.has(e.id); });
    const topics = consoleTopics(base);
    if (topics.indexOf(state.console.topic) === -1) state.console.topic = 'all';
    const counts = {};
    base.forEach(function (e) {
      const g = e.group || String(e.topic || '').split('.')[0];
      counts[g] = (counts[g] || 0) + 1;
    });
    const q = state.console.search.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const shown = base.filter(function (e) {
      const g = e.group || String(e.topic || '').split('.')[0];
      if (state.console.topic !== 'all' && g !== state.console.topic) return false;
      if (tokens.length) {
        const hay = eventSearchText(e);
        if (!tokens.every(function (tk) { return hay.indexOf(tk) !== -1; })) return false;
      }
      return true;
    });
    return { topics: topics, base: base, counts: counts, shown: shown };
  }

  function consoleRowHtml(ev, flashId) {
    const open = state.console.openEvents.has(ev.id);
    const parts = String(ev.name || '').split('.');
    const prefix = parts.shift() || ev.group || '';
    const rest = parts.length ? '.' + parts.join('.') : '';
    let html = '<div class="c-ev' + (open ? ' open' : '') + (flashId === ev.id ? ' flash' : '') + '">' +
      '<button class="c-row" type="button" id="cev-' + esc(ev.id) + '" data-action="toggle-console-event" data-id="' + esc(ev.id) + '" aria-expanded="' + (open ? 'true' : 'false') + '">' +
        '<span class="c-time">' + esc(ev.time || fmtTime(ev.ts)) + '</span>' +
        '<span class="c-name">' + topicDot(prefix) + '<span><span class="c-topic">' + esc(prefix) + '</span>' + esc(rest) + '</span></span>' +
        '<span class="c-sum">' + esc(summarize(ev.name, ev.payload)) + '</span>' + icon('chevR', 'chev') +
      '</button>';
    if (open) {
      html += '<div class="c-body"><div class="c-body-in">' +
        '<div class="c-body-head"><span class="cap">Payload</span>' +
          '<button class="tt" type="button" id="ccopy-' + esc(ev.id) + '" data-action="copy-json" data-id="' + esc(ev.id) + '">' +
            icon('copy', 'ico-inline') + 'Copy JSON</button></div>' +
        '<pre class="json">' + jsonHtml(ev.payload) + '</pre>' +
      '</div></div>';
    }
    html += '</div>';
    return html;
  }

  function consoleListHtml(r, flashId) {
    if (r.shown.length) return r.shown.map(function (ev) { return consoleRowHtml(ev, flashId); }).join('');
    const hiddenCount = hiddenIds.size;
    if (state.console.topic !== 'all' || state.console.search.trim()) {
      return '<div class="console-empty">' + icon('terminal') + '<span>No events match the console filters.</span>' +
        '<button class="tt" type="button" data-action="console-clear-filters">Clear filters</button></div>';
    }
    if (hiddenCount > 0) {
      return '<div class="console-empty">' + icon('terminal') + '<span>Console cleared — waiting for new events…</span>' +
        '<button class="tt" type="button" data-action="console-restore">Restore ' + hiddenCount + ' hidden</button></div>';
    }
    let msg;
    if (eventStore.historyLoading && !eventStore.list.length) {
      msg = 'Loading recent events…';
    } else if (!eventStore.connected && eventStore.live) {
      msg = 'Connecting to event stream…';
    } else if (eventStore.historyError && !eventStore.list.length) {
      msg = 'Could not load event history — ' + eventStore.historyError;
    } else if (eventStore.live) {
      msg = (eventStore.historyLoaded && !eventStore.list.length)
        ? 'No events in the last 24 hours — waiting for new events…'
        : 'Waiting for events…';
    } else {
      msg = 'Stream paused — resume to deliver buffered events.';
    }
    return '<div class="console-empty">' + icon('terminal') + '<span>' + esc(msg) + '</span></div>';
  }

  function consoleFootHtml(r) {
    const hiddenCount = hiddenIds.size;
    let right;
    if (eventStore.live) {
      right = eventStore.connected ? 'streaming' : (sseFailed ? 'reconnecting' : 'connecting');
    } else {
      right = 'paused' + (eventStore.buffer.length ? ' · ' + eventStore.buffer.length + ' buffered' : '');
    }
    return '<span class="mono">Showing ' + r.shown.length + ' of ' + r.base.length + ' · newest first' +
      (hiddenCount ? ' · ' + hiddenCount + ' hidden' : '') + '</span>' +
      '<span class="mono" style="margin-left:auto">' + esc(right) + '</span>';
  }

  function consoleChipsHtml(r) {
    return r.topics.map(function (t) {
      const n = t === 'all' ? r.base.length : (r.counts[t] || 0);
      const label = t === 'all' ? 'All' : topicDot(t) + esc(t);
      return '<button class="chip" type="button" data-action="console-topic" data-topic="' + esc(t) +
        '" aria-pressed="' + (state.console.topic === t ? 'true' : 'false') + '">' + label +
        '<span class="n">' + n + '</span></button>';
    }).join('');
  }

  function consoleMetaText() {
    if (!eventStore.live) return 'SSE paused' + (eventStore.connected ? '' : ' · offline');
    if (eventStore.connected) return 'SSE live';
    return sseFailed ? 'SSE reconnecting' : 'SSE connecting';
  }

  function renderConsole() {
    const root = $('#console');
    if (!root || root.hidden) { updateConsoleButton(); return; }
    const ae = document.activeElement;
    const restoreId = ae && root.contains(ae) && ae.id ? ae.id : null;
    const selStart = restoreId && ae.tagName === 'INPUT' ? ae.selectionStart : null;
    const selEnd = restoreId && ae.tagName === 'INPUT' ? ae.selectionEnd : null;
    const oldList = $('#consoleList');
    const oldScroll = oldList ? oldList.scrollTop : 0;
    const r = consoleResults();
    const flash = state.flashConsole;
    state.flashConsole = null;
    const hiddenCount = hiddenIds.size;

    root.innerHTML =
      '<div class="console-head">' +
        '<div class="console-title">' + icon('terminal') + '<b>Console</b><span class="ct-meta">' + esc(consoleMetaText()) + '</span></div>' +
        '<div class="console-tools">' +
          '<button class="console-link" type="button" id="consoleLedger" data-action="open-events-ledger">Open Events ledger ' + icon('arrowRight') + '</button>' +
          '<div class="live-seg" role="group" aria-label="Event stream">' +
            '<button class="ls-btn paused" type="button" id="clive-0" data-action="console-set-live" data-live="0" aria-pressed="' + (!eventStore.live ? 'true' : 'false') + '" title="Pause event stream (P)">' + icon('pause') + 'Paused</button>' +
            '<button class="ls-btn live" type="button" id="clive-1" data-action="console-set-live" data-live="1" aria-pressed="' + (eventStore.live ? 'true' : 'false') + '" title="Go live — deliver buffered events (P)"><i class="dot ' + (eventStore.live ? 'live pulse' : 'off') + '"></i>Live' +
              (!eventStore.live && eventStore.buffer.length ? '<span class="ls-buf">+' + eventStore.buffer.length + '</span>' : '') + '</button>' +
          '</div>' +
          (hiddenCount ? '<button class="tt" type="button" id="consoleRestore" data-action="console-restore" title="Show events hidden by Clear">Restore ' + hiddenCount + '</button>' : '') +
          '<button class="tt" type="button" id="consoleClear" data-action="console-clear" title="Clear console rows">Clear</button>' +
          '<button class="icon-btn" type="button" id="consoleClose" data-action="console-close" aria-label="Close events console" title="Close console (Esc)">' + icon('x') + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="console-bar">' +
        '<div class="chips console-chips" id="consoleChips" role="group" aria-label="Filter console by topic">' + consoleChipsHtml(r) + '</div>' +
        '<label class="search console-search">' + icon('search') +
          '<input id="consoleSearch" type="search" data-field="console-search" placeholder="Filter console…" aria-label="Filter console events" value="' + esc(state.console.search) + '" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>' +
      '</div>' +
      '<div class="console-list" id="consoleList" role="log" aria-label="Console events">' + consoleListHtml(r, flash) + '</div>' +
      '<div class="console-foot" id="consoleFoot">' + consoleFootHtml(r) + '</div>';

    const nl = $('#consoleList');
    if (nl) nl.scrollTop = oldScroll;
    if (restoreId) {
      const el = document.getElementById(restoreId);
      if (el) {
        try { el.focus({ preventScroll: true }); } catch (e) {}
        if (selStart !== null && el.tagName === 'INPUT' && typeof el.setSelectionRange === 'function') {
          try { el.setSelectionRange(selStart, selEnd); } catch (e) {}
        }
      }
    }
    updateConsoleButton();
  }

  function updateConsoleResults() {
    const r = consoleResults();
    const l = $('#consoleList');
    const f = $('#consoleFoot');
    if (l) {
      const s = l.scrollTop;
      l.innerHTML = consoleListHtml(r, null);
      l.scrollTop = s;
    }
    if (f) f.innerHTML = consoleFootHtml(r);
  }

  function syncConsole() {
    const root = $('#console');
    if (!root) return;
    const admin = !!(currentUser && isAdmin());
    if (admin && state.currentView === 'ops' && detectOpsTab() === 'events') state.console.open = false;
    const vis = admin && !!state.console.open && !(state.currentView === 'ops' && detectOpsTab() === 'events');
    root.hidden = !vis;
    document.body.classList.toggle('console-open', vis);
    if (vis) renderConsole(); else state.flashConsole = null;
    updateConsoleButton();
  }

  function toggleConsole(force) {
    if (!currentUser || !isAdmin()) return;
    if (state.currentView === 'ops' && detectOpsTab() === 'events') {
      if (force !== false) toast('Events are already open in the ledger', 'warn');
      return;
    }
    const next = force === undefined ? !state.console.open : !!force;
    if (next === state.console.open) return;
    state.console.open = next;
    syncConsole();
    updateChrome();
    if (next) {
      const first = $('#console .c-row') || document.getElementById('consoleSearch') || document.getElementById('consoleClose');
      if (first && typeof first.focus === 'function') first.focus({ preventScroll: true });
    } else {
      const rb = $('#railConsole');
      if (rb && typeof rb.focus === 'function') rb.focus({ preventScroll: true });
    }
  }

  function clearConsoleAction() {
    if (!isAdmin()) return;
    eventStore.clearConsole();
    toast('Console cleared');
  }

  function restoreConsoleAction() {
    if (!isAdmin()) return;
    const n = hiddenIds.size;
    eventStore.restoreConsole();
    if (n) toast('Restored ' + n + ' hidden event' + (n === 1 ? '' : 's'));
  }

  /* ==========================================================================
     Shell chrome: rail, statusbar, user button
     ========================================================================== */
  function renderRail() {
    const nav = $('#railNav');
    if (nav) {
      nav.innerHTML = NAV.map(function (n) {
        return '<button class="rail-btn tip-r" type="button" data-action="go" data-view="' + esc(n.id) +
          '" data-tip="' + esc(n.label + ' · g ' + n.key) + '" aria-label="' + esc(n.label) + '">' + icon(n.icon) + '</button>';
      }).join('');
    }
    const bottom = $('#railBottom');
    if (!bottom) return;
    let html = '';
    const admin = isAdmin();
    if (admin) {
      html += '<button class="rail-btn tip-r" type="button" id="railOps" data-action="go-ops" data-view="ops" data-tip="Operations · g o" aria-label="Operations">' +
        icon('ops') + '<span class="rail-badge" id="railBadge" hidden></span></button>';
      html += '<button class="rail-btn tip-r" type="button" id="railConsole" data-action="toggle-console" data-tip="Events console · c" aria-label="Events console" aria-pressed="false">' +
        icon('terminal') + '<i class="live-dot" aria-hidden="true"></i></button>';
    }
    html += '<button class="rail-btn tip-r" type="button" data-action="help" data-tip="Shortcuts · ?" aria-label="Keyboard shortcuts" aria-keyshortcuts="?">' + icon('help') + '</button>';
    bottom.innerHTML = html;
  }

  function updateUserButton() {
    const ub = $('#userBtn');
    if (!ub || !currentUser) return;
    const name = currentUser.display_name || currentUser.username || 'Account';
    const username = currentUser.username || '';
    const role = isAdmin() ? 'admin' : 'member';
    const av = ub.querySelector('.avatar');
    if (av) av.textContent = (name.charAt(0) || username.charAt(0) || '?').toUpperCase();
    const un = ub.querySelector('.uname');
    if (un) un.textContent = name;
    const ut = ub.querySelector('.utag');
    if (ut) ut.textContent = role;
    ub.setAttribute('aria-label', 'Account menu — ' + name + (username && username !== name ? ' (' + username + ')' : '') + ', ' + role);
  }

  function sseIndicator() {
    if (eventStore.live) {
      if (eventStore.connected) {
        return { html: '<i class="dot live pulse"></i><span>SSE live</span>', title: 'Event stream live — click to pause (P)' };
      }
      if (sseFailed) {
        return { html: '<i class="dot err"></i><span>SSE reconnecting…</span>', title: 'Event stream disconnected — reconnecting…' };
      }
      return { html: '<i class="dot warn pulse"></i><span>SSE connecting…</span>', title: 'Connecting to event stream…' };
    }
    const buf = eventStore.buffer.length;
    return {
      html: '<i class="dot off"></i><span>SSE paused' + (buf ? ' · ' + buf + ' buffered' : '') + '</span>',
      title: 'Event stream paused — new events are buffered; click to resume (P)'
    };
  }

  function statusTab() {
    if (state.currentView !== 'ops') return (state.viewOpts && state.viewOpts.tab) || 'overview';
    const v = $('#view');
    if (v) {
      const sel = v.querySelector('.ops-tabs .tab[aria-selected="true"], .ops-bar .tab[aria-selected="true"], [role="tab"][aria-selected="true"][data-tab]');
      if (sel) {
        const t = sel.getAttribute('data-tab') || sel.dataset.tab;
        if (t) return t;
      }
    }
    return (state.viewOpts && state.viewOpts.tab) || state.opsTab || 'overview';
  }

  function detectOpsTab() {
    if (state.currentView !== 'ops') return (state.viewOpts && state.viewOpts.tab) || 'overview';
    const v = $('#view');
    if (v) {
      const sel = v.querySelector('.ops-tabs .tab[aria-selected="true"], .ops-bar .tab[aria-selected="true"], [role="tab"][aria-selected="true"][data-tab]');
      if (sel) {
        const t = sel.getAttribute('data-tab') || sel.dataset.tab;
        if (t) return t;
      }
      if (v.querySelector('.ops-events, #opsEvList, .ev-full')) return 'events';
      if (v.querySelector('.settings-wrap, .settings-view')) return 'settings';
      if (v.querySelector('.ug-panel, #ugPanel, .ug-view')) return 'users';
      if (v.querySelector('.sec-panel')) return 'security';
      if (v.querySelector('.summary')) return 'overview';
    }
    return (state.viewOpts && state.viewOpts.tab) || state.opsTab || 'overview';
  }

  function updateChrome() {
    if (!currentUser) return;
    const view = state.currentView || 'home';
    const admin = isAdmin();

    $$('#railNav .rail-btn, #railBottom .rail-btn[data-view]').forEach(function (b) {
      const on = b.dataset.view === view;
      b.classList.toggle('active', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });

    const main = $('#main');
    if (main) main.classList.toggle('ops-mode', view === 'ops');

    const health = $('#health');
    if (health) {
      const show = admin && view !== 'home';
      health.hidden = !show;
      if (show) {
        const ok = healthState !== 'degraded';
        health.innerHTML = ok ? '<i class="dot ok"></i>nominal' : '<i class="dot warn"></i>degraded';
        health.title = ok ? 'Core health: nominal' : 'Core health: degraded — an app is stopped or failed';
      }
    }

    const sbLeft = $('#sbLeft');
    if (sbLeft) {
      const show = admin && view !== 'home';
      sbLeft.hidden = !show;
      if (show) {
        sbLeft.innerHTML = '<span>framework' + (frameworkVersion ? ' v' + esc(frameworkVersion) : '') + '</span>';
      }
    }

    const sbLive = $('#sbLive');
    if (sbLive) {
      sbLive.hidden = !admin;
      if (admin) {
        const ind = sseIndicator();
        sbLive.innerHTML = ind.html;
        sbLive.title = ind.title;
        sbLive.setAttribute('aria-pressed', eventStore.live ? 'true' : 'false');
      }
    }

    const sbDensity = $('#sbDensity');
    if (sbDensity) {
      sbDensity.innerHTML = icon('rows') + '<span>Density: ' + (state.density === 'compact' ? 'Compact' : 'Comfy') + '</span>';
    }

    const badge = $('#railBadge');
    if (badge) {
      const n = admin ? attentionCount : 0;
      badge.hidden = !admin || n <= 0;
      badge.textContent = n > 0 ? String(n) : '';
    }
    const opsBtn = $('#railOps');
    if (opsBtn) {
      const n = attentionCount;
      opsBtn.setAttribute('aria-label', n > 0 ? 'Operations — ' + n + ' item' + (n === 1 ? '' : 's') + ' need attention' : 'Operations');
    }

    document.body.classList.toggle('settings-open', view === 'ops' && detectOpsTab() === 'settings');
    updateConsoleButton();
    updateUserButton();
  }

  function toggleDensity() {
    state.density = state.density === 'compact' ? 'comfy' : 'compact';
    document.documentElement.setAttribute('data-density', state.density);
    try { localStorage.setItem('bh-ledger-density', state.density); } catch (e) {}
    updateChrome();
    toast('Density: ' + (state.density === 'compact' ? 'Compact' : 'Comfy'));
  }

  /* ==========================================================================
     Attention badge + admin status (real APIs, admin only)
     ========================================================================== */
  async function getPendingCount() {
    if (!isAdmin()) return 0;
    const reqs = [
      api('GET', '/api/filesync/known-clients'),
      api('GET', '/api/filebrowser/spaces-defs')
    ];
    const results = await Promise.all(reqs);
    const clientsRes = results[0];
    const spacesRes = results[1];
    if (!isAdmin()) return 0;
    let count = 0;
    if (clientsRes && clientsRes.ok && clientsRes.data && Array.isArray(clientsRes.data.clients)) {
      count += clientsRes.data.clients.filter(function (c) {
        return c && String(c.status || '').toLowerCase() === 'pending';
      }).length;
    }
    if (spacesRes && spacesRes.ok && spacesRes.data && Array.isArray(spacesRes.data.shares)) {
      const ids = [];
      spacesRes.data.shares.forEach(function (s) {
        if (!s) return;
        const id = s.share_id || s.id;
        if (id !== undefined && id !== null && id !== '' && ids.indexOf(String(id)) === -1) ids.push(String(id));
      });
      const holdResults = await Promise.all(ids.map(function (id) {
        return api('GET', '/api/filesync/spaces/' + encodeURIComponent(id) + '/holds');
      }));
      if (!isAdmin()) return 0;
      holdResults.forEach(function (r) {
        if (r && r.ok && r.data && Array.isArray(r.data.holds)) count += r.data.holds.length;
      });
    }
    return count;
  }

  async function refreshAttentionBadge() {
    if (!isAdmin()) {
      attentionCount = 0;
      updateChrome();
      return 0;
    }
    const seq = ++attentionSeq;
    const n = await getPendingCount();
    if (seq !== attentionSeq) return attentionCount;
    if (!isAdmin()) return 0;
    attentionCount = n;
    updateChrome();
    return n;
  }

  async function loadAdminStatus() {
    if (!isAdmin()) return;
    const res = await api('GET', '/api/core/status');
    if (!isAdmin()) return;
    if (res && res.ok && res.data && typeof res.data === 'object') {
      const fw = res.data.framework;
      if (typeof fw === 'string') frameworkVersion = fw;
      else if (fw && typeof fw === 'object' && typeof fw.version === 'string') frameworkVersion = fw.version;
      let degraded = false;
      if (res.data.status && String(res.data.status).toLowerCase() !== 'ok') degraded = true;
      if (Array.isArray(res.data.apps)) {
        degraded = degraded || res.data.apps.some(function (a) {
          const s = String(a && a.status != null ? a.status : '').toLowerCase();
          return s === 'stopped' || s === 'failed';
        });
      }
      healthState = degraded ? 'degraded' : 'nominal';
      updateChrome();
    }
  }

  /* ==========================================================================
     Home (web apps only, real data)
     ========================================================================== */
  function homePageHtml(inner) {
    return '<div class="home-wrap view-enter">' +
      '<div class="home-kicker">ByteHive / web apps</div>' +
      '<h2 class="home-lede">Web apps</h2>' +
      '<div class="home-apps">' + inner + '</div>' +
    '</div>';
  }

  function homeErrorHtml(res) {
    const msg = (res && res.error) ? res.error : 'Something went wrong while loading web apps.';
    return '<div class="empty">' + icon('alert') +
      '<b>Couldn’t load web apps</b>' +
      '<span>' + esc(msg) + '</span>' +
      '<div class="row"><button class="btn btn-secondary sm" type="button" data-action="retry-view">' + icon('refresh') + 'Try again</button></div>' +
    '</div>';
  }

  function safeUiPrefix(v) {
    if (typeof v !== 'string') return null;
    const s = v.trim();
    if (!s || s.charAt(0) !== '/' || s.charAt(1) === '/' || s.indexOf('\\') !== -1 || /[\r\n\t]/.test(s)) return null;
    try {
      const u = new URL(s, location.origin);
      if (u.origin !== location.origin) return null;
      if (u.pathname.indexOf('/apps/') !== 0) return null;
      if (u.pathname.indexOf('/../') !== -1) return null;
      return u.pathname + u.search + u.hash;
    } catch (e) {
      return null;
    }
  }

  function appIconName(app, fallback) {
    const n = String(app && app.nav_icon != null ? app.nav_icon : '').trim();
    if (n && Object.prototype.hasOwnProperty.call(IC, n)) return n;
    return fallback;
  }

  function homeRowHtml(app, facts, idx) {
    const rawName = String(app.name == null ? '' : app.name);
    const key = rawName.toLowerCase();
    const statusRaw = String(app.status == null || app.status === '' ? 'running' : app.status).toLowerCase();
    const running = statusRaw === 'running';
    let label;
    let desc;
    let iconName;
    let openLabel;
    let fact = '';
    let targetUrl = null;
    let enabled = running;

    if (key === 'filebrowser') {
      label = 'File Browser';
      desc = app.description ? String(app.description) : 'Browse, upload, download and share files';
      iconName = 'files';
      openLabel = 'Open files';
      if (facts && facts.shareFact) fact = facts.shareFact;
    } else if (key === 'notes') {
      label = 'Notes';
      desc = app.description ? String(app.description) : 'Markdown notes stored on the server';
      iconName = 'notes';
      openLabel = 'Open notes';
      if (facts && facts.noteFact) fact = facts.noteFact;
    } else {
      label = app.nav_label ? String(app.nav_label) : (rawName || 'Web app');
      desc = app.description ? String(app.description) : '';
      iconName = appIconName(app, 'globe');
      openLabel = 'Open';
      targetUrl = safeUiPrefix(app.ui_prefix);
      if (!targetUrl) enabled = false;
    }

    if (!running) {
      const detail = app.status_detail ? String(app.status_detail) : '';
      if (detail) desc = desc ? desc + ' — ' + detail : detail;
    }

    const pillText = statusRaw === 'not_configured' ? 'NOT CONFIGURED' : statusRaw.toUpperCase();
    const pill = !running
      ? '<span class="pill ' + (statusRaw === 'failed' ? 'err' : 'hold') + '">' + esc(pillText) + '</span>'
      : '';

    return '<button class="h-app" type="button" data-action="home-app" data-home-idx="' + idx + '"' +
      (enabled ? '' : ' disabled aria-disabled="true"') + '>' +
      '<span class="h-app-ic" aria-hidden="true">' + icon(iconName) + '</span>' +
      '<span class="h-app-main">' +
        '<span class="h-app-name"><b>' + esc(label) + '</b>' + pill + '</span>' +
        '<span class="h-app-desc">' + esc(desc) + '</span>' +
      '</span>' +
      '<span class="h-app-facts">' + esc(fact) + '</span>' +
      '<span class="h-open">' + esc(enabled ? openLabel : 'Unavailable') + (enabled ? icon('arrowRight') : '') + '</span>' +
    '</button>';
  }

  function renderHomeView(host) {
    let cancelled = false;
    state.home = { apps: [], facts: { shareFact: '', noteFact: '' } };
    host.innerHTML = homePageHtml('<div class="empty"><span class="dot pulse"></span><span>Loading web apps…</span></div>');

    (async function () {
      const results = await Promise.all([
        api('GET', '/api/auth/me/apps'),
        api('GET', '/api/filebrowser/shares'),
        api('GET', '/api/notes/list')
      ]);
      if (cancelled || !currentUser || state.currentView !== 'home') return;
      const appsRes = results[0];
      const sharesRes = results[1];
      const notesRes = results[2];
      if (appsRes.status === 401) return;
      if (!appsRes.ok) {
        host.innerHTML = homePageHtml(homeErrorHtml(appsRes));
        return;
      }
      const data = appsRes.data;
      if (!data || typeof data !== 'object' || !Array.isArray(data.apps)) {
        host.innerHTML = homePageHtml(homeErrorHtml({ error: 'Unexpected response from the server.' }));
        return;
      }
      const apps = data.apps.filter(function (a) { return a && typeof a === 'object'; });
      const facts = { shareFact: '', noteFact: '' };
      if (sharesRes && sharesRes.ok && sharesRes.data && Array.isArray(sharesRes.data.shares)) {
        const n = sharesRes.data.shares.filter(function (s) { return s && s.active !== false; }).length;
        facts.shareFact = n + ' active share link' + (n === 1 ? '' : 's');
      }
      if (notesRes && notesRes.ok && notesRes.data && typeof notesRes.data === 'object') {
        const arr = Array.isArray(notesRes.data.entries) ? notesRes.data.entries
          : (Array.isArray(notesRes.data.notes) ? notesRes.data.notes : null);
        if (arr) {
          const n = arr.filter(function (e) { return e && !e.is_dir; }).length;
          facts.noteFact = n + ' note' + (n === 1 ? '' : 's');
        }
      }
      state.home = { apps: apps, facts: facts };
      if (!apps.length) {
        host.innerHTML = homePageHtml('<div class="empty">' + icon('grid') +
          '<b>No web apps yet</b><span>No web apps are available for this account.</span></div>');
        return;
      }
      host.innerHTML = homePageHtml(apps.map(function (a, i) { return homeRowHtml(a, facts, i); }).join(''));
    })().catch(function (err) {
      if (cancelled || !currentUser || state.currentView !== 'home') return;
      host.innerHTML = homePageHtml(homeErrorHtml({ error: err && err.message ? err.message : 'Something went wrong.' }));
    });

    return function () { cancelled = true; };
  }

  function homeOpen(idx) {
    const apps = state.home && state.home.apps ? state.home.apps : [];
    const app = apps[idx];
    if (!app) return;
    const key = String(app.name == null ? '' : app.name).toLowerCase();
    const statusRaw = String(app.status == null || app.status === '' ? 'running' : app.status).toLowerCase();
    if (statusRaw !== 'running') {
      toast('This app is not available right now', 'warn');
      return;
    }
    if (key === 'filebrowser') { goView('files', {}); return; }
    if (key === 'notes') { goView('notes', {}); return; }
    const url = safeUiPrefix(app.ui_prefix);
    if (!url) { toast('This app has no usable web address', 'warn'); return; }
    window.location.assign(url);
  }

  /* ==========================================================================
     Router + view registry
     ========================================================================== */
  function safeDecodeSegment(seg) {
    try { return decodeURIComponent(seg); } catch (e) { return seg; }
  }

  function parseHash(raw) {
    const h = String(raw == null ? '' : raw).replace(/^#/, '').trim();
    if (!h) return null;
    const rawParts = h.split('/');
    const first = safeDecodeSegment(rawParts[0] || '');
    if (!first) return null;
    const restRaw = rawParts.slice(1);
    const rest = [];
    for (let i = 0; i < restRaw.length; i++) {
      if (restRaw[i] === '') continue;
      rest.push(safeDecodeSegment(restRaw[i]));
    }
    if (first === 'home') return { view: 'home', opts: {} };
    if (first === 'files') {
      if (!rest.length) return { view: 'files', opts: {} };
      const share = rest[0];
      const dir = rest.slice(1).filter(function (p) { return p !== ''; }).join('/');
      return { view: 'files', opts: { share: share, dir: dir } };
    }
    if (first === 'notes') {
      const path = rest.filter(function (p) { return p !== ''; }).join('/');
      return { view: 'notes', opts: path ? { path: path } : {} };
    }
    if (first === 'ops') {
      const tab = rest[0] && OPS_TABS.indexOf(rest[0]) !== -1 ? rest[0] : 'overview';
      const opts = { tab: tab };
      const sub = rest[1] || '';
      if (tab === 'settings' && OPS_SETTINGS_SCOPES.indexOf(sub) !== -1) opts.scope = sub;
      else if (tab === 'security' && OPS_SEC_TABS.indexOf(sub) !== -1) opts.secTab = sub;
      else if (tab === 'users' && OPS_USERS_TABS.indexOf(sub) !== -1) opts.usersTab = sub;
      return { view: 'ops', opts: opts };
    }
    return null;
  }

  function pathSegmentsForHash(path) {
    const clean = String(path == null ? '' : path).replace(/^\/+|\/+$/g, '');
    if (!clean) return [];
    const raw = clean.split('/');
    const out = [];
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === '') continue;
      out.push(encodeURIComponent(raw[i]));
    }
    return out;
  }

  function hashFor(view, opts) {
    opts = opts && typeof opts === 'object' ? opts : {};
    if (view === 'ops') {
      const tab = opts.tab && OPS_TABS.indexOf(opts.tab) !== -1 ? opts.tab : 'overview';
      if (tab === 'settings') {
        return 'ops/settings' + (opts.scope && OPS_SETTINGS_SCOPES.indexOf(opts.scope) !== -1 ? '/' + encodeURIComponent(opts.scope) : '');
      }
      if (tab === 'security') {
        return 'ops/security' + (opts.secTab && OPS_SEC_TABS.indexOf(opts.secTab) !== -1 ? '/' + encodeURIComponent(opts.secTab) : '');
      }
      if (tab === 'users') {
        return 'ops/users' + (opts.usersTab && OPS_USERS_TABS.indexOf(opts.usersTab) !== -1 ? '/' + encodeURIComponent(opts.usersTab) : '');
      }
      return 'ops/' + tab;
    }
    if (view === 'files') {
      const share = opts.share === undefined || opts.share === null ? '' : String(opts.share);
      if (!share) return 'files';
      const parts = ['files', encodeURIComponent(share)];
      const dirSegs = pathSegmentsForHash(opts.dir);
      for (let i = 0; i < dirSegs.length; i++) parts.push(dirSegs[i]);
      return parts.join('/');
    }
    if (view === 'notes') {
      const segs = pathSegmentsForHash(opts.path);
      if (!segs.length) return 'notes';
      return 'notes/' + segs.join('/');
    }
    if (view === 'home') return 'home';
    return 'home';
  }

  function normalizeRouteInput(view, opts) {
    opts = opts && typeof opts === 'object' ? Object.assign({}, opts) : {};
    if (view === 'overview' || view === 'events' || view === 'security' || view === 'users' || view === 'settings') {
      opts = Object.assign({}, opts, { tab: view });
      view = 'ops';
    }
    if (view !== 'home' && view !== 'files' && view !== 'notes' && view !== 'ops') view = 'home';
    if (view === 'ops') {
      const tab = opts.tab && OPS_TABS.indexOf(opts.tab) !== -1 ? opts.tab : 'overview';
      const clean = { tab: tab };
      if (tab === 'settings' && opts.scope && OPS_SETTINGS_SCOPES.indexOf(opts.scope) !== -1) clean.scope = opts.scope;
      else if (tab === 'security' && opts.secTab && OPS_SEC_TABS.indexOf(opts.secTab) !== -1) clean.secTab = opts.secTab;
      else if (tab === 'users' && opts.usersTab && OPS_USERS_TABS.indexOf(opts.usersTab) !== -1) clean.usersTab = opts.usersTab;
      return { view: 'ops', opts: clean };
    }
    if (view === 'files') {
      const share = opts.share === undefined || opts.share === null ? '' : String(opts.share);
      if (!share) return { view: 'files', opts: {} };
      const clean = { share: share, dir: '' };
      if (opts.dir !== undefined && opts.dir !== null) {
        const dir = String(opts.dir).replace(/^\/+|\/+$/g, '');
        if (dir) clean.dir = dir;
      }
      return { view: 'files', opts: clean };
    }
    if (view === 'notes') {
      const p = opts.path === undefined || opts.path === null ? '' : String(opts.path).replace(/^\/+|\/+$/g, '');
      return { view: 'notes', opts: p ? { path: p } : {} };
    }
    return { view: 'home', opts: {} };
  }

  function applyRouteLocation(view, opts, replace) {
    const norm = normalizeRouteInput(view, opts);
    const h = '#' + hashFor(norm.view, norm.opts);
    if (location.hash !== h) {
      try {
        if (replace) history.replaceState(null, '', h);
        else history.pushState(null, '', h);
      } catch (e) {
        try { location.hash = h; } catch (e2) {}
      }
    }
    lastAppliedHash = location.hash || h;
    if (norm.view === state.currentView) {
      state.view = norm.view;
      state.currentView = norm.view;
      state.viewOpts = norm.opts;
      state.opts = norm.opts;
      if (norm.view === 'ops') state.opsTab = norm.opts.tab || 'overview';
    }
    return h;
  }

  function pushRoute(view, opts) {
    return applyRouteLocation(view, opts, false);
  }

  function replaceRoute(view, opts) {
    return applyRouteLocation(view, opts, true);
  }

  function isAdminPath(pathname) {
    const p = String(pathname || '');
    return p === '/admin' || p === '/admin/' || p.indexOf('/admin/') === 0;
  }

  function routeFromLocation() {
    const parsed = parseHash(location.hash);
    if (parsed) {
      if (parsed.view === 'ops' && !isAdmin()) return { view: 'home', opts: {} };
      return parsed;
    }
    if (isAdminPath(location.pathname)) {
      return isAdmin() ? { view: 'ops', opts: { tab: 'overview' } } : { view: 'home', opts: {} };
    }
    return { view: 'home', opts: {} };
  }

  function runViewCleanup() {
    if (typeof activeCleanup === 'function') {
      try { activeCleanup(); } catch (e) {}
    }
    activeCleanup = null;
    if (activeViewEntry && typeof activeViewEntry.cleanup === 'function') {
      try { activeViewEntry.cleanup(); } catch (e) {}
    }
    activeViewEntry = null;
  }

  function setChrome(opts) {
    opts = opts || {};
    const titleEl = document.getElementById('sectionTitle');
    const folioEl = document.getElementById('folio');
    const slotEl = document.getElementById('slot');
    if (opts.title !== undefined && titleEl) titleEl.textContent = String(opts.title == null ? '' : opts.title);
    if (opts.folio !== undefined && folioEl) folioEl.textContent = String(opts.folio == null ? '' : opts.folio);
    if (opts.slotHtml !== undefined && slotEl) slotEl.innerHTML = String(opts.slotHtml == null ? '' : opts.slotHtml);
  }

  function applyViewChrome(view) {
    const m = VIEW_META[view] || VIEW_META.home;
    setChrome({ title: m.title, folio: m.folio, slotHtml: '' });
  }

  function showViewFallback(host, view) {
    const label = (VIEW_META[view] && VIEW_META[view].label) || 'This view';
    host.innerHTML = '<div class="view-inner view-enter"><div class="empty">' + icon('alert') +
      '<b>' + esc(label) + ' isn’t available</b>' +
      '<span>The ' + esc(String(view)) + ' module did not load. Reload the page to try again.</span>' +
      '<div class="row"><button class="btn btn-secondary sm" type="button" data-action="reload-page">' + icon('refresh') + 'Reload</button></div>' +
    '</div></div>';
  }

  function showViewError(host, view, err) {
    const label = (VIEW_META[view] && VIEW_META[view].label) || 'This view';
    const msg = err && (err.message || err.error) ? String(err.message || err.error) : 'Something went wrong while loading this view.';
    host.innerHTML = '<div class="view-inner view-enter"><div class="empty">' + icon('alert') +
      '<b>' + esc(label) + ' couldn’t load</b>' +
      '<span>' + esc(msg) + '</span>' +
      '<div class="row"><button class="btn btn-secondary sm" type="button" data-action="retry-view">' + icon('refresh') + 'Try again</button></div>' +
    '</div></div>';
  }

  function navigate(view, opts, navOpts) {
    navOpts = navOpts || {};
    opts = opts && typeof opts === 'object' ? opts : {};
    if (view === 'overview' || view === 'events' || view === 'security' || view === 'users' || view === 'settings') {
      opts = Object.assign({}, opts, { tab: view });
      view = 'ops';
    }
    if (view !== 'home' && view !== 'files' && view !== 'notes' && view !== 'ops') view = 'home';
    if (view === 'ops' && !isAdmin()) {
      if (!navOpts.silent) toast('Operations is restricted to administrators', 'warn');
      view = 'home';
      opts = {};
    }
    if (view === 'ops' && (!opts.tab || OPS_TABS.indexOf(opts.tab) === -1)) {
      opts = Object.assign({}, opts, { tab: 'overview' });
    }

    if (!navOpts.skipHash) {
      const h = '#' + hashFor(view, opts);
      if (location.hash !== h) {
        try { history.pushState(null, '', h); }
        catch (e) { location.hash = h; }
      }
      lastAppliedHash = location.hash;
    } else if (!navOpts.fromHash) {
      lastAppliedHash = location.hash;
    }

    state.view = view;
    state.currentView = view;
    state.viewOpts = opts;
    state.opts = opts;
    if (view === 'ops') state.opsTab = opts.tab && OPS_TABS.indexOf(opts.tab) !== -1 ? opts.tab : 'overview';

    runViewCleanup();
    const host = $('#view');
    if (!host) return Promise.resolve();
    const prevScroll = host.scrollTop;
    host.innerHTML = '';
    applyViewChrome(view);
    updateChrome();

    const epoch = ++viewEpoch;
    const entry = views[view];
    if (!entry || typeof entry.render !== 'function') {
      activeViewEntry = null;
      showViewFallback(host, view);
      updateChrome();
      syncConsole();
      return Promise.resolve();
    }
    activeViewEntry = entry;

    let result;
    try {
      result = entry.render(host, opts);
    } catch (err) {
      activeViewEntry = null;
      showViewError(host, view, err);
      updateChrome();
      syncConsole();
      return Promise.resolve();
    }

    const handleResult = function (val) {
      if (epoch !== viewEpoch) {
        if (typeof val === 'function') { try { val(); } catch (e) {} }
        return;
      }
      if (typeof val === 'function') activeCleanup = val;
      updateChrome();
      syncConsole();
      if (navOpts.preserveScroll) host.scrollTop = prevScroll;
      lastObservedView = state.currentView;
      lastObservedOpsTab = state.currentView === 'ops' ? detectOpsTab() : '';
    };

    if (result && typeof result.then === 'function') {
      return result.then(handleResult).catch(function (err) {
        if (epoch === viewEpoch) {
          showViewError(host, view, err);
          updateChrome();
          syncConsole();
        }
      });
    }
    handleResult(result);
    return Promise.resolve();
  }

  function goView(view, opts) {
    if (!currentUser) return Promise.resolve();
    closeMenu(false);
    closeModal();
    return navigate(view, opts, {});
  }

  function rerenderView() {
    if (!currentUser) return Promise.resolve();
    let opts = state.viewOpts || {};
    if (state.currentView === 'ops') {
      opts = Object.assign({}, opts, { tab: detectOpsTab() });
    }
    return navigate(state.currentView || 'home', opts, { skipHash: true, preserveScroll: true });
  }

  function onLocationChange() {
    if (!currentUser) return;
    const h = location.hash;
    if (h === lastAppliedHash) return;
    lastAppliedHash = h;
    if (!isAdmin() && /^#ops(\/|$)/.test(h)) {
      try { history.replaceState(null, '', location.pathname + location.search + '#home'); }
      catch (e) {}
      lastAppliedHash = location.hash;
      navigate('home', {}, { skipHash: true, fromHash: true, silent: true });
      return;
    }
    const route = routeFromLocation();
    if (route.view === state.currentView) {
      if (route.view === 'ops') {
        const cur = state.viewOpts || {};
        const next = route.opts || {};
        const curTab = detectOpsTab();
        const nextTab = next.tab && OPS_TABS.indexOf(next.tab) !== -1 ? next.tab : 'overview';
        let changed = curTab !== nextTab;
        if (!changed) {
          if (nextTab === 'settings') changed = (cur.scope || 'framework') !== (next.scope || 'framework');
          else if (nextTab === 'security') changed = (cur.secTab || 'clients') !== (next.secTab || 'clients');
          else if (nextTab === 'users') changed = (cur.usersTab || 'users') !== (next.usersTab || 'users');
        }
        if (!changed) return;
      } else {
        const entry = activeViewEntry || views[route.view];
        if (entry && typeof entry.applyRoute === 'function') {
          closeMenu(false);
          state.view = route.view;
          state.currentView = route.view;
          state.viewOpts = route.opts || {};
          state.opts = state.viewOpts;
          try {
            const res = entry.applyRoute(state.viewOpts);
            if (res && typeof res.then === 'function') {
              res.then(function () {}, function () {});
            }
          } catch (e) {}
          return;
        }
        return;
      }
    }
    closeMenu(false);
    closeModal();
    navigate(route.view, route.opts, { skipHash: true, fromHash: true, silent: true });
  }

  /* ==========================================================================
     Auth: boot, login, logout
     ========================================================================== */
  function setLoginError(msg) {
    const el = $('#loginErr');
    if (!el) return;
    if (msg) {
      el.textContent = String(msg);
      el.hidden = false;
    } else {
      el.textContent = '';
      el.hidden = true;
    }
  }

  function sanitizeRedirect(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const s = raw.trim();
    if (!s || s.charAt(0) !== '/' || s.charAt(1) === '/' || s.indexOf('\\') !== -1 || /[\r\n]/.test(s)) return null;
    try {
      const u = new URL(s, location.origin);
      if (u.origin !== location.origin) return null;
      return u.pathname + u.search + u.hash;
    } catch (e) {
      return null;
    }
  }

  function computeLoginRedirect() {
    let raw = null;
    try { raw = new URLSearchParams(location.search).get('redirect'); } catch (e) { raw = null; }
    const clean = sanitizeRedirect(raw);
    if (clean && (clean === '/admin' || clean === '/admin/' || clean.indexOf('/admin/') === 0 || clean.indexOf('/admin?') === 0)) {
      return clean;
    }
    if (isAdminPath(location.pathname)) return '/admin';
    return null;
  }

  function showLogin(opts) {
    opts = opts || {};
    closeMenu(false);
    closeModal();
    if (window.BH && typeof window.BH.resetSetupState === 'function') {
      try { window.BH.resetSetupState(); } catch (e) { /* ignore */ }
    }
    stopEventSource();
    runViewCleanup();
    viewEpoch++;
    currentUser = null;
    if (BH) BH.user = null;
    state.currentView = 'home';
    state.view = 'home';
    state.viewOpts = {};
    state.opts = {};
    state.opsTab = 'overview';
    state.console.open = false;
    state.console.topic = 'all';
    state.console.search = '';
    state.console.openEvents.clear();
    state.flashConsole = null;
    state.home = { apps: [], facts: { shareFact: '', noteFact: '' } };
    attentionCount = 0;
    attentionSeq++;
    frameworkVersion = null;
    healthState = 'nominal';
    resetEventsForSession();

    const shell = $('#appShell');
    const login = $('#loginScreen');
    const boot = $('#bootScreen');
    const viewEl = $('#view');
    const consoleEl = $('#console');
    const previewEl = $('#previewRoot');
    if (shell) shell.hidden = true;
    if (boot) boot.hidden = true;
    if (login) login.hidden = false;
    if (viewEl) viewEl.innerHTML = '';
    if (consoleEl) { consoleEl.hidden = true; consoleEl.innerHTML = ''; }
    if (previewEl) previewEl.innerHTML = '';
    document.body.classList.remove('console-open', 'settings-open');

    loginRedirect = computeLoginRedirect();
    if (opts.loggedOut) {
      const u = $('#loginUser');
      const p = $('#loginPass');
      if (u) u.value = '';
      if (p) p.value = '';
    }
    setLoginError(opts.message || '');
    const uEl = $('#loginUser');
    const pEl = $('#loginPass');
    const target = (uEl && uEl.value) ? pEl : uEl;
    if (target && typeof target.focus === 'function') {
      try {
        target.focus({ preventScroll: true });
        if (target === pEl && typeof target.select === 'function') target.select();
      } catch (e) {}
    }
  }

  function enterShell() {
    const boot = $('#bootScreen');
    const login = $('#loginScreen');
    const shell = $('#appShell');
    if (boot) boot.hidden = true;
    if (login) login.hidden = true;
    if (shell) shell.hidden = false;
    state.console.open = false;
    state.console.topic = 'all';
    state.console.search = '';
    state.console.openEvents.clear();
    document.body.classList.remove('console-open', 'settings-open');

    renderRail();
    updateUserButton();
    if (isAdmin()) {
      loadAdminStatus();
      refreshAttentionBadge();
      startEventSource();
      eventStore.loadHistory();
    } else {
      attentionCount = 0;
      frameworkVersion = null;
      healthState = 'nominal';
    }

    if (!isAdmin() && isAdminPath(location.pathname)) {
      try { history.replaceState(null, '', '/'); } catch (e) {}
    }
    if (!isAdmin() && /^#ops(\/|$)/.test(location.hash)) {
      try { history.replaceState(null, '', location.pathname + location.search + '#home'); } catch (e) {}
    }

    const route = routeFromLocation();
    navigate(route.view, route.opts, { initial: true, skipHash: true, silent: true });
    lastAppliedHash = location.hash;

    try {
      const url = new URL(location.href);
      if (url.searchParams.has('redirect')) {
        url.searchParams.delete('redirect');
        history.replaceState(null, '', url.pathname + url.search + url.hash);
        lastAppliedHash = location.hash;
      }
    } catch (e) {}

    if (isAdmin() && window.BH && typeof window.BH.maybeStartOnboarding === 'function') {
      try { window.BH.maybeStartOnboarding(); } catch (e) { /* ignore */ }
    }

    requestAnimationFrame(function () {
      $$('.view-enter').forEach(function (el) { el.classList.remove('view-enter'); });
      document.documentElement.removeAttribute('data-boot');
    });
  }

  async function boot() {
    if (bootStarted) return;
    bootStarted = true;
    const bootScreen = $('#bootScreen');
    const login = $('#loginScreen');
    const shell = $('#appShell');
    if (bootScreen) bootScreen.hidden = false;
    if (login) login.hidden = true;
    if (shell) shell.hidden = true;

    const res = await api('GET', '/api/auth/me', { noAuthRedirect: true });
    if (res.ok && res.data && res.data.user) {
      setUser(res.data.user);
      enterShell();
      return;
    }
    if (res.status === 503) {
      window.location.replace('/setup');
      return;
    }
    if (res.status === 401) {
      showLogin();
      return;
    }
    if (res.status === 0) {
      showLogin({ message: 'Could not reach the server. Check your connection and try again.' });
      return;
    }
    showLogin({ message: res.error || 'Could not check your session. Try again.' });
  }

  async function doLogout() {
    if (!currentUser) { showLogin(); return; }
    closeMenu(false);
    closeModal();
    try {
      await api('POST', '/api/auth/logout', { noAuthRedirect: true });
    } catch (e) {}
    try {
      history.replaceState(null, '', '/');
    } catch (e) {
      try { window.location.assign('/'); return; } catch (e2) {}
    }
    showLogin({ loggedOut: true });
    toast('Signed out');
  }

  /* ==========================================================================
     Global action dispatcher and event wiring
     ========================================================================== */
  function act(ds, el) {
    const a = ds && ds.action;
    switch (a) {
      case 'go': {
        if (!ds.view) return;
        const opts = {};
        if (ds.tab) opts.tab = ds.tab;
        if (ds.topic !== undefined) opts.topic = ds.topic;
        if (ds.search !== undefined) opts.search = ds.search;
        if (ds.dir) opts.dir = ds.dir;
        if (ds.note) opts.note = ds.note;
        goView(ds.view, opts);
        return;
      }
      case 'go-ops':
        goView('ops', { tab: ds.tab || 'overview' });
        return;
      case 'help':
        closeMenu(false);
        openHelp();
        return;
      case 'palette':
        openPalette();
        return;
      case 'user-menu':
        userMenu(el);
        return;
      case 'home-app':
        homeOpen(parseInt(ds.homeIdx, 10));
        return;
      case 'signout':
      case 'open-signout':
        closeMenu(false);
        doLogout();
        return;
      case 'retry-view':
        rerenderView();
        return;
      case 'reload-page':
        window.location.reload();
        return;
      case 'toggle-density':
        toggleDensity();
        return;
      case 'toggle-live': {
        if (!isAdmin()) return;
        const focus = consoleIsVisible() ? 'console' : (state.currentView === 'ops' && detectOpsTab() === 'events' ? 'ledger' : null);
        setLiveInternal(!eventStore.live, { focus: focus });
        return;
      }
      case 'toggle-console':
        toggleConsole();
        return;
      case 'console-close':
        toggleConsole(false);
        return;
      case 'console-set-live':
        if (!isAdmin()) return;
        setLiveInternal(ds.live === '1', { focus: 'console' });
        return;
      case 'console-clear':
        clearConsoleAction();
        return;
      case 'console-restore':
        restoreConsoleAction();
        return;
      case 'console-topic': {
        if (!isAdmin()) return;
        state.console.topic = ds.topic || 'all';
        state.flashConsole = null;
        if (consoleIsVisible()) renderConsole();
        const btn = $$('#consoleChips .chip').filter(function (b) { return b.dataset.topic === state.console.topic; })[0];
        if (btn) btn.focus({ preventScroll: true });
        return;
      }
      case 'console-clear-filters': {
        if (!isAdmin()) return;
        state.console.topic = 'all';
        state.console.search = '';
        state.flashConsole = null;
        if (consoleIsVisible()) renderConsole();
        const s = document.getElementById('consoleSearch');
        if (s) s.focus();
        return;
      }
      case 'toggle-console-event': {
        if (!isAdmin()) return;
        if (state.console.openEvents.has(ds.id)) state.console.openEvents.delete(ds.id);
        else state.console.openEvents.add(ds.id);
        state.flashConsole = null;
        if (consoleIsVisible()) renderConsole();
        const b = document.getElementById('cev-' + ds.id);
        if (b) b.focus({ preventScroll: true });
        return;
      }
      case 'open-events-ledger': {
        closeMenu(false);
        goView('ops', { tab: 'events' });
        const b = $('#opsTabs .tab[aria-selected="true"]');
        if (b) b.focus({ preventScroll: true });
        return;
      }
      case 'copy-json': {
        const ev = findEventById(ds.id);
        if (ev) copyText(JSON.stringify(ev.payload, null, 2), 'Event payload copied as JSON');
        return;
      }
      default:
        return;
    }
  }

  function initDensity() {
    let d = null;
    try { d = localStorage.getItem('bh-ledger-density'); } catch (e) {}
    state.density = (d === 'comfy' || d === 'compact') ? d : 'compact';
    document.documentElement.setAttribute('data-density', state.density);
  }

  function bindLoginForm() {
    const form = $('#loginForm');
    if (!form) return;
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      if (loginBusy) return;
      const userEl = $('#loginUser');
      const passEl = $('#loginPass');
      const btn = $('#loginSubmit');
      const username = userEl ? String(userEl.value || '').trim() : '';
      const password = passEl ? String(passEl.value || '') : '';
      if (!username) {
        setLoginError('Enter your username.');
        if (userEl) userEl.focus();
        return;
      }
      if (!password) {
        setLoginError('Enter your password.');
        if (passEl) passEl.focus();
        return;
      }
      setLoginError('');
      loginBusy = true;
      const btnText = btn ? btn.textContent : 'Sign in';
      if (btn) { btn.disabled = true; btn.textContent = 'Signing in…'; }
      let res;
      try {
        res = await api('POST', '/api/auth/login', { body: { username: username, password: password }, noAuthRedirect: true });
      } catch (err) {
        res = { ok: false, status: 0, data: null, error: 'Sign in failed.' };
      }
      loginBusy = false;
      if (btn) { btn.disabled = false; btn.textContent = btnText || 'Sign in'; }
      if (res.status === 503) {
        window.location.assign('/setup');
        return;
      }
      if (res.ok && res.data && res.data.user) {
        setLoginError('');
        setUser(res.data.user);
        if (passEl) passEl.value = '';
        const redirect = loginRedirect || computeLoginRedirect();
        if (isAdmin() && redirect) {
          window.location.assign(redirect);
          return;
        }
        enterShell();
        return;
      }
      if (res.status === 401) setLoginError(res.error || 'Invalid username or password');
      else if (res.status === 0) setLoginError('Could not reach the server. Check your connection and try again.');
      else setLoginError(res.error || 'Sign in failed. Try again.');
      if (passEl) { passEl.focus(); if (typeof passEl.select === 'function') passEl.select(); }
    });
  }

  function bindGlobalEvents() {
    document.addEventListener('click', function (e) {
      const t = e.target;
      if (!t || !t.closest) return;

      const menuRoot = $('#menuRoot');
      if (menuRoot && t.closest('#menuRoot')) {
        const itemEl = t.closest('.menu-item');
        if (itemEl) {
          if (itemEl.disabled) return;
          if (itemEl.dataset.menuIdx !== undefined) {
            const item = menuItems[Number(itemEl.dataset.menuIdx)];
            closeMenu(false);
            if (item && typeof item.run === 'function' && !item.disabled) {
              try {
                const r = item.run();
                if (r && typeof r.catch === 'function') {
                  r.catch(function (err) { toast(err && err.message ? err.message : 'Action failed', 'err'); });
                }
              } catch (err) {
                toast(err && err.message ? err.message : 'Action failed', 'err');
              }
            }
            return;
          }
          const ds = Object.assign({}, itemEl.dataset);
          closeMenu(false);
          act(ds, itemEl);
        }
        return;
      }

      const modalRoot = $('#modalRoot');
      if (modalRoot && !modalRoot.hidden && t.closest('#modalRoot')) {
        if (t.classList.contains('scrim')) { closeModal(); return; }
        const pal = t.closest('[data-pal]');
        if (pal) {
          state.pal.idx = Number(pal.dataset.pal) || 0;
          palRun();
          return;
        }
        const ma = t.closest('[data-action]');
        if (ma && ma.closest('.modal')) {
          const a = ma.dataset.action;
          if (a === 'modal-close' || a === 'modal-cancel') { closeModal(); return; }
          if (a === 'modal-confirm') { confirmModalAction(); return; }
          if (a === 'modal-backdrop') { closeModal(); return; }
          act(Object.assign({}, ma.dataset), ma);
        }
        return;
      }

      if (menuTrigger) {
        if (menuFresh) { menuFresh = false; return; }
        if (t.closest('[data-action="user-menu"]') === menuTrigger) { closeMenu(false); return; }
        if (menuTrigger.contains && menuTrigger.contains(t)) { closeMenu(false); return; }
        closeMenu(false);
      }

      if (t.closest('input, textarea, select, option')) return;
      const el = t.closest('[data-action]');
      if (!el) return;
      act(Object.assign({}, el.dataset), el);
    });

    document.addEventListener('input', function (e) {
      const t = e.target;
      if (!t) return;
      if (t.id === 'palInput') {
        state.pal.q = t.value || '';
        state.pal.idx = 0;
        renderPalList();
        return;
      }
      const field = t.dataset ? t.dataset.field : '';
      if (field === 'console-search') {
        state.console.search = t.value || '';
        if (consoleIsVisible()) updateConsoleResults();
      }
    });

    document.addEventListener('keydown', function (e) {
      const t = e.target;
      if (!t) return;
      if ((e.key === 'Enter' || e.key === ' ') && t.closest) {
        const row = t.closest('[data-action][tabindex="0"]');
        if (row && !t.closest('button, a, input, textarea, select')) {
          e.preventDefault();
          row.click();
          return;
        }
      }

      const modalRoot = $('#modalRoot');
      if (modalRoot && !modalRoot.hidden) {
        if (e.key === 'Escape') { e.preventDefault(); closeModal(); return; }
        if (e.key === 'Tab') { trapTab(e); return; }
        if (modalState.kind === 'palette') {
          if (e.key === 'ArrowDown') { e.preventDefault(); palMove(1); return; }
          if (e.key === 'ArrowUp') { e.preventDefault(); palMove(-1); return; }
          if (e.key === 'Enter') { e.preventDefault(); palRun(); return; }
          return;
        }
        if (e.key === 'Enter' && t.id === 'modalInput') {
          e.preventDefault();
          confirmModalAction();
          return;
        }
        return;
      }

      if (menuTrigger) {
        if (e.key === 'Escape') { e.preventDefault(); closeMenu(true); return; }
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          const items = $$('#menuRoot .menu-item:not([disabled])');
          if (!items.length) return;
          e.preventDefault();
          const i = items.indexOf(document.activeElement);
          const n = e.key === 'ArrowDown' ? (i + 1) % items.length : (i - 1 + items.length) % items.length;
          items[n].focus();
          return;
        }
        if (e.key === 'Tab') { closeMenu(false); return; }
      }

      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        openPalette();
        return;
      }

      const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
      if (typing) {
        if (e.key === 'Escape') {
          if (t.id === 'viewSearch' || t.id === 'evSearch' || t.id === 'consoleSearch') {
            if (t.value) {
              t.value = '';
              t.dispatchEvent(new Event('input', { bubbles: true }));
            }
            t.blur();
          }
        }
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;

      if (e.key === '?') { e.preventDefault(); openHelp(); return; }
      if (e.key === '/') {
        const s = document.getElementById('viewSearch') || document.getElementById('evSearch') ||
          (consoleIsVisible() ? document.getElementById('consoleSearch') : null);
        if (s) { e.preventDefault(); s.focus(); if (typeof s.select === 'function') s.select(); }
        else { e.preventDefault(); openPalette(); }
        return;
      }
      if (e.key === 'd' || e.key === 'D') { e.preventDefault(); toggleDensity(); return; }
      if (e.key === 'c' || e.key === 'C') {
        if (isAdmin()) { e.preventDefault(); toggleConsole(); }
        return;
      }
      if (e.key === 'p' || e.key === 'P') {
        if (isAdmin()) {
          e.preventDefault();
          const focus = consoleIsVisible() ? 'console' : (state.currentView === 'ops' && detectOpsTab() === 'events' ? 'ledger' : null);
          setLiveInternal(!eventStore.live, { focus: focus });
        }
        return;
      }
      if (e.key === 'g' || e.key === 'G') { chordKey = 'g'; chordAt = Date.now(); return; }
      if (chordKey === 'g' && Date.now() - chordAt < 1600) {
        chordKey = '';
        const k = e.key.toLowerCase();
        const map = { h: 'home', f: 'files', n: 'notes', o: 'overview', e: 'events', s: 'security', u: 'users', t: 'settings' };
        const target = map[k];
        if (target) {
          e.preventDefault();
          if (target === 'home' || target === 'files' || target === 'notes') goView(target, {});
          else if (isAdmin()) goView('ops', { tab: target });
          else toast('Operations is restricted to administrators', 'warn');
        }
        return;
      }
      if (e.key === 'Escape') {
        const ce = new CustomEvent('bh:escape', { cancelable: true, bubbles: true });
        document.dispatchEvent(ce);
        if (ce.defaultPrevented) { e.preventDefault(); return; }
        const previewRoot = document.getElementById('previewRoot');
        if (previewRoot && previewRoot.firstChild) {
          const btn = previewRoot.querySelector('[data-action="preview-close"], [data-action="close-preview"], [aria-label*="Close"]');
          if (btn) { e.preventDefault(); btn.click(); return; }
        }
        if (consoleIsVisible()) { e.preventDefault(); toggleConsole(false); return; }
        if (state.currentView === 'ops') { e.preventDefault(); goView('home', {}); return; }
      }
    });

    window.addEventListener('hashchange', onLocationChange);
    window.addEventListener('popstate', onLocationChange);
    window.addEventListener('resize', function () {
      if (menuTrigger) closeMenu(false);
    });
  }

  let chordKey = '';
  let chordAt = 0;

  function setupViewObserver() {
    if (typeof MutationObserver === 'undefined') return;
    const view = $('#view');
    if (!view) return;
    const obs = new MutationObserver(function () {
      if (!currentUser) return;
      const v = state.currentView;
      const tab = v === 'ops' ? detectOpsTab() : '';
      if (v !== lastObservedView || tab !== lastObservedOpsTab) {
        lastObservedView = v;
        lastObservedOpsTab = tab;
        updateChrome();
        syncConsole();
      }
    });
    obs.observe(view, { childList: true, subtree: true });
  }

  function initCore() {
    addStyle(CORE_CSS, 'bh-core-css');
    initDensity();
    bindLoginForm();
    bindGlobalEvents();
    setupViewObserver();
    views.home = { render: renderHomeView };
  }

  /* ==========================================================================
     Public runtime
     ========================================================================== */
  const BH = window.BH = window.BH || {};
  BH.user = null;
  BH.state = state;
  BH.views = views;
  BH.events = eventStore;

  BH.isAdmin = isAdmin;
  BH.$ = $;
  BH.$$ = $$;
  BH.esc = esc;
  BH.icon = icon;
  BH.api = api;
  BH.fmtBytes = fmtBytes;
  BH.fmtUptime = fmtUptime;
  BH.fmtTime = fmtTime;
  BH.fmtDate = fmtDate;
  BH.summarizeEvent = function (name, payload) { return summarize(name, payload); };
  BH.fmtDuration = fmtDuration;
  BH.toast = toast;
  BH.copyText = copyText;
  BH.copyShareUrl = copyShareUrl;
  BH.openModal = openModal;
  BH.closeModal = closeModal;
  BH.confirm = confirmModal;
  BH.prompt = promptModal;
  BH.openMenu = openMenu;
  BH.closeMenu = function (restoreFocus) { closeMenu(restoreFocus); };
  BH.setChrome = setChrome;
  BH.addStyle = addStyle;
  BH.registerView = function (name, def) {
    if (!name) return;
    if (typeof def === 'function') def = { render: def };
    if (!def || typeof def !== 'object') return;
    views[String(name)] = def;
    return def;
  };
  BH.registerPalette = function (provider) {
    if (typeof provider === 'function') paletteProviders.push(provider);
  };
  BH.go = goView;
  BH.pushRoute = pushRoute;
  BH.replaceRoute = replaceRoute;
  BH.rerender = rerenderView;
  BH.showLogin = function () { showLogin(); };
  BH.boot = boot;
  BH.getPendingCount = getPendingCount;
  BH.refreshAttentionBadge = refreshAttentionBadge;
  BH.refreshAdminStatus = loadAdminStatus;
  BH.setBusy = function (el, busy) {
    if (!el) return;
    if (busy) {
      el.setAttribute('aria-busy', 'true');
      if ('disabled' in el) el.disabled = true;
    } else {
      el.removeAttribute('aria-busy');
      if ('disabled' in el) el.disabled = false;
    }
  };

  initCore();
})();
