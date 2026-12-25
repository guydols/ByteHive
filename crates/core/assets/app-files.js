/* ByteHive — Files module (production File Browser integration) */
(function () {
  'use strict';

  var BH = window.BH;
  if (!BH) return;

  // Raster images render inline via /preview; SVG previews are served as
  // attachments, so SVG files stay download-only in the UI.
  var IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'avif']);
  var DOWNLOAD_ONLY_EXTS = new Set(['svg']);
  var NARROW_MAX = 900;
  var STYLE_ID = 'bh-files-css';
  var STYLE = [
    '.bhf-spinner{width:18px;height:18px;border-radius:50%;border:2px solid var(--line-strong);border-top-color:var(--accent);display:inline-block;animation:bhfSpin .8s linear infinite;flex:none}',
    '@keyframes bhfSpin{to{transform:rotate(360deg)}}',
    '@media (prefers-reduced-motion:reduce){.bhf-spinner{animation:none;border-top-color:var(--line-strong);border-right-color:var(--accent)}}',
    '.files-main .toolbar .search{width:200px;flex:0 1 200px;min-width:120px}',
    '.bhf-sort{background:none;border:0;padding:0;margin:0;font:inherit;color:inherit;text-transform:inherit;letter-spacing:inherit;cursor:pointer;display:inline-flex;align-items:center;gap:4px}',
    '.bhf-sort:hover{color:var(--t1)}',
    '.bhf-sort .arr{color:var(--accent);font-size:9px;line-height:1}',
    '.files-main .frow .icon-btn{width:22px;height:20px}',
    '.files-main .frow .icon-btn .ic{width:14px;height:14px}',
    '.files-main .lg td.row-acts,.files-main .lg th.row-acts{padding-left:0;width:30px;text-align:right}',
    '.bhf-editor{display:block;width:100%;flex:1;min-height:180px;resize:none;padding:12px 16px;background:var(--inset);border:0;border-top:1px solid var(--line-soft);color:var(--t1);font:400 12px/1.62 var(--mono);outline:0;tab-size:2}',
    '.bhf-editor:focus{box-shadow:inset 0 0 0 1px var(--accent-line)}',
    '.bhf-sheet-msg{padding:6px 14px;border-bottom:1px solid var(--line-soft);color:var(--red);font-size:11.5px;line-height:1.4}',
    '.bhf-sheet-msg:empty{display:none}',
    '.bhf-conflict{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:9px 14px;border-bottom:1px solid var(--amber-line);background:rgba(255,172,28,.07);color:var(--t2);font-size:11.5px;line-height:1.5}',
    '.bhf-conflict .ic{width:14px;height:14px;flex:none;color:var(--amber)}',
    '.bhf-conflict .bhf-conflict-copy{flex:1 1 220px;min-width:0}',
    '.bhf-conflict b{color:var(--t1);font-weight:600}',
    '.bhf-conflict .bhf-conflict-acts{display:flex;gap:6px;flex-wrap:wrap;margin-left:auto}',
    '.bhf-img-wrap{flex:1;min-height:0;overflow:auto;display:grid;place-items:center;padding:14px;background:repeating-conic-gradient(#171c20 0% 25%,#14191d 0% 50%) 50% / 16px 16px}',
    '.bhf-img{display:block;max-width:100%;max-height:100%;object-fit:contain;border:1px solid var(--line);border-radius:2px;background:var(--panel)}',
    '.bhf-foot-status{color:var(--accent)}',
    '.bhf-foot-status:empty{display:none}',
    '.bhf-form{display:flex;flex-direction:column;gap:11px}',
    '.bhf-form .lbl span{font-weight:400;letter-spacing:0;text-transform:none;color:var(--t3)}',
    '.bhf-share-result{display:flex;flex-direction:column;gap:7px;padding-top:2px}',
    '.bhf-share-url-row{display:flex;gap:6px;align-items:center}',
    '.bhf-share-url-row .inp{flex:1;min-width:0;font-family:var(--mono);font-size:11.5px}',
    '.bhf-share-url-row .btn{flex:none}',
    '.bhf-modal-loading{padding:22px 14px}',
    '.bhf-share-tabs{margin:0;gap:18px}',
    '.bhf-share-tabs .tab{padding:5px 0 6px;font-size:12px;margin-bottom:-1px}',
    '.bhf-share-panel{display:flex;flex-direction:column;gap:11px}',
    '.bhf-share-panel[hidden]{display:none!important}',
    '.bhf-grant-form{border-top:1px solid var(--line-soft);padding-top:11px;gap:9px}',
    '#bhf-share-grants{max-height:200px;overflow:auto;padding-right:2px}',
    '.bhf-grant-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,.9fr);gap:9px;align-items:start}',
    '.bhf-grant-grid .lbl span{font-weight:400;letter-spacing:0;text-transform:none;color:var(--t3)}',
    '.bhf-grant-actions{display:flex;justify-content:flex-end;gap:8px}',
    '@media (max-width:520px){.bhf-grant-grid{grid-template-columns:minmax(0,1fr)}}',
    '@media (min-width:901px){.files-layout.tree-collapsed .tree{display:none!important}.files-layout.tree-collapsed .tree-scrim{display:none!important}}',
    '@media (max-width:720px){.files-main .toolbar .search{order:-1;flex:1 1 100%;width:100%}.bhf-sort .arr{display:none}.bhf-editor{min-height:150px}}'
  ].join('\n');

  if (typeof BH.addStyle === 'function') BH.addStyle(STYLE, STYLE_ID);

  /* ---------- State (kept across preview sheet toggles and view switches) ---------- */
  var S = {
    mounted: false,
    host: null,
    animated: false,
    loadingSpaces: false,
    spacesLoaded: false,
    fatalError: null,
    spaces: [],
    shareId: '',
    path: '',
    entries: [],
    entriesPath: '',
    listing: false,
    listingError: null,
    listingToken: 0,
    initToken: 0,
    selected: new Set(),
    inspector: null,
    dotfiles: false,
    search: '',
    sortField: 'name',
    sortAsc: true,
    tree: window.innerWidth > NARROW_MAX,
    treeOpen: {},
    treeCache: {},
    treeLoading: {},
    treeReqSeq: {},
    activeShares: [],
    sharesLoaded: false,
    sharesError: null,
    sharesToken: 0,
    viewer: null,
    viewerToken: 0,
    sheetOpen: false,
    savingViewer: false,
    uploading: false,
    upload: null,
    uploadDir: '',
    uploadShare: '',
    modalCtx: null,
    detachers: []
  };

  var LIVE_DEBOUNCE_MS = 220;
  var liveSource = null;
  var liveTimer = null;
  var liveBusy = false;
  var liveEpoch = 0;
  var livePending = { sharesDirty: false, paths: {}, renames: [] };

  /* ---------- Small helpers ---------- */
  function esc(v) {
    if (v === null || v === undefined) return '';
    if (typeof BH.esc === 'function') {
      try { return BH.esc(String(v)); } catch (_) {}
    }
    return String(v).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }
  function icon(name, cls) {
    if (typeof BH.icon !== 'function') return '';
    try { return BH.icon(name, cls); } catch (_) { return ''; }
  }
  function toast(msg, kind) {
    if (typeof BH.toast === 'function') BH.toast(msg, kind);
  }
  function isNarrow() { return window.innerWidth <= NARROW_MAX; }
  function isMounted() { return !!(S.mounted && S.host && S.host.isConnected); }
  function normRel(p) { return String(p === null || p === undefined ? '' : p).replace(/^\/+|\/+$/g, ''); }
  function basename(p) { var s = String(p || '').replace(/\/+$/g, ''); var i = s.lastIndexOf('/'); return i >= 0 ? s.slice(i + 1) : s; }
  function dirname(p) { var s = String(p || ''); var i = s.lastIndexOf('/'); return i >= 0 ? s.slice(0, i) : ''; }
  function joinPath(dir, name) { var d = normRel(dir); var n = String(name || ''); return d ? d + '/' + n : n; }
  function spaceId(sh) { return sh ? String(sh.share_id || sh.id || '') : ''; }
  function treeKey(share, path) { return (share || '') + '::' + normRel(path); }
  function findEntry(path) {
    for (var i = 0; i < S.entries.length; i++) if (S.entries[i].path === path) return S.entries[i];
    return null;
  }
  function currentSpace() {
    for (var i = 0; i < S.spaces.length; i++) if (spaceId(S.spaces[i]) === S.shareId) return S.spaces[i];
    return null;
  }
  function hasSpaceId(id) {
    if (!id) return false;
    for (var i = 0; i < S.spaces.length; i++) if (spaceId(S.spaces[i]) === id) return true;
    return false;
  }
  function username() { return (BH.user && BH.user.username) || ''; }
  function isAdmin() {
    if (typeof BH.isAdmin === 'function') { try { return !!BH.isAdmin(); } catch (_) {} }
    return !!(BH.user && (BH.user.groups || []).indexOf('admin') !== -1);
  }
  function isOwner(sh) { return !!(sh && username() && sh.owner === username()); }
  function roleWritable(role) { return role === 'editor' || role === 'admin' || role === 'owner'; }
  function roleAt(sh, path) {
    if (!sh) return 'none';
    var p = normRel(path);
    var best = sh.role || 'none';
    var bestLen = -1;
    var regions = Array.isArray(sh.regions) ? sh.regions : [];
    for (var i = 0; i < regions.length; i++) {
      var r = regions[i];
      if (!r) continue;
      var pref = normRel(r.prefix || '');
      var matches = pref === '' || p === pref || p.indexOf(pref + '/') === 0;
      if (matches && pref.length > bestLen) {
        best = r.role || 'none';
        bestLen = pref.length;
      }
    }
    return best;
  }
  function canManageAccess(sh) { return !!sh && (isAdmin() || isOwner(sh)); }
  function canShareTarget(path) {
    if (!S.spacesLoaded || !S.spaces.length) return false;
    var rel = normRel(path);
    if (!rel) return canManageAccess(currentSpace());
    return canWritePath(rel) || canManageAccess(currentSpace());
  }
  function canWritePath(path) {
    if (isAdmin()) return true;
    var sh = currentSpace();
    if (!sh) return false;
    if (isOwner(sh)) return true;
    return roleWritable(roleAt(sh, path));
  }
  function canWriteAnywhere() {
    if (isAdmin()) return true;
    var sh = currentSpace();
    if (!sh) return false;
    if (isOwner(sh)) return true;
    if (roleWritable(sh.role)) return true;
    var regions = Array.isArray(sh.regions) ? sh.regions : [];
    for (var i = 0; i < regions.length; i++) if (regions[i] && roleWritable(regions[i].role)) return true;
    return false;
  }
  function canManageLink(s) {
    if (!s) return false;
    if (typeof s.can_manage === 'boolean') return s.can_manage;
    if (isAdmin()) return true;
    var u = username();
    return !!(u && s.created_by === u);
  }
  function apiUrl(path, shareOverride) {
    var sh = shareOverride === undefined ? S.shareId : shareOverride;
    if (!sh) return path;
    if (/[?&]share=/.test(path)) return path;
    return path + (path.indexOf('?') !== -1 ? '&' : '?') + 'share=' + encodeURIComponent(sh);
  }
  function api(method, path, opts) {
    try {
      var p = BH.api(method, path, opts);
      if (!p || typeof p.then !== 'function') return Promise.resolve({ ok: false, status: 0, error: 'API unavailable' });
      return p.then(function (r) {
        return r || { ok: false, status: 0, error: 'Empty response' };
      }).catch(function (e) {
        return { ok: false, status: 0, error: (e && e.message) || 'Network error' };
      });
    } catch (e) {
      return Promise.resolve({ ok: false, status: 0, error: (e && e.message) || 'Network error' });
    }
  }
  function errText(r) {
    if (!r) return 'Request failed';
    if (r.error) return String(r.error);
    if (r.data && r.data.error) return String(r.data.error);
    if (r.status) return 'HTTP ' + r.status;
    return 'Request failed';
  }
  function fmtBytes(n) {
    var v = Number(n) || 0;
    if (typeof BH.fmtBytes === 'function') { try { return BH.fmtBytes(v); } catch (_) {} }
    if (v < 1024) return v + ' B';
    var u = ['KB', 'MB', 'GB', 'TB'];
    var i = -1;
    do { v /= 1024; i++; } while (v >= 1024 && i < u.length - 1);
    return v.toFixed(v >= 10 ? 1 : 2) + ' ' + u[i];
  }
  function fmtDate(ms) {
    if (!ms) return '—';
    if (typeof BH.fmtDate === 'function') { try { return BH.fmtDate(ms); } catch (_) {} }
    try { return new Date(ms).toLocaleDateString(); } catch (_) { return '—'; }
  }
  function fmtTime(ms) {
    if (!ms) return '';
    if (typeof BH.fmtTime === 'function') { try { return BH.fmtTime(ms); } catch (_) {} }
    try { return new Date(ms).toLocaleTimeString([], { hour12: false }); } catch (_) { return ''; }
  }
  function fullStamp(ms) {
    if (!ms) return '—';
    try { return new Date(ms).toLocaleString(); } catch (_) { return fmtDate(ms); }
  }
  function mtimeMs(e) { return e && e.mtime ? Number(e.mtime) * 1000 : 0; }
  function entrySize(e) {
    if (!e) return 0;
    if (e.is_dir) return Number(e.total_size != null ? e.total_size : (e.size || 0)) || 0;
    return Number(e.size != null ? e.size : (e.total_size || 0)) || 0;
  }
  function sizeText(e) {
    if (!e) return '—';
    if (e.is_dir && e.size_pending) return '…';
    return fmtBytes(entrySize(e));
  }
  function extOf(e) {
    if (!e) return '';
    if (e.ext) return String(e.ext).replace(/^\./, '').toLowerCase();
    var name = String(e.name || '');
    var i = name.lastIndexOf('.');
    return i > 0 ? name.slice(i + 1).toLowerCase() : '';
  }
  function fileTypeLabel(e) {
    var x = extOf(e);
    return x ? x.toUpperCase() + ' file' : 'File';
  }
  function dirContentsLabel(e) {
    if (!e || !e.is_dir) return '';
    if (e.size_pending) return 'Calculating…';
    if (e.file_count === null || e.file_count === undefined) return '—';
    var n = Number(e.file_count) || 0;
    return n + ' file' + (n === 1 ? '' : 's');
  }
  function rootLabel() {
    var sh = currentSpace();
    if (sh) return sh.name || spaceId(sh) || 'Files';
    return 'Files';
  }
  function displayPath(p) {
    var rel = normRel(p);
    return rootLabel() + (rel ? ' / ' + rel : '');
  }
  function shareForPath(path) {
    for (var i = 0; i < S.activeShares.length; i++) {
      var s = S.activeShares[i];
      if (!s) continue;
      if (s.prefix && normRel(s.prefix) === normRel(path)) return s;
      if (s.path && normRel(s.path) === normRel(path)) return s;
    }
    return null;
  }
  function validateName(raw) {
    var v = String(raw === null || raw === undefined ? '' : raw).trim();
    if (!v) return { error: 'Name is required.' };
    if (v === '.' || v === '..') return { error: 'Invalid name.' };
    if (v === '.bh_filesync') return { error: 'That name is reserved.' };
    if (/[\/\\\0]/.test(v)) return { error: 'Names cannot contain slashes or control characters.' };
    return { name: v };
  }
  function shareLinkUrl(token) {
    return location.origin + '/s/' + encodeURIComponent(String(token || ''));
  }
  function copyShareToken(token) {
    if (typeof BH.copyShareUrl === 'function') {
      try { BH.copyShareUrl(token); return; } catch (_) {}
    }
    if (typeof BH.copyText === 'function') BH.copyText(shareLinkUrl(token));
  }
  function copyText(text) {
    if (typeof BH.copyText === 'function') BH.copyText(text);
  }
  function hasOurModal() {
    var mr = document.getElementById('modalRoot');
    return !!(mr && mr.querySelector('[data-bhf-modal]'));
  }
  function closeOurModal() {
    if (typeof BH.closeModal === 'function') BH.closeModal();
    S.modalCtx = null;
  }

  /* ---------- View event wiring ---------- */
  function on(el, type, fn, opts) {
    if (!el) return;
    el.addEventListener(type, fn, opts);
    S.detachers.push(function () { el.removeEventListener(type, fn, opts); });
  }
  function detach() {
    S.detachers.forEach(function (fn) { try { fn(); } catch (_) {} });
    S.detachers = [];
  }
  function bindGlobal() {
    var input = document.getElementById('uploadInput');
    if (input) {
      input.value = '';
      on(input, 'change', onUploadChange);
    }
    on(document, 'keydown', onDocKeydown);
    on(document.getElementById('previewRoot'), 'click', onPreviewClick);
    on(document.getElementById('previewRoot'), 'input', onPreviewInput);
    on(document.getElementById('modalRoot'), 'click', onModalClick);
    on(document.getElementById('modalRoot'), 'submit', onModalSubmit);
  }
  function bindHost(host) {
    S.host = host;
    on(host, 'click', onHostClick);
    on(host, 'change', onHostChange);
    on(host, 'input', onHostInput);
    on(host, 'keydown', onHostKeydown);
    on(host, 'dblclick', onHostDblClick);
  }

  /* ---------- Host actions ---------- */
  function onHostClick(e) {
    var t = e.target && e.target.closest ? e.target.closest('[data-bhf]') : null;
    if (!t || !S.host || !S.host.contains(t)) return;
    var action = t.getAttribute('data-bhf');
    if (action === 'sel-row' || action === 'sel-all') return; // handled on change
    var path = t.getAttribute('data-path') || '';
    switch (action) {
      case 'row': {
        var rowEntry = findEntry(path);
        if (rowEntry) handleRowClick(rowEntry, e);
        break;
      }
      case 'enter-dir': {
        if (path) navigate(path);
        break;
      }
      case 'crumb': navigate(path); break;
      case 'toggle-tree': toggleTreePane(); break;
      case 'upload': startUpload(); break;
      case 'new-folder': newFolder(); break;
      case 'toggle-dotfiles': toggleDotfiles(); break;
      case 'clear-search': clearSearch(); break;
      case 'files-menu': openFilesMenu(t); break;
      case 'row-menu': {
        var menuEntry = findEntry(path);
        if (menuEntry) openRowMenu(t, menuEntry);
        break;
      }
      case 'sort': setSort(t.getAttribute('data-field')); break;
      case 'sel-download': downloadPaths(selectedPaths()); break;
      case 'sel-delete': deleteEntries(selectedPaths()); break;
      case 'sel-clear': clearSelection(); break;
      case 'retry-init': bootstrap(); break;
      case 'retry-listing': loadListing(); break;
      case 'open-setup': {
        if (isAdmin() && typeof BH.go === 'function') BH.go('ops', { tab: 'settings', scope: 'filesync' });
        break;
      }
      case 'share-current': openShareModal(S.path); break;
      case 'close-insp': closeInspector(); break;
      case 'preview-open': {
        var pEntry = findEntry(path);
        if (pEntry) openPreviewFor(pEntry);
        break;
      }
      case 'download-one': downloadPaths([path]); break;
      case 'share-one': openShareModal(path); break;
      case 'rename-one': {
        var rEntry = findEntry(path);
        if (rEntry) renameEntry(rEntry);
        break;
      }
      case 'delete-one': deleteEntries([path]); break;
      case 'tree-toggle': handleTreeToggle(t); break;
      case 'tree-go': handleTreeGo(t); break;
      case 'open-shares': openSharesModal(); break;
      default: break;
    }
  }
  function onHostChange(e) {
    var t = e.target;
    if (!t) return;
    if (t.matches && t.matches('input[data-bhf="sel-row"]')) {
      var path = t.getAttribute('data-path') || '';
      toggleCheckbox(path, !!t.checked);
      return;
    }
    if (t.id === 'selAll') selectAllShown(!!t.checked);
  }
  function onHostInput(e) {
    var t = e.target;
    if (t && t.id === 'bhf-search') {
      S.search = t.value;
      renderTableRegion();
    }
  }
  function onHostKeydown(e) {
    var t = e.target;
    if (!t || !t.closest) return;
    if (t.classList && t.classList.contains('frow')) {
      if (e.key === 'Enter') {
        e.preventDefault();
        var entry = findEntry(t.getAttribute('data-path') || '');
        if (!entry) return;
        if (entry.is_dir) navigate(entry.path);
        else handleRowClick(entry, e);
        return;
      }
      if (e.key === ' ') {
        e.preventDefault();
        var p = t.getAttribute('data-path') || '';
        toggleCheckbox(p, !S.selected.has(p));
        return;
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
        var rows = Array.prototype.slice.call(S.host.querySelectorAll('tr.frow'));
        var idx = rows.indexOf(t);
        if (idx < 0) return;
        var next = idx;
        if (e.key === 'ArrowDown') next = Math.min(rows.length - 1, idx + 1);
        else if (e.key === 'ArrowUp') next = Math.max(0, idx - 1);
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = rows.length - 1;
        if (rows[next]) {
          e.preventDefault();
          rows[next].focus();
        }
      }
    }
  }
  function onHostDblClick(e) {
    var tr = e.target && e.target.closest ? e.target.closest('tr.frow') : null;
    if (!tr) return;
    var actionEl = e.target.closest('[data-bhf]');
    if (actionEl && actionEl !== tr) return;
    var entry = findEntry(tr.getAttribute('data-path') || '');
    if (!entry) return;
    if (entry.is_dir) navigate(entry.path);
    else if (S.viewer && S.viewer.path === entry.path) { S.sheetOpen = true; renderPreview(); }
  }
  function onDocKeydown(e) {
    if (!isMounted()) return;
    if (e.key === 'Escape') {
      if (hasOurModal()) return;
      var mr = document.getElementById('modalRoot');
      if (mr && !mr.hidden && mr.children.length) return;
      var ae = document.activeElement;
      var inFiles = !ae || ae === document.body || (ae.closest && (ae.closest('#view') || ae.closest('#previewRoot')));
      if (!inFiles) return;
      if (S.sheetOpen) { e.preventDefault(); closeSheet(); return; }
      if (S.inspector) { e.preventDefault(); closeInspector(); return; }
      if (S.tree && isNarrow()) { e.preventDefault(); S.tree = false; paint(); focusToolbarTreeBtn(); return; }
    }
    if ((e.ctrlKey || e.metaKey) && String(e.key).toLowerCase() === 's') {
      if (S.sheetOpen && S.viewer && S.viewer.kind === 'text' && S.viewer.editing) {
        e.preventDefault();
        saveViewer();
      }
    }
  }
  function onUploadChange(e) {
    var input = e.target;
    if (!input || input.id !== 'uploadInput') return;
    var files = Array.prototype.slice.call(input.files || []);
    input.value = '';
    if (!files.length) return;
    var dir = S.uploadDir;
    var share = S.uploadShare;
    uploadFiles(files, dir, share);
  }

  /* ---------- Loading: spaces, listings, shares ---------- */
  async function bootstrap(bootOpts) {
    bootOpts = bootOpts || {};
    var token = ++S.initToken;
    S.loadingSpaces = true;
    if (!S.spacesLoaded) {
      S.fatalError = null;
      paint();
    }
    var r = await api('GET', '/api/filebrowser/spaces-defs');
    if (token !== S.initToken || !isMounted()) return;
    S.loadingSpaces = false;
    if (!r.ok) {
      if (!S.spacesLoaded) {
        S.fatalError = errText(r);
        paint();
        return;
      }
      if (!bootOpts.silent) toast('Could not refresh spaces: ' + errText(r), 'warn');
      if (!S.spaces.length) { paint(); replaceFilesRoute(); return; }
    } else {
      var shares = (r.data && Array.isArray(r.data.shares)) ? r.data.shares : [];
      S.spaces = shares;
      S.spacesLoaded = true;
      S.fatalError = null;
      if (!shares.length) {
        S.shareId = '';
        S.path = '';
        S.entries = [];
        S.entriesPath = '';
        S.listing = false;
        S.listingError = null;
        S.selected.clear();
        S.inspector = null;
        S.viewer = null;
        S.sheetOpen = false;
        S.search = '';
        S.uploading = false;
        S.upload = null;
        S.uploadDir = '';
        S.uploadShare = '';
        paint();
        loadActiveShares();
        replaceFilesRoute();
        return;
      }
      var exists = false;
      for (var i = 0; i < shares.length; i++) if (spaceId(shares[i]) === S.shareId) { exists = true; break; }
      if (!exists) resetLocation(spaceId(shares[0]), '');
    }
    S.treeOpen[treeKey(S.shareId, '')] = true;
    markAncestorsOpen(S.shareId, S.path);
    loadActiveShares();
    await loadListing();
    if (token !== S.initToken || !isMounted()) return;
    ensureTreePath(S.shareId, S.path);
    replaceFilesRoute();
  }
  function resetLocation(shareId, path) {
    S.shareId = shareId || '';
    S.path = normRel(path);
    S.selected.clear();
    S.inspector = null;
    S.viewer = null;
    S.sheetOpen = false;
    S.search = '';
    S.entries = [];
    S.entriesPath = '';
    S.listingError = null;
    renderPreview(true);
  }
  function markAncestorsOpen(share, path) {
    var rel = normRel(path);
    var parts = rel ? rel.split('/').filter(Boolean) : [];
    var acc = '';
    S.treeOpen[treeKey(share, '')] = true;
    for (var i = 0; i < parts.length; i++) {
      acc = acc ? acc + '/' + parts[i] : parts[i];
      S.treeOpen[treeKey(share, acc)] = true;
    }
  }
  async function loadListing(opts) {
    opts = opts || {};
    var token = ++S.listingToken;
    var share = S.shareId;
    var path = S.path;
    var focusInfo = opts.preserveFocus ? captureFocus() : null;
    S.listing = true;
    S.listingError = null;
    if (!opts.started) paint();
    var r = await api('GET', apiUrl('/api/filebrowser/ls?path=' + encodeURIComponent(path), share));
    if (token !== S.listingToken || !isMounted()) return;
    S.listing = false;
    if (!r.ok) {
      if (path !== '' && !opts._retriedRoot && (r.status === 400 || r.status === 403 || r.status === 404)) {
        S.selected.clear();
        S.inspector = null;
        S.viewer = null;
        S.sheetOpen = false;
        S.search = '';
        S.entries = [];
        S.entriesPath = '';
        S.path = '';
        S.treeOpen[treeKey(share, '')] = true;
        invalidateTreePath(share, path);
        invalidateTreePath(share, dirname(path));
        invalidateTreePath(share, '');
        renderPreview(true);
        replaceFilesRoute();
        await loadListing({ _retriedRoot: true, preserveFocus: opts.preserveFocus });
        if (!isMounted() || S.shareId !== share) return;
        refreshOpenTreePaths(share, [path, dirname(path), '']);
        replaceFilesRoute();
        if (focusInfo) restoreFocus(focusInfo);
        return;
      }
      S.listingError = errText(r);
      paint();
      if (focusInfo) restoreFocus(focusInfo);
      return;
    }
    if (share !== S.shareId || path !== S.path) return;
    var entries = (r.data && Array.isArray(r.data.entries)) ? r.data.entries : [];
    S.entries = entries;
    S.entriesPath = path;
    S.treeCache[treeKey(share, path)] = entries;
    pruneAfterListing(share, path);
    paint();
    if (!opts.silent) ensureTreePath(share, path);
    if (focusInfo) restoreFocus(focusInfo);
  }
  function pruneAfterListing(share, path) {
    var valid = {};
    for (var i = 0; i < S.entries.length; i++) valid[S.entries[i].path] = true;
    Array.from(S.selected).forEach(function (p) { if (!valid[p]) S.selected.delete(p); });
    if (S.inspector && !valid[S.inspector]) S.inspector = null;
    if (S.viewer) {
      var vp = S.viewer.path;
      if (dirname(vp) === path && !valid[vp]) {
        S.viewer = null;
        S.sheetOpen = false;
      }
    }
    if (S.inspector && !S.selected.has(S.inspector)) S.inspector = null;
  }
  async function loadActiveShares() {
    var token = ++S.sharesToken;
    var r = await api('GET', '/api/filebrowser/shares');
    if (token !== S.sharesToken || !isMounted()) return;
    if (!r.ok) {
      S.sharesLoaded = true;
      S.sharesError = errText(r);
      refreshTreeShares();
      return;
    }
    applyActiveShares(r.data && r.data.shares);
  }
  function applyActiveShares(shares) {
    S.activeShares = Array.isArray(shares) ? shares : [];
    S.sharesLoaded = true;
    S.sharesError = null;
    refreshTreeShares();
  }
  async function loadTreeDir(share, path) {
    path = normRel(path);
    var key = treeKey(share, path);
    if (Object.prototype.hasOwnProperty.call(S.treeCache, key)) return;
    if (S.treeLoading[key]) return;
    if (share === S.shareId && path === S.path && path === S.entriesPath && !S.listingError && S.entries.length) {
      S.treeCache[key] = S.entries;
      return;
    }
    var seq = (S.treeReqSeq[key] || 0) + 1;
    S.treeReqSeq[key] = seq;
    S.treeLoading[key] = true;
    refreshTree();
    var r = await api('GET', apiUrl('/api/filebrowser/ls?path=' + encodeURIComponent(path), share));
    if (seq !== S.treeReqSeq[key]) return;
    delete S.treeLoading[key];
    if (!isMounted()) return;
    if (r.ok && r.data && Array.isArray(r.data.entries)) S.treeCache[key] = r.data.entries;
    else S.treeCache[key] = [];
    refreshTree();
  }
  function invalidateTreePath(share, path) {
    var key = treeKey(share, normRel(path));
    delete S.treeCache[key];
    S.treeReqSeq[key] = (S.treeReqSeq[key] || 0) + 1;
    delete S.treeLoading[key];
  }
  function refreshOpenTreePaths(share, paths) {
    if (!isMounted() || !Array.isArray(paths)) return;
    var seen = {};
    for (var i = 0; i < paths.length; i++) {
      var p = normRel(paths[i]);
      var key = treeKey(share, p);
      if (seen[key]) continue;
      seen[key] = true;
      if (!S.treeOpen[key]) continue;
      if (p) {
        var parentKey = treeKey(share, dirname(p));
        if (Object.prototype.hasOwnProperty.call(S.treeCache, parentKey)) {
          var siblings = S.treeCache[parentKey] || [];
          var existsDir = false;
          for (var j = 0; j < siblings.length; j++) {
            if (siblings[j] && siblings[j].is_dir && normRel(siblings[j].path) === p) { existsDir = true; break; }
          }
          if (!existsDir) continue;
        }
      }
      try { loadTreeDir(share, p); } catch (_) {}
    }
  }
  function ensureTreePath(share, path) {
    var rel = normRel(path);
    var parts = rel ? rel.split('/').filter(Boolean) : [];
    var paths = [''];
    var acc = '';
    for (var i = 0; i < parts.length; i++) {
      acc = acc ? acc + '/' + parts[i] : parts[i];
      S.treeOpen[treeKey(share, '')] = true;
      S.treeOpen[treeKey(share, acc)] = true;
      paths.push(acc);
    }
    paths.forEach(function (p) { loadTreeDir(share, p); });
  }

  /* ---------- Navigation ---------- */
  async function confirmDiscard() {
    if (!S.viewer || !S.viewer.dirty) return true;
    if (typeof BH.confirm !== 'function') return true;
    var name = basename(S.viewer.path) || S.viewer.path;
    return await BH.confirm({
      title: 'Discard unsaved changes?',
      body: 'Your edits to ' + name + ' have not been saved.',
      confirmLabel: 'Discard',
      cancelLabel: 'Keep editing',
      danger: true
    });
  }
  async function navigate(path, shareOverride, navOpts) {
    navOpts = navOpts || {};
    var nextShare = shareOverride === undefined ? S.shareId : shareOverride;
    var nextPath = normRel(path);
    if (nextShare === S.shareId && nextPath === S.path) return true;
    if (!(await confirmDiscard())) return false;
    if (!isMounted()) return false;
    S.shareId = nextShare;
    S.path = nextPath;
    S.selected.clear();
    S.inspector = null;
    S.search = '';
    S.entries = [];
    S.entriesPath = '';
    S.listing = true;
    S.listingError = null;
    S.viewer = null;
    S.sheetOpen = false;
    S.treeOpen[treeKey(S.shareId, '')] = true;
    markAncestorsOpen(S.shareId, nextPath);
    if (isNarrow()) S.tree = false;
    renderPreview(true);
    if (!navOpts.fromRoute && typeof BH.pushRoute === 'function') {
      try { BH.pushRoute('files', { share: S.shareId, dir: S.path }); } catch (_) {}
    }
    paint({ resetScroll: true });
    ensureTreePath(S.shareId, nextPath);
    await loadListing({ started: true });
    if (isMounted()) focusFirstRow();
    return true;
  }
  function replaceFilesRoute() {
    if (typeof BH.replaceRoute !== 'function') return;
    if (!S.spacesLoaded) return;
    if (S.spaces.length && S.shareId && hasSpaceId(S.shareId)) {
      try { BH.replaceRoute('files', { share: S.shareId, dir: S.path }); } catch (_) {}
    } else if (!S.spaces.length) {
      try { BH.replaceRoute('files', {}); } catch (_) {}
    }
  }
  function restoreFilesRoute() {
    if (typeof BH.pushRoute !== 'function') return;
    if (!S.spacesLoaded) return;
    if (S.spaces.length && S.shareId && hasSpaceId(S.shareId)) {
      try { BH.pushRoute('files', { share: S.shareId, dir: S.path }); } catch (_) {}
    } else if (!S.spaces.length) {
      try { BH.pushRoute('files', {}); } catch (_) {}
    }
  }
  function applyRoute(opts) {
    if (!isMounted()) return Promise.resolve();
    opts = opts || {};
    if (!S.spacesLoaded) return Promise.resolve();
    if (!S.spaces.length) {
      replaceFilesRoute();
      return Promise.resolve();
    }
    var nextShare = (opts.share !== undefined && opts.share !== null && String(opts.share) !== '')
      ? String(opts.share)
      : S.shareId;
    var nextPath = opts.dir !== undefined && opts.dir !== null ? normRel(opts.dir) : '';
    if (!nextShare) nextShare = spaceId(S.spaces[0]);
    if (!hasSpaceId(nextShare)) {
      nextShare = spaceId(S.spaces[0]);
      nextPath = '';
    }
    return navigate(nextPath, nextShare, { fromRoute: true }).then(function (ok) {
      if (!isMounted()) return;
      if (ok) replaceFilesRoute();
      else restoreFilesRoute();
    }, function () {});
  }
  function focusFirstRow() {
    if (!S.host) return;
    var row = S.host.querySelector('tr.frow');
    if (row) { try { row.focus({ preventScroll: true }); } catch (_) {} }
  }
  function rowEl(path) {
    if (!S.host) return null;
    var rows = S.host.querySelectorAll('tr.frow');
    for (var i = 0; i < rows.length; i++) if (rows[i].getAttribute('data-path') === path) return rows[i];
    return null;
  }
  function focusRow(path) {
    var r = rowEl(path);
    if (r) { try { r.focus({ preventScroll: true }); } catch (_) {} }
  }
  function focusCheckbox(path) {
    if (!S.host) return;
    var cbs = S.host.querySelectorAll('input[data-bhf="sel-row"]');
    for (var i = 0; i < cbs.length; i++) {
      if (cbs[i].getAttribute('data-path') === path) {
        try { cbs[i].focus({ preventScroll: true }); } catch (_) {}
        return;
      }
    }
  }
  function focusToolbarTreeBtn() {
    var b = document.getElementById('bhf-tree-btn');
    if (b) { try { b.focus({ preventScroll: true }); } catch (_) {} }
  }
  function focusToolbarTreeBtnOrActive() {
    if (S.tree && isNarrow() && S.host) {
      var active = S.host.querySelector('.tree-row.active .tl') || S.host.querySelector('.tree-row .tl');
      if (active) { try { active.focus({ preventScroll: true }); } catch (_) {} return; }
    }
    focusToolbarTreeBtn();
  }
  function captureFocus() {
    var ae = document.activeElement;
    if (!ae || ae === document.body || ae === document.documentElement) return null;
    var host = S.host;
    var pr = document.getElementById('previewRoot');
    var inHost = !!(host && host.contains && host.contains(ae));
    var inPreview = !!(pr && pr.contains && pr.contains(ae));
    if (!inHost && !inPreview) return null;
    var info = {
      id: ae.id || '',
      bhf: ae.getAttribute ? (ae.getAttribute('data-bhf') || '') : '',
      path: ae.getAttribute ? (ae.getAttribute('data-path') || '') : '',
      share: ae.getAttribute ? (ae.getAttribute('data-share') || '') : '',
      field: ae.getAttribute ? (ae.getAttribute('data-field') || '') : '',
      token: ae.getAttribute ? (ae.getAttribute('data-token') || '') : '',
      tag: ae.tagName || ''
    };
    if (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA') {
      try {
        if (typeof ae.selectionStart === 'number') {
          info.selStart = ae.selectionStart;
          info.selEnd = ae.selectionEnd;
        }
      } catch (_) {}
    }
    return info;
  }
  function restoreFocus(info) {
    if (!info) return;
    var ae = document.activeElement;
    if (ae && ae !== document.body && ae !== document.documentElement && document.contains(ae)) return;
    var el = null;
    if (info.id) {
      try { el = document.getElementById(info.id); } catch (_) { el = null; }
    }
    if (!el && info.bhf) {
      var nodes = document.querySelectorAll('[data-bhf]');
      for (var i = 0; i < nodes.length; i++) {
        var n = nodes[i];
        if ((n.getAttribute('data-bhf') || '') !== info.bhf) continue;
        if (info.path && (n.getAttribute('data-path') || '') !== info.path) continue;
        if (info.share && (n.getAttribute('data-share') || '') !== info.share) continue;
        if (info.field && (n.getAttribute('data-field') || '') !== info.field) continue;
        if (info.token && (n.getAttribute('data-token') || '') !== info.token) continue;
        el = n;
        break;
      }
    }
    if (!el || typeof el.focus !== 'function' || el.disabled) return;
    try { el.focus({ preventScroll: true }); } catch (_) { try { el.focus(); } catch (_) {} }
    if (info.selStart !== undefined && typeof el.setSelectionRange === 'function') {
      try { el.setSelectionRange(info.selStart, info.selEnd); } catch (_) {}
    }
  }

  /* ---------- Table data ---------- */
  function sortedView() {
    var all = S.entries.filter(function (e) { return S.dotfiles || String(e.name || '').charAt(0) !== '.'; });
    var hiddenDots = S.dotfiles ? 0 : S.entries.filter(function (e) { return String(e.name || '').charAt(0) === '.'; }).length;
    var q = S.search.trim().toLowerCase();
    var shown = q ? all.filter(function (e) { return String(e.name || '').toLowerCase().indexOf(q) !== -1; }) : all.slice();
    var field = S.sortField;
    var asc = S.sortAsc ? 1 : -1;
    shown.sort(function (a, b) {
      var ad = !!a.is_dir, bd = !!b.is_dir;
      if (ad !== bd) return ad ? -1 : 1;
      var cmp = 0;
      if (field === 'size') cmp = entrySize(a) - entrySize(b);
      else if (field === 'mtime') cmp = mtimeMs(a) - mtimeMs(b);
      else cmp = String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' });
      if (cmp === 0) cmp = String(a.name || '').localeCompare(String(b.name || ''));
      return cmp * asc;
    });
    return { all: all, shown: shown, hiddenDots: hiddenDots, q: q };
  }
  function selectedPaths() {
    return Array.from(S.selected).filter(function (p) { return !!findEntry(p); });
  }
  function selectedEntries() {
    return selectedPaths().map(findEntry).filter(Boolean);
  }

  /* ---------- Paint ---------- */
  function paint(opts) {
    opts = opts || {};
    var host = S.host;
    if (!host || !S.mounted || !host.isConnected) return;
    var prevMain = host.querySelector('.files-main');
    var prevTree = host.querySelector('.tree-scroll');
    var mainTop = prevMain ? prevMain.scrollTop : 0;
    var treeTop = prevTree ? prevTree.scrollTop : 0;
    var viewTop = host.scrollTop;

    if (!S.spacesLoaded) {
      if (S.fatalError) host.innerHTML = errorStateHtml();
      else host.innerHTML = loadingStateHtml();
      var pr0 = document.getElementById('previewRoot');
      if (pr0) pr0.innerHTML = '';
      return;
    }
    if (!S.spaces.length) {
      host.innerHTML = noSharesStateHtml();
      var pr1 = document.getElementById('previewRoot');
      if (pr1) pr1.innerHTML = '';
      return;
    }

    var wrapClass = 'files-wrap' + (S.animated ? '' : ' view-enter');
    host.innerHTML = '<div class="' + wrapClass + '"><div class="files-layout' +
      (S.tree ? ' tree-open' : ' tree-collapsed') + '">' +
      treePaneHtml() +
      '<section class="files-main" aria-label="Files in ' + esc(displayPath(S.path)) + '">' +
        toolbarHtml() +
        tableHtml() +
        footHtml() +
      '</section>' +
      inspectorHtml() +
      '</div></div>';
    S.animated = true;
    var newMain = host.querySelector('.files-main');
    if (newMain) newMain.scrollTop = opts.resetScroll ? 0 : mainTop;
    var newTree = host.querySelector('.tree-scroll');
    if (newTree) newTree.scrollTop = treeTop;
    host.scrollTop = opts.resetScroll ? 0 : viewTop;
    syncHeaderCheckbox();
    renderPreview();
  }
  function loadingStateHtml() {
    return '<div class="files-wrap"><div class="files-main"><div class="empty" style="padding:80px 14px">' +
      '<span class="bhf-spinner" aria-hidden="true"></span>' +
      '<b>Loading files…</b><span>Reading spaces and permissions.</span>' +
      '</div></div></div>';
  }
  function errorStateHtml() {
    return '<div class="files-wrap"><div class="files-main"><div class="empty" style="padding:70px 14px">' +
      icon('alert') +
      '<b>Could not load Files.</b>' +
      '<span>' + esc(S.fatalError || 'The file browser is unavailable.') + '</span>' +
      '<div class="row">' +
        '<button class="btn btn-primary sm" type="button" data-bhf="retry-init">' + icon('refresh') + 'Retry</button>' +
      '</div>' +
      '</div></div></div>';
  }
  function noSharesStateHtml() {
    var acts = '<button class="btn btn-secondary sm" type="button" data-bhf="retry-init">' + icon('refresh') + 'Refresh</button>';
    if (isAdmin()) {
      acts += '<button class="btn btn-primary sm" type="button" data-bhf="open-setup">' + icon('settings') + 'Open Setup</button>';
    }
    return '<div class="files-wrap"><div class="files-main"><div class="empty" style="padding:70px 14px">' +
      icon('files') +
      '<b>No shares configured.</b>' +
      '<span>Create or adopt a share in Setup/Settings.</span>' +
      '<div class="row">' + acts + '</div>' +
      '</div></div></div>';
  }
  function treePaneHtml() {
    var closeBtn = isNarrow()
      ? '<button class="icon-btn" type="button" data-bhf="toggle-tree" aria-label="Close folder tree" title="Close folder tree">' + icon('x') + '</button>'
      : '';
    var scrim = (S.tree && isNarrow())
      ? '<button class="tree-scrim" type="button" data-bhf="toggle-tree" aria-label="Close folder tree" tabindex="-1"></button>'
      : '';
    return '<aside class="tree" aria-label="Folder tree">' +
      '<div class="tree-head"><span class="cap">Folders</span>' + closeBtn + '</div>' +
      '<div class="tree-scroll" id="bhf-tree-scroll">' + treeHtml() + '</div>' +
      treeSharesHtml() +
      '</aside>' + scrim;
  }
  function treeHtml() {
    var html = '';
    for (var i = 0; i < S.spaces.length; i++) {
      var sh = S.spaces[i];
      var sid = spaceId(sh);
      html += treeRootRow(sid, sh.name || sid || 'Space');
    }
    return html || '<div class="tree-empty">No shares available.</div>';
  }
  function treeRootRow(share, label) {
    var key = treeKey(share, '');
    var expanded = !!S.treeOpen[key];
    var active = share === S.shareId && S.path === '';
    var shareAttr = ' data-share="' + esc(share) + '"';
    var html = '<div class="tree-row' + (active ? ' active' : '') + '" style="--d:0">' +
      '<button class="tw" type="button" data-bhf="tree-toggle"' + shareAttr + ' data-path="" aria-expanded="' + expanded + '" aria-label="' + (expanded ? 'Collapse ' : 'Expand ') + esc(label) + '">' + icon('chevR') + '</button>' +
      '<button class="tl" type="button" data-bhf="tree-go"' + shareAttr + ' data-path=""' + (active ? ' aria-current="true"' : '') + '>' +
        icon('files') + '<span>' + esc(label) + '</span>' +
      '</button></div>';
    if (expanded) html += treeChildrenHtml(share, '', 1);
    return html;
  }
  function treeChildrenHtml(share, parentPath, depth) {
    var key = treeKey(share, parentPath);
    var loading = !!S.treeLoading[key];
    var cached = Object.prototype.hasOwnProperty.call(S.treeCache, key);
    var pad = 'padding-left:' + (16 + depth * 13) + 'px';
    if (!cached) {
      if (loading) return '<div class="tree-empty" style="' + pad + '">Loading folders…</div>';
      return '';
    }
    var dirs = (S.treeCache[key] || []).filter(function (e) {
      return e && e.is_dir && (S.dotfiles || String(e.name || '').charAt(0) !== '.');
    });
    dirs.sort(function (a, b) { return String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }); });
    if (!dirs.length) return '<div class="tree-empty" style="' + pad + '">No folders</div>';
    var html = '';
    for (var i = 0; i < dirs.length; i++) {
      var e = dirs[i];
      var p = e.path;
      var k = treeKey(share, p);
      var expanded = !!S.treeOpen[k];
      var active = share === S.shareId && p === S.path;
      var shareAttr = ' data-share="' + esc(share) + '"';
      html += '<div class="tree-row' + (active ? ' active' : '') + '" style="--d:' + depth + '">' +
        '<button class="tw" type="button" data-bhf="tree-toggle"' + shareAttr + ' data-path="' + esc(p) + '" aria-expanded="' + expanded + '" aria-label="' + (expanded ? 'Collapse ' : 'Expand ') + esc(e.name) + '">' + icon('chevR') + '</button>' +
        '<button class="tl" type="button" data-bhf="tree-go"' + shareAttr + ' data-path="' + esc(p) + '"' + (active ? ' aria-current="true"' : '') + '>' +
          icon('files') + '<span>' + esc(e.name) + '</span>' +
        '</button></div>';
      if (expanded) html += treeChildrenHtml(share, p, depth + 1);
    }
    return html;
  }
  function treeSharesHtml() {
    var act = S.activeShares || [];
    var html = '<div class="tree-shares" id="bhf-tree-shares"><div class="tree-cap"><span class="cap">Shares</span>' +
      '<span class="mono" style="font-size:10.5px;color:var(--t3)">' + (S.sharesLoaded ? act.length + ' active' : '…') + '</span></div>';
    if (S.sharesError) {
      html += '<div class="tree-empty">Shares unavailable.</div>';
    } else if (!S.sharesLoaded) {
      html += '<div class="tree-empty">Loading shares…</div>';
    } else if (!act.length) {
      html += '<div class="tree-empty">No active shares.</div>';
    } else {
      var shown = act.slice(0, 6);
      for (var i = 0; i < shown.length; i++) {
        var s = shown[i];
        var locked = !!s.password_protected;
        var name = s.name || basename(s.path || s.prefix || '') || String(s.token || '').slice(0, 8);
        var meta = (locked ? 'password' : 'public') + ' · ' + (Number(s.download_count) || 0) + ' dl' +
          (s.expires_ms ? ' · ' + fmtDate(s.expires_ms) : '');
        html += '<button class="share-row' + (locked ? ' locked' : '') + '" type="button" data-bhf="open-shares" title="' + esc(s.path || s.prefix || name) + '">' +
          icon(locked ? 'lock' : 'globe') +
          '<span class="sr-t"><span class="sr-n">' + esc(name) + '</span><span class="sr-m">' + esc(meta) + '</span></span>' +
          '</button>';
      }
      if (act.length > shown.length) {
        html += '<button class="link" type="button" data-bhf="open-shares" style="text-align:left;margin-top:4px">View all ' + act.length + ' shares</button>';
      }
    }
    html += '</div>';
    return html;
  }
  function refreshTree() {
    var el = document.getElementById('bhf-tree-scroll');
    if (!el) return;
    var top = el.scrollTop;
    el.innerHTML = treeHtml();
    el.scrollTop = top;
  }
  function refreshTreeShares() {
    var el = document.getElementById('bhf-tree-shares');
    if (!el) return;
    el.outerHTML = treeSharesHtml();
  }
  function handleTreeToggle(el) {
    var share = el.getAttribute('data-share') || '';
    var path = normRel(el.getAttribute('data-path') || '');
    var key = treeKey(share, path);
    var opening = !S.treeOpen[key];
    if (opening) S.treeOpen[key] = true;
    else delete S.treeOpen[key];
    refreshTree();
    focusTreeToggle(share, path);
    if (opening) {
      loadTreeDir(share, path).then(function () {
        if (!isMounted()) return;
        focusTreeToggle(share, path);
      });
    }
  }
  function focusTreeToggle(share, path) {
    if (!S.host) return;
    var ones = S.host.querySelectorAll('#bhf-tree-scroll button[data-bhf="tree-toggle"]');
    for (var i = 0; i < ones.length; i++) {
      if ((ones[i].getAttribute('data-share') || '') === share && normRel(ones[i].getAttribute('data-path') || '') === path) {
        try { ones[i].focus({ preventScroll: true }); } catch (_) {}
        return;
      }
    }
  }
  function handleTreeGo(el) {
    var share = el.getAttribute('data-share') || '';
    var path = normRel(el.getAttribute('data-path') || '');
    if (share === S.shareId) navigate(path);
    else navigate(path, share);
  }

  function crumbsHtml() {
    var parts = normRel(S.path) ? normRel(S.path).split('/').filter(Boolean) : [];
    var out = [];
    if (!parts.length) {
      out.push('<span class="crumb cur" aria-current="location">' + esc(rootLabel()) + '</span>');
    } else {
      out.push('<button class="crumb" type="button" data-bhf="crumb" data-path="">' + esc(rootLabel()) + '</button>');
      var acc = '';
      for (var i = 0; i < parts.length; i++) {
        acc = acc ? acc + '/' + parts[i] : parts[i];
        out.push('<span class="csep" aria-hidden="true">/</span>');
        if (i === parts.length - 1) out.push('<span class="crumb cur" aria-current="location">' + esc(parts[i]) + '</span>');
        else out.push('<button class="crumb" type="button" data-bhf="crumb" data-path="' + esc(acc) + '">' + esc(parts[i]) + '</button>');
      }
    }
    var inner = out.join('');
    if (!canWritePath(S.path)) {
      inner += '<span class="pill locked" title="You have read-only access here">' + icon('lock') + 'read-only</span>';
    }
    return '<nav class="crumbs" aria-label="Current path" title="' + esc(displayPath(S.path)) + '">' + inner + '</nav>';
  }
  function toolbarHtml() {
    var search = '<div class="search bhf-search">' +
      '<label class="sr" for="bhf-search">Filter files in current folder</label>' +
      icon('search') +
      '<input id="bhf-search" data-bhf="search" type="search" value="' + esc(S.search) + '" placeholder="Filter ' + esc(rootLabel()) + '…" autocomplete="off" spellcheck="false">' +
      '</div>';
    var actions = '';
    var selEntries = selectedEntries();
    if (S.selected.size > 1) {
      var selBytes = selEntries.reduce(function (sum, e) { return sum + entrySize(e); }, 0);
      var allWritable = selEntries.length > 0 && selEntries.every(function (e) { return canWritePath(e.path); });
      actions = '<div class="selbar" role="status" aria-live="polite">' +
        '<span class="sel-count"><b class="mono">' + S.selected.size + '</b> selected · <span class="mono">' + esc(fmtBytes(selBytes)) + '</span></span>' +
        '<button class="btn btn-primary sm" type="button" data-bhf="sel-download">' + icon('download') + 'Download</button>' +
        '<button class="btn btn-danger sm" type="button" data-bhf="sel-delete"' + (allWritable ? '' : ' disabled title="You do not have write access to some selected items"') + '>' + icon('trash') + 'Delete</button>' +
        '<button class="btn btn-ghost sm" type="button" data-bhf="sel-clear">Clear</button>' +
        '</div>';
    } else {
      if (canWritePath(S.path)) {
        actions += '<button class="btn btn-primary" type="button" data-bhf="upload"' + (S.uploading ? ' disabled' : '') + '>' + icon('upload') + 'Upload</button>';
        actions += '<button class="btn btn-secondary" type="button" data-bhf="new-folder">' + icon('plus') + 'New folder</button>';
      }
      if (canShareTarget(S.path)) {
        actions += '<button class="btn btn-secondary" type="button" data-bhf="share-current" title="' + esc(S.path ? 'Share or manage local access for this folder' : 'Share or manage local access for this share') + '">' + icon('share') + 'Share</button>';
      }
      actions += '<button class="icon-btn" type="button" id="bhf-dotfiles" data-bhf="toggle-dotfiles" aria-pressed="' + (S.dotfiles ? 'true' : 'false') + '" aria-label="' + (S.dotfiles ? 'Hide dotfiles' : 'Show dotfiles') + '" title="' + (S.dotfiles ? 'Hide dotfiles' : 'Show dotfiles') + '">' + icon(S.dotfiles ? 'eye' : 'eyeOff') + '</button>';
      actions += '<button class="icon-btn" type="button" data-bhf="files-menu" aria-haspopup="menu" aria-label="More file actions" title="More actions">' + icon('more') + '</button>';
    }
    return '<div class="toolbar">' +
      '<button class="icon-btn" type="button" id="bhf-tree-btn" data-bhf="toggle-tree" aria-pressed="' + (S.tree ? 'true' : 'false') + '" aria-label="Show or hide folder tree" title="Toggle folder tree">' + icon('list') + '</button>' +
      crumbsHtml() +
      '<div class="tb-spacer"></div>' +
      '<div class="tb-acts">' + search + actions + '</div>' +
      '</div>';
  }
  function sortTh(field, label, cls) {
    var active = S.sortField === field;
    var aria = active ? ' aria-sort="' + (S.sortAsc ? 'ascending' : 'descending') + '"' : '';
    var arr = active ? ' <span class="arr" aria-hidden="true">' + (S.sortAsc ? '↑' : '↓') + '</span>' : '';
    return '<th' + (cls ? ' class="' + cls + '"' : '') + aria + '>' +
      '<button class="bhf-sort" type="button" data-bhf="sort" data-field="' + field + '">' + label + arr + '</button></th>';
  }
  function tableHtml() {
    var body;
    var colspan = 6;
    var d = sortedView();
    if (S.listing && !S.entries.length) {
      body = '<tr><td colspan="' + colspan + '" style="padding:0;border:0"><div class="empty">' +
        '<span class="bhf-spinner" aria-hidden="true"></span><b>Loading folder…</b></div></td></tr>';
    } else if (S.listingError && !S.entries.length) {
      body = '<tr><td colspan="' + colspan + '" style="padding:0;border:0"><div class="empty">' +
        icon('alert') + '<b>Could not load this folder.</b><span>' + esc(S.listingError) + '</span>' +
        '<div class="row"><button class="btn btn-secondary sm" type="button" data-bhf="retry-listing">' + icon('refresh') + 'Retry</button></div>' +
        '</div></td></tr>';
    } else if (!S.entries.length) {
      var emptyActs = canWritePath(S.path)
        ? '<div class="row"><button class="btn btn-primary sm" type="button" data-bhf="upload">' + icon('upload') + 'Upload</button>' +
          '<button class="btn btn-secondary sm" type="button" data-bhf="new-folder">' + icon('plus') + 'New folder</button></div>'
        : '';
      body = '<tr><td colspan="' + colspan + '" style="padding:0;border:0"><div class="empty">' +
        icon('files') +
        '<b>This folder is empty.</b><span>' + (canWritePath(S.path) ? 'Upload files or create a folder to get started.' : 'Nothing has been placed here yet.') + '</span>' +
        emptyActs + '</div></td></tr>';
    } else if (!d.shown.length) {
      var noMatchActs = '<button class="btn btn-secondary sm" type="button" data-bhf="clear-search">Clear filter</button>' +
        (d.hiddenDots ? '<button class="btn btn-secondary sm" type="button" data-bhf="toggle-dotfiles">Show dotfiles</button>' : '');
      body = '<tr><td colspan="' + colspan + '" style="padding:0;border:0"><div class="empty">' +
        icon('search') +
        '<b>No files match “' + esc(S.search.trim()) + '”.</b>' +
        '<span>' + (d.hiddenDots ? d.hiddenDots + ' dotfile' + (d.hiddenDots === 1 ? '' : 's') + ' hidden by the filter. ' : '') + 'Try another name.</span>' +
        '<div class="row">' + noMatchActs + '</div>' +
        '</div></td></tr>';
    } else {
      body = d.shown.map(fileRowHtml).join('');
    }
    var head = '<thead><tr>' +
      '<th><input class="cb" type="checkbox" id="selAll" data-bhf="sel-all" aria-label="Select all items shown"></th>' +
      sortTh('name', 'Name') +
      sortTh('size', 'Size', 'num') +
      '<th class="hide-sm">Contents</th>' +
      sortTh('mtime', 'Modified', 'num hide-sm') +
      '<th class="row-acts" aria-label="Actions"></th>' +
      '</tr></thead>';
    return '<div class="tbl-wrap" id="bhf-table-wrap"><table class="lg">' + head + '<tbody>' + body + '</tbody></table></div>';
  }
  function fileRowHtml(e) {
    var sel = S.selected.has(e.path);
    var isDir = !!e.is_dir;
    var dot = String(e.name || '').charAt(0) === '.';
    var ms = mtimeMs(e);
    var pills = '';
    if (shareForPath(e.path)) pills += '<span class="pill share" title="Active share link">' + icon('share') + 'shared</span>';
    if (dot) pills += '<span class="pill">dotfile</span>';
    var nameEl = isDir
      ? '<button class="fname dir" type="button" data-bhf="enter-dir" data-path="' + esc(e.path) + '" title="Open folder">' + icon('files') + '<span>' + esc(e.name) + '</span></button>'
      : '<span class="fname">' + icon(dot ? 'lock' : 'file') + '<span class="tip">' + esc(e.name) + '</span></span>';
    var contents = isDir ? dirContentsLabel(e) : fileTypeLabel(e);
    return '<tr class="r frow' + (sel ? ' sel' : '') + '" tabindex="0" data-bhf="row" data-path="' + esc(e.path) + '">' +
      '<td><input class="cb" type="checkbox" data-bhf="sel-row" data-path="' + esc(e.path) + '" aria-label="' + (sel ? 'Deselect ' : 'Select ') + esc(e.name) + '"' + (sel ? ' checked' : '') + '></td>' +
      '<td>' + nameEl + (pills ? ' ' + pills : '') + '</td>' +
      '<td class="num mono">' + esc(sizeText(e)) + '</td>' +
      '<td class="hide-sm">' + esc(contents) + '</td>' +
      '<td class="num mono hide-sm" title="' + (ms ? esc(fullStamp(ms)) : '') + '">' + esc(ms ? fmtDate(ms) : '—') + '</td>' +
      '<td class="row-acts"><button class="icon-btn" type="button" data-bhf="row-menu" data-path="' + esc(e.path) + '" aria-haspopup="menu" aria-label="Actions for ' + esc(e.name) + '" title="Actions">' + icon('more') + '</button></td>' +
      '</tr>';
  }
  function footHtml() {
    var d = sortedView();
    var nd = d.all.filter(function (e) { return !!e.is_dir; }).length;
    var nf = d.all.length - nd;
    var total = d.all.reduce(function (sum, e) { return sum + entrySize(e); }, 0);
    var left;
    if (d.q) {
      left = '<span class="mono">' + d.shown.length + '</span> of ' + d.all.length + ' item' + (d.all.length === 1 ? '' : 's');
    } else {
      left = '<span class="mono">' + d.all.length + '</span> item' + (d.all.length === 1 ? '' : 's');
      if (nd) left += ' · ' + nd + ' folder' + (nd === 1 ? '' : 's');
      if (nf) left += ' · ' + nf + ' file' + (nf === 1 ? '' : 's');
      left += ' · ' + esc(fmtBytes(total));
    }
    var right = '';
    if (d.hiddenDots) right = d.hiddenDots + ' dotfile' + (d.hiddenDots === 1 ? '' : 's') + ' hidden';
    else if (S.dotfiles && S.entries.some(function (e) { return String(e.name || '').charAt(0) === '.'; })) right = 'dotfiles shown';
    var status = S.upload ? uploadStatusText() : '';
    return '<div class="tbl-foot" id="bhf-foot"><span>' + left + '</span><span class="r">' +
      (right ? '<span>' + esc(right) + '</span>' : '') +
      '<span id="bhf-foot-status" class="bhf-foot-status">' + esc(status) + '</span>' +
      '</span></div>';
  }
  function uploadStatusText() {
    if (!S.upload) return '';
    var done = Math.min(S.upload.total, (S.upload.done || 0) + 1);
    return 'Uploading ' + (S.upload.name || 'file') + ' (' + done + '/' + S.upload.total + ')…';
  }
  function updateFootStatus() {
    var el = document.getElementById('bhf-foot-status');
    if (el) el.textContent = S.upload ? uploadStatusText() : '';
  }
  function inspectorHtml() {
    if (!S.inspector) return '';
    var e = findEntry(S.inspector);
    if (!e) return '';
    var isDir = !!e.is_dir;
    var dot = String(e.name || '').charAt(0) === '.';
    var writable = canWritePath(e.path);
    var ms = mtimeMs(e);
    var shared = shareForPath(e.path);
    var kv = '<div><span class="k">Type</span><span class="v sans">' + esc(isDir ? 'Folder' : fileTypeLabel(e)) + '</span></div>' +
      '<div><span class="k">Size</span><span class="v">' + esc(sizeText(e)) + '</span></div>' +
      '<div><span class="k">Modified</span><span class="v">' + esc(ms ? fmtDate(ms) + ' ' + fmtTime(ms) : '—') + '</span></div>';
    if (isDir) kv += '<div><span class="k">Contains</span><span class="v sans">' + esc(dirContentsLabel(e)) + '</span></div>';
    kv += '<div><span class="k">Access</span><span class="v sans">' + (writable ? 'Read &amp; write' : 'Read only') + '</span></div>';
    if (shared) {
      kv += '<div><span class="k">Share</span><span class="v"><span class="pill ' + (shared.password_protected ? 'locked' : 'share') + '">' +
        icon(shared.password_protected ? 'lock' : 'globe') + (shared.password_protected ? 'password' : 'public') + '</span></span></div>';
    }
    var acts = '';
    if (isDir) {
      acts += '<button class="btn btn-primary sm" type="button" data-bhf="enter-dir" data-path="' + esc(e.path) + '">' + icon('files') + 'Open folder</button>';
    } else {
      acts += '<button class="btn btn-primary sm" type="button" data-bhf="preview-open" data-path="' + esc(e.path) + '">' + icon('eye') + 'Preview</button>';
      acts += '<button class="btn btn-secondary sm" type="button" data-bhf="download-one" data-path="' + esc(e.path) + '">' + icon('download') + 'Download</button>';
    }
    if (writable) {
      acts += '<button class="btn btn-ghost sm" type="button" data-bhf="share-one" data-path="' + esc(e.path) + '">' + icon('share') + 'Share</button>';
      acts += '<button class="btn btn-ghost sm" type="button" data-bhf="rename-one" data-path="' + esc(e.path) + '">' + icon('edit') + 'Rename</button>';
      acts += '<button class="btn btn-ghost sm danger" type="button" data-bhf="delete-one" data-path="' + esc(e.path) + '">' + icon('trash') + 'Delete</button>';
    }
    var hints = '';
    if (!writable) hints += '<p class="hint">Read-only access here. Write actions are hidden.</p>';
    if (dot && !S.dotfiles) hints += '<p class="hint">Hidden from listings until dotfiles are shown.</p>';
    if (shared) hints += '<p class="hint">An active share link points to this item. Manage it from Shares.</p>';
    return '<aside class="insp" aria-label="Inspector">' +
      '<div class="insp-head"><span class="cap">Inspector</span><button class="icon-btn" type="button" data-bhf="close-insp" aria-label="Close inspector" title="Close inspector (Esc)">' + icon('x') + '</button></div>' +
      '<div class="insp-body">' +
        '<div class="insp-title">' + icon(isDir ? 'files' : (dot ? 'lock' : 'file')) + '<span>' + esc(e.name) + '</span></div>' +
        '<div class="insp-path">' + esc(displayPath(e.path)) + '</div>' +
        '<div class="kv-list">' + kv + '</div>' +
        '<div class="insp-acts">' + acts + '</div>' +
        hints +
      '</div></aside>';
  }
  function syncHeaderCheckbox() {
    var sa = document.getElementById('selAll');
    if (!sa) return;
    var shown = sortedView().shown;
    var picked = 0;
    for (var i = 0; i < shown.length; i++) if (S.selected.has(shown[i].path)) picked++;
    sa.checked = shown.length > 0 && picked === shown.length;
    sa.indeterminate = picked > 0 && picked < shown.length;
  }
  function renderTableRegion() {
    if (!S.host || !S.mounted) return;
    var wrap = document.getElementById('bhf-table-wrap');
    if (wrap) wrap.outerHTML = tableHtml();
    var foot = document.getElementById('bhf-foot');
    if (foot) foot.outerHTML = footHtml();
    syncHeaderCheckbox();
  }

  /* ---------- Selection ---------- */
  function handleRowClick(entry, e) {
    if (!entry) return;
    if (e && (e.metaKey || e.ctrlKey)) {
      toggleCheckbox(entry.path, !S.selected.has(entry.path));
      return;
    }
    if (entry.is_dir) {
      S.selected.clear();
      S.selected.add(entry.path);
      S.inspector = entry.path;
      S.sheetOpen = false;
      paint();
      focusRow(entry.path);
      return;
    }
    if (S.viewer && S.viewer.dirty && S.viewer.path !== entry.path) {
      confirmDiscard().then(function (ok) {
        if (!ok || !isMounted()) return;
        selectFileEntry(entry);
      });
      return;
    }
    selectFileEntry(entry);
  }
  function selectFileEntry(entry) {
    S.selected.clear();
    S.selected.add(entry.path);
    S.inspector = entry.path;
    paint();
    focusRow(entry.path);
    openPreviewFor(entry);
  }
  function toggleCheckbox(path, checked) {
    if (checked) S.selected.add(path);
    else S.selected.delete(path);
    S.inspector = S.selected.size === 1 ? Array.from(S.selected)[0] : null;
    if (S.viewer && S.viewer.path === path && !checked) S.sheetOpen = false;
    paint();
    focusCheckbox(path);
  }
  function selectAllShown(checked) {
    var shown = sortedView().shown;
    for (var i = 0; i < shown.length; i++) {
      if (checked) S.selected.add(shown[i].path);
      else S.selected.delete(shown[i].path);
    }
    S.inspector = S.selected.size === 1 ? Array.from(S.selected)[0] : null;
    if (S.viewer) {
      var inShown = shown.some(function (e) { return e.path === S.viewer.path; });
      if (inShown && !S.selected.has(S.viewer.path)) S.sheetOpen = false;
    }
    paint();
    var sa = document.getElementById('selAll');
    if (sa) { try { sa.focus({ preventScroll: true }); } catch (_) {} }
  }
  function clearSelection() {
    S.selected.clear();
    S.inspector = null;
    S.sheetOpen = false;
    paint();
    focusFirstRow();
  }
  function clearInspector() {
    S.selected.clear();
    S.inspector = null;
    S.sheetOpen = false;
    paint();
    focusFirstRow();
  }
  function closeInspector() { clearInspector(); }

  /* ---------- Sorting / dotfiles / search / tree ---------- */
  function setSort(field) {
    if (!field) return;
    if (S.sortField === field) S.sortAsc = !S.sortAsc;
    else { S.sortField = field; S.sortAsc = true; }
    renderTableRegion();
    if (!S.host) return;
    var btns = S.host.querySelectorAll('button[data-bhf="sort"]');
    for (var i = 0; i < btns.length; i++) {
      if (btns[i].getAttribute('data-field') === field) {
        try { btns[i].focus({ preventScroll: true }); } catch (_) {}
        break;
      }
    }
  }
  function toggleDotfiles() {
    S.dotfiles = !S.dotfiles;
    paint();
    var b = document.getElementById('bhf-dotfiles');
    if (b) { try { b.focus({ preventScroll: true }); } catch (_) {} }
  }
  function clearSearch() {
    S.search = '';
    var inp = document.getElementById('bhf-search');
    if (inp) {
      inp.value = '';
      renderTableRegion();
      inp.focus();
    } else {
      paint();
    }
  }
  function toggleTreePane() {
    S.tree = !S.tree;
    paint();
    focusToolbarTreeBtnOrActive();
  }

  /* ---------- Preview / read / write ---------- */
  function viewerConflictData(r) {
    function check(o) {
      if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
      if (o.error === 'conflict' || 'current_hash' in o || 'code' in o) return o;
      return null;
    }
    if (!r) return null;
    var direct = check(r.data);
    if (direct) return direct;
    if (typeof r.data === 'string') {
      try { var p = check(JSON.parse(r.data)); if (p) return p; } catch (_) {}
    }
    if (typeof r.error === 'string') {
      try { var q = check(JSON.parse(r.error)); if (q) return q; } catch (_) {}
    }
    return null;
  }
  function viewerConflictCopy(c) {
    var code = c && c.code ? String(c.code) : '';
    if (code === 'binary_read_only') {
      return {
        title: 'The server file is not editable text.',
        detail: 'It is not valid UTF-8 text and cannot be overwritten. Reload to view it read-only.'
      };
    }
    if (code === 'file_deleted') {
      return {
        title: 'This file was deleted on the server.',
        detail: c && c.currentHash
          ? 'Your edits are still here. Reload the server state or overwrite to recreate the file.'
          : 'Your edits are still here. Reload to refresh the preview.'
      };
    }
    if (code === 'missing_base_hash') {
      return {
        title: 'This file already exists on the server.',
        detail: c.isBinary
          ? 'The server copy is not valid UTF-8 text and cannot be overwritten. Reload to view it read-only.'
          : 'Reload the server copy or overwrite it with your content.'
      };
    }
    if (code === 'hash_mismatch') {
      return {
        title: 'This file changed on the server.',
        detail: c.isBinary
          ? 'The server copy is not valid UTF-8 text and cannot be overwritten. Reload to view it read-only.'
          : 'Your edits are still here. Reload the server copy or overwrite it with your content.'
      };
    }
    return {
      title: 'This file changed on the server.',
      detail: c && c.isBinary
        ? 'The server copy is not valid UTF-8 text and cannot be overwritten. Reload to view it read-only.'
        : 'Your edits are still here. Reload the server copy or overwrite it with your content.'
    };
  }
  function viewerConflictHtml(v) {
    var c = v && v.conflict;
    if (!c) return '';
    var copy = viewerConflictCopy(c);
    var canOverwrite = !c.isBinary && !!c.currentHash && v.kind === 'text' && canWritePath(v.path);
    var busy = !!S.savingViewer;
    var acts = '';
    if (canOverwrite) {
      acts += '<button class="btn sm btn-primary" type="button" data-bhf="conflict-overwrite"' + (busy ? ' disabled' : '') + '>' + icon('check') + 'Overwrite</button>';
    }
    acts += '<button class="btn sm ' + (canOverwrite ? 'btn-secondary' : 'btn-primary') + '" type="button" data-bhf="conflict-reload"' + (busy ? ' disabled' : '') + '>' + icon('refresh') + 'Reload</button>';
    return '<div class="bhf-conflict" role="alert">' +
      icon('alert') +
      '<span class="bhf-conflict-copy"><b>' + esc(copy.title) + '</b> ' + esc(copy.detail) + '</span>' +
      '<span class="bhf-conflict-acts">' + acts + '</span>' +
      '</div>';
  }
  function viewerFromRead(entry, r) {
    var d = (r && r.ok && r.data && typeof r.data === 'object') ? r.data : null;
    var hash = d && typeof d.hash === 'string' ? d.hash : '';
    if (d && d.is_binary === true) {
      return {
        path: entry.path,
        name: entry.name,
        kind: 'binary',
        binary: true,
        is_binary: true,
        hash: hash,
        size: d.size,
        error: 'This file is not valid UTF-8 text and cannot be edited. Download it to view it locally.',
        conflict: null
      };
    }
    if (d && typeof d.content === 'string') {
      return {
        path: entry.path,
        name: entry.name,
        kind: 'text',
        content: d.content,
        original: d.content,
        hash: hash,
        is_binary: false,
        language: d.language || 'text',
        size: d.size,
        dirty: false,
        editing: false,
        saveError: null,
        conflict: null,
        error: null
      };
    }
    return {
      path: entry.path,
      name: entry.name,
      kind: 'binary',
      binary: !!(r && r.status === 400),
      is_binary: !!(r && r.status === 400),
      hash: hash,
      error: r ? errText(r) : 'Could not read file.',
      conflict: null
    };
  }
  function openPreviewFor(entry, forceReload) {
    if (!entry || entry.is_dir) return;
    if (!forceReload && S.viewer && S.viewer.path === entry.path) {
      if (S.sheetOpen || S.viewer.kind === 'text' || S.viewer.kind === 'image') {
        S.sheetOpen = true;
        renderPreview();
        return;
      }
    }
    var token = ++S.viewerToken;
    var ext = extOf(entry);
    S.sheetOpen = true;
    if (DOWNLOAD_ONLY_EXTS.has(ext)) {
      S.viewer = {
        path: entry.path,
        name: entry.name,
        kind: 'binary',
        binary: false,
        is_binary: false,
        hash: '',
        error: 'SVG files are not previewed inline. Download the file to view it.',
        conflict: null
      };
      renderPreview();
      return;
    }
    if (IMAGE_EXTS.has(ext)) {
      S.viewer = { path: entry.path, name: entry.name, kind: 'image', loading: false, error: null };
      renderPreview();
      return;
    }
    S.viewer = { path: entry.path, name: entry.name, kind: 'loading', loading: true, error: null };
    renderPreview();
    api('GET', apiUrl('/api/filebrowser/read?path=' + encodeURIComponent(entry.path))).then(function (r) {
      if (token !== S.viewerToken || !isMounted()) return;
      if (!S.viewer || S.viewer.path !== entry.path) return;
      S.viewer = viewerFromRead(entry, r);
      renderPreview();
    });
  }
  function renderPreview(force) {
    var root = document.getElementById('previewRoot');
    if (!root) return;
    if (!S.sheetOpen || !S.viewer) {
      root.innerHTML = '';
      return;
    }
    if (!force && S.viewer.kind === 'text' && S.viewer.editing && root.querySelector('#bhf-editor')) {
      return; // keep the live editor and its caret intact
    }
    var v = S.viewer;
    var conflictSig = v.conflict
      ? ['c', v.conflict.code || '', v.conflict.currentHash || '', v.conflict.isBinary ? 'b' : '', v.conflict.currentContent != null ? 't' : ''].join(':')
      : '';
    var sig = [v.path, v.kind, v.loading ? '1' : '0', v.editing ? '1' : '0', v.dirty ? '1' : '0', v.saveError || '', v.error || '', v.hash || '', v.is_binary ? 'b' : '', conflictSig].join('|');
    var existing = root.firstElementChild;
    if (!force && existing && existing.getAttribute && existing.getAttribute('data-bhf-sig') === sig) return;
    var name = basename(v.path) || v.name || 'file';
    var headIcon = v.kind === 'image' ? 'eye' : (v.kind === 'text' ? 'edit' : 'file');
    var pill = '';
    if (v.kind === 'text') pill = '<span class="pill">' + esc(v.language || 'text') + '</span>';
    else if (v.kind === 'image') pill = '<span class="pill">image</span>';
    else if (v.kind === 'binary') pill = '<span class="pill">' + (v.is_binary ? 'read-only' : (v.binary ? 'binary' : 'unavailable')) + '</span>';
    var editable = v.kind === 'text' && !v.is_binary && canWritePath(v.path);
    var editing = !!(v.kind === 'text' && v.editing && editable);
    var headActs = '';
    if (v.kind === 'text') {
      if (editing) {
        headActs += '<button class="btn btn-secondary sm" type="button" data-bhf="preview-cancel">Cancel</button>';
        headActs += '<button class="btn btn-primary sm" type="button" id="bhf-save-btn" data-bhf="preview-save"' + ((v.dirty && !v.conflict) ? '' : ' disabled') + '>Save</button>';
      } else if (editable) {
        headActs += '<button class="btn btn-secondary sm" type="button" data-bhf="preview-edit">' + icon('edit') + 'Edit</button>';
      }
      headActs += '<button class="tt" type="button" data-bhf="preview-copy">' + icon('copy', 'ico-inline') + 'Copy</button>';
    }
    headActs += '<button class="tt" type="button" data-bhf="preview-download">' + icon('download', 'ico-inline') + 'Download</button>';
    var body = '';
    if (v.kind === 'loading') {
      body = '<div class="empty" style="padding:28px 14px"><span class="bhf-spinner" aria-hidden="true"></span><b>Loading preview…</b></div>';
    } else if (v.kind === 'image') {
      var imgUrl = apiUrl('/api/filebrowser/preview?path=' + encodeURIComponent(v.path));
      body = '<div class="bhf-img-wrap"><img class="bhf-img" src="' + esc(imgUrl) + '" alt="' + esc(name) + '" loading="lazy"></div>';
    } else if (v.kind === 'text') {
      if (editing) {
        body = '<textarea class="bhf-editor" id="bhf-editor" spellcheck="false" autocapitalize="none" autocomplete="off" aria-label="Edit ' + esc(name) + '">' + esc(v.content || '') + '</textarea>';
      } else {
        body = '<pre class="preview-pre">' + esc(v.content || '') + '</pre>';
      }
    } else if (v.kind === 'binary') {
      var binTitle = v.is_binary ? 'Read-only — this file cannot be edited.' : (v.binary ? 'No inline preview for this file.' : 'Preview unavailable.');
      body = '<div class="empty" style="padding:26px 14px">' + icon('file') +
        '<b>' + binTitle + '</b>' +
        '<span>' + esc(v.error || 'This file is not text and has no image preview.') + '</span>' +
        '<div class="row"><button class="btn btn-primary sm" type="button" data-bhf="preview-download">' + icon('download') + 'Download</button></div>' +
        '</div>';
    }
    var conflictHtml = viewerConflictHtml(v);
    var msg = v.saveError ? esc(v.saveError) : '';
    var dirtyPill = editing && v.dirty ? '<span class="pill" id="bhf-dirty-pill">unsaved</span>' : '<span class="pill" id="bhf-dirty-pill" hidden>unsaved</span>';
    root.innerHTML = '<section class="sheet" role="dialog" data-bhf-sig="' + esc(sig) + '" aria-label="Preview of ' + esc(name) + '">' +
      '<div class="sheet-head">' + icon(headIcon) +
        '<span class="sh-path" title="' + esc(displayPath(v.path)) + '">' + esc(v.path || name) + '</span>' +
        pill + dirtyPill +
        '<span class="spacer"></span>' + headActs +
        '<button class="icon-btn" type="button" data-bhf="preview-close" aria-label="Close preview" title="Close preview (Esc)">' + icon('x') + '</button>' +
      '</div>' +
      '<div class="bhf-sheet-msg" id="bhf-sheet-msg" role="alert">' + msg + '</div>' +
      conflictHtml +
      body +
      '</section>';
  }
  function closeSheet() {
    if (!S.sheetOpen) return;
    S.sheetOpen = false;
    renderPreview();
    if (S.viewer && S.viewer.path) {
      var r = rowEl(S.viewer.path);
      if (r) { try { r.focus({ preventScroll: true }); } catch (_) {} }
    }
  }
  function onPreviewClick(e) {
    var t = e.target && e.target.closest ? e.target.closest('[data-bhf]') : null;
    if (!t) return;
    var action = t.getAttribute('data-bhf');
    switch (action) {
      case 'preview-close': closeSheet(); break;
      case 'preview-edit': {
        if (!S.viewer || S.viewer.kind !== 'text' || S.viewer.is_binary) return;
        if (!canWritePath(S.viewer.path)) { toast('Read-only access here.', 'err'); return; }
        S.viewer.editing = true;
        S.viewer.saveError = null;
        renderPreview(true);
        var ta = document.getElementById('bhf-editor');
        if (ta) {
          ta.focus();
          try { ta.setSelectionRange(ta.value.length, ta.value.length); } catch (_) {}
        }
        break;
      }
      case 'preview-cancel': {
        if (!S.viewer || S.viewer.kind !== 'text') return;
        S.viewer.content = S.viewer.original;
        S.viewer.dirty = false;
        S.viewer.editing = false;
        S.viewer.saveError = null;
        S.viewer.conflict = null;
        renderPreview(true);
        break;
      }
      case 'preview-save': saveViewer(); break;
      case 'conflict-reload': reloadViewerConflict(); break;
      case 'conflict-overwrite': saveViewer({ overwrite: true }); break;
      case 'preview-copy': {
        if (!S.viewer || S.viewer.kind !== 'text') return;
        var ta2 = document.getElementById('bhf-editor');
        copyText(ta2 ? ta2.value : (S.viewer.content || ''));
        break;
      }
      case 'preview-download': {
        if (S.viewer && S.viewer.path) downloadPaths([S.viewer.path]);
        break;
      }
      default: break;
    }
  }
  function onPreviewInput(e) {
    var t = e.target;
    if (!t || t.id !== 'bhf-editor') return;
    if (!S.viewer || S.viewer.kind !== 'text') return;
    S.viewer.content = t.value;
    var dirty = t.value !== S.viewer.original;
    S.viewer.dirty = dirty;
    var btn = document.getElementById('bhf-save-btn');
    if (btn) btn.disabled = !dirty || !!S.viewer.conflict;
    var dp = document.getElementById('bhf-dirty-pill');
    if (dp) dp.hidden = !dirty;
  }
  async function saveViewer(opts) {
    opts = opts || {};
    if (!S.viewer || S.viewer.kind !== 'text' || !S.viewer.editing || S.savingViewer) return;
    if (S.viewer.is_binary) { toast('This file is read-only and cannot be edited.', 'err'); return; }
    if (!canWritePath(S.viewer.path)) { toast('Read-only access here.', 'err'); return; }
    var overwrite = opts.overwrite === true;
    var conflict = S.viewer.conflict;
    if (overwrite) {
      if (!conflict || conflict.isBinary || !conflict.currentHash) return;
    } else if (conflict) {
      return; // resolve the conflict with Reload or Overwrite
    }
    var ta = document.getElementById('bhf-editor');
    if (ta) S.viewer.content = ta.value;
    var content = S.viewer.content || '';
    var path = S.viewer.path;
    var shareAt = S.shareId;
    var dirAt = S.path;
    if (!overwrite && !S.viewer.dirty) return;
    var baseHash = overwrite ? conflict.currentHash : (S.viewer.hash || '');
    S.savingViewer = true;
    S.viewer.saveError = null;
    if (ta) ta.readOnly = true;
    var btn = document.getElementById('bhf-save-btn');
    if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
    var cBtns = document.querySelectorAll('#previewRoot [data-bhf="conflict-overwrite"], #previewRoot [data-bhf="conflict-reload"]');
    for (var ci = 0; ci < cBtns.length; ci++) cBtns[ci].disabled = true;
    var msgEl = document.getElementById('bhf-sheet-msg');
    if (msgEl) msgEl.textContent = '';
    var r = await api('POST', apiUrl('/api/filebrowser/write', shareAt), {
      body: { path: path, content: content, base_hash: baseHash }
    });
    S.savingViewer = false;
    if (!isMounted()) return;
    if (r.ok) {
      var newHash = r.data && typeof r.data.hash === 'string' ? r.data.hash : '';
      if (S.viewer && S.viewer.path === path) {
        S.viewer.original = content;
        S.viewer.content = content;
        S.viewer.hash = newHash || baseHash;
        S.viewer.is_binary = false;
        S.viewer.dirty = false;
        S.viewer.editing = false;
        S.viewer.saveError = null;
        S.viewer.conflict = null;
      }
      toast('Saved · ' + path);
      if (shareAt === S.shareId && dirAt === S.path) {
        await loadListing({ silent: true });
      }
      if (S.viewer && S.viewer.path === path) {
        S.sheetOpen = true;
        renderPreview(true);
      }
      return;
    }
    var cd = r.status === 409 ? viewerConflictData(r) : null;
    if (cd && S.viewer && S.viewer.path === path) {
      S.viewer.content = content;
      S.viewer.dirty = content !== S.viewer.original;
      S.viewer.saveError = null;
      S.viewer.conflict = {
        code: typeof cd.code === 'string' ? cd.code : '',
        currentHash: typeof cd.current_hash === 'string' ? cd.current_hash : '',
        currentContent: typeof cd.current_content === 'string' ? cd.current_content : null,
        currentSize: typeof cd.current_size === 'number' ? cd.current_size : null,
        isBinary: cd.is_binary === true
      };
      renderPreview(true);
      var ctitle = viewerConflictCopy(S.viewer.conflict).title.replace(/\.$/, '');
      toast('Save conflict — ' + ctitle.charAt(0).toLowerCase() + ctitle.slice(1), 'warn');
      return;
    }
    var msg = 'Save failed: ' + errText(r);
    if (S.viewer && S.viewer.path === path) S.viewer.saveError = msg;
    var m2 = document.getElementById('bhf-sheet-msg');
    if (m2) m2.textContent = msg;
    var taErr = document.getElementById('bhf-editor');
    if (taErr) taErr.readOnly = false;
    if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
    for (var ci2 = 0; ci2 < cBtns.length; ci2++) cBtns[ci2].disabled = false;
    toast(msg, 'err');
  }
  async function reloadViewerConflict() {
    if (!S.viewer || !S.viewer.conflict || S.savingViewer) return;
    var v = S.viewer;
    var c = v.conflict;
    var path = v.path;
    var shareAt = S.shareId;
    if (!c.isBinary && typeof c.currentContent === 'string') {
      v.content = c.currentContent;
      v.original = c.currentContent;
      v.hash = c.currentHash || '';
      v.is_binary = false;
      v.dirty = false;
      v.saveError = null;
      v.conflict = null;
      if (v.kind !== 'text') v.kind = 'text';
      renderPreview(true);
      toast('Reloaded server version', 'ok');
      return;
    }
    var token = ++S.viewerToken;
    var entry = { path: path, name: v.name || basename(path) };
    var r = await api('GET', apiUrl('/api/filebrowser/read?path=' + encodeURIComponent(path), shareAt));
    if (token !== S.viewerToken || !isMounted()) return;
    if (!S.viewer || S.viewer.path !== path) return;
    var next = viewerFromRead(entry, r);
    S.viewer = next;
    S.sheetOpen = true;
    renderPreview(true);
    if (!r.ok) {
      toast('Could not reload file: ' + errText(r), 'err');
    } else if (next.is_binary) {
      toast('Reloaded server version — read-only', 'warn');
    } else {
      toast('Reloaded server version', 'ok');
    }
  }

  /* ---------- Upload / mkdir / rename / delete ---------- */
  function startUpload() {
    if (S.uploading) { toast('An upload is already in progress.', 'warn'); return; }
    if (!canWritePath(S.path)) { toast('You have read-only access here.', 'err'); return; }
    S.uploadDir = S.path;
    S.uploadShare = S.shareId;
    var input = document.getElementById('uploadInput');
    if (!input) { toast('Upload control is unavailable.', 'err'); return; }
    input.value = '';
    input.click();
  }
  async function uploadFiles(files, dir, share) {
    if (S.uploading) return;
    var list = Array.prototype.slice.call(files || []).filter(function (f) { return f && f.name && f.name !== '.bh_filesync'; });
    if (!list.length) return;
    if (share === S.shareId && !canWritePath(dir)) { toast('You have read-only access here.', 'err'); return; }
    S.uploading = true;
    S.upload = { done: 0, total: list.length, name: list[0].name };
    updateFootStatus();
    var okCount = 0;
    var failCount = 0;
    var bytes = 0;
    var lastErr = '';
    for (var i = 0; i < list.length; i++) {
      var file = list[i];
      S.upload = { done: i, total: list.length, name: file.name };
      updateFootStatus();
      var url = apiUrl('/api/filebrowser/upload?dir=' + encodeURIComponent(dir) + '&name=' + encodeURIComponent(file.name), share);
      var r = await api('POST', url, {
        body: file,
        rawBody: true,
        headers: { 'Content-Type': 'application/octet-stream' }
      });
      if (r.ok) {
        okCount++;
        bytes += Number(file.size) || 0;
      } else {
        failCount++;
        lastErr = uploadErrorText(r);
      }
      S.upload.done = i + 1;
      updateFootStatus();
    }
    S.uploading = false;
    S.upload = null;
    if (!isMounted()) return;
    updateFootStatus();
    if (okCount) {
      toast('Uploaded ' + okCount + ' file' + (okCount === 1 ? '' : 's') + ' · ' + fmtBytes(bytes), failCount ? 'warn' : 'ok');
    }
    if (failCount) {
      toast(failCount + ' upload' + (failCount === 1 ? '' : 's') + ' failed' + (lastErr ? ': ' + lastErr : ''), 'err');
    }
    if (okCount || failCount) {
      invalidateTreeShare(share);
      if (share === S.shareId && dir === S.path) {
        S.search = '';
        await loadListing({ silent: true });
        ensureTreePath(S.shareId, S.path);
      } else if (share === S.shareId) {
        // upload finished in a folder we navigated away from; keep current view
        refreshTree();
      }
    }
  }
  function uploadErrorText(r) {
    var msg = errText(r);
    if (r && r.status === 409 && /overwrit/i.test(msg)) {
      return msg.replace(/[.\s]+$/, '') + '. Turn on allow_delete in File Browser settings to allow overwriting existing files.';
    }
    return msg;
  }
  function invalidateTreeShare(share) {
    var prefix = (share || '') + '::';
    Object.keys(S.treeCache).forEach(function (k) { if (k.indexOf(prefix) === 0) delete S.treeCache[k]; });
    Object.keys(S.treeReqSeq).forEach(function (k) {
      if (k.indexOf(prefix) === 0) S.treeReqSeq[k] = (S.treeReqSeq[k] || 0) + 1;
    });
    Object.keys(S.treeLoading).forEach(function (k) { if (k.indexOf(prefix) === 0) delete S.treeLoading[k]; });
  }
  async function newFolder() {
    if (!canWritePath(S.path)) { toast('You have read-only access here.', 'err'); return; }
    var dir = S.path;
    var share = S.shareId;
    var raw = await BH.prompt({
      title: 'New folder',
      label: 'Folder name in ' + displayPath(dir),
      placeholder: 'e.g. exports',
      confirmLabel: 'Create folder',
      hint: 'Created inside ' + displayPath(dir) + '.'
    });
    if (raw === null || raw === undefined) return;
    var v = validateName(raw);
    if (v.error) { toast(v.error, 'err'); return; }
    var name = v.name;
    if (S.entries.some(function (e) { return e.name === name; })) { toast('An item with that name already exists here.', 'err'); return; }
    var path = joinPath(dir, name);
    var r = await api('POST', apiUrl('/api/filebrowser/mkdir', share), { body: { path: path } });
    if (!r.ok) { toast('Could not create folder: ' + errText(r), 'err'); return; }
    toast('Folder created · ' + path);
    invalidateTreeShare(share);
    if (share === S.shareId && dir === S.path) {
      S.search = '';
      await loadListing({ silent: true });
      ensureTreePath(S.shareId, S.path);
      focusRow(path);
    }
  }
  async function renameEntry(entry) {
    if (!entry) return;
    if (!canWritePath(entry.path)) { toast('You have read-only access here.', 'err'); return; }
    var raw = await BH.prompt({
      title: 'Rename ' + entry.name,
      label: 'New name',
      value: entry.name,
      confirmLabel: 'Rename'
    });
    if (raw === null || raw === undefined) return;
    var v = validateName(raw);
    if (v.error) { toast(v.error, 'err'); return; }
    var newName = v.name;
    if (newName === entry.name) return;
    if (S.entries.some(function (e) { return e.name === newName && e.path !== entry.path; })) {
      toast('An item with that name already exists here.', 'err');
      return;
    }
    var from = entry.path;
    var to = joinPath(dirname(from), newName);
    var share = S.shareId;
    var r = await api('POST', apiUrl('/api/filebrowser/rename', share), { body: { from: from, to: to } });
    if (!r.ok) {
      toast('Rename failed: ' + errText(r), 'err');
      if (r.status === 409 && share === S.shareId) {
        await loadListing({ silent: true });
      }
      return;
    }
    if (S.inspector === from) S.inspector = to;
    if (S.selected.delete(from)) S.selected.add(to);
    if (S.viewer && S.viewer.path === from) {
      S.viewer.path = to;
      S.viewer.name = newName;
    }
    if (S.viewer) {
      var ta = document.getElementById('bhf-editor');
      if (ta) S.viewer.content = ta.value;
    }
    toast('Renamed · ' + entry.name + ' → ' + newName);
    invalidateTreeShare(share);
    if (share === S.shareId) {
      await loadListing({ silent: true });
      ensureTreePath(S.shareId, S.path);
      if (rowEl(to)) focusRow(to);
    }
    if (S.viewer && S.viewer.path === to) renderPreview(true);
  }
  async function deleteEntries(rawPaths) {
    var paths = [];
    (rawPaths || []).forEach(function (p) { if (p && paths.indexOf(p) === -1) paths.push(p); });
    var entries = paths.map(findEntry).filter(Boolean);
    if (!entries.length) return;
    var blocked = entries.filter(function (e) { return !canWritePath(e.path); });
    if (blocked.length) {
      toast('You do not have permission to delete ' + blocked[0].name + '.', 'err');
      return;
    }
    var one = entries.length === 1 ? entries[0] : null;
    var total = entries.reduce(function (sum, e) { return sum + entrySize(e); }, 0);
    var body = one
      ? displayPath(one.path) + ' · ' + fmtBytes(total) + '. Moved to trash so it can be restored if your server keeps trash.'
      : entries.length + ' items · ' + fmtBytes(total) + '. Moved to trash so they can be restored if your server keeps trash.';
    var ok = await BH.confirm({
      title: one ? 'Delete ' + one.name + '?' : 'Delete ' + entries.length + ' items?',
      body: body,
      confirmLabel: one ? 'Move to trash' : 'Move ' + entries.length + ' to trash',
      cancelLabel: 'Cancel',
      danger: true
    });
    if (!ok) return;
    var share = S.shareId;
    var r;
    if (entries.length === 1) {
      r = await api('DELETE', apiUrl('/api/filebrowser/delete?path=' + encodeURIComponent(entries[0].path), share));
    } else {
      r = await api('POST', apiUrl('/api/filebrowser/batch-delete', share), { body: { paths: entries.map(function (e) { return e.path; }) } });
    }
    if (!r.ok) { toast('Delete failed: ' + errText(r), 'err'); return; }
    var failed = r.data && Array.isArray(r.data.failed) ? r.data.failed : [];
    if (failed.length) {
      var moved = r.data && r.data.deleted !== undefined ? r.data.deleted : Math.max(0, entries.length - failed.length);
      toast('Moved ' + moved + ' to trash · ' + failed.length + ' failed', 'warn');
    } else {
      toast(entries.length === 1 ? 'Deleted · moved to trash' : 'Deleted ' + entries.length + ' items · moved to trash');
    }
    entries.forEach(function (e) {
      S.selected.delete(e.path);
      if (S.inspector === e.path) S.inspector = null;
      if (S.viewer && S.viewer.path === e.path) { S.viewer = null; S.sheetOpen = false; }
    });
    invalidateTreeShare(share);
    if (share === S.shareId) {
      await loadListing({ silent: true });
      ensureTreePath(S.shareId, S.path);
      focusFirstRow();
    }
  }

  /* ---------- Download ---------- */
  function triggerAnchor(href, filename, revokeLater) {
    try {
      var a = document.createElement('a');
      a.href = href;
      if (filename) a.download = filename;
      a.rel = 'noopener';
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      a.remove();
      if (revokeLater) setTimeout(function () { try { URL.revokeObjectURL(href); } catch (_) {} }, 10000);
    } catch (_) {}
  }
  async function downloadPaths(rawPaths) {
    var paths = [];
    (rawPaths || []).forEach(function (p) { if (p && paths.indexOf(p) === -1) paths.push(p); });
    if (!paths.length) { toast('Nothing selected to download.', 'warn'); return; }
    var single = paths.length === 1 ? findEntry(paths[0]) : null;
    if (paths.length === 1 && single && !single.is_dir) {
      triggerAnchor(apiUrl('/api/filebrowser/download?path=' + encodeURIComponent(paths[0]), S.shareId), null, false);
      return;
    }
    if (S.zipBusy) return;
    S.zipBusy = true;
    try {
      var url = apiUrl('/api/filebrowser/download-zip', S.shareId);
      var resp = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths: paths })
      });
      if (!resp.ok) {
        var msg = 'HTTP ' + resp.status;
        try { var d = await resp.json(); if (d && d.error) msg = d.error; } catch (_) {}
        if (resp.status === 401 && typeof BH.showLogin === 'function') BH.showLogin();
        toast('Download failed: ' + msg, 'err');
        return;
      }
      var blob = await resp.blob();
      var obj = URL.createObjectURL(blob);
      var base = paths.length === 1 ? (basename(paths[0]) || 'download') : 'bytehive-files';
      triggerAnchor(obj, base + '.zip', true);
      toast('Download started · ' + paths.length + ' item' + (paths.length === 1 ? '' : 's'));
    } catch (err) {
      toast('Download failed: ' + ((err && err.message) || 'Network error'), 'err');
    } finally {
      S.zipBusy = false;
    }
  }

  /* ---------- Menus ---------- */
  function openFilesMenu(trigger) {
    if (typeof BH.openMenu !== 'function') return;
    var items = [
      { label: 'Refresh', icon: 'refresh', run: function () { bootstrap(); } },
      { label: 'Shares', icon: 'share', run: function () { openSharesModal(); } },
      { label: S.path ? 'Share / access this folder' : 'Share / access whole share', icon: 'users', disabled: !canShareTarget(S.path), run: function () { openShareModal(S.path); } }
    ];
    if (S.path) {
      items.push({ label: 'Share / access whole share', icon: 'users', disabled: !canManageAccess(currentSpace()), run: function () { openShareModal('', { tab: 'local' }); } });
    }
    items.push({ label: 'Trash', icon: 'trash', disabled: !canWriteAnywhere(), run: function () { openTrashModal(); } });
    items.push({ label: S.dotfiles ? 'Hide dotfiles' : 'Show dotfiles', icon: S.dotfiles ? 'eyeOff' : 'eye', run: function () { toggleDotfiles(); } });
    try { BH.openMenu(trigger, items); } catch (_) {}
  }
  function openRowMenu(trigger, entry) {
    if (typeof BH.openMenu !== 'function') return;
    var writable = canWritePath(entry.path);
    var items = [];
    if (entry.is_dir) {
      items.push({ label: 'Open folder', icon: 'files', run: function () { navigate(entry.path); } });
    } else {
      items.push({ label: 'Preview', icon: 'eye', run: function () { handleRowClick(entry, {}); } });
    }
    items.push({ label: 'Download', icon: 'download', run: function () { downloadPaths([entry.path]); } });
    if (writable) {
      items.push({ label: 'Share', icon: 'share', run: function () { openShareModal(entry.path); } });
      items.push({ label: 'Rename', icon: 'edit', run: function () { renameEntry(entry); } });
      items.push({ label: 'Delete', icon: 'trash', danger: true, run: function () { deleteEntries([entry.path]); } });
    }
    try { BH.openMenu(trigger, items); } catch (_) {}
  }

  /* ---------- Modal helpers ---------- */
  function openModalHtml(html, opts) {
    if (typeof BH.openModal !== 'function') return;
    try { BH.openModal(html, opts || {}); } catch (_) {}
  }
  function modalHead(title) {
    return '<div class="modal-head"><h2>' + esc(title) + '</h2>' +
      '<button class="icon-btn" type="button" data-bhf="modal-close" aria-label="Close dialog">' + icon('x') + '</button></div>';
  }
  function inlineLoader(label, cls) {
    return '<div class="empty ' + (cls || 'bhf-modal-loading') + '"><span class="bhf-spinner" aria-hidden="true"></span><b>' + esc(label) + '</b></div>';
  }
  function inlineError(label, retryAction) {
    return '<div class="empty"><span class="bhf-spinner" style="display:none"></span>' + icon('alert') +
      '<b>' + esc(label) + '</b>' +
      '<div class="row">' +
      (retryAction ? '<button class="btn btn-secondary sm" type="button" data-bhf="' + retryAction + '">' + icon('refresh') + 'Retry</button>' : '') +
      '</div></div>';
  }

  /* ---------- Shares: list / create / revoke ---------- */
  async function openSharesModal() {
    S.modalCtx = { type: 'shares', loading: true, hasData: false, busy: false };
    var html = modalHead('Shares') +
      '<div class="modal-body" data-bhf-modal="shares">' +
        '<div id="bhf-shares-list">' + inlineLoader('Loading shares…') + '</div>' +
        '<p class="hint">Share links are public URLs under <code>/s/</code>. Select an item in Files and choose Share to create one.</p>' +
      '</div>' +
      '<div class="modal-foot"><button class="btn btn-secondary" type="button" data-bhf="modal-close">Done</button></div>';
    openModalHtml(html, { className: 'wide' });
    await loadSharesModal();
  }
  function sharesListHtml(shares) {
    if (!shares || !shares.length) {
      return '<div class="empty">' + icon('share') +
        '<b>No active share links.</b><span>Select a file or folder in Files and choose Share to create a link.</span></div>';
    }
    return '<div class="share-m">' + shares.map(function (s) {
      var token = String(s.token || '');
      var locked = !!s.password_protected;
      var label = s.name || basename(s.path || s.prefix || '') || token.slice(0, 8);
      var badge = locked
        ? '<span class="pill locked">' + icon('lock') + 'password</span>'
        : '<span class="pill share">' + icon('globe') + 'public</span>';
      var pathLabel = s.path || s.prefix || '—';
      var downloads = Number(s.download_count) || 0;
      var expires = s.expires_ms ? 'expires ' + fmtDate(s.expires_ms) + ' ' + fmtTime(s.expires_ms) : 'never expires';
      var meta = esc(pathLabel) + ' · ' + downloads + ' download' + (downloads === 1 ? '' : 's') + ' · ' + esc(expires) +
        ' · created by ' + esc(s.created_by || '—') +
        (s.created_ms ? ' · ' + esc(fmtDate(s.created_ms)) : '');
      var manage = canManageLink(s);
      var acts = manage
        ? '<div class="sm-acts">' +
            '<button class="btn btn-secondary sm" type="button" data-bhf="share-copy" data-token="' + esc(token) + '">' + icon('copy') + 'Copy link</button>' +
            '<button class="btn btn-danger sm" type="button" data-bhf="share-revoke" data-token="' + esc(token) + '">' + icon('trash') + 'Revoke</button>' +
          '</div>'
        : '';
      return '<div class="sm-row">' +
        '<span class="sm-ic">' + icon(locked ? 'lock' : 'globe') + '</span>' +
        '<div class="sm-main">' +
          '<div class="sm-name">' + esc(label) + badge + '</div>' +
          '<div class="sm-meta">' + meta + '</div>' +
          '<div class="sm-meta mono" style="font-size:10.5px;overflow-wrap:anywhere">' + esc(shareLinkUrl(token)) + '</div>' +
          acts +
        '</div>' +
      '</div>';
    }).join('') + '</div>';
  }
  async function loadSharesModal() {
    var list = document.getElementById('bhf-shares-list');
    if (!list) return;
    if (S.modalCtx && S.modalCtx.type === 'shares' && !S.modalCtx.hasData) list.innerHTML = inlineLoader('Loading shares…');
    var r = await api('GET', '/api/filebrowser/shares');
    if (!isMounted()) return;
    var listNow = document.getElementById('bhf-shares-list');
    if (!listNow) return;
    if (!r.ok) {
      S.sharesLoaded = true;
      S.sharesError = errText(r);
      refreshTreeShares();
      listNow.innerHTML = inlineError('Could not load shares: ' + errText(r), 'shares-retry');
      return;
    }
    if (S.modalCtx && S.modalCtx.type === 'shares') S.modalCtx.hasData = true;
    applyActiveShares(r.data && r.data.shares);
    var listNow2 = document.getElementById('bhf-shares-list');
    if (listNow2) listNow2.innerHTML = sharesListHtml(S.activeShares);
  }
  async function revokeShare(token) {
    if (!token) return;
    if (S.modalCtx && S.modalCtx.busy) return;
    if (S.modalCtx) S.modalCtx.busy = true;
    var ok = true;
    if (typeof BH.confirm === 'function') {
      ok = await BH.confirm({
        title: 'Revoke share link?',
        body: 'The link /s/' + token + ' will stop working immediately. The file itself is not deleted.',
        confirmLabel: 'Revoke link',
        cancelLabel: 'Cancel',
        danger: true
      });
    }
    if (!ok) {
      if (S.modalCtx) S.modalCtx.busy = false;
      // Make sure the user lands back on the shares list after the confirm dialog.
      if (S.modalCtx && S.modalCtx.type === 'shares') openSharesModal();
      return;
    }
    var r = await api('DELETE', '/api/filebrowser/share?token=' + encodeURIComponent(token));
    if (!isMounted()) return;
    if (!r.ok) {
      if (S.modalCtx) S.modalCtx.busy = false;
      toast('Revoke failed: ' + errText(r), 'err');
      if (S.modalCtx && S.modalCtx.type === 'shares') openSharesModal();
      return;
    }
    toast('Share link revoked');
    await loadActiveShares();
    if (S.modalCtx && S.modalCtx.type === 'shares') await openSharesModal();
  }
  function isFolderPath(path) {
    var rel = normRel(path);
    if (!rel) return true;
    if (rel === normRel(S.path)) return true;
    var e = findEntry(rel);
    return !!(e && e.is_dir);
  }

  function shareTargetLabel(ctx) {
    if (!ctx) return '';
    return ctx.isRoot ? (rootLabel() + ' (whole share)') : displayPath(ctx.target);
  }

  function sharePrincipalOptionsHtml(ctx) {
    var users = (ctx.principals && Array.isArray(ctx.principals.users)) ? ctx.principals.users : [];
    var groups = (ctx.principals && Array.isArray(ctx.principals.groups)) ? ctx.principals.groups : [];
    var html = '';
    if (users.length) {
      html += '<optgroup label="Users">';
      users.forEach(function (u) {
        if (!u || typeof u !== 'object') return;
        var uname = String(u.username == null ? '' : u.username);
        if (!uname) return;
        var disp = String(u.display_name == null ? '' : u.display_name);
        var label = disp && disp !== uname ? disp + ' (' + uname + ')' : (disp || uname);
        html += '<option value="user:' + esc(uname) + '" data-ptype="user" data-principal="' + esc(uname) + '">' + esc(label) + '</option>';
      });
      html += '</optgroup>';
    }
    if (groups.length) {
      html += '<optgroup label="Groups">';
      groups.forEach(function (g) {
        if (!g || typeof g !== 'object') return;
        var name = String(g.name == null ? '' : g.name);
        if (!name) return;
        var desc = String(g.description == null ? '' : g.description);
        if (desc.length > 42) desc = desc.slice(0, 41) + '…';
        var label = name + (desc ? ' — ' + desc : '');
        html += '<option value="group:' + esc(name) + '" data-ptype="group" data-principal="' + esc(name) + '">' + esc(label) + '</option>';
      });
      html += '</optgroup>';
    }
    if (!html) html = '<option value="">No users or groups available</option>';
    return html;
  }

  function shareGrantsHtml(ctx) {
    if (!ctx.grantsLoaded) {
      if (ctx.grantsError) return inlineError('Could not load local access: ' + ctx.grantsError, 'grant-retry');
      return inlineLoader('Loading local access…');
    }
    var prefix = normRel(ctx.target);
    var list = (Array.isArray(ctx.grants) ? ctx.grants : []).filter(function (g) {
      return normRel(g && g.prefix) === prefix;
    });
    var err = ctx.grantsError
      ? '<div class="set-err" role="alert" style="margin:0;display:flex;align-items:center;justify-content:space-between;gap:8px"><span>' + esc('Could not refresh local access: ' + ctx.grantsError) + '</span><button class="tt" type="button" data-bhf="grant-retry">Retry</button></div>'
      : '';
    if (!list.length) {
      return err + '<div class="empty" style="padding:12px 8px">' + icon('users') +
        '<b>' + esc(ctx.isRoot ? 'No local access granted on this share.' : 'No local access granted for this folder.') + '</b>' +
        '<span>' + esc(ctx.isRoot ? 'Only the share owner and admins can open this share.' : 'Only the share owner and admins can open this folder.') + '</span>' +
        '</div>';
    }
    var rows = list.map(function (g) {
      var pt = String(g.principal_type || '').toLowerCase() === 'group' ? 'group' : 'user';
      var principal = String(g.principal == null ? '' : g.principal) || '—';
      var role = String(g.role || '').toLowerCase();
      var roleName = role === 'editor' ? 'Editor' : (role === 'viewer' ? 'Viewer' : (role || '—'));
      var busyKey = 'grant:' + pt + ':' + principal + ':' + prefix;
      var busy = !!(ctx.busyGrants && ctx.busyGrants[busyKey]);
      return '<div class="sm-row">' +
        '<span class="sm-ic">' + icon(pt === 'group' ? 'users' : 'user') + '</span>' +
        '<div class="sm-main">' +
          '<div class="sm-name">' + esc(principal) +
            '<span class="pill">' + esc(pt) + '</span>' +
            '<span class="pill' + (role === 'editor' ? ' share' : '') + '">' + esc(roleName) + '</span>' +
          '</div>' +
          '<div class="sm-meta">' + esc((prefix ? 'Folder ' + prefix : 'Whole share') + ' · ' + (role === 'editor' ? 'read & write' : (role === 'viewer' ? 'read only' : roleName))) + '</div>' +
          '<div class="sm-acts">' +
            '<button class="btn btn-danger sm" type="button" data-bhf="grant-remove" data-ptype="' + esc(pt) + '" data-principal="' + esc(principal) + '" data-prefix="' + esc(prefix) + '"' + (busy ? ' disabled' : '') + '>' + icon('trash') + 'Remove</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    }).join('');
    return err + '<div class="share-m">' + rows + '</div>';
  }

  function sharePublicPanelHtml(ctx) {
    var hidden = ctx.tab !== 'public';
    var hint = !ctx.isFolder ? '<p class="hint">Local access grants apply to folders and the share root.</p>' : '';
    return '<div class="bhf-share-panel" id="bhf-share-public" role="tabpanel" aria-labelledby="bhf-share-tab-public"' + (hidden ? ' hidden' : '') + '>' +
      '<p>Create a public link to <code>' + esc(displayPath(ctx.target)) + '</code>.</p>' +
      '<div class="set-err" id="bhf-share-err" role="alert" hidden></div>' +
      '<form id="bhf-share-form" class="bhf-form" novalidate>' +
        '<div id="bhf-share-fields">' +
          '<label class="lbl" for="bhf-share-pass">Password <span>optional</span></label>' +
          '<input class="inp" id="bhf-share-pass" type="password" autocomplete="new-password" placeholder="Leave empty for a public link">' +
          '<label class="lbl" for="bhf-share-exp" style="margin-top:10px">Expires in hours <span>optional</span></label>' +
          '<input class="inp" id="bhf-share-exp" type="number" min="1" step="1" inputmode="numeric" placeholder="Never expires">' +
        '</div>' +
        '<div id="bhf-share-result" class="bhf-share-result" hidden>' +
          '<label class="lbl" for="bhf-share-url">Share link</label>' +
          '<div class="bhf-share-url-row">' +
            '<input class="inp mono" id="bhf-share-url" type="text" readonly>' +
            '<button class="btn btn-secondary" type="button" data-bhf="share-copy-result">' + icon('copy') + 'Copy</button>' +
          '</div>' +
          '<p class="hint">Anyone with this link can access the item. Store it somewhere safe.</p>' +
        '</div>' +
      '</form>' +
      hint +
    '</div>';
  }

  function shareLocalPanelHtml(ctx) {
    if (!ctx.canLocal) return '';
    var hidden = ctx.tab !== 'local';
    var targetIntro = ctx.isRoot
      ? 'the whole share <code>' + esc(rootLabel()) + '</code>'
      : 'folder <code>' + esc(displayPath(ctx.target)) + '</code>';
    return '<div class="bhf-share-panel" id="bhf-share-local" role="tabpanel" aria-labelledby="bhf-share-tab-local"' + (hidden ? ' hidden' : '') + '>' +
      '<div>' +
        '<p>Manage local access for ' + targetIntro + '.</p>' +
        '<p class="hint">Viewer can read; Editor can read and write. Grants apply to this ' + (ctx.isRoot ? 'share' : 'folder') + ' only and do not create public links.</p>' +
      '</div>' +
      '<div id="bhf-share-grants" aria-live="polite">' + shareGrantsHtml(ctx) + '</div>' +
      '<form id="bhf-grant-form" class="bhf-form bhf-grant-form" novalidate>' +
        '<div class="bhf-grant-grid">' +
          '<label class="lbl" for="bhf-grant-principal">User or group<select class="inp" id="bhf-grant-principal" disabled><option value="">Loading users and groups…</option></select></label>' +
          '<label class="lbl" for="bhf-grant-role">Role<select class="inp" id="bhf-grant-role"><option value="viewer">Viewer — read only</option><option value="editor">Editor — read &amp; write</option></select></label>' +
        '</div>' +
        '<p class="hint" id="bhf-grant-principals-msg" role="status"></p>' +
        '<p class="set-err" id="bhf-grant-err" role="alert" hidden></p>' +
        '<div class="bhf-grant-actions"><button class="btn btn-primary sm" type="submit" id="bhf-grant-submit" disabled>' + icon('plus') + 'Grant access</button></div>' +
      '</form>' +
    '</div>';
  }

  function shareTabsHtml(ctx) {
    if (!ctx.isFolder || ctx.isRoot || !ctx.canLocal) return '';
    return '<div class="tabs bhf-share-tabs" id="bhf-share-tabs" role="tablist" aria-label="Share options">' +
      '<button class="tab" type="button" role="tab" id="bhf-share-tab-public" data-bhf="share-tab" data-tab="public" aria-selected="' + (ctx.tab === 'public') + '" aria-controls="bhf-share-public" tabindex="' + (ctx.tab === 'public' ? '0' : '-1') + '">Public link</button>' +
      '<button class="tab" type="button" role="tab" id="bhf-share-tab-local" data-bhf="share-tab" data-tab="local" aria-selected="' + (ctx.tab === 'local') + '" aria-controls="bhf-share-local" tabindex="' + (ctx.tab === 'local' ? '0' : '-1') + '">Local access</button>' +
    '</div>';
  }

  function shareFootHtml() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share') return '';
    var closeLabel = (ctx.tab === 'local' || (ctx.tab === 'public' && ctx.created)) ? 'Done' : 'Cancel';
    var submit = '';
    if (ctx.tab === 'public' && !ctx.isRoot && !ctx.created) {
      submit = '<button class="btn btn-primary" type="submit" form="bhf-share-form" id="bhf-share-submit">' + icon('share') + 'Create link</button>';
    }
    return '<button class="btn btn-secondary" type="button" data-bhf="modal-close" id="bhf-share-close">' + esc(closeLabel) + '</button>' + submit;
  }

  function renderShareFoot() {
    var foot = document.getElementById('bhf-share-foot');
    if (foot) foot.innerHTML = shareFootHtml();
  }

  function switchShareTab(tab) {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.isFolder) return;
    if (tab === 'local' && !ctx.canLocal) tab = 'public';
    if (tab !== 'local') tab = 'public';
    if (ctx.isRoot) tab = ctx.canLocal ? 'local' : 'public';
    ctx.tab = tab;
    var tabsEl = document.getElementById('bhf-share-tabs');
    if (tabsEl) {
      var btns = tabsEl.querySelectorAll('[data-bhf="share-tab"]');
      for (var i = 0; i < btns.length; i++) {
        var on = btns[i].getAttribute('data-tab') === tab;
        btns[i].setAttribute('aria-selected', String(on));
        btns[i].setAttribute('tabindex', on ? '0' : '-1');
      }
    }
    var pub = document.getElementById('bhf-share-public');
    if (pub) pub.hidden = tab !== 'public';
    var loc = document.getElementById('bhf-share-local');
    if (loc) loc.hidden = tab !== 'local';
    renderShareFoot();
    if (tab === 'local') ensureShareLocalLoaded();
  }

  function updateShareGrantsDom() {
    var ctx = S.modalCtx;
    var el = document.getElementById('bhf-share-grants');
    if (!el || !ctx || ctx.type !== 'share' || !ctx.canLocal) return;
    el.innerHTML = shareGrantsHtml(ctx);
  }

  function updateSharePrincipalsDom() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal) return;
    var sel = document.getElementById('bhf-grant-principal');
    var msg = document.getElementById('bhf-grant-principals-msg');
    var btn = document.getElementById('bhf-grant-submit');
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
        sel.innerHTML = sharePrincipalOptionsHtml(ctx);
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
      if (ctx.principalsLoading) msg.textContent = 'Loading users and groups…';
      else if (ctx.principalsError) msg.innerHTML = '<span style="color:var(--red)">' + esc(ctx.principalsError) + '</span> <button class="tt" type="button" data-bhf="principals-retry">Retry</button>';
      else if (!hasAny) msg.textContent = 'No users or groups are available to grant.';
      else msg.textContent = '';
    }
    if (btn) btn.disabled = !hasAny || !!ctx.addBusy;
  }

  async function loadShareGrants() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal) return;
    var sh = currentSpace();
    var shareId = sh ? spaceId(sh) : '';
    if (!shareId) return;
    ctx.grantsLoading = true;
    ctx.grantsError = '';
    ctx.grantsSeq += 1;
    var seq = ctx.grantsSeq;
    updateShareGrantsDom();
    var r = await api('GET', '/api/filebrowser/space-grants?share_id=' + encodeURIComponent(shareId));
    if (!isMounted() || S.modalCtx !== ctx || ctx.grantsSeq !== seq) return;
    ctx.grantsLoading = false;
    if (!r.ok) {
      ctx.grantsError = errText(r);
      updateShareGrantsDom();
      return;
    }
    var data = (r.data && typeof r.data === 'object') ? r.data : {};
    ctx.grants = Array.isArray(data.grants) ? data.grants : [];
    ctx.grantsLoaded = true;
    ctx.grantsError = '';
    updateShareGrantsDom();
  }

  async function loadSharePrincipals() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal) return;
    ctx.principalsLoading = true;
    ctx.principalsError = '';
    ctx.principalsSeq += 1;
    var seq = ctx.principalsSeq;
    updateSharePrincipalsDom();
    var r = await api('GET', '/api/filebrowser/principals');
    if (!isMounted() || S.modalCtx !== ctx || ctx.principalsSeq !== seq) return;
    ctx.principalsLoading = false;
    if (!r.ok) {
      ctx.principalsError = errText(r);
      updateSharePrincipalsDom();
      return;
    }
    var data = (r.data && typeof r.data === 'object') ? r.data : {};
    ctx.principals = {
      users: Array.isArray(data.users) ? data.users : [],
      groups: Array.isArray(data.groups) ? data.groups : []
    };
    ctx.principalsLoaded = true;
    ctx.principalsError = '';
    updateSharePrincipalsDom();
  }

  function ensureShareLocalLoaded() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal) return;
    if (!ctx.grantsLoaded && !ctx.grantsLoading && !ctx.grantsError) loadShareGrants();
    if (!ctx.principalsLoaded && !ctx.principalsLoading && !ctx.principalsError) loadSharePrincipals();
  }

  function openShareModal(targetPath, opts) {
    opts = opts || {};
    if (!S.spacesLoaded || !S.spaces.length) { toast('No shares configured.', 'warn'); return; }
    var target = normRel(targetPath);
    if (target && target !== normRel(S.path) && !findEntry(target)) { toast('That item is no longer in this folder.', 'warn'); return; }
    var sh = currentSpace();
    if (!sh) { toast('Choose a share first.', 'warn'); return; }
    var isFolder = isFolderPath(target);
    var canLocal = isFolder && canManageAccess(sh);
    if (target === '') {
      if (!canLocal) { toast('Only an admin or the share owner can manage share access.', 'warn'); return; }
    } else if (!canWritePath(target) && !canLocal) {
      toast('You need write access to share this item.', 'err');
      return;
    }
    if (!isFolder) canLocal = false;
    var tab = 'public';
    if (target === '') tab = canLocal ? 'local' : 'public';
    else if (isFolder && canLocal && opts.tab === 'local') tab = 'local';
    S.modalCtx = {
      type: 'share',
      target: target,
      isRoot: target === '',
      isFolder: isFolder,
      canLocal: canLocal,
      tab: tab,
      busy: false,
      created: null,
      grants: [],
      grantsLoaded: false,
      grantsLoading: false,
      grantsError: '',
      grantsSeq: 0,
      principals: { users: [], groups: [] },
      principalsLoaded: false,
      principalsLoading: false,
      principalsError: '',
      principalsSeq: 0,
      addBusy: false,
      busyGrants: {}
    };
    var ctx = S.modalCtx;
    var title = ctx.isRoot ? 'Share access' : 'Share & access';
    var html = modalHead(title) +
      '<div class="modal-body" data-bhf-modal="share">' +
        shareTabsHtml(ctx) +
        (ctx.isRoot ? '' : sharePublicPanelHtml(ctx)) +
        shareLocalPanelHtml(ctx) +
      '</div>' +
      '<div class="modal-foot" id="bhf-share-foot">' + shareFootHtml() + '</div>';
    openModalHtml(html, { className: 'wide' });
    if (ctx.tab === 'local') {
      ensureShareLocalLoaded();
    } else {
      setTimeout(function () {
        var p = document.getElementById('bhf-share-pass');
        if (p) { try { p.focus(); } catch (_) {} }
      }, 0);
    }
  }

  function shareFormError(msg) {
    var el = document.getElementById('bhf-share-err');
    if (!el) { toast(msg, 'err'); return; }
    el.hidden = false;
    el.textContent = msg;
  }

  function shareGrantError(msg) {
    var el = document.getElementById('bhf-grant-err');
    if (!el) { toast(msg, 'err'); return; }
    el.hidden = false;
    el.textContent = msg;
  }

  async function submitShareGrant() {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal || ctx.addBusy) return;
    if (!ctx.isFolder) {
      shareGrantError('Local access grants apply to folders and the share root.');
      return;
    }
    var errEl = document.getElementById('bhf-grant-err');
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    var psel = document.getElementById('bhf-grant-principal');
    var opt = (psel && psel.options && psel.selectedIndex >= 0) ? psel.options[psel.selectedIndex] : null;
    var ptype = opt ? String(opt.getAttribute('data-ptype') || '') : '';
    var principal = opt ? String(opt.getAttribute('data-principal') || '') : '';
    var roleEl = document.getElementById('bhf-grant-role');
    var role = roleEl ? String(roleEl.value || '').toLowerCase() : 'viewer';
    if (!psel || psel.disabled || !ptype || !principal) {
      shareGrantError('Choose a user or group to grant access.');
      if (psel) { try { psel.focus(); } catch (_) {} }
      return;
    }
    if (role !== 'viewer' && role !== 'editor') {
      shareGrantError('Choose Viewer or Editor.');
      return;
    }
    var sh = currentSpace();
    var shareId = sh ? spaceId(sh) : '';
    if (!shareId) { shareGrantError('No share selected.'); return; }
    var prefix = normRel(ctx.target);
    ctx.addBusy = true;
    var btn = document.getElementById('bhf-grant-submit');
    if (btn) { btn.disabled = true; btn.textContent = 'Granting…'; }
    var r = await api('POST', '/api/filebrowser/space-grants', {
      body: { share_id: shareId, principal_type: ptype, principal: principal, role: role, prefix: prefix }
    });
    if (!isMounted() || S.modalCtx !== ctx || !document.getElementById('bhf-grant-form')) return;
    ctx.addBusy = false;
    if (btn && btn.isConnected) btn.innerHTML = icon('plus') + 'Grant access';
    updateSharePrincipalsDom();
    if (!r.ok) {
      shareGrantError('Could not grant access: ' + errText(r));
      return;
    }
    toast('Local access granted to ' + principal + (prefix ? ' on ' + prefix : ''));
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    await loadShareGrants();
  }

  async function removeShareGrant(btn) {
    var ctx = S.modalCtx;
    if (!ctx || ctx.type !== 'share' || !ctx.canLocal || !btn) return;
    var target = ctx.target;
    var pt = String(btn.getAttribute('data-ptype') || 'user').toLowerCase() === 'group' ? 'group' : 'user';
    var principal = String(btn.getAttribute('data-principal') || '');
    var prefix = normRel(btn.getAttribute('data-prefix') || '');
    if (!principal) return;
    var sh = currentSpace();
    var shareId = sh ? spaceId(sh) : '';
    if (!shareId) return;
    var key = 'grant:' + pt + ':' + principal + ':' + prefix;
    if (ctx.busyGrants && ctx.busyGrants[key]) return;
    var modalAlive = function () { return S.modalCtx === ctx && !!document.getElementById('bhf-grant-form'); };
    var ok = true;
    if (typeof BH.confirm === 'function') {
      ok = await BH.confirm({
        title: 'Remove local access?',
        body: 'Remove access for <code>' + esc(principal) + '</code> on ' + (prefix ? 'folder <code>' + esc(prefix) + '</code>' : 'the whole share') + '?',
        confirmLabel: 'Remove access',
        cancelLabel: 'Cancel',
        danger: true
      });
    }
    if (!ok) {
      if (!modalAlive() && isMounted() && S.modalCtx === ctx) openShareModal(target, { tab: 'local' });
      return;
    }
    var alive = modalAlive();
    if (alive) {
      ctx.busyGrants = ctx.busyGrants || {};
      ctx.busyGrants[key] = true;
      updateShareGrantsDom();
    }
    var url = '/api/filebrowser/space-grants?share_id=' + encodeURIComponent(shareId) +
      '&principal_type=' + encodeURIComponent(pt) +
      '&principal=' + encodeURIComponent(principal) +
      '&prefix=' + encodeURIComponent(prefix);
    var r = await api('DELETE', url);
    if (!isMounted()) return;
    if (alive && modalAlive()) {
      delete ctx.busyGrants[key];
      if (!r.ok) {
        toast('Could not remove access: ' + errText(r), 'err');
        updateShareGrantsDom();
        return;
      }
      toast('Local access removed for ' + principal);
      await loadShareGrants();
      return;
    }
    if (S.modalCtx === ctx && !document.querySelector('[data-bhf-modal="share"]')) {
      openShareModal(target, { tab: 'local' });
    }
    if (!r.ok) toast('Could not remove access: ' + errText(r), 'err');
    else toast('Local access removed for ' + principal);
  }

  async function submitCreateShare() {
    if (!S.modalCtx || S.modalCtx.type !== 'share' || S.modalCtx.busy) return;
    var ctx = S.modalCtx;
    var target = ctx.target;
    if (!target) return;
    var errEl = document.getElementById('bhf-share-err');
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    var passEl = document.getElementById('bhf-share-pass');
    var expEl = document.getElementById('bhf-share-exp');
    if (!passEl || !expEl) return;
    var password = passEl.value;
    var expRaw = expEl.value.trim();
    var expires = null;
    if (expRaw !== '') {
      if (!/^\d+$/.test(expRaw) || Number(expRaw) < 1) {
        shareFormError('Expires must be a whole number of hours, 1 or more.');
        try { expEl.focus(); } catch (_) {}
        return;
      }
      expires = Number(expRaw);
    }
    var body = { path: target, prefix: target };
    if (password) body.password = password;
    if (expires !== null) body.expires_hours = expires;
    ctx.busy = true;
    var btn = document.getElementById('bhf-share-submit');
    if (btn) { btn.disabled = true; btn.textContent = 'Creating…'; }
    var r = await api('POST', apiUrl('/api/filebrowser/share', S.shareId), { body: body });
    if (!isMounted()) return;
    if (S.modalCtx === ctx) ctx.busy = false;
    if (!r.ok) {
      var msg = 'Could not create share link: ' + errText(r);
      shareFormError(msg);
      toast(msg, 'err');
      if (btn && btn.isConnected) { btn.disabled = false; btn.innerHTML = icon('share') + 'Create link'; }
      return;
    }
    var data = r.data || {};
    var token = data.token || (data.share && data.share.token) || '';
    var url = data.url && String(data.url).charAt(0) === '/' ? location.origin + data.url : (token ? shareLinkUrl(token) : '');
    if (S.modalCtx === ctx) ctx.created = { token: token, url: url };
    var fields = document.getElementById('bhf-share-fields');
    var result = document.getElementById('bhf-share-result');
    var input = document.getElementById('bhf-share-url');
    if (fields) fields.hidden = true;
    if (result) result.hidden = false;
    if (input) { input.value = url; try { input.focus(); input.select(); } catch (_) {} }
    renderShareFoot();
    toast('Share link created');
    loadActiveShares();
  }

  /* ---------- Trash ---------- */
  function openTrashModal() {
    if (!canWriteAnywhere()) { toast('You need write access to manage trash.', 'err'); return; }
    S.modalCtx = { type: 'trash', loading: true, hasData: false, busy: false };
    var html = modalHead('Trash') +
      '<div class="modal-body" data-bhf-modal="trash">' +
        '<div id="bhf-trash-list">' + inlineLoader('Loading trash…') + '</div>' +
        '<p class="hint">Deleted items are kept here so they can be restored. Purging removes them from disk immediately.</p>' +
      '</div>' +
      '<div class="modal-foot">' +
        '<button class="btn btn-secondary sm" type="button" data-bhf="trash-purge-expired">Purge expired</button>' +
        '<button class="btn btn-danger sm" type="button" id="bhf-trash-empty" data-bhf="trash-empty">' + icon('trash') + 'Empty trash</button>' +
        '<button class="btn btn-secondary" type="button" data-bhf="modal-close">Close</button>' +
      '</div>';
    openModalHtml(html, { className: 'wide' });
    loadTrashModal();
  }
  function trashListHtml(entries) {
    if (!entries || !entries.length) {
      return '<div class="empty">' + icon('trash') +
        '<b>Trash is empty.</b><span>Deleted files and folders will appear here so you can restore them.</span></div>';
    }
    return '<div class="share-m">' + entries.map(function (e) {
      var id = String(e.id || '');
      var original = String(e.original_path || '');
      var base = basename(original) || id;
      var size = e.is_dir ? 'folder' : fmtBytes(e.size);
      var when = e.deleted_at_ms ? fmtDate(e.deleted_at_ms) + ' ' + fmtTime(e.deleted_at_ms) : '—';
      var by = e.deleted_by ? ' · by ' + esc(e.deleted_by) : '';
      return '<div class="sm-row">' +
        '<span class="sm-ic" style="background:rgba(255,255,255,.03);border-color:var(--line);color:var(--t3)">' + icon(e.is_dir ? 'files' : 'file') + '</span>' +
        '<div class="sm-main">' +
          '<div class="sm-name">' + esc(base) + '</div>' +
          '<div class="sm-meta">' + esc(original) + ' · ' + esc(size) + ' · deleted ' + esc(when) + by + '</div>' +
          '<div class="sm-acts">' +
            '<button class="btn btn-secondary sm" type="button" data-bhf="trash-restore" data-id="' + esc(id) + '">' + icon('refresh') + 'Restore</button>' +
            '<button class="btn btn-danger sm" type="button" data-bhf="trash-purge" data-id="' + esc(id) + '">' + icon('trash') + 'Delete forever</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    }).join('') + '</div>';
  }
  async function loadTrashModal() {
    var list = document.getElementById('bhf-trash-list');
    if (!list) return;
    if (S.modalCtx && S.modalCtx.type === 'trash' && !S.modalCtx.hasData) list.innerHTML = inlineLoader('Loading trash…');
    var r = await api('GET', apiUrl('/api/filebrowser/trash', S.shareId));
    if (!isMounted()) return;
    var listNow = document.getElementById('bhf-trash-list');
    if (!listNow) return;
    if (!r.ok) {
      listNow.innerHTML = inlineError('Could not load trash: ' + errText(r), 'trash-retry');
      return;
    }
    if (S.modalCtx && S.modalCtx.type === 'trash') S.modalCtx.hasData = true;
    var entries = (r.data && Array.isArray(r.data.entries)) ? r.data.entries.slice() : [];
    entries.sort(function (a, b) { return (Number(b.deleted_at_ms) || 0) - (Number(a.deleted_at_ms) || 0); });
    var listNow2 = document.getElementById('bhf-trash-list');
    if (listNow2) listNow2.innerHTML = trashListHtml(entries);
    var emptyBtn = document.getElementById('bhf-trash-empty');
    if (emptyBtn) emptyBtn.disabled = entries.length === 0;
  }
  async function trashAction(kind, id) {
    if (S.modalCtx && S.modalCtx.busy) return;
    if (S.modalCtx) S.modalCtx.busy = true;
    try {
      var share = S.shareId;
      var r;
      if (kind === 'restore') {
        r = await api('POST', apiUrl('/api/filebrowser/trash/' + encodeURIComponent(id) + '/restore', share), { body: {} });
        if (!isMounted()) return;
        if (!r.ok) { toast('Restore failed: ' + errText(r), 'err'); return; }
        toast('Restored · ' + ((r.data && r.data.path) || id));
        invalidateTreeShare(share);
        if (share === S.shareId) {
          await loadListing({ silent: true });
          ensureTreePath(S.shareId, S.path);
        }
        await loadTrashModal();
      } else if (kind === 'purge') {
        var ok = true;
        if (typeof BH.confirm === 'function') {
          ok = await BH.confirm({
            title: 'Delete forever?',
            body: 'This item will be removed from trash permanently. It cannot be restored.',
            confirmLabel: 'Delete forever',
            cancelLabel: 'Cancel',
            danger: true
          });
        }
        if (!ok) {
          if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal();
          return;
        }
        r = await api('DELETE', apiUrl('/api/filebrowser/trash/' + encodeURIComponent(id), share));
        if (!isMounted()) return;
        if (!r.ok) { toast('Purge failed: ' + errText(r), 'err'); if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal(); return; }
        toast('Deleted forever');
        if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal();
      } else if (kind === 'empty') {
        var ok2 = true;
        if (typeof BH.confirm === 'function') {
          ok2 = await BH.confirm({
            title: 'Empty trash?',
            body: 'Every item in trash will be permanently deleted from disk. This cannot be undone.',
            confirmLabel: 'Empty trash',
            cancelLabel: 'Cancel',
            danger: true
          });
        }
        if (!ok2) {
          if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal();
          return;
        }
        r = await api('DELETE', apiUrl('/api/filebrowser/trash', share));
        if (!isMounted()) return;
        if (!r.ok) { toast('Empty trash failed: ' + errText(r), 'err'); if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal(); return; }
        toast('Trash emptied');
        if (S.modalCtx && S.modalCtx.type === 'trash') openTrashModal();
      } else if (kind === 'purge-expired') {
        r = await api('POST', apiUrl('/api/filebrowser/trash/purge-expired', share), { body: {} });
        if (!isMounted()) return;
        if (!r.ok) { toast('Purge expired failed: ' + errText(r), 'err'); return; }
        toast('Expired trash entries purged');
        if (S.modalCtx && S.modalCtx.type === 'trash') await loadTrashModal();
      }
    } finally {
      if (S.modalCtx) S.modalCtx.busy = false;
    }
  }

  /* ---------- Modal event delegates ---------- */
  function onModalClick(e) {
    var t = e.target && e.target.closest ? e.target.closest('[data-bhf]') : null;
    if (!t) return;
    var action = t.getAttribute('data-bhf');
    switch (action) {
      case 'modal-close':
        e.preventDefault();
        closeOurModal();
        break;
      case 'shares-retry':
        if (S.modalCtx && S.modalCtx.type === 'shares') loadSharesModal();
        break;
      case 'share-copy': {
        var tok = t.getAttribute('data-token') || '';
        if (tok) copyShareToken(tok);
        break;
      }
      case 'share-revoke': {
        var tok2 = t.getAttribute('data-token') || '';
        if (!tok2) break;
        var link = null;
        for (var i = 0; i < S.activeShares.length; i++) if (S.activeShares[i].token === tok2) { link = S.activeShares[i]; break; }
        if (link && !canManageLink(link)) { toast('Only an admin or the link creator can revoke it.', 'err'); break; }
        revokeShare(tok2);
        break;
      }
      case 'share-copy-result': {
        var input = document.getElementById('bhf-share-url');
        if (input && input.value) copyText(input.value);
        else if (S.modalCtx && S.modalCtx.created) copyText(S.modalCtx.created.url);
        break;
      }
      case 'share-tab':
        e.preventDefault();
        switchShareTab(t.getAttribute('data-tab') || 'public');
        break;
      case 'grant-retry':
        e.preventDefault();
        loadShareGrants();
        break;
      case 'principals-retry':
        e.preventDefault();
        loadSharePrincipals();
        break;
      case 'grant-remove':
        e.preventDefault();
        removeShareGrant(t);
        break;
      case 'trash-retry':
        if (S.modalCtx && S.modalCtx.type === 'trash') loadTrashModal();
        break;
      case 'trash-restore': {
        var tid = t.getAttribute('data-id') || '';
        if (tid) trashAction('restore', tid);
        break;
      }
      case 'trash-purge': {
        var tid2 = t.getAttribute('data-id') || '';
        if (tid2) trashAction('purge', tid2);
        break;
      }
      case 'trash-empty': trashAction('empty', ''); break;
      case 'trash-purge-expired': trashAction('purge-expired', ''); break;
      default: break;
    }
  }
  function onModalSubmit(e) {
    var form = e.target && e.target.closest ? e.target.closest('form') : null;
    if (!form) return;
    if (form.id === 'bhf-share-form') {
      e.preventDefault();
      submitCreateShare();
      return;
    }
    if (form.id === 'bhf-grant-form') {
      e.preventDefault();
      submitShareGrant();
    }
  }

  /* ---------- Live share events (SSE) ---------- */
  function isShareMetaTopic(topic) {
    if (!topic) return false;
    if (topic === 'share.created' || topic === 'share.deleted') return true;
    if (topic === 'grant_added' || topic === 'grant_revoked') return true;
    if (topic.indexOf('security.share.') === 0) return true;
    if (topic.indexOf('share.') === 0) return true;
    if (topic.indexOf('grant_') === 0) return true;
    return false;
  }
  function isRenameTopic(topic) {
    if (!topic) return false;
    if (topic === 'filebrowser.rename' || topic === 'filesync.file_renamed' || topic === 'notes.renamed') return true;
    return /\.renamed?$/.test(topic) || /_renamed$/.test(topic);
  }
  function addEventPath(out, seen, raw) {
    if (typeof raw !== 'string') return;
    var p = normRel(raw);
    if (!p || seen[p]) return;
    seen[p] = true;
    out.push(p);
  }
  function extractEventPaths(payload) {
    var out = [];
    var seen = {};
    if (Object.prototype.hasOwnProperty.call(payload, 'share_path')) {
      if (typeof payload.share_path !== 'string') return out;
      addEventPath(out, seen, payload.share_path);
      if (typeof payload.old_share_path === 'string') addEventPath(out, seen, payload.old_share_path);
      return out;
    }
    if (Array.isArray(payload.paths)) {
      for (var i = 0; i < payload.paths.length; i++) addEventPath(out, seen, payload.paths[i]);
    }
    var keys = ['path', 'from', 'to', 'old_path', 'new_path'];
    for (var k = 0; k < keys.length; k++) addEventPath(out, seen, payload[keys[k]]);
    return out;
  }
  function extractRenamePair(payload) {
    var from = '';
    var to = '';
    if (Object.prototype.hasOwnProperty.call(payload, 'share_path')) {
      if (typeof payload.share_path !== 'string') return null;
      from = typeof payload.old_share_path === 'string' ? normRel(payload.old_share_path) : '';
      to = normRel(payload.share_path);
    } else {
      if (typeof payload.from === 'string') from = normRel(payload.from);
      else if (typeof payload.old_path === 'string') from = normRel(payload.old_path);
      if (typeof payload.to === 'string') to = normRel(payload.to);
      else if (typeof payload.new_path === 'string') to = normRel(payload.new_path);
      else if (typeof payload.path === 'string') to = normRel(payload.path);
    }
    if (!from || !to || from === to) return null;
    return { from: from, to: to };
  }
  function parseLiveEvent(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var topic = String(raw.topic != null ? raw.topic : (raw.name != null ? raw.name : '')).trim();
    if (!topic) return null;
    var payload = raw.payload;
    if (typeof payload === 'string') {
      try { payload = JSON.parse(payload); } catch (_) { payload = {}; }
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) payload = {};
    if (isShareMetaTopic(topic)) return { meta: true, topic: topic };
    if (topic === 'filebrowser.download') return null;
    var shareId = typeof payload.share_id === 'string' ? payload.share_id
      : (payload.share_id !== undefined && payload.share_id !== null ? String(payload.share_id) : '');
    if (!shareId) return null;
    var paths = extractEventPaths(payload);
    if (!paths.length) return null;
    var rename = null;
    if (isRenameTopic(topic)) rename = extractRenamePair(payload);
    return { meta: false, topic: topic, shareId: shareId, paths: paths, rename: rename };
  }
  function handleLiveMessage(e) {
    var raw;
    try { raw = JSON.parse(e.data); } catch (_) { return; }
    var parsed = parseLiveEvent(raw);
    if (!parsed) return;
    if (parsed.meta) {
      livePending.sharesDirty = true;
    } else {
      if (!livePending.paths[parsed.shareId]) livePending.paths[parsed.shareId] = {};
      var bucket = livePending.paths[parsed.shareId];
      for (var i = 0; i < parsed.paths.length; i++) bucket[parsed.paths[i]] = true;
      if (parsed.rename) {
        livePending.renames.push({
          share: parsed.shareId,
          from: parsed.rename.from,
          to: parsed.rename.to
        });
      }
    }
    scheduleLiveFlush();
  }
  function livePendingHasWork() {
    if (livePending.sharesDirty) return true;
    if (livePending.renames && livePending.renames.length) return true;
    var shares = Object.keys(livePending.paths || {});
    for (var i = 0; i < shares.length; i++) {
      if (Object.keys(livePending.paths[shares[i]] || {}).length) return true;
    }
    return false;
  }
  function scheduleLiveFlush() {
    if (liveTimer || liveBusy) return;
    if (!livePendingHasWork()) return;
    liveTimer = setTimeout(function () {
      liveTimer = null;
      flushLive();
    }, LIVE_DEBOUNCE_MS);
  }
  function startLiveEvents() {
    if (liveSource) return;
    if (typeof EventSource === 'undefined') return;
    liveEpoch++;
    liveBusy = false;
    livePending = { sharesDirty: false, paths: {}, renames: [] };
    if (liveTimer) {
      clearTimeout(liveTimer);
      liveTimer = null;
    }
    var es;
    try { es = new EventSource('/api/events'); } catch (_) { return; }
    liveSource = es;
    es.onmessage = function (e) {
      if (liveSource !== es) return;
      handleLiveMessage(e);
    };
    es.onerror = function () {
      if (liveSource !== es) return;
      // EventSource reconnects automatically; keep the connection open.
    };
  }
  function stopLiveEvents() {
    liveEpoch++;
    liveBusy = false;
    if (liveTimer) {
      clearTimeout(liveTimer);
      liveTimer = null;
    }
    livePending = { sharesDirty: false, paths: {}, renames: [] };
    if (liveSource) {
      var es = liveSource;
      liveSource = null;
      try { es.close(); } catch (_) {}
    }
  }
  function listingAffectedBy(pathSet) {
    if (!S.shareId) return false;
    var keys = Object.keys(pathSet || {});
    for (var i = 0; i < keys.length; i++) {
      var p = keys[i];
      if (!p) continue;
      if (p === S.path) return true;
      if (dirname(p) === S.path) return true;
      if (S.path && S.path.indexOf(p + '/') === 0) return true;
    }
    return false;
  }
  function applyLiveViewerRename(renames) {
    if (!S.viewer || !Array.isArray(renames) || !renames.length) return;
    for (var i = 0; i < renames.length; i++) {
      var rn = renames[i];
      if (!rn || rn.share !== S.shareId) continue;
      if (!S.viewer || S.viewer.path !== rn.from) continue;
      var oldPath = S.viewer.path;
      var keepEditor = S.viewer.kind === 'text' && S.viewer.editing && !!document.getElementById('bhf-editor');
      S.viewer.path = rn.to;
      S.viewer.name = basename(rn.to) || S.viewer.name;
      if (S.selected.has(oldPath)) {
        S.selected.delete(oldPath);
        S.selected.add(rn.to);
      }
      if (S.inspector === oldPath) S.inspector = rn.to;
      if (keepEditor) {
        // Keep the live textarea (and unsaved edits/caret) intact; update
        // only the visible path metadata to the renamed location.
        var root = document.getElementById('previewRoot');
        var pathEl = root ? root.querySelector('.sheet-head .sh-path') : null;
        if (pathEl) {
          pathEl.textContent = rn.to;
          pathEl.title = displayPath(rn.to);
        }
        var sheet = root ? root.querySelector('.sheet') : null;
        if (sheet) sheet.setAttribute('aria-label', 'Preview of ' + (S.viewer.name || basename(rn.to)));
      } else {
        renderPreview(true);
      }
      break;
    }
  }
  function maybeReloadPreview(changedSet) {
    if (!S.sheetOpen || !S.viewer || S.viewer.kind !== 'text') return;
    if (S.listingError) return;
    var v = S.viewer;
    if (!v.path || !Object.prototype.hasOwnProperty.call(changedSet || {}, v.path)) return;
    if (v.dirty || v.editing || S.savingViewer) return;
    var ae = document.activeElement;
    if (ae && ae.id === 'bhf-editor') return;
    if (!isMounted()) return;
    var entry = findEntry(v.path);
    if (!entry || entry.is_dir) return;
    var focusInfo = captureFocus();
    openPreviewFor(entry, true);
    restoreFocus(focusInfo);
  }
  async function applyLiveBatch(batch, epoch) {
    var invalidations = {};
    var shares = Object.keys(batch.paths || {});
    for (var i = 0; i < shares.length; i++) {
      var share = shares[i];
      var set = batch.paths[share] || {};
      var keys = Object.keys(set);
      var list = [];
      var seen = {};
      for (var k = 0; k < keys.length; k++) {
        var p = normRel(keys[k]);
        if (!p) continue;
        if (!seen[p]) { seen[p] = true; list.push(p); }
        var parent = dirname(p);
        if (parent !== p && !seen[parent]) { seen[parent] = true; list.push(parent); }
      }
      invalidations[share] = list;
      for (var j = 0; j < list.length; j++) invalidateTreePath(share, list[j]);
    }
    applyLiveViewerRename(batch.renames || []);
    if (epoch !== liveEpoch || !isMounted()) return;
    var changedCurrent = S.shareId && batch.paths ? batch.paths[S.shareId] : null;
    if (batch.sharesDirty) {
      await bootstrap({ silent: true });
      if (epoch !== liveEpoch || !isMounted()) return;
    } else if (changedCurrent && listingAffectedBy(changedCurrent)) {
      await loadListing({ started: true, silent: true, preserveFocus: true });
      if (epoch !== liveEpoch || !isMounted()) return;
    }
    var invalidShares = Object.keys(invalidations);
    for (var s = 0; s < invalidShares.length; s++) {
      refreshOpenTreePaths(invalidShares[s], invalidations[invalidShares[s]]);
    }
    if (changedCurrent) maybeReloadPreview(changedCurrent);
  }
  async function flushLive() {
    if (!isMounted()) return;
    if (liveBusy) { scheduleLiveFlush(); return; }
    if (!livePendingHasWork()) return;
    var epoch = liveEpoch;
    var batch = livePending;
    livePending = { sharesDirty: false, paths: {}, renames: [] };
    liveBusy = true;
    var focusInfo = captureFocus();
    try {
      await applyLiveBatch(batch, epoch);
    } catch (_) {
      // Live refreshes are best-effort; the next event or manual refresh recovers.
    } finally {
      if (epoch === liveEpoch) {
        liveBusy = false;
        if (isMounted() && livePendingHasWork()) scheduleLiveFlush();
        if (isMounted()) restoreFocus(focusInfo);
      }
    }
  }

  /* ---------- View lifecycle ---------- */
  function render(host, opts) {
    detach();
    S.mounted = true;
    bindHost(host);
    bindGlobal();
    if (typeof BH.setChrome === 'function') {
      try { BH.setChrome({ title: 'Files', folio: '02' }); } catch (_) {}
    }
    if (opts && typeof opts === 'object') {
      var hasShareOpt = opts.share !== undefined && opts.share !== null;
      var hasDirOpt = opts.dir !== undefined && opts.dir !== null;
      if (hasShareOpt || hasDirOpt) {
        var wantedShare = hasShareOpt ? String(opts.share || '') : S.shareId;
        var wantedPath = hasDirOpt ? normRel(opts.dir) : (hasShareOpt ? '' : S.path);
        if (wantedShare !== S.shareId || wantedPath !== S.path) {
          resetLocation(wantedShare, wantedPath);
          S.treeOpen[treeKey(S.shareId, '')] = true;
          markAncestorsOpen(S.shareId, S.path);
          S.animated = false;
        } else if (hasShareOpt) {
          S.shareId = wantedShare;
        }
      }
    }
    startLiveEvents();
    if (!S.spacesLoaded) {
      if (!S.loadingSpaces) bootstrap();
      else paint();
    } else {
      paint();
      bootstrap();
    }
  }
  function cleanup() {
    S.mounted = false;
    stopLiveEvents();
    detach();
    S.host = null;
    S.animated = false;
    S.listing = false;
    S.loadingSpaces = false;
    S.listingToken++;
    S.initToken++;
    S.viewerToken++;
    S.sharesToken++;
    S.listingError = null;
    var pr = document.getElementById('previewRoot');
    if (pr) pr.innerHTML = '';
    if (hasOurModal()) {
      try { if (typeof BH.closeModal === 'function') BH.closeModal(); } catch (_) {}
    }
    S.modalCtx = null;
  }

  if (typeof BH.registerView === 'function') {
    BH.registerView('files', { render: render, cleanup: cleanup, applyRoute: applyRoute });
  }
})();
