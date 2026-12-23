/* ByteHive production module — Notes
 * Registers BH.views.notes against the real /api/notes/* endpoints.
 * No demo data, no external requests.
 */
(function () {
  'use strict';

  var BH = window.BH;
  if (!BH || typeof BH.registerView !== 'function') return;

  /* ======================================================================
   * Module state (persists across view switches; drafts are never lost)
   * ==================================================================== */

  var S = {
    entries: [],
    selectedPath: null,
    note: null,          // {path, content, savedContent, hash, serverHash, size, modified_ms, editable, role}
    mode: 'edit',        // 'edit' | 'preview'
    query: '',
    searchResults: null, // server search results for the current query
    searchTruncated: false,
    searchError: null,
    loadingList: false,
    listError: null,
    loadingNote: false,
    noteError: null,
    conflict: null,      // {currentContent, currentHash}
    dirty: false,
    saving: false,
    busy: false          // rename / delete / create in flight
  };

  var drafts = {};       // path -> {content, baseHash}

  var renderSeq = 0;
  var openSeq = 0;
  var searchSeq = 0;
  var searchTimer = null;
  var styleAdded = false;
  var routedPath = '';

  var activeHost = null;
  var hostListeners = null;
  var docKeyHandler = null;
  var searchEl = null;
  var searchHandler = null;

  /* ======================================================================
   * Small helpers
   * ==================================================================== */

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function esc(value) {
    var s = value == null ? '' : String(value);
    if (BH && typeof BH.esc === 'function') {
      try { return String(BH.esc(s)); } catch (e) { /* fall through */ }
    }
    return escapeHtml(s);
  }

  function escAttr(value) {
    return esc(value).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function icon(name) {
    if (BH && typeof BH.icon === 'function') {
      try { return BH.icon(name) || ''; } catch (e) { return ''; }
    }
    return '';
  }

  function toast(msg, kind) {
    if (BH && typeof BH.toast === 'function') {
      try { BH.toast(msg, kind || 'ok'); } catch (e) { /* ignore */ }
    }
  }

  function errMsg(resp, fallback) {
    if (resp) {
      var d = resp.data;
      if (d && typeof d === 'object') {
        if (typeof d.error === 'string' && d.error) return d.error;
        if (typeof d.message === 'string' && d.message) return d.message;
      }
      if (typeof d === 'string' && d) return d;
      if (typeof resp.error === 'string' && resp.error) return resp.error;
    }
    return fallback || 'Request failed';
  }

  function conflictData(resp) {
    function check(o) {
      if (o && typeof o === 'object' && !Array.isArray(o)) {
        if (o.error === 'conflict' || 'current_content' in o || 'current_hash' in o) return o;
      }
      return null;
    }
    if (!resp) return null;
    var direct = check(resp.data);
    if (direct) return direct;
    if (typeof resp.data === 'string') {
      try { var p = check(JSON.parse(resp.data)); if (p) return p; } catch (e) { /* ignore */ }
    }
    if (typeof resp.error === 'string') {
      try { var q = check(JSON.parse(resp.error)); if (q) return q; } catch (e) { /* ignore */ }
    }
    return null;
  }

  function fmtBytes(n) {
    if (BH && typeof BH.fmtBytes === 'function') {
      try { return BH.fmtBytes(Number(n) || 0); } catch (e) { /* fall through */ }
    }
    var v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + ' MB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function fmtWhen(ms) {
    if (!ms) return '—';
    if (BH && typeof BH.fmtDate === 'function') {
      try { return BH.fmtDate(ms) || '—'; } catch (e) { /* fall through */ }
    }
    try {
      var d = new Date(ms);
      if (isNaN(d.getTime())) return '—';
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    } catch (e) { return '—'; }
  }

  function fullWhen(ms) {
    if (!ms) return '';
    try { return new Date(ms).toLocaleString(); } catch (e) { return ''; }
  }

  function byteLength(value) {
    var s = value == null ? '' : String(value);
    if (typeof TextEncoder !== 'undefined') {
      try { return new TextEncoder().encode(s).length; } catch (e) { /* fall through */ }
    }
    if (typeof Blob !== 'undefined') {
      try { return new Blob([s]).size; } catch (e) { /* fall through */ }
    }
    return s.length;
  }

  function noteTitle(path) {
    var base = String(path || '').split('/').pop() || String(path || '');
    return base.replace(/\.md$/i, '');
  }

  function cleanNoteName(raw) {
    var name = String(raw == null ? '' : raw).trim();
    while (/\.md$/i.test(name)) name = name.slice(0, -3).trim();
    if (!name) return { error: 'Note name cannot be empty' };
    if (name.indexOf('/') !== -1 || name.indexOf('\\') !== -1) {
      return { error: 'Note name cannot contain / or \\' };
    }
    if (name === '.' || name === '..') return { error: 'Invalid note name' };
    if (/[\u0000-\u001f\u007f]/.test(name)) return { error: 'Invalid note name' };
    return { name: name };
  }

  function conflictCopyPath(path, n) {
    var p = String(path || '');
    var slash = p.lastIndexOf('/');
    var dir = slash >= 0 ? p.slice(0, slash + 1) : '';
    var base = slash >= 0 ? p.slice(slash + 1) : p;
    var stem = base.replace(/\.md$/i, '');
    var suffix = n && n > 1 ? ' (conflict copy ' + n + ')' : ' (conflict copy)';
    return dir + stem + suffix + '.md';
  }

  function alive(token) {
    return token === renderSeq && !!activeHost && activeHost.isConnected === true;
  }

  function pushNoteRoute(path) {
    var p = path ? String(path) : '';
    if (routedPath === p) return;
    routedPath = p;
    if (BH && typeof BH.pushRoute === 'function') {
      try { BH.pushRoute('notes', p ? { path: p } : {}); } catch (e) { /* ignore */ }
    }
  }
  function replaceNoteRoute(path) {
    var p = path ? String(path) : '';
    routedPath = p;
    if (BH && typeof BH.replaceRoute === 'function') {
      try { BH.replaceRoute('notes', p ? { path: p } : {}); } catch (e) { /* ignore */ }
    }
  }
  function clearNoteSelection() {
    persistDraft();
    openSeq++;
    S.loadingNote = false;
    S.selectedPath = null;
    S.note = null;
    S.noteError = null;
    S.conflict = null;
    S.dirty = false;
    S.mode = 'edit';
    if (alive(renderSeq)) {
      renderList();
      renderPane();
    }
  }
  function applyRoute(opts) {
    opts = opts || {};
    var path = typeof opts.path === 'string' ? opts.path : '';
    routedPath = path;
    if (!path) {
      clearNoteSelection();
      return Promise.resolve();
    }
    if (!alive(renderSeq)) return Promise.resolve();
    if (S.note && S.note.path === path && !S.noteError) {
      if (S.selectedPath !== path) {
        S.selectedPath = path;
        renderList();
      }
      return Promise.resolve();
    }
    if (S.loadingNote && S.selectedPath === path) return Promise.resolve();
    persistDraft();
    S.selectedPath = path;
    S.note = null;
    S.noteError = null;
    S.conflict = null;
    S.dirty = false;
    S.loadingNote = true;
    renderList();
    renderPane();
    return openNote(path, renderSeq).then(function () {
      if (!alive(renderSeq)) return;
      var actual = S.selectedPath || '';
      if (actual !== path) replaceNoteRoute(actual);
    }, function () {});
  }

  function qs(sel) {
    if (!activeHost) return null;
    try { return activeHost.querySelector(sel); } catch (e) { return null; }
  }

  function stateInfo() {
    if (S.saving) return { text: 'Saving…', cls: '' };
    if (S.conflict) return { text: 'Conflict — changed on server', cls: 'dirty' };
    if (!S.note) return { text: '', cls: '' };
    if (!S.note.editable) return { text: 'Read-only', cls: '' };
    if (S.note.content !== S.note.savedContent) return { text: 'Unsaved changes', cls: 'dirty' };
    return { text: 'Saved', cls: 'saved' };
  }

  function persistDraft() {
    if (!S.note) return;
    var dirty = S.note.content !== S.note.savedContent;
    if (dirty) {
      drafts[S.note.path] = { content: S.note.content, baseHash: S.note.hash || '' };
    } else {
      delete drafts[S.note.path];
    }
  }

  /* ======================================================================
   * Markdown renderer (client-side, escaped first, safe links only)
   * ==================================================================== */

  function mdInline(str) {
    var tokens = [];
    function stash(html) {
      tokens.push(html);
      return '\u0000' + (tokens.length - 1) + '\u0000';
    }
    str = str.replace(/`([^`]+)`/g, function (_, code) {
      return stash('<code>' + code + '</code>');
    });
    str = str.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/gi, function (_, label, url) {
      return stash('<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + label + '</a>');
    });
    str = str.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    str = str.replace(/__([^_]+)__/g, '<strong>$1</strong>');
    str = str.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
    str = str.replace(/(^|[^_\w])_([^_\n]+)_/g, '$1<em>$2</em>');
    str = str.replace(/\u0000(\d+)\u0000/g, function (_, i) {
      return tokens[Number(i)] || '';
    });
    return str;
  }

  function mdToHtml(src) {
    var lines = String(src == null ? '' : src).replace(/\r\n?/g, '\n').split('\n');
    var out = [];
    var mode = null;
    var fence = false;
    var taskIndex = 0;
    var editable = !!(S.note && S.note.editable && !S.saving && !S.busy);

    function close() {
      if (mode) {
        out.push('</' + mode + '>');
        mode = null;
      }
    }

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      if (fence) {
        if (/^\s*```/.test(raw)) {
          out.push('</code></pre>');
          fence = false;
        } else {
          out.push(escapeHtml(raw) + '\n');
        }
        continue;
      }

      var trimmed = raw.replace(/\s+$/, '');
      if (/^\s*```/.test(trimmed)) {
        close();
        var info = trimmed.trim().slice(3).trim();
        var lang = info.replace(/[^\w-]/g, '');
        out.push('<pre><code' + (lang ? ' class="language-' + escapeHtml(lang) + '"' : '') + '>');
        fence = true;
        continue;
      }
      if (!trimmed.trim()) {
        close();
        continue;
      }

      var line = escapeHtml(trimmed);
      var m;

      if ((m = line.match(/^(#{1,6})\s+(.*)$/))) {
        close();
        var depth = m[1].length;
        var tag = depth === 1 ? 'h2' : (depth === 2 ? 'h3' : 'h4');
        out.push('<' + tag + '>' + mdInline(m[2]) + '</' + tag + '>');
        continue;
      }
      if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(line.trim())) {
        close();
        out.push('<hr>');
        continue;
      }
      if ((m = line.match(/^- \[([ xX])\]\s+(.*)$/))) {
        if (mode !== 'ul') {
          close();
          out.push('<ul class="tasks">');
          mode = 'ul';
        }
        var done = m[1].toLowerCase() === 'x';
        var idx = taskIndex++;
        out.push(
          '<li><label><input type="checkbox" data-notes-task="' + idx + '"' +
          (done ? ' checked' : '') +
          (editable ? '' : ' disabled') +
          ' aria-label="Task ' + (idx + 1) + '">' +
          '<span' + (done ? ' class="done"' : '') + '>' + mdInline(m[2]) + '</span>' +
          '</label></li>'
        );
        continue;
      }
      if ((m = line.match(/^[-*+]\s+(.*)$/))) {
        if (mode !== 'ul') {
          close();
          out.push('<ul>');
          mode = 'ul';
        }
        out.push('<li>' + mdInline(m[1]) + '</li>');
        continue;
      }
      if ((m = line.match(/^\d+\.\s+(.*)$/))) {
        if (mode !== 'ol') {
          close();
          out.push('<ol>');
          mode = 'ol';
        }
        out.push('<li>' + mdInline(m[1]) + '</li>');
        continue;
      }
      if ((m = line.match(/^&gt;\s?(.*)$/))) {
        close();
        out.push('<blockquote>' + mdInline(m[1]) + '</blockquote>');
        continue;
      }

      close();
      out.push('<p>' + mdInline(line) + '</p>');
    }
    if (fence) out.push('</code></pre>');
    close();
    return out.join('');
  }

  /* ======================================================================
   * Scoped CSS (unique notes- prefix; inject once)
   * ==================================================================== */

  var NOTES_CSS = [
    '.notes-wrap .idx-tools{display:flex;align-items:center;gap:8px;min-width:0}',
    '.notes-wrap .idx-tools .mono{white-space:nowrap}',
    '.notes-wrap .note-title-row h2{min-width:0;overflow-wrap:anywhere}',
    '.notes-wrap .notes-path-meta{min-width:0;max-width:100%}',
    '.notes-wrap .notes-path-meta b{white-space:normal;overflow-wrap:anywhere}',
    '.notes-wrap .notes-state.dirty{color:var(--amber)}',
    '.notes-wrap .notes-state.saved{color:var(--ok)}',
    '.notes-wrap .notes-banner{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:8px 28px;border-bottom:1px solid var(--line);background:var(--panel);color:var(--t2);font-size:12px;line-height:1.5}',
    '.notes-wrap .notes-banner .ic{width:14px;height:14px;flex:none}',
    '.notes-wrap .notes-banner .spacer{flex:1}',
    '.notes-wrap .notes-banner b{color:var(--t1);font-weight:600}',
    '.notes-wrap .notes-banner.readonly{background:var(--accent-wash);border-bottom-color:var(--accent-line)}',
    '.notes-wrap .notes-banner.readonly .ic{color:var(--accent)}',
    '.notes-wrap .notes-banner.conflict{background:rgba(255,172,28,.07);border-bottom-color:var(--amber-line)}',
    '.notes-wrap .notes-banner.conflict .ic{color:var(--amber)}',
    '.notes-wrap .note-toolbar{display:flex;align-items:center;gap:3px;flex-wrap:wrap;max-width:860px;margin:0 0 8px;padding:4px;border:1px solid var(--line);border-radius:var(--r);background:var(--panel)}',
    '.notes-wrap .notes-fmt{display:inline-flex;align-items:center;justify-content:center;min-width:26px;height:24px;padding:0 6px;border:1px solid transparent;border-radius:var(--r);background:none;color:var(--t2);font:500 11px/1 var(--mono);cursor:pointer}',
    '.notes-wrap .notes-fmt:hover:not(:disabled){background:var(--panel-3);border-color:var(--line);color:var(--t1)}',
    '.notes-wrap .notes-fmt:disabled{opacity:.4;cursor:not-allowed}',
    '.notes-wrap .notes-fmt-sep{width:1px;height:16px;background:var(--line);margin:0 3px}',
    '.notes-wrap .md a{color:var(--accent);text-decoration:underline;text-underline-offset:2px}',
    '.notes-wrap .md h2{font:600 15px/1.3 var(--sans);letter-spacing:-.01em;color:var(--t1);margin:18px 0 8px}',
    '.notes-wrap .md h2:first-child{margin-top:4px}',
    '.notes-wrap .md pre{margin:0 0 12px;padding:11px 12px;border:1px solid var(--line);border-radius:var(--r);background:var(--inset);overflow:auto}',
    '.notes-wrap .md pre code{display:block;padding:0;border:0;background:none;color:var(--t2);font:400 11.5px/1.65 var(--mono);white-space:pre;tab-size:2}',
    '.notes-wrap .md hr{border:0;border-top:1px solid var(--line);margin:14px 0}',
    '.notes-wrap .md ul.tasks input:disabled{cursor:default}',
    '.notes-wrap .notes-empty-pane{min-height:100%;display:flex;align-items:center;justify-content:center;padding:28px}',
    '.notes-wrap .notes-empty-pane .empty{max-width:360px}',
    '.notes-wrap .notes-loading .ic{animation:pulse 1.4s ease-in-out infinite}',
    '.notes-wrap .notes-search-err{padding:6px 14px;border-bottom:1px solid var(--line-soft);font:400 10.5px/1.4 var(--mono);color:var(--amber);overflow-wrap:anywhere}',
    '.notes-wrap .note-editor:disabled{opacity:.65;cursor:default}',
    '@media (max-width:720px){',
    '  .notes-wrap .notes-banner{padding:8px 14px}',
    '  .notes-wrap .notes-empty-pane{min-height:360px;padding:20px 14px}',
    '}'
  ].join('\n');

  function ensureStyle() {
    if (styleAdded) return;
    styleAdded = true;
    if (BH && typeof BH.addStyle === 'function') {
      try { BH.addStyle(NOTES_CSS, 'bh-notes-css'); } catch (e) { /* ignore */ }
    }
  }

  /* ======================================================================
   * Search / list helpers
   * ==================================================================== */

  function scheduleSearch() {
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    var q = S.query.trim();
    searchSeq++;
    if (!q) {
      S.searchResults = null;
      S.searchTruncated = false;
      S.searchError = null;
      renderList();
      return;
    }
    var expectedSeq = searchSeq;
    S.searchResults = null;
    S.searchTruncated = false;
    S.searchError = null;
    renderList();
    searchTimer = setTimeout(function () {
      searchTimer = null;
      runSearch(q, expectedSeq);
    }, 220);
  }

  async function runSearch(q, seq) {
    var token = renderSeq;
    var resp;
    try {
      resp = await BH.api('GET', '/api/notes/search?q=' + encodeURIComponent(q));
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    if (!alive(token) || seq !== searchSeq) return;
    if (S.query.trim() !== q) return;
    if (resp && resp.ok && resp.data && Array.isArray(resp.data.results)) {
      S.searchResults = resp.data.results.filter(function (e) {
        return e && typeof e === 'object' && !e.is_dir && typeof e.path === 'string' && e.path;
      });
      S.searchTruncated = !!resp.data.truncated;
      S.searchError = null;
    } else if (resp && resp.status === 400) {
      S.searchError = null;
    } else {
      S.searchError = 'Content search unavailable — filtering titles only';
    }
    renderList();
  }

  function visibleEntries() {
    var q = S.query.trim().toLowerCase();
    if (!q) return S.entries;
    if (S.searchResults) return S.searchResults;
    return S.entries.filter(function (e) {
      var hay = ((e.title || '') + ' ' + (e.path || '') + ' ' + (e.name || '')).toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  async function loadList(token) {
    var resp;
    try {
      resp = await BH.api('GET', '/api/notes/list?prefix=');
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    if (!alive(token)) return false;
    if (resp && resp.ok && resp.data) {
      var raw = Array.isArray(resp.data.entries) ? resp.data.entries : (Array.isArray(resp.data.notes) ? resp.data.notes : null);
      if (raw) {
        S.entries = raw.filter(function (e) {
          return e && typeof e === 'object' && !e.is_dir && typeof e.path === 'string' && e.path;
        });
        S.listError = null;
        return true;
      }
    }
    if (resp && resp.status === 403) S.listError = 'You do not have access to notes.';
    else S.listError = errMsg(resp, 'Could not load notes');
    return false;
  }

  async function refreshList() {
    var token = renderSeq;
    var ok = await loadList(token);
    if (!alive(token)) return;
    if (ok && S.query.trim()) {
      S.searchResults = null;
      S.searchTruncated = false;
      S.searchError = null;
      renderList();
      scheduleSearch();
      return;
    }
    renderList();
  }

  /* ======================================================================
   * Rendering
   * ==================================================================== */

  function searchSlotHtml() {
    return '<label class="search" aria-label="Search notes">' +
      icon('search') +
      '<input id="notesSearch" type="search" placeholder="Search notes…" value="' + escAttr(S.query) + '" autocomplete="off" spellcheck="false">' +
      '</label>';
  }

  function skeletonHtml() {
    return '<div class="notes-wrap view-enter">' +
      '<div class="notes-grid">' +
        '<aside class="notes-index" aria-label="Notes list">' +
          '<div class="idx-head">' +
            '<span class="cap" id="notesIdxLabel">Notes</span>' +
            '<div class="idx-tools">' +
              '<span class="mono" id="notesCount"></span>' +
              '<button class="btn sm btn-primary" type="button" data-act="new" title="New note" aria-label="New note">' +
                icon('plus') + '<span>New</span>' +
              '</button>' +
            '</div>' +
          '</div>' +
          '<div class="idx-list" id="notesList"></div>' +
        '</aside>' +
        '<section class="note-pane" id="notesPane" aria-label="Note"></section>' +
      '</div>' +
    '</div>';
  }

  function renderList() {
    if (!activeHost) return;
    var listEl = qs('#notesList');
    var countEl = qs('#notesCount');
    var labelEl = qs('#notesIdxLabel');
    if (!listEl) return;

    var q = S.query.trim();
    var vis = visibleEntries();
    if (labelEl) labelEl.textContent = q ? 'Search' : 'Notes';
    if (countEl) {
      if (S.loadingList && !S.entries.length) countEl.textContent = '…';
      else if (q) countEl.textContent = vis.length + (S.searchTruncated ? '+' : '') + ' of ' + S.entries.length;
      else countEl.textContent = S.entries.length + (S.entries.length === 1 ? ' note' : ' notes');
    }

    var html = '';
    if (!S.entries.length) {
      if (S.loadingList) {
        html = '<div class="empty notes-loading">' + icon('notes') + '<b>Loading notes…</b></div>';
      } else if (S.listError) {
        html = '<div class="empty">' + icon('alert') +
          '<b>Couldn\'t load notes</b><span>' + esc(S.listError) + '</span>' +
          '<div class="row"><button class="btn sm btn-secondary" type="button" data-act="reload">' + icon('refresh') + 'Retry</button></div>' +
          '</div>';
      } else {
        html = '<div class="empty">' + icon('notes') +
          '<b>No notes yet</b><span>Create your first note to get started.</span>' +
          '<div class="row"><button class="btn sm btn-primary" type="button" data-act="new">' + icon('plus') + 'New note</button></div>' +
          '</div>';
      }
    } else {
      if (S.listError) html += '<div class="notes-search-err">' + esc(S.listError) + '</div>';
      if (S.searchError) html += '<div class="notes-search-err">' + esc(S.searchError) + '</div>';
      if (!vis.length) {
        html += '<div class="empty">' + icon('search') +
          '<b>No notes match “' + esc(q) + '”.</b>' +
          '<span>Search covers titles, paths and note content.</span>' +
          '</div>';
      } else {
        html += vis.map(function (e) {
          var path = e.path;
          var active = path === S.selectedPath;
          var title = e.title || e.name || noteTitle(path);
          var modified = e.modified_ms || (e.mtime ? e.mtime * 1000 : 0);
          var meta = '<span class="mono">' + esc(fmtBytes(e.size || 0)) + '</span>' +
            '<span class="mono">' + esc(fmtWhen(modified)) + '</span>';
          if (drafts[path]) meta += '<span class="pill hold">draft</span>';
          if (e.match === 'content') meta += '<span class="pill">content</span>';
          return '<button class="note-item' + (active ? ' active' : '') + '" type="button" data-act="pick" data-path="' + escAttr(path) + '" aria-pressed="' + (active ? 'true' : 'false') + '" title="' + escAttr(path) + '">' +
            '<span class="ni-title">' + esc(title) + '</span>' +
            '<span class="ni-meta">' + meta + '</span>' +
            '</button>';
        }).join('');
      }
    }
    listEl.innerHTML = html;
    refreshActions();
  }

  function emptyPaneHtml(iconName, title, detail, actionHtml, loading) {
    return '<div class="notes-empty-pane"><div class="empty' + (loading ? ' notes-loading' : '') + '">' +
      icon(iconName) +
      '<b>' + esc(title) + '</b>' +
      (detail ? '<span>' + esc(detail) + '</span>' : '') +
      (actionHtml ? '<div class="row">' + actionHtml + '</div>' : '') +
      '</div></div>';
  }

  function formatToolbarHtml() {
    var fmts = [
      { cmd: 'bold', label: 'B', title: 'Bold (**text**)' },
      { cmd: 'italic', label: 'I', title: 'Italic (*text*)' },
      { cmd: 'code', label: '`code`', title: 'Inline code' },
      { cmd: 'h2', label: 'H2', title: 'Heading' },
      { cmd: 'ul', label: '• List', title: 'Bulleted list' },
      { cmd: 'task', label: '☐ Task', title: 'Task list' },
      { cmd: 'quote', label: '❝ Quote', title: 'Blockquote' },
      { cmd: 'fence', label: '```', title: 'Code block' },
      { cmd: 'link', label: 'Link', title: 'Link' }
    ];
    return fmts.map(function (f) {
      return '<button class="notes-fmt" type="button" data-fmt="' + f.cmd + '" title="' + escAttr(f.title) + '" aria-label="' + escAttr(f.title) + '">' + esc(f.label) + '</button>';
    }).join('');
  }

  function renderPane() {
    if (!activeHost) return;
    var pane = qs('#notesPane');
    if (!pane) return;

    if (S.loadingNote) {
      pane.innerHTML = emptyPaneHtml('notes', 'Loading note…', '', '', true);
      return;
    }

    if (!S.note) {
      if (S.loadingList && !S.entries.length) {
        pane.innerHTML = emptyPaneHtml('notes', 'Loading notes…', '', '', true);
        return;
      }
      if (S.listError && !S.entries.length) {
        pane.innerHTML = emptyPaneHtml(
          'alert',
          'Couldn\'t load notes',
          S.listError,
          '<button class="btn sm btn-secondary" type="button" data-act="reload">' + icon('refresh') + 'Retry</button>'
        );
        return;
      }
      if (!S.entries.length) {
        pane.innerHTML = '<div class="notes-empty-pane"><div class="empty">' +
          icon('notes') +
          '<b>No notes yet</b>' +
          '<span>Create your first note to get started.</span>' +
          '<div class="row"><button class="btn sm btn-primary" type="button" data-act="new">' + icon('plus') + 'New note</button></div>' +
          '</div></div>';
        return;
      }
      if (S.noteError) {
        pane.innerHTML = emptyPaneHtml(
          'alert',
          'Couldn\'t open note',
          S.noteError,
          '<button class="btn sm btn-secondary" type="button" data-act="retry-note">' + icon('refresh') + 'Retry</button>'
        );
        return;
      }
      pane.innerHTML = '<div class="notes-empty-pane"><div class="empty">' +
        icon('notes') +
        '<b>Select a note</b>' +
        '<span>Pick a note from the list or create a new one.</span>' +
        '<div class="row"><button class="btn sm btn-primary" type="button" data-act="new">' + icon('plus') + 'New note</button></div>' +
        '</div></div>';
      return;
    }

    var note = S.note;
    var editable = !!note.editable;
    var title = noteTitle(note.path);
    var st = stateInfo();
    var busy = !!(S.saving || S.busy);
    var actions = '';

    if (editable) {
      if (S.mode === 'preview') {
        actions += '<button class="btn sm btn-secondary" type="button" data-act="edit"' + (busy ? ' disabled' : '') + '>' + icon('edit') + 'Edit</button>';
      } else {
        actions += '<button class="btn sm btn-secondary" type="button" data-act="preview"' + (busy ? ' disabled' : '') + '>' + icon('eye') + 'Preview</button>';
      }
      actions += '<button class="btn sm btn-primary" type="button" data-act="save" title="Save (Ctrl+S)"' +
        ((!S.dirty || busy) ? ' disabled' : '') + '>' + icon('check') + 'Save</button>';
      actions += '<button class="btn sm btn-secondary" type="button" data-act="rename"' +
        (busy ? ' disabled' : '') + '>' + icon('edit') + 'Rename</button>';
      actions += '<button class="btn sm btn-danger" type="button" data-act="delete"' +
        (busy ? ' disabled' : '') + '>' + icon('trash') + 'Delete</button>';
    } else {
      actions += '<button class="btn sm btn-secondary" type="button" data-act="rename" disabled title="Read-only">' + icon('edit') + 'Rename</button>';
      actions += '<button class="btn sm btn-danger" type="button" data-act="delete" disabled title="Read-only">' + icon('trash') + 'Delete</button>';
    }

    var meta = '<div class="meta-strip" aria-label="Note metadata">' +
      '<span class="notes-path-meta"><i>Path</i><b>' + esc(note.path) + '</b></span>' +
      '<span><i>Modified</i><b' + (note.modified_ms ? ' title="' + escAttr(fullWhen(note.modified_ms)) + '"' : '') + '>' + esc(fmtWhen(note.modified_ms)) + '</b></span>' +
      '<span><i>Size</i><b data-notes-size>' + esc(fmtBytes(byteLength(note.content))) + '</b></span>' +
      '<span><i>Role</i><b class="sans">' + esc(note.role || (editable ? 'write' : 'read-only')) + '</b></span>' +
      '<span><i>State</i><b class="sans notes-state' + (st.cls ? ' ' + st.cls : '') + '" data-notes-state>' + esc(st.text) + '</b></span>' +
      '</div>';

    var banners = '';
    if (!editable) {
      banners += '<div class="notes-banner readonly" role="status">' +
        icon('lock') +
        '<span>You can view this note but do not have permission to edit it.</span>' +
        '</div>';
    }
    if (S.conflict) {
      banners += '<div class="notes-banner conflict" role="alert">' +
        icon('alert') +
        '<span><b>This note changed on the server.</b> Your edits are still here — reload the remote note or save your version as a copy.</span>' +
        '<span class="spacer"></span>' +
        '<button class="btn sm btn-primary" type="button" data-act="save-copy"' + (S.saving ? ' disabled' : '') + '>' + icon('copy') + 'Save as copy</button>' +
        '<button class="btn sm btn-secondary" type="button" data-act="reload-remote"' + (S.saving ? ' disabled' : '') + '>' + icon('refresh') + 'Reload remote</button>' +
        '</div>';
    }

    var body;
    if (S.mode === 'edit' && editable) {
      body = '<div class="note-body">' +
        '<div class="note-toolbar" role="toolbar" aria-label="Markdown formatting">' + formatToolbarHtml() + '</div>' +
        '<textarea class="note-editor" id="notesEditor" spellcheck="true" placeholder="Write Markdown…" aria-label="Markdown source for ' + escAttr(title) + '"></textarea>' +
        '<p class="hint edit-hint">Markdown: <code>##</code> headings, <code>-</code> lists, <code>- [ ]</code> tasks, <code>**bold**</code>, <code>*italic*</code>, backtick code, fenced code and links. <kbd>Ctrl</kbd>+<kbd>S</kbd> saves.</p>' +
        '</div>';
    } else {
      body = '<div class="note-body"><div class="md note-preview">' +
        (note.content.trim() ? mdToHtml(note.content) : '<p class="hint">This note is empty.</p>') +
        '</div></div>';
    }

    pane.innerHTML = '<div class="note-head">' +
        '<div class="note-title-row">' +
          '<h2>' + esc(title) + '</h2>' +
          '<div class="note-acts">' + actions + '</div>' +
        '</div>' +
        meta +
      '</div>' +
      banners +
      body;

    if (S.mode === 'edit' && editable) {
      var ta = qs('#notesEditor');
      if (ta) ta.value = note.content;
    }
    refreshActions();
  }

  function renderPanePreserveEditor() {
    var active = document.activeElement;
    var wasEditor = !!(active && active.id === 'notesEditor');
    var selStart = null;
    var selEnd = null;
    if (wasEditor) {
      try {
        selStart = active.selectionStart;
        selEnd = active.selectionEnd;
      } catch (e) { /* ignore */ }
    }
    renderPane();
    if (wasEditor) {
      var ta = qs('#notesEditor');
      if (ta) {
        try {
          ta.focus();
          if (selStart != null) ta.setSelectionRange(selStart, selEnd);
        } catch (e) { /* ignore */ }
      }
    }
  }

  function updateMetaDom() {
    if (!activeHost) return;
    var pane = qs('#notesPane');
    if (pane && S.note) {
      var sizeEl = pane.querySelector('[data-notes-size]');
      if (sizeEl) sizeEl.textContent = fmtBytes(byteLength(S.note.content));
      var stEl = pane.querySelector('[data-notes-state]');
      if (stEl) {
        var st = stateInfo();
        stEl.textContent = st.text;
        stEl.className = 'sans notes-state' + (st.cls ? ' ' + st.cls : '');
      }
    }
    refreshActions();
  }

  function refreshActions() {
    if (!activeHost) return;
    var busy = !!(S.saving || S.busy);
    var newBtn = qs('.idx-tools [data-act="new"]');
    if (newBtn) newBtn.disabled = busy;

    var pane = qs('#notesPane');
    if (!pane) return;
    var editable = !!(S.note && S.note.editable);

    var saveBtn = pane.querySelector('[data-act="save"]');
    if (saveBtn) saveBtn.disabled = !editable || !S.dirty || busy;

    var renameBtn = pane.querySelector('[data-act="rename"]');
    if (renameBtn) renameBtn.disabled = !editable || busy;
    var deleteBtn = pane.querySelector('[data-act="delete"]');
    if (deleteBtn) deleteBtn.disabled = !editable || busy;
    var editBtn = pane.querySelector('[data-act="edit"]');
    if (editBtn) editBtn.disabled = busy;
    var previewBtn = pane.querySelector('[data-act="preview"]');
    if (previewBtn) previewBtn.disabled = busy;

    var fmtBtns = pane.querySelectorAll('[data-fmt]');
    for (var i = 0; i < fmtBtns.length; i++) {
      fmtBtns[i].disabled = !editable || busy;
    }
    var copyBtn = pane.querySelector('[data-act="save-copy"]');
    if (copyBtn) copyBtn.disabled = busy;
    var reloadBtn = pane.querySelector('[data-act="reload-remote"]');
    if (reloadBtn) reloadBtn.disabled = busy;
  }

  /* ======================================================================
   * Note lifecycle: open / save / conflict / reload / copy
   * ==================================================================== */

  async function openNote(path, token) {
    if (!path) return;
    if (typeof token !== 'number') token = renderSeq;
    var seq = ++openSeq;
    persistDraft();
    S.selectedPath = path;
    S.loadingNote = true;
    S.note = null;
    S.noteError = null;
    S.conflict = null;
    S.dirty = false;
    renderPane();
    renderList();

    var resp;
    try {
      resp = await BH.api('GET', '/api/notes/read?path=' + encodeURIComponent(path));
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    if (seq !== openSeq || !alive(token)) return;

    if (resp && resp.ok && resp.data && typeof resp.data === 'object') {
      var d = resp.data;
      var serverPath = typeof d.path === 'string' && d.path ? d.path : path;
      var serverContent = typeof d.content === 'string' ? d.content : '';
      var serverHash = typeof d.hash === 'string' ? d.hash : '';
      var editable = d.editable !== false;
      var role = typeof d.role === 'string' ? d.role : '';
      var draft = drafts[serverPath];
      var content = serverContent;
      var baseHash = serverHash;
      var usingDraft = false;
      if (draft && typeof draft.content === 'string' && draft.content !== serverContent) {
        content = draft.content;
        baseHash = typeof draft.baseHash === 'string' && draft.baseHash ? draft.baseHash : serverHash;
        usingDraft = true;
      } else if (draft) {
        delete drafts[serverPath];
      }

      S.note = {
        path: serverPath,
        content: content,
        savedContent: serverContent,
        hash: baseHash,
        serverHash: serverHash,
        size: typeof d.size === 'number' ? d.size : byteLength(content),
        modified_ms: typeof d.modified_ms === 'number' ? d.modified_ms : 0,
        editable: editable,
        role: role
      };
      S.selectedPath = serverPath;
      S.dirty = content !== serverContent;
      if (S.dirty) {
        drafts[serverPath] = { content: content, baseHash: baseHash };
      }
      S.mode = editable ? 'edit' : 'preview';
      S.loadingNote = false;
      S.noteError = null;
      S.conflict = null;
      renderList();
      renderPane();
      if (usingDraft) toast('Unsaved draft restored', 'warn');
      return;
    }

    S.loadingNote = false;
    S.note = null;

    if (resp && resp.status === 404) {
      delete drafts[path];
      S.noteError = 'Note not found';
      // Refresh list; fall back to the first remaining note if the file is gone.
      await loadList(token);
      if (!alive(token) || seq !== openSeq) return;
      if (S.entries.length) {
        var next = S.entries.some(function (e) { return e.path === S.selectedPath; })
          ? S.selectedPath
          : S.entries[0].path;
        if (next && next !== path) {
          await openNote(next, token);
          return;
        }
      }
      S.selectedPath = null;
      S.noteError = null;
      renderList();
      renderPane();
      toast('Note not found', 'err');
      return;
    }

    if (resp && resp.status === 403) {
      S.noteError = 'You do not have permission to open this note.';
      renderList();
      renderPane();
      toast('You do not have access to this note', 'err');
      return;
    }

    S.noteError = errMsg(resp, 'Could not open note');
    renderList();
    renderPane();
    toast(S.noteError, 'err');
  }

  async function initialLoad(token) {
    S.loadingList = true;
    S.listError = null;
    renderList();
    renderPane();

    var ok = await loadList(token);
    if (!alive(token)) return;
    S.loadingList = false;

    if (!ok) {
      if (!S.entries.length) {
        S.selectedPath = null;
        S.note = null;
        S.noteError = null;
      }
      renderList();
      renderPane();
      return;
    }

    if (S.entries.length) {
      var want = S.selectedPath;
      if (!want || !S.entries.some(function (e) { return e.path === want; })) {
        want = S.entries[0].path;
      }
      S.selectedPath = want;
      renderList();
      await openNote(want, token);
      if (!alive(token)) return;
      replaceNoteRoute(S.selectedPath || '');
    } else {
      openSeq++;
      S.selectedPath = null;
      S.note = null;
      S.noteError = null;
      S.loadingNote = false;
      S.conflict = null;
      S.dirty = false;
      renderList();
      renderPane();
      if (alive(token)) replaceNoteRoute('');
    }
  }

  async function saveNote() {
    if (!S.note) return false;
    if (!S.note.editable) return false;
    if (S.saving) return false;
    if (S.busy) return false;

    var noteRef = S.note;
    var path = noteRef.path;
    var content = noteRef.content;
    var baseHash = noteRef.hash || '';
    if (content === noteRef.savedContent && !S.conflict) {
      S.dirty = false;
      delete drafts[path];
      updateMetaDom();
      return true;
    }

    var token = renderSeq;
    S.saving = true;
    S.dirty = noteRef.content !== noteRef.savedContent;
    updateMetaDom();

    var resp;
    try {
      resp = await BH.api('POST', '/api/notes/write', {
        body: { path: path, content: content, base_hash: baseHash }
      });
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }

    var current = S.note === noteRef;
    var aliveNow = alive(token);
    S.saving = false;

    if (resp && resp.ok && resp.data && resp.data.ok) {
      var newHash = typeof resp.data.hash === 'string' ? resp.data.hash : '';
      var newPath = typeof resp.data.path === 'string' && resp.data.path ? resp.data.path : path;
      noteRef.savedContent = content;
      noteRef.hash = newHash;
      noteRef.serverHash = newHash;
      noteRef.size = typeof resp.data.size === 'number' ? resp.data.size : byteLength(content);
      noteRef.modified_ms = typeof resp.data.action_ms === 'number' ? resp.data.action_ms : Date.now();
      if (newPath !== path) {
        noteRef.path = newPath;
      }

      if (current) {
        S.selectedPath = newPath;
        S.dirty = noteRef.content !== content;
        if (S.dirty) drafts[newPath] = { content: noteRef.content, baseHash: newHash };
        else delete drafts[newPath];
        S.conflict = null;
        if (newPath !== path && aliveNow) replaceNoteRoute(newPath);
        if (aliveNow) {
          toast('Saved', 'ok');
          renderPanePreserveEditor();
          await refreshList();
        }
      } else {
        if (noteRef.content !== content) {
          drafts[newPath] = { content: noteRef.content, baseHash: newHash };
        } else {
          delete drafts[newPath];
        }
        if (aliveNow) {
          if (S.note && S.note.path === newPath) {
            await openNote(newPath, token);
          } else {
            renderList();
          }
        } else if (activeHost && activeHost.isConnected && S.note && S.note.path === newPath) {
          // The view was re-entered while the save was in flight; refresh the
          // reopened note so it reflects the saved server state.
          await openNote(newPath, renderSeq);
        }
      }
      return true;
    }

    if (resp && resp.status === 409) {
      var cd = conflictData(resp) || {};
      if (current) {
        S.conflict = {
          currentContent: typeof cd.current_content === 'string' ? cd.current_content : '',
          currentHash: typeof cd.current_hash === 'string' ? cd.current_hash : ''
        };
        S.dirty = noteRef.content !== noteRef.savedContent;
        if (aliveNow) {
          renderPanePreserveEditor();
          toast('Save conflict — the note changed on the server', 'warn');
        }
      } else if (aliveNow) {
        toast('Save conflict for ' + path, 'warn');
      }
      return false;
    }

    if (resp && resp.status === 403) {
      noteRef.editable = false;
      if (current) {
        S.dirty = noteRef.content !== noteRef.savedContent;
        if (S.dirty) drafts[noteRef.path] = { content: noteRef.content, baseHash: noteRef.hash };
      }
      if (aliveNow) {
        toast('Read-only — write forbidden', 'err');
        if (current) {
          S.mode = 'preview';
          renderPane();
          renderList();
        } else {
          renderList();
        }
      }
      return false;
    }

    if (resp && resp.status === 413) {
      if (aliveNow) {
        toast(errMsg(resp, 'Note too large'), 'err');
        if (current) updateMetaDom();
      }
      return false;
    }

    if (aliveNow) {
      toast(errMsg(resp, 'Save failed'), 'err');
      if (current) updateMetaDom();
    }
    return false;
  }

  function reloadRemote() {
    if (!S.note || !S.conflict || S.saving || S.busy) return;
    var cd = S.conflict;
    var currentContent = typeof cd.currentContent === 'string' ? cd.currentContent : '';
    S.note.content = currentContent;
    S.note.savedContent = currentContent;
    S.note.hash = typeof cd.currentHash === 'string' ? cd.currentHash : '';
    S.note.serverHash = S.note.hash;
    S.note.size = byteLength(currentContent);
    S.dirty = false;
    delete drafts[S.note.path];
    S.conflict = null;
    renderPane();
    renderList();
    toast('Reloaded remote version', 'ok');
  }

  async function saveCopy() {
    if (!S.note || S.saving || S.busy) return;
    var noteRef = S.note;
    var token = renderSeq;
    var content = noteRef.content;
    var basePath = noteRef.path;

    S.saving = true;
    updateMetaDom();

    var resp = null;
    var created = null;
    for (var attempt = 0; attempt < 10; attempt++) {
      var copyPath = conflictCopyPath(basePath, attempt + 1);
      try {
        resp = await BH.api('POST', '/api/notes/write', {
          body: { path: copyPath, content: content }
        });
      } catch (e) {
        resp = { ok: false, status: 0, error: 'Network error' };
      }
      if (resp && resp.ok && resp.data && resp.data.ok) {
        created = resp.data;
        break;
      }
      if (resp && resp.status === 409) continue;
      break;
    }

    S.saving = false;
    if (!created) {
      if (alive(token) && S.note === noteRef) updateMetaDom();
      if (resp && resp.status === 409) toast('Could not find an available copy name', 'err');
      else if (resp && resp.status === 403) toast('Read-only — cannot save copy', 'err');
      else toast(errMsg(resp, 'Could not save copy'), 'err');
      return;
    }

    var newPath = typeof created.path === 'string' && created.path ? created.path : conflictCopyPath(basePath, 1);
    delete drafts[basePath];
    if (!alive(token)) return;

    S.conflict = null;
    S.selectedPath = newPath;
    S.mode = 'edit';
    toast('Saved as copy · ' + newPath, 'ok');
    renderList();
    await refreshList();
    if (!alive(token)) return;
    await openNote(newPath, token);
    if (!alive(token)) return;
    pushNoteRoute(S.selectedPath || newPath);
  }

  async function newNote() {
    if (S.busy || S.saving) return;
    var token = renderSeq;
    var raw = await BH.prompt({
      title: 'New note',
      label: 'Note name',
      value: '',
      placeholder: 'new-note',
      confirmLabel: 'Create note',
      hint: 'A .md extension is added automatically. The note is created in the current folder.'
    });
    if (raw == null) return;
    if (!alive(token)) return;
    var cleaned = cleanNoteName(raw);
    if (cleaned.error) {
      toast(cleaned.error, 'err');
      return;
    }
    var name = cleaned.name;
    var dir = '';
    if (S.selectedPath) {
      var slash = S.selectedPath.lastIndexOf('/');
      if (slash >= 0) dir = S.selectedPath.slice(0, slash + 1);
    }
    var path = dir + name + '.md';
    var content = '# ' + name + '\n\n';

    S.busy = true;
    refreshActions();
    var resp;
    try {
      resp = await BH.api('POST', '/api/notes/write', { body: { path: path, content: content } });
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    S.busy = false;
    if (!alive(token)) return;

    if (resp && resp.ok && resp.data && resp.data.ok) {
      var createdPath = typeof resp.data.path === 'string' && resp.data.path ? resp.data.path : path;
      delete drafts[createdPath];
      S.mode = 'edit';
      toast('Note created', 'ok');
      await loadList(token);
      if (!alive(token)) return;
      renderList();
      S.selectedPath = createdPath;
      await openNote(createdPath, token);
      if (!alive(token)) return;
      pushNoteRoute(S.selectedPath || createdPath);
      return;
    }

    if (resp && (resp.status === 409 || conflictData(resp))) {
      toast('Note already exists — opening it', 'warn');
      await loadList(token);
      if (!alive(token)) return;
      renderList();
      S.selectedPath = path;
      await openNote(path, token);
      if (!alive(token)) return;
      pushNoteRoute(S.selectedPath || path);
      return;
    }

    if (resp && resp.status === 403) {
      toast('Read-only — cannot create notes', 'err');
    } else {
      toast(errMsg(resp, 'Could not create note'), 'err');
    }
    refreshActions();
  }

  async function renameNote() {
    if (!S.note || !S.note.editable || S.busy || S.saving) return;
    var oldPath = S.note.path;
    var stem = noteTitle(oldPath);
    var token = renderSeq;
    var raw = await BH.prompt({
      title: 'Rename note',
      label: 'Note name',
      value: stem,
      placeholder: 'note-name',
      confirmLabel: 'Rename',
      hint: 'The note stays in its current folder.'
    });
    if (raw == null) return;
    if (!alive(token) || !S.note || S.note.path !== oldPath) return;
    var cleaned = cleanNoteName(raw);
    if (cleaned.error) {
      toast(cleaned.error, 'err');
      return;
    }
    if (cleaned.name === stem) return;

    var slash = oldPath.lastIndexOf('/');
    var dir = slash >= 0 ? oldPath.slice(0, slash + 1) : '';
    var newName = cleaned.name;

    persistDraft();
    S.busy = true;
    refreshActions();
    var resp;
    try {
      resp = await BH.api('POST', '/api/notes/rename', { body: { path: oldPath, name: newName } });
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    S.busy = false;
    if (!alive(token)) return;

    if (resp && resp.ok && resp.data && resp.data.ok) {
      var newPath = typeof resp.data.path === 'string' && resp.data.path
        ? resp.data.path
        : (dir + (typeof resp.data.name === 'string' && resp.data.name ? resp.data.name : (newName + '.md')));
      if (S.note && S.note.path === oldPath) {
        var d = drafts[oldPath];
        if (d) {
          drafts[newPath] = d;
          delete drafts[oldPath];
        }
        S.note.path = newPath;
        S.selectedPath = newPath;
        renderPane();
        replaceNoteRoute(newPath);
      } else if (routedPath === oldPath) {
        replaceNoteRoute(newPath);
      }
      toast('Renamed', 'ok');
      await refreshList();
      return;
    }

    if (resp && resp.status === 409) {
      toast('A note with that name already exists', 'err');
    } else if (resp && resp.status === 400) {
      toast(errMsg(resp, 'Invalid note name'), 'err');
    } else if (resp && resp.status === 403) {
      toast('Read-only — rename forbidden', 'err');
    } else if (resp && resp.status === 404) {
      toast('Note not found', 'err');
      await refreshList();
    } else {
      toast(errMsg(resp, 'Rename failed'), 'err');
    }
    refreshActions();
  }

  async function deleteNote() {
    if (!S.note || !S.note.editable || S.busy || S.saving) return;
    var path = S.note.path;
    var ok = false;
    try {
      ok = await BH.confirm({
        title: 'Delete note',
        body: 'Delete <code>' + esc(path) + '</code>? This cannot be undone.',
        confirmLabel: 'Delete',
        cancelLabel: 'Cancel',
        danger: true
      });
    } catch (e) {
      ok = false;
    }
    if (!ok) return;
    if (!alive(renderSeq)) return;
    if (!S.note || S.note.path !== path) return;

    var token = renderSeq;
    S.busy = true;
    refreshActions();
    var resp;
    try {
      resp = await BH.api('DELETE', '/api/notes/delete?path=' + encodeURIComponent(path));
    } catch (e) {
      resp = { ok: false, status: 0, error: 'Network error' };
    }
    S.busy = false;
    if (!alive(token)) return;

    var removed = !!(resp && resp.ok && (!resp.data || resp.data.ok !== false));
    if (removed) {
      delete drafts[path];
      if (S.note && S.note.path === path) {
        S.note = null;
        S.selectedPath = null;
        S.conflict = null;
        S.dirty = false;
        S.noteError = null;
        S.mode = 'edit';
      }
      var listOk = await loadList(token);
      if (!alive(token)) return;
      if (!listOk && !S.entries.length) {
        renderList();
        renderPane();
        replaceNoteRoute('');
      } else if (S.entries.length) {
        S.selectedPath = S.entries[0].path;
        renderList();
        toast('Note deleted', 'ok');
        await openNote(S.selectedPath, token);
        if (!alive(token)) return;
        replaceNoteRoute(S.selectedPath || '');
        return;
      } else {
        renderList();
        renderPane();
        replaceNoteRoute('');
      }
      toast('Note deleted', 'ok');
      return;
    }

    if (resp && resp.status === 403) {
      toast('Read-only — cannot delete', 'err');
    } else if (resp && resp.status === 404) {
      delete drafts[path];
      if (S.note && S.note.path === path) {
        S.note = null;
        S.selectedPath = null;
      }
      await loadList(token);
      if (!alive(token)) return;
      if (S.entries.length) {
        S.selectedPath = S.entries[0].path;
        renderList();
        await openNote(S.selectedPath, token);
        if (!alive(token)) return;
        replaceNoteRoute(S.selectedPath || '');
        return;
      }
      renderList();
      renderPane();
      replaceNoteRoute('');
      toast('Note not found', 'err');
      return;
    } else {
      toast(errMsg(resp, 'Delete failed'), 'err');
    }
    refreshActions();
  }

  /* ======================================================================
   * Editor interactions
   * ==================================================================== */

  function onEditorInput(ta) {
    if (!S.note || !S.note.editable) return;
    var val = ta.value;
    S.note.content = val;
    S.dirty = val !== S.note.savedContent;
    if (S.dirty) drafts[S.note.path] = { content: val, baseHash: S.note.hash || '' };
    else delete drafts[S.note.path];
    updateMetaDom();
  }

  function toggleTask(index, checked, inputEl) {
    if (!S.note || !S.note.editable || S.saving || S.busy) {
      if (inputEl) inputEl.checked = !checked;
      return;
    }
    var lines = S.note.content.split('\n');
    var k = -1;
    var changed = false;
    for (var i = 0; i < lines.length; i++) {
      var m = lines[i].match(/^- \[([ xX])\]\s+/);
      if (!m) continue;
      k++;
      if (k === index) {
        lines[i] = lines[i].replace(/^- \[[ xX]\]/, checked ? '- [x]' : '- [ ]');
        changed = true;
        break;
      }
    }
    if (!changed) {
      if (inputEl) inputEl.checked = !checked;
      return;
    }
    S.note.content = lines.join('\n');
    S.dirty = S.note.content !== S.note.savedContent;
    if (S.dirty) drafts[S.note.path] = { content: S.note.content, baseHash: S.note.hash || '' };
    else delete drafts[S.note.path];
    updateMetaDom();
  }

  function applyFormat(cmd) {
    if (!S.note || !S.note.editable || S.saving || S.busy || S.mode !== 'edit') return;
    var ta = qs('#notesEditor');
    if (!ta) return;
    var val = ta.value;
    var start = ta.selectionStart;
    var end = ta.selectionEnd;
    if (typeof start !== 'number') start = val.length;
    if (typeof end !== 'number') end = start;
    if (end < start) end = start;
    var sel = val.slice(start, end);
    var nextVal = null;
    var nextStart = start;
    var nextEnd = end;

    function setSel(nv, s, e) {
      nextVal = nv;
      nextStart = s;
      nextEnd = e;
    }
    function wrap(pre, post, placeholder) {
      var inner = sel || placeholder || '';
      var ins = pre + inner + post;
      setSel(val.slice(0, start) + ins + val.slice(end), start + pre.length, start + pre.length + inner.length);
    }
    function blockWrap(pre, post, placeholder) {
      var inner = sel || placeholder || '';
      var lead = (start > 0 && val.charAt(start - 1) !== '\n') ? '\n' : '';
      var ins = lead + pre + inner + post;
      var innerStart = start + lead.length + pre.length;
      setSel(val.slice(0, start) + ins + val.slice(end), innerStart, innerStart + inner.length);
    }
    function linePrefix(pre) {
      var lineStart = val.lastIndexOf('\n', start - 1) + 1;
      var lineEnd = val.indexOf('\n', end);
      if (lineEnd === -1) lineEnd = val.length;
      var block = val.slice(lineStart, lineEnd);
      var lines = block.split('\n').map(function (l) { return pre + l; });
      var newBlock = lines.join('\n');
      setSel(val.slice(0, lineStart) + newBlock + val.slice(lineEnd), lineStart + pre.length, lineStart + newBlock.length);
    }

    if (cmd === 'bold') wrap('**', '**', 'bold text');
    else if (cmd === 'italic') wrap('*', '*', 'italic text');
    else if (cmd === 'code') wrap('`', '`', 'code');
    else if (cmd === 'h2') linePrefix('## ');
    else if (cmd === 'ul') linePrefix('- ');
    else if (cmd === 'task') linePrefix('- [ ] ');
    else if (cmd === 'quote') linePrefix('> ');
    else if (cmd === 'fence') blockWrap('```\n', '\n```\n', sel || 'code');
    else if (cmd === 'link') {
      var label = sel || 'link text';
      var url = 'https://';
      var ins = '[' + label + '](' + url + ')';
      var urlStart = start + 1 + label.length + 2;
      setSel(val.slice(0, start) + ins + val.slice(end), urlStart, urlStart + url.length);
    } else {
      return;
    }

    if (nextVal === null) return;
    ta.value = nextVal;
    try {
      ta.focus();
      ta.setSelectionRange(nextStart, nextEnd);
    } catch (e) { /* ignore */ }
    onEditorInput(ta);
  }

  function setMode(mode) {
    if (!S.note) return;
    if (mode === 'edit' && !S.note.editable) return;
    if (S.saving || S.busy) return;
    S.mode = mode;
    renderPane();
    if (mode === 'edit') {
      var ta = qs('#notesEditor');
      if (ta) {
        try { ta.focus(); } catch (e) { /* ignore */ }
      }
    }
  }

  async function pickNote(path) {
    if (!path) return;
    if (S.loadingNote) return;
    if (S.busy) return;
    if (S.saving) {
      toast('Saving…', 'warn');
      return;
    }
    if (S.note && S.note.path === path && !S.noteError) return;
    pushNoteRoute(path);
    persistDraft();
    S.selectedPath = path;
    S.note = null;
    S.noteError = null;
    S.loadingNote = true;
    renderList();
    renderPane();
    await openNote(path, renderSeq);
    if (!alive(renderSeq)) return;
    var actual = S.selectedPath || '';
    if (actual !== path) replaceNoteRoute(actual);
  }

  /* ======================================================================
   * Event binding
   * ==================================================================== */

  function unbindHost() {
    if (activeHost && hostListeners) {
      if (hostListeners.click) activeHost.removeEventListener('click', hostListeners.click);
      if (hostListeners.input) activeHost.removeEventListener('input', hostListeners.input);
      if (hostListeners.change) activeHost.removeEventListener('change', hostListeners.change);
      if (hostListeners.keydown) activeHost.removeEventListener('keydown', hostListeners.keydown);
      if (hostListeners.mousedown) activeHost.removeEventListener('mousedown', hostListeners.mousedown);
    }
    hostListeners = null;
    activeHost = null;
  }

  function bindHost(host) {
    unbindHost();
    activeHost = host;

    var onClick = function (ev) {
      if (!alive(renderSeq)) return;
      var target = ev.target;
      if (!target || typeof target.closest !== 'function') return;

      var fmtBtn = target.closest('[data-fmt]');
      if (fmtBtn && host.contains(fmtBtn)) {
        ev.preventDefault();
        applyFormat(fmtBtn.getAttribute('data-fmt'));
        return;
      }
      var el = target.closest('[data-act]');
      if (!el || !host.contains(el)) return;
      var act = el.getAttribute('data-act');
      if (act === 'pick') pickNote(el.getAttribute('data-path'));
      else if (act === 'new') newNote();
      else if (act === 'save') saveNote();
      else if (act === 'edit') setMode('edit');
      else if (act === 'preview') setMode('preview');
      else if (act === 'rename') renameNote();
      else if (act === 'delete') deleteNote();
      else if (act === 'reload-remote') reloadRemote();
      else if (act === 'save-copy') saveCopy();
      else if (act === 'reload') initialLoad(renderSeq);
      else if (act === 'retry-note') {
        if (S.selectedPath) openNote(S.selectedPath, renderSeq);
        else initialLoad(renderSeq);
      }
    };

    var onInput = function (ev) {
      if (!alive(renderSeq)) return;
      var t = ev.target;
      if (t && t.id === 'notesEditor') onEditorInput(t);
    };

    var onChange = function (ev) {
      if (!alive(renderSeq)) return;
      var t = ev.target;
      if (t && t.matches && t.matches('input[data-notes-task]')) {
        var idx = parseInt(t.getAttribute('data-notes-task'), 10);
        if (!isNaN(idx)) toggleTask(idx, !!t.checked, t);
      }
    };

    var onKeyDown = function (ev) {
      if (!alive(renderSeq)) return;
      if (ev.key === 'Tab' && ev.target && ev.target.id === 'notesEditor') {
        if (!S.note || !S.note.editable || S.saving || S.busy) return;
        ev.preventDefault();
        var ta = ev.target;
        var s = ta.selectionStart;
        var e = ta.selectionEnd;
        var v = ta.value;
        var nv = v.slice(0, s) + '  ' + v.slice(e);
        ta.value = nv;
        ta.selectionStart = ta.selectionEnd = s + 2;
        onEditorInput(ta);
      }
    };

    var onMouseDown = function (ev) {
      if (!alive(renderSeq)) return;
      var t = ev.target;
      if (t && typeof t.closest === 'function' && t.closest('[data-fmt]')) {
        // Keep the textarea focused/selected while clicking formatting buttons.
        ev.preventDefault();
      }
    };

    host.addEventListener('click', onClick);
    host.addEventListener('input', onInput);
    host.addEventListener('change', onChange);
    host.addEventListener('keydown', onKeyDown);
    host.addEventListener('mousedown', onMouseDown);
    hostListeners = {
      click: onClick,
      input: onInput,
      change: onChange,
      keydown: onKeyDown,
      mousedown: onMouseDown
    };
  }

  function detachSearch(removeNode) {
    if (searchEl && searchHandler) {
      try { searchEl.removeEventListener('input', searchHandler); } catch (e) { /* ignore */ }
    }
    if (removeNode && searchEl) {
      var box = null;
      try { box = searchEl.closest ? searchEl.closest('.search') : searchEl.parentNode; } catch (e) { box = searchEl.parentNode; }
      if (box && box.parentNode) box.parentNode.removeChild(box);
    }
    searchEl = null;
    searchHandler = null;
  }

  function bindSearch() {
    detachSearch(false);
    var el = document.getElementById('notesSearch');
    if (!el) return;
    searchEl = el;
    el.value = S.query;
    searchHandler = function () {
      if (!alive(renderSeq)) return;
      S.query = el.value || '';
      S.searchResults = null;
      S.searchTruncated = false;
      S.searchError = null;
      scheduleSearch();
    };
    el.addEventListener('input', searchHandler);
  }

  function unbindDocKey() {
    if (docKeyHandler) {
      document.removeEventListener('keydown', docKeyHandler);
      docKeyHandler = null;
    }
  }

  function bindDocKey() {
    unbindDocKey();
    docKeyHandler = function (ev) {
      if (!alive(renderSeq)) return;
      if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return;
      var key = (ev.key || '').toLowerCase();
      if (key !== 's' && ev.code !== 'KeyS') return;
      var mr = document.getElementById('modalRoot');
      if (mr && !mr.hidden) return;
      ev.preventDefault();
      if (S.note && S.note.editable) saveNote();
    };
    document.addEventListener('keydown', docKeyHandler);
  }

  /* ======================================================================
   * View registration
   * ==================================================================== */

  function render(host, opts) {
    if (!host) return;
    ensureStyle();
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    unbindHost();
    unbindDocKey();
    detachSearch(false);
    persistDraft();
    renderSeq++;
    openSeq++;
    searchSeq++;
    var token = renderSeq;

    S.loadingList = true;
    S.listError = null;
    S.loadingNote = false;
    S.noteError = null;
    S.conflict = null;
    S.note = null;
    S.dirty = false;
    if (opts && typeof opts.path === 'string' && opts.path) {
      S.selectedPath = opts.path;
      routedPath = opts.path;
    } else {
      routedPath = '';
    }

    if (BH && typeof BH.setChrome === 'function') {
      try {
        BH.setChrome({ title: 'Notes', folio: '03', slotHtml: searchSlotHtml() });
      } catch (e) { /* ignore */ }
    }
    bindSearch();

    host.innerHTML = skeletonHtml();
    bindHost(host);
    bindDocKey();
    try { host.scrollTop = 0; } catch (e) { /* ignore */ }

    renderList();
    renderPane();
    initialLoad(token);
  }

  function cleanup() {
    renderSeq++;
    openSeq++;
    searchSeq++;
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    persistDraft();
    unbindDocKey();
    detachSearch(true);
    unbindHost();
  }

  BH.registerView('notes', { render: render, cleanup: cleanup, applyRoute: applyRoute });
})();
