/**
 * 서재 발행소 (ShelfBridge) v0.1.0 — 정적 발행소 열람 · PDF.js 미리보기 · 증분 가져오기 · 암호화 발행.
 *
 * - 문서형 중앙 탭(workspace_page, layout: "document", launch_mode: "tab")
 * - 본체 서가 스타일 3종 보기(시트 · 리스트 · 카드) + 정렬 + 서지 위계 계승
 * - Cloudflare R2 · HTTP/WebDAV(내부 IP · Basic Auth) · FTP · 로컬/공유 폴더 + 자체 암호화(서재 열람 키)
 */
Paperdana.addons.define('shelfbridge', (api) => {
  'use strict';

  const esc = api.esc;
  const canWrite = () => (typeof api.canWrite === 'function' ? api.canWrite() : true);
  const LAYOUT_KEY = 'paperdana_shelfbridge_layout_v1';

  function loadSavedLayout() {
    try {
      const v = localStorage.getItem(LAYOUT_KEY);
      if (v === 'list' || v === 'grid' || v === 'sheet') return v;
    } catch (_) {}
    return 'list';
  }

  const state = {
    mode: 'browse',             // 'browse' | 'publish'
    canManage: false,
    isLocal: false,
    sources: [],
    targets: [],
    activeSourceId: '',
    browseData: null,
    browseLoading: false,
    browseError: '',
    searchQuery: '',
    selectedCollectionOrigId: 0,
    ownershipFilter: 'all',     // 'all' | 'missing' | 'owned'
    sortBy: 'uploaded_desc',    // 'uploaded_desc' | 'uploaded_asc' | 'year_desc' | 'year_asc' | 'title_asc' | 'author_asc'
    viewLayout: loadSavedLayout(), // 'list' | 'grid' | 'sheet'
    selectedKeys: new Set(),
    pullDupPolicy: 'skip',
    pullColMode: 'keep_source',
    pullTargetColId: '',
    previewPaper: null,         // { sourceId, key, title, subHtml, owned, localPaperId }
    // Unlock state
    unlockError: '',
    unlockSubmitting: false,
    unlockRemember: true,
    // Publish form state
    publishScopeKey: 'all',     // 'all' | 'uncat' | 'selected' | 'col:<id>'
    publishTargetId: '',
    publishMode: 'merge',       // 'merge' | 'replace'
    publishTitle: '',
    publishDesc: '',
    publishPassword: '',
    publishPasswordHint: '',
    publishIncludeNotes: false,
    publishIncludeAtts: true,
    publishIncludeThumbs: true,
    targetInspect: null,        // { targetId, loading, error, data }
    // Job polling
    job: null,
    jobTimer: null,
  };

  let pageHost = null;
  let pageCtx = null;
  let settingsHost = null;
  let browseSeq = 0;
  let inspectSeq = 0;

  // ── 서지 · 형식 포맷터 (본체 app.js 서가/상세 규격 계승) ────────────────────
  function formatBytes(n) {
    const v = Number(n || 0);
    if (!Number.isFinite(v) || v <= 0) return '';
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    return (v / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function formatIsoDate(iso) {
    if (!iso) return '';
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      const pad = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}.${pad(d.getMonth() + 1)}.${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    } catch (_) {
      return String(iso);
    }
  }

  function cleanJournalNumber(val) {
    if (val === null || val === undefined) return '';
    const s = String(val).trim();
    if (!s) return '';
    const stripped = s
      .replace(/^(?:통권|제|vol\.?|no\.?|issue|권|호)\s*/gi, '')
      .replace(/\s*(?:권|호|집|책)$/g, '')
      .trim();
    return stripped || s;
  }

  function formatVolIssue(p) {
    const cleanVol = cleanJournalNumber(p.volume);
    const cleanIssue = cleanJournalNumber(p.issue);
    if (cleanVol && cleanIssue) {
      if (cleanVol === cleanIssue && parseInt(cleanVol, 10) >= 7) return cleanVol;
      return `${cleanVol}-${cleanIssue}`;
    }
    if (cleanVol) return cleanVol;
    if (cleanIssue) return cleanIssue;
    return String(p.journal_issue || '').trim();
  }

  function formatBiblioDate(year, month) {
    const y = String(year || '').trim();
    if (!y || y.toLowerCase() === 'unknown' || y === '미상' || y === '연도 미상') return '';
    const mRaw = String(month || '').trim().replace(/[^0-9]/g, '');
    const mNum = parseInt(mRaw, 10);
    if (Number.isFinite(mNum) && mNum >= 1 && mNum <= 12) {
      return `${y}. ${String(mNum).padStart(2, '0')}`;
    }
    return y;
  }

  function isBookLikeDocType(docType) {
    const dt = String(docType || '').trim();
    return dt === '단행본' || dt === '번역서' || dt === '편저' || dt === '단행본 수록 논문';
  }

  function formatJournalVolHtml(p) {
    const journal = String(p.journal || '').trim();
    const volPart = formatVolIssue(p);
    if (!journal && !volPart) return '';
    const jHtml = journal ? `<span class="ax-sb-meta-journal">${esc(journal)}</span>` : '';
    const vHtml = volPart ? `<span class="ax-sb-meta-vol">${esc(volPart)}</span>` : '';
    return `<span class="ax-sb-meta-journal-wrap">${jHtml}${vHtml}</span>`;
  }

  function formatBiblioMetaHtml(p, compact) {
    const parts = [];
    const authors = String(p.authors || '').trim();
    if (authors && authors.toLowerCase() !== 'unknown' && authors !== '저자 미상') {
      parts.push(`<span class="ax-sb-meta-author">${esc(authors)}</span>`);
    }

    const dateStr = formatBiblioDate(p.year, p.month);
    if (dateStr) {
      parts.push(`<span class="ax-sb-meta-year">${esc(dateStr)}</span>`);
    }

    const jvHtml = formatJournalVolHtml(p);
    if (jvHtml) parts.push(jvHtml);

    if (!compact) {
      const publisher = String(p.publisher || '').trim();
      const journal = String(p.journal || '').trim();
      if (publisher && publisher !== journal && (isBookLikeDocType(p.doc_type) || !journal || publisher.length <= 24)) {
        parts.push(`<span class="ax-sb-meta-pub">${esc(publisher)}</span>`);
      }

      const pages = String(p.pages || '').trim();
      if (pages) {
        const pgLabel = /[pP쪽]/.test(pages) ? pages : `pp. ${pages}`;
        parts.push(`<span class="ax-sb-meta-dim">${esc(pgLabel)}</span>`);
      }

      const sizeStr = formatBytes(p.pdf_size);
      if (sizeStr) {
        parts.push(`<span class="ax-sb-meta-dim">${esc(sizeStr)}</span>`);
      }
    }

    if (!parts.length) {
      return `<span class="ax-sb-meta-dim">서지 정보 없음</span>`;
    }
    return parts.join('<span class="ax-sb-meta-sep">·</span>');
  }

  function kindLabel(kind) {
    if (kind === 'local_folder') return '공유 폴더';
    if (kind === 'webdav') return 'WebDAV';
    if (kind === 'ftp') return 'FTP';
    if (kind === 'r2') return 'Cloudflare R2';
    return 'R2 / HTTP';
  }

  function flattenFeedCollections(cols) {
    const list = Array.isArray(cols) ? cols : [];
    const byParent = new Map();
    const validIds = new Set(list.map((c) => Number(c.orig_id)));
    list.forEach((c) => {
      const pid = (c.parent_orig_id && validIds.has(Number(c.parent_orig_id))) ? Number(c.parent_orig_id) : 0;
      if (!byParent.has(pid)) byParent.set(pid, []);
      byParent.get(pid).push(c);
    });
    const out = [];
    function walk(parentId, depth) {
      const children = byParent.get(parentId) || [];
      children.forEach((c) => {
        out.push({ col: c, depth });
        if (depth < 3) walk(Number(c.orig_id), depth + 1);
      });
    }
    walk(0, 0);
    return out;
  }

  function buildPreviewViewerUrl(sourceId, paperKey) {
    const pdfApi = `/api/x/shelfbridge/sources/${encodeURIComponent(sourceId)}/pdf/${encodeURIComponent(paperKey)}`;
    const core = (typeof window !== 'undefined') ? window.PaperdanaCore : null;
    if (core && typeof core.buildPdfJsViewerUrl === 'function') {
      return core.buildPdfJsViewerUrl(pdfApi, { readonly: true, cacheBust: Date.now() });
    }
    return `/static/lib/pdfjs/web/viewer.html?file=${encodeURIComponent(pdfApi)}&paperdana_readonly=1`;
  }

  async function apiJson(path, options) {
    const resp = await api.fetch(path, options);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || data.message || `요청 실패 (HTTP ${resp.status})`);
    }
    return data;
  }

  function updateTabTitle() {
    if (!pageCtx || typeof pageCtx.setTitle !== 'function') return;
    if (state.mode === 'publish') {
      pageCtx.setTitle('서재 발행소', '발행하기');
      return;
    }
    const activeSrc = state.sources.find((s) => s.id === state.activeSourceId);
    const label = (state.browseData && state.browseData.feed && state.browseData.feed.title)
      || (activeSrc && activeSrc.name)
      || '';
    pageCtx.setTitle('서재 발행소', label);
  }

  // ── 상태 로드 및 잡 폴링 ──────────────────────────────────────────────────
  async function loadBridgeState() {
    const data = await apiJson('/state');
    state.isLocal = !!data.is_local;
    state.canManage = !!data.can_manage;
    state.sources = Array.isArray(data.sources) ? data.sources : [];
    state.targets = Array.isArray(data.targets) ? data.targets : [];

    if (!state.activeSourceId || !state.sources.some((s) => s.id === state.activeSourceId)) {
      state.activeSourceId = state.sources.length ? state.sources[0].id : '';
    }
    if (!state.publishTargetId || !state.targets.some((t) => t.id === state.publishTargetId)) {
      state.publishTargetId = state.targets.length ? state.targets[0].id : '';
    }
    if (data.running_job) {
      state.job = data.running_job;
      startJobPolling(data.running_job.id);
    } else if (data.latest_job && (!state.job || state.job.id !== data.latest_job.id)) {
      state.job = data.latest_job;
    }
  }

  async function inspectPublishTarget(force) {
    const tid = state.publishTargetId;
    if (!tid || !state.canManage) {
      state.targetInspect = null;
      return;
    }
    if (!force && state.targetInspect && state.targetInspect.targetId === tid && !state.targetInspect.error) {
      return;
    }
    const reqSeq = ++inspectSeq;
    state.targetInspect = { targetId: tid, loading: true, error: '', data: null };
    if (state.mode === 'publish') renderPage();
    try {
      const data = await apiJson(`/targets/${encodeURIComponent(tid)}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ feed_password: state.publishPassword.trim() }),
      });
      if (reqSeq !== inspectSeq || state.publishTargetId !== tid) return;
      state.targetInspect = { targetId: tid, loading: false, error: '', data };
    } catch (err) {
      if (reqSeq !== inspectSeq || state.publishTargetId !== tid) return;
      state.targetInspect = { targetId: tid, loading: false, error: err.message || '원격 상태를 확인하지 못했습니다.', data: null };
    }
    if (state.mode === 'publish') renderPage();
  }

  async function loadBrowse(forceRefresh) {
    const reqSeq = ++browseSeq;
    if (!state.activeSourceId) {
      state.browseData = null;
      state.browseError = '';
      state.browseLoading = false;
      updateTabTitle();
      renderToolbar();
      renderPage();
      return;
    }
    const targetSrcId = state.activeSourceId;
    state.browseLoading = true;
    state.browseError = '';
    state.unlockError = '';
    renderToolbar();
    if (!state.browseData) renderPage();
    try {
      const params = new URLSearchParams();
      if (state.selectedCollectionOrigId > 0) params.set('collection_orig_id', String(state.selectedCollectionOrigId));
      if (forceRefresh) params.set('refresh', 'true');
      const qs = params.toString();
      const data = await apiJson(`/sources/${encodeURIComponent(targetSrcId)}/browse${qs ? '?' + qs : ''}`);
      if (reqSeq !== browseSeq || state.activeSourceId !== targetSrcId) return;
      state.browseData = data;
      if (data.locked) {
        state.selectedKeys.clear();
        state.previewPaper = null;
      } else {
        const validKeys = new Set((data.papers || []).map((p) => p.key));
        state.selectedKeys.forEach((k) => {
          if (!validKeys.has(k)) state.selectedKeys.delete(k);
        });
        if (state.previewPaper && state.previewPaper.sourceId === state.activeSourceId) {
          const refreshed = (data.papers || []).find((p) => p.key === state.previewPaper.key);
          if (refreshed) {
            state.previewPaper.owned = !!refreshed.owned;
            state.previewPaper.localPaperId = refreshed.local_paper_id || null;
          }
        }
      }
    } catch (err) {
      if (reqSeq !== browseSeq || state.activeSourceId !== targetSrcId) return;
      state.browseError = err && err.message ? err.message : '발행소를 불러오지 못했습니다.';
    } finally {
      if (reqSeq !== browseSeq) return;
      state.browseLoading = false;
      updateTabTitle();
      renderToolbar();
      renderPage();
    }
  }

  function filteredBrowsePapers() {
    const raw = (state.browseData && Array.isArray(state.browseData.papers)) ? state.browseData.papers : [];
    const qTerms = state.searchQuery.trim().toLowerCase().split(/\s+/).filter(Boolean);

    const list = raw.filter((p) => {
      if (state.ownershipFilter === 'missing' && p.owned) return false;
      if (state.ownershipFilter === 'owned' && !p.owned) return false;
      if (qTerms.length) {
        const hay = [
          p.title, p.subtitle, p.authors, p.year, p.journal,
          p.volume, p.issue, p.journal_issue, p.publisher, p.tags, p.doi,
        ].join(' ').toLowerCase();
        if (!qTerms.every((t) => hay.includes(t))) return false;
      }
      return true;
    });

    const sorted = list.slice();
    const yearVal = (p) => {
      const m = String(p.year || '').match(/\d{4}/);
      return m ? parseInt(m[0], 10) : 0;
    };
    const origVal = (p) => Number(p.orig_id || 0);
    if (state.sortBy === 'uploaded_desc') {
      sorted.sort((a, b) => origVal(b) - origVal(a));
    } else if (state.sortBy === 'uploaded_asc') {
      sorted.sort((a, b) => origVal(a) - origVal(b));
    } else if (state.sortBy === 'year_desc') {
      sorted.sort((a, b) => yearVal(b) - yearVal(a) || String(a.title || '').localeCompare(String(b.title || ''), 'ko'));
    } else if (state.sortBy === 'year_asc') {
      sorted.sort((a, b) => (yearVal(a) || 9999) - (yearVal(b) || 9999) || String(a.title || '').localeCompare(String(b.title || ''), 'ko'));
    } else if (state.sortBy === 'title_asc') {
      sorted.sort((a, b) => String(a.title || '').localeCompare(String(b.title || ''), 'ko'));
    } else if (state.sortBy === 'author_asc') {
      sorted.sort((a, b) => String(a.authors || '힣').localeCompare(String(b.authors || '힣'), 'ko'));
    }
    return sorted;
  }

  function stopJobPolling() {
    if (state.jobTimer) {
      clearTimeout(state.jobTimer);
      state.jobTimer = null;
    }
  }

  function startJobPolling(jobId) {
    stopJobPolling();
    if (pageCtx && typeof pageCtx.setBusy === 'function') pageCtx.setBusy(true);
    const poll = async () => {
      try {
        const data = await apiJson(`/jobs/${encodeURIComponent(jobId)}`);
        state.job = data.job;
        if (state.job && state.job.status === 'running') {
          renderPage();
          state.jobTimer = setTimeout(poll, 700);
          return;
        }
        stopJobPolling();
        if (pageCtx && typeof pageCtx.setBusy === 'function') pageCtx.setBusy(false);
        if (state.job && state.job.status === 'done') {
          const kind = (state.job.meta && state.job.meta.kind) || '';
          if (kind === 'pull') {
            const res = state.job.result || {};
            const n = Number(res.imported_count || 0) + Number(res.merged_count || 0);
            api.toast(n > 0 ? `내 서재에 ${n}편을 반영했습니다.` : (res.message || '가져오기를 완료했습니다.'), 'success');
            state.selectedKeys.clear();
            if (typeof window.loadPapers === 'function') {
              try { await window.loadPapers(); } catch (_) {}
            }
            if (typeof window.loadCollections === 'function') {
              try { await window.loadCollections(); } catch (_) {}
            }
            await loadBrowse(false);
            return;
          }
          if (kind === 'publish') {
            const res = state.job.result || {};
            const encLabel = res.encrypted ? ' (암호화)' : '';
            const cleanPart = res.cleaned_files ? ` · 이전 파일 ${res.cleaned_files}건 정리` : '';
            const mergePart = res.publish_mode === 'merge' && res.kept_papers
              ? ` · 기존 ${res.kept_papers}편 유지`
              : '';
            api.toast(`발행 완료${encLabel}: 총 ${res.papers_count || 0}편 (신규 파일 ${res.uploaded_files || 0}건${mergePart}${cleanPart})`, 'success');
            if (state.mode === 'publish') inspectPublishTarget(true);
          }
        } else if (state.job && state.job.status === 'failed') {
          api.toast(state.job.error || '작업이 실패했습니다.', 'error');
        }
        renderPage();
      } catch (_) {
        stopJobPolling();
        if (pageCtx && typeof pageCtx.setBusy === 'function') pageCtx.setBusy(false);
        renderPage();
      }
    };
    state.jobTimer = setTimeout(poll, 450);
  }

  // ── 상단 도킹바 렌더링 ────────────────────────────────────────────────────
  function renderToolbar() {
    if (!pageCtx || !pageCtx.toolbarEl) return;
    const tb = pageCtx.toolbarEl;
    const srcOpts = state.sources.map((s) =>
      `<option value="${esc(s.id)}" ${s.id === state.activeSourceId ? 'selected' : ''}>${esc(s.name)}</option>`
    ).join('');

    tb.innerHTML = `
      <div class="ax-sb-dock">
        <div class="ax-sb-dock-seg" role="tablist" aria-label="서재 발행소 모드">
          <button type="button" class="ax-sb-dock-seg-btn ${state.mode === 'browse' ? 'is-active' : ''}" role="tab" aria-selected="${state.mode === 'browse' ? 'true' : 'false'}" data-sb-mode="browse">열람 · 가져오기</button>
          ${state.canManage ? `<button type="button" class="ax-sb-dock-seg-btn ${state.mode === 'publish' ? 'is-active' : ''}" role="tab" aria-selected="${state.mode === 'publish' ? 'true' : 'false'}" data-sb-mode="publish">발행하기</button>` : ''}
        </div>
        ${state.mode === 'browse' && state.sources.length ? `
          <span class="ax-sb-dock-sep" aria-hidden="true"></span>
          <select class="settings-select ax-sb-dock-select" id="axSbDockSourceSelect" aria-label="발행소 선택">${srcOpts}</select>
          <button type="button" class="ax-sb-dock-btn ${state.browseLoading ? 'is-spinning' : ''}" id="axSbDockRefreshBtn" aria-label="발행소 새로고침" ${state.browseLoading ? 'disabled' : ''}>
            ${api.icon('refresh-cw', 14)}
          </button>
        ` : ''}
      </div>
    `;

    tb.querySelectorAll('[data-sb-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextMode = btn.getAttribute('data-sb-mode') || 'browse';
        if (nextMode !== state.mode) {
          state.mode = nextMode;
          updateTabTitle();
          renderToolbar();
          renderPage();
          if (nextMode === 'publish') inspectPublishTarget(false);
        }
      });
    });

    const sel = tb.querySelector('#axSbDockSourceSelect');
    if (sel) {
      if (api.collections && typeof api.collections.enhanceSelect === 'function') {
        const srcEntries = state.sources.map((s) => ({
          value: String(s.id),
          label: String(s.name || s.id),
          icon: s.kind === 'local_folder' ? 'folder-open' : 'network',
          note: kindLabel(s.kind),
          depth: 0,
        }));
        api.collections.enhanceSelect(sel, srcEntries, {
          value: String(state.activeSourceId || ''),
          variant: 'dock',
          extraClass: 'ax-sb-dock-src-trigger',
          ariaLabel: '발행소 선택',
        });
      }
      sel.addEventListener('change', () => {
        state.activeSourceId = sel.value;
        state.selectedCollectionOrigId = 0;
        state.ownershipFilter = 'all';
        state.searchQuery = '';
        state.selectedKeys.clear();
        state.previewPaper = null;
        loadBrowse(false);
      });
    }
    const refBtn = tb.querySelector('#axSbDockRefreshBtn');
    if (refBtn) {
      refBtn.addEventListener('click', () => loadBrowse(true));
    }
  }

  // ── 작업 진행 카드 HTML ───────────────────────────────────────────────────
  function renderJobCardHtml() {
    const j = state.job;
    if (!j) return '';
    const isRunning = j.status === 'running';
    const cur = Number(j.current || 0);
    const tot = Math.max(Number(j.total || 0), 1);
    const pct = isRunning ? Math.min(100, Math.round((cur / tot) * 100)) : (j.status === 'done' ? 100 : 0);
    const kindLabelText = (j.meta && j.meta.kind === 'publish') ? '정적 발행' : '내 서재로 가져오기';
    const statusText = j.status === 'running' ? '진행 중' : j.status === 'done' ? '완료' : j.status === 'cancelled' ? '중지됨' : '실패';
    const res = j.result || {};

    let detailHtml = '';
    if (j.status === 'done' && j.meta && j.meta.kind === 'publish') {
      const pubUrl = res.public_url ? ` · <code class="ax-sb-code-inline">${esc(res.public_url)}</code>` : '';
      const encTag = res.encrypted ? ' · 암호화됨' : '';
      const cleanTag = res.cleaned_files ? ` · 이전 파일 ${res.cleaned_files}건 정리` : '';
      const modeTag = res.publish_mode === 'replace' ? '전체 교체' : `추가·병합 (신규 ${res.added_papers || 0} · 유지 ${res.kept_papers || 0})`;
      const alreadyRegistered = res.public_url && state.sources.some((s) => s.url === res.public_url);
      const quickKind = res.target_kind === 'webdav' ? 'webdav' : 'http';
      const quickAddBtn = (res.public_url && !alreadyRegistered)
        ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbQuickAddSourceBtn" data-kind="${esc(quickKind)}" data-url="${esc(res.public_url)}" data-name="${esc(res.target_name || '정적 발행소')}">열람 목록에 바로 등록</button>`
        : '';
      detailHtml = `
        <div class="ax-sb-job-meta">
          <span>${modeTag} · 총 ${res.papers_count || 0}편 · 컬렉션 ${res.collections_count || 0}개 · 업로드 ${res.uploaded_files || 0}건 · 건너뜀 ${res.skipped_files || 0}건${cleanTag} (${formatBytes(res.bytes_transferred) || '0 B'})${encTag}${pubUrl}</span>
          ${quickAddBtn}
        </div>
      `;
    } else if (j.status === 'done' && j.meta && j.meta.kind === 'pull') {
      detailHtml = `<div class="ax-sb-job-meta"><span>가져옴 ${res.imported_count || 0}편 · 병합 ${res.merged_count || 0}편 · 건너뜀 ${res.skipped_count || 0}편</span></div>`;
    } else if (j.status === 'failed') {
      detailHtml = `<div class="ax-sb-job-meta is-error"><span>${esc(j.error || '오류가 발생했습니다.')}</span></div>`;
    } else if (isRunning) {
      detailHtml = `<div class="ax-sb-job-meta"><span>${esc(j.message || '진행 중…')}</span><span>${cur} / ${j.total || '?'}</span></div>`;
    }

    return `
      <div class="ax-sb-job-card">
        <div class="ax-sb-job-head">
          <span>${esc(kindLabelText)} · ${esc(statusText)}</span>
          ${isRunning
            ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbCancelJobBtn">중지</button>`
            : `<button type="button" class="btn btn-secondary btn-sm" id="axSbDismissJobBtn">닫기</button>`}
        </div>
        ${isRunning ? `<div class="ax-sb-progress-track"><div class="ax-sb-progress-fill" style="width:${pct}%"></div></div>` : ''}
        ${detailHtml}
      </div>
    `;
  }

  // ── 암호화 잠금 해제 화면 ──────────────────────────────────────────────────
  function renderLockedFeedHtml(d) {
    const src = d.source || {};
    if (!state.canManage) {
      return `
        <section class="ax-sb-lock-card" aria-label="암호화된 서재 발행소">
          <div class="ax-sb-lock-head">
            ${api.icon('lock', 18)}
            <span>${esc(src.name || '암호화된 서재 발행소')}</span>
          </div>
          <div class="ax-sb-lock-desc">
            이 발행소는 암호화되어 잠겨 있습니다. 본체 PC 또는 관리자 계정에서 잠금을 해제한 뒤 열람할 수 있습니다.
          </div>
          ${d.hint ? `<div class="ax-sb-lock-hint">힌트: ${esc(d.hint)}</div>` : ''}
        </section>
      `;
    }
    const errMsg = state.unlockError || (d.wrong_password ? '저장된 서재 열람 키가 올바르지 않습니다. 다시 입력해 주세요.' : '');
    return `
      <section class="ax-sb-lock-card" aria-label="서재 열람 키 입력">
        <div class="ax-sb-lock-head">
          ${api.icon('lock', 18)}
          <span>${esc(src.name || '암호화된 서재 발행소')}</span>
        </div>
        <div class="ax-sb-lock-desc">
          이 발행소는 서재 열람 키로 암호화되어 있습니다. 비밀번호를 입력하면 목록과 PDF를 복호화해 바로 열람할 수 있습니다.
        </div>
        ${d.hint ? `<div class="ax-sb-lock-hint">힌트: ${esc(d.hint)}</div>` : ''}
        ${errMsg ? `<div class="ax-sb-lock-err">${esc(errMsg)}</div>` : ''}
        <input type="password" class="form-input" id="axSbUnlockInput" placeholder="서재 열람 키 입력" autocomplete="off">
        <div class="ax-sb-switch-row">
          <span class="ax-sb-switch-label">이 PC에 열람 키 저장</span>
          <button type="button" class="pd-switch ${state.unlockRemember ? 'is-on' : ''}" id="axSbUnlockRemember" role="switch" aria-checked="${state.unlockRemember ? 'true' : 'false'}" aria-label="이 PC에 열람 키 저장"><span class="pd-switch-knob"></span></button>
        </div>
        <div class="ax-sb-form-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="axSbOpenSettingsErrBtn">연결 설정</button>
          <button type="button" class="btn btn-primary btn-sm" id="axSbUnlockSubmitBtn" ${state.unlockSubmitting ? 'disabled' : ''}>
            ${state.unlockSubmitting ? '확인 중…' : '잠금 해제'}
          </button>
        </div>
      </section>
    `;
  }

  // ── 3종 보기 렌더러 (리스트 · 카드 · 시트) ────────────────────────────────
  function renderPaperListLayout(papers) {
    return `<div class="ax-sb-list">${papers.map((p) => {
      const checked = state.selectedKeys.has(p.key);
      const isPrev = !!(state.previewPaper && state.previewPaper.sourceId === state.activeSourceId && state.previewPaper.key === p.key);
      const thumbUrl = p.has_thumb
        ? `/api/x/shelfbridge/sources/${encodeURIComponent(state.activeSourceId)}/thumb/${encodeURIComponent(p.key)}`
        : '';
      return `
        <div class="ax-sb-row ${checked ? 'is-selected' : ''} ${isPrev ? 'is-previewing' : ''}" data-sb-key="${esc(p.key)}">
          <input type="checkbox" class="ax-sb-row-check" data-sb-check="${esc(p.key)}" ${checked ? 'checked' : ''} aria-label="${esc(p.title)} 선택">
          <div class="ax-sb-thumb">
            ${thumbUrl ? `<img src="${esc(thumbUrl)}" alt="" loading="lazy">` : api.icon('file-text', 15)}
          </div>
          <div class="ax-sb-row-main">
            <div class="ax-sb-row-title-line">
              <span class="ax-sb-row-title">${esc(p.title)}</span>
              ${p.owned ? `<span class="ax-sb-status-chip is-owned">${api.icon('check', 11)}보유 중</span>` : ''}
              ${p.attachments_count > 0 ? `<span class="ax-sb-status-chip is-att">첨부 ${p.attachments_count}</span>` : ''}
            </div>
            <div class="ax-sb-row-meta">${formatBiblioMetaHtml(p, false)}</div>
          </div>
          <div class="ax-sb-row-actions">
            ${p.has_pdf ? `
              <button type="button" class="ax-sb-action-btn ${isPrev ? 'is-active' : ''}" data-sb-preview="${esc(p.key)}">
                ${api.icon('book-open-text', 13)}<span>${isPrev ? '읽는 중' : '바로 읽기'}</span>
              </button>
            ` : ''}
            ${p.owned && p.local_paper_id ? `
              <button type="button" class="ax-sb-action-btn" data-sb-open-local="${p.local_paper_id}">내 서재</button>
            ` : (canWrite() ? `
              <button type="button" class="ax-sb-action-btn is-icon-only" data-sb-pull-one="${esc(p.key)}" aria-label="내 서재로 가져오기">
                ${api.icon('download', 13)}
              </button>
            ` : '')}
          </div>
        </div>
      `;
    }).join('')}</div>`;
  }

  function renderPaperGridLayout(papers) {
    return `<div class="ax-sb-grid">${papers.map((p) => {
      const checked = state.selectedKeys.has(p.key);
      const isPrev = !!(state.previewPaper && state.previewPaper.sourceId === state.activeSourceId && state.previewPaper.key === p.key);
      const thumbUrl = p.has_thumb
        ? `/api/x/shelfbridge/sources/${encodeURIComponent(state.activeSourceId)}/thumb/${encodeURIComponent(p.key)}`
        : '';
      return `
        <article class="ax-sb-grid-card ${checked ? 'is-selected' : ''}" data-sb-key="${esc(p.key)}">
          <div class="ax-sb-grid-cover">
            ${thumbUrl ? `<img src="${esc(thumbUrl)}" alt="" loading="lazy">` : api.icon('file-text', 28)}
            <input type="checkbox" class="ax-sb-grid-check" data-sb-check="${esc(p.key)}" ${checked ? 'checked' : ''} aria-label="${esc(p.title)} 선택">
            ${p.owned ? `<span class="ax-sb-status-chip is-owned ax-sb-grid-badge">${api.icon('check', 11)}보유 중</span>` : ''}
          </div>
          <div class="ax-sb-grid-body">
            <div class="ax-sb-grid-title">${esc(p.title)}</div>
            <div class="ax-sb-grid-meta">${formatBiblioMetaHtml(p, true)}</div>
          </div>
          <div class="ax-sb-grid-foot">
            ${p.has_pdf ? `
              <button type="button" class="ax-sb-action-btn ${isPrev ? 'is-active' : ''}" data-sb-preview="${esc(p.key)}">
                ${api.icon('book-open-text', 13)}<span>${isPrev ? '읽는 중' : '읽기'}</span>
              </button>
            ` : '<span></span>'}
            ${p.owned && p.local_paper_id ? `
              <button type="button" class="ax-sb-action-btn" data-sb-open-local="${p.local_paper_id}">내 서재</button>
            ` : (canWrite() ? `
              <button type="button" class="ax-sb-action-btn is-icon-only" data-sb-pull-one="${esc(p.key)}" aria-label="내 서재로 가져오기">
                ${api.icon('download', 13)}
              </button>
            ` : '')}
          </div>
        </article>
      `;
    }).join('')}</div>`;
  }

  function renderPaperSheetLayout(papers) {
    const rows = papers.map((p) => {
      const checked = state.selectedKeys.has(p.key);
      const isPrev = !!(state.previewPaper && state.previewPaper.sourceId === state.activeSourceId && state.previewPaper.key === p.key);
      const jvHtml = formatJournalVolHtml(p) || `<span class="ax-sb-meta-pub">${esc(p.publisher || '-')}</span>`;
      return `
        <tr class="${checked ? 'is-selected' : ''}" data-sb-key="${esc(p.key)}">
          <td><input type="checkbox" class="ax-sb-row-check" data-sb-check="${esc(p.key)}" ${checked ? 'checked' : ''} aria-label="${esc(p.title)} 선택"></td>
          <td><div class="ax-sb-sheet-title">${esc(p.title)}</div></td>
          <td><div class="ax-sb-sheet-cell-clip ax-sb-meta-author">${esc(p.authors || '-')}</div></td>
          <td>${esc(formatBiblioDate(p.year, p.month) || '-')}</td>
          <td><div class="ax-sb-sheet-cell-clip">${jvHtml}</div></td>
          <td>${p.owned ? `<span class="ax-sb-status-chip is-owned">보유 중</span>` : `<span class="ax-sb-meta-dim">미보유</span>`}</td>
          <td>
            <div class="ax-sb-row-actions">
              ${p.has_pdf ? `
                <button type="button" class="ax-sb-action-btn is-icon-only ${isPrev ? 'is-active' : ''}" data-sb-preview="${esc(p.key)}" aria-label="바로 읽기">
                  ${api.icon('book-open-text', 13)}
                </button>
              ` : ''}
              ${p.owned && p.local_paper_id ? `
                <button type="button" class="ax-sb-action-btn is-icon-only" data-sb-open-local="${p.local_paper_id}" aria-label="내 서재에서 보기">
                  ${api.icon('external-link', 13)}
                </button>
              ` : (canWrite() ? `
                <button type="button" class="ax-sb-action-btn is-icon-only" data-sb-pull-one="${esc(p.key)}" aria-label="내 서재로 가져오기">
                  ${api.icon('download', 13)}
                </button>
              ` : '')}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    return `
      <div class="ax-sb-sheet-wrap">
        <table class="ax-sb-sheet">
          <thead>
            <tr>
              <th></th>
              <th>제목</th>
              <th>저자</th>
              <th>연도</th>
              <th>학술지 · 권호</th>
              <th>상태</th>
              <th>작업</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  // ── 열람 · 가져오기 화면 ──────────────────────────────────────────────────
  function renderBrowseViewHtml() {
    if (!state.sources.length) {
      return `
        <div class="ax-sb-empty">
          ${api.selfIcon(36)}
          <div class="ax-sb-empty-title">연결된 정적 발행소가 없습니다</div>
          <div class="ax-sb-empty-desc">Cloudflare R2, 내부망 HTTP/WebDAV/FTP, 또는 Google Drive · OneDrive 공유 폴더를 등록하면 바로 열람하고 가져올 수 있습니다.</div>
          ${state.canManage ? `<button type="button" class="btn btn-primary btn-sm" id="axSbOpenSettingsEmptyBtn">발행소 연결 설정</button>` : ''}
        </div>
      `;
    }

    if (state.browseLoading && !state.browseData) {
      return `<div class="ax-sb-empty"><div class="ax-sb-empty-desc">발행소 목록을 불러오는 중…</div></div>`;
    }

    if (state.browseError) {
      return `
        <div class="ax-sb-empty">
          <div class="ax-sb-empty-title">발행소를 불러오지 못했습니다</div>
          <div class="ax-sb-empty-desc">${esc(state.browseError)}</div>
          <div class="ax-sb-header-actions">
            <button type="button" class="btn btn-secondary btn-sm" id="axSbRetryBrowseBtn">다시 시도</button>
            ${state.canManage ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbOpenSettingsErrBtn">연결 설정 확인</button>` : ''}
          </div>
        </div>
      `;
    }

    const d = state.browseData;
    if (!d) return '';
    if (d.locked) return renderLockedFeedHtml(d);

    const src = d.source || {};
    const feed = d.feed || {};
    const rawPapers = Array.isArray(d.papers) ? d.papers : [];
    const scopedTotal = rawPapers.length;
    const scopedOwned = rawPapers.filter((p) => p.owned).length;
    const scopedMissing = scopedTotal - scopedOwned;

    const papers = filteredBrowsePapers();
    const flatCols = flattenFeedCollections(d.collections || []);
    const colOptions = [`<option value="0">전체 컬렉션 (${d.total_count || 0})</option>`]
      .concat(flatCols.map(({ col, depth }) => {
        const prefix = depth > 0 ? '\u3000'.repeat(depth - 1) + '└ ' : '';
        return `<option value="${col.orig_id}" ${Number(col.orig_id) === Number(state.selectedCollectionOrigId) ? 'selected' : ''}>${esc(prefix + col.name)} (${col.paper_count || 0})</option>`;
      }))
      .join('');

    let previewHtml = '';
    if (state.previewPaper && state.previewPaper.sourceId === state.activeSourceId) {
      const pp = state.previewPaper;
      const viewerUrl = pp.viewerUrl || buildPreviewViewerUrl(pp.sourceId, pp.key);
      pp.viewerUrl = viewerUrl;
      const previewToken = `${pp.sourceId}::${pp.key}`;
      previewHtml = `
        <section class="ax-sb-preview-card" aria-label="PDF 미리보기">
          <div class="ax-sb-preview-head">
            <div class="ax-sb-preview-info">
              <div class="ax-sb-preview-title">${esc(pp.title)}</div>
              <div class="ax-sb-preview-sub">${pp.subHtml || '읽기 전용 스트리밍 미리보기'}</div>
            </div>
            <div class="ax-sb-preview-actions">
              ${!pp.owned && canWrite() ? `<button type="button" class="btn btn-primary btn-sm" id="axSbPreviewPullBtn">${api.icon('download', 13)}내 서재로 가져오기</button>` : ''}
              ${pp.owned && pp.localPaperId ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbPreviewOpenLocalBtn">${api.icon('external-link', 13)}내 서재에서 보기</button>` : ''}
              <a class="btn btn-secondary btn-sm" href="${esc(viewerUrl)}" target="_blank" rel="noopener">새 탭</a>
              <button type="button" class="btn btn-secondary btn-sm" id="axSbPreviewCloseBtn">닫기</button>
            </div>
          </div>
          <div class="ax-sb-preview-frame-slot" data-sb-preview-token="${esc(previewToken)}" data-sb-preview-url="${esc(viewerUrl)}" data-sb-preview-title="${esc(pp.title)}"></div>
        </section>
      `;
    }

    let itemsHtml = `<div class="ax-sb-empty"><div class="ax-sb-empty-desc">조건에 맞는 논문이 없습니다.</div></div>`;
    if (papers.length) {
      if (state.viewLayout === 'grid') itemsHtml = renderPaperGridLayout(papers);
      else if (state.viewLayout === 'sheet') itemsHtml = renderPaperSheetLayout(papers);
      else itemsHtml = renderPaperListLayout(papers);
    }

    const selCount = state.selectedKeys.size;
    const allVisibleSelected = papers.length > 0 && papers.every((p) => state.selectedKeys.has(p.key));
    const canRemoteDelete = !!(state.canManage && d.writable_target_id);

    let fabarHtml = '';
    if (selCount > 0 && (canWrite() || canRemoteDelete)) {
      const localCols = (api.collections && typeof api.collections.tree === 'function') ? api.collections.tree() : [];
      const targetColOpts = localCols.map((item) => {
        const prefix = item.depth > 0 ? '\u3000'.repeat(item.depth - 1) + '└ ' : '';
        return `<option value="${item.col.id}" ${String(item.col.id) === String(state.pullTargetColId) ? 'selected' : ''}>${esc(prefix + item.col.name)}</option>`;
      }).join('');
      fabarHtml = `
        <div class="ax-sb-fabar-wrap">
          <div class="ax-sb-fabar">
            <span class="ax-sb-fabar-count">${selCount}편 선택됨</span>
            ${canWrite() ? `
              <span class="ax-sb-fabar-sep" aria-hidden="true"></span>
              <select class="settings-select ax-sb-fabar-select" id="axSbPullColMode" aria-label="컬렉션 배치">
                <option value="keep_source" ${state.pullColMode === 'keep_source' ? 'selected' : ''}>원본 컬렉션 유지</option>
                <option value="target_collection" ${state.pullColMode === 'target_collection' ? 'selected' : ''}>지정 컬렉션에 넣기</option>
                <option value="uncategorized" ${state.pullColMode === 'uncategorized' ? 'selected' : ''}>미분류로 가져오기</option>
              </select>
              ${state.pullColMode === 'target_collection' ? `
                <select class="settings-select ax-sb-fabar-select" id="axSbPullTargetCol" aria-label="대상 컬렉션">
                  ${targetColOpts || '<option value="">컬렉션 없음</option>'}
                </select>
              ` : ''}
              <select class="settings-select ax-sb-fabar-select" id="axSbPullDupPolicy" aria-label="중복 처리">
                <option value="skip" ${state.pullDupPolicy === 'skip' ? 'selected' : ''}>중복 건너뛰기</option>
                <option value="merge" ${state.pullDupPolicy === 'merge' ? 'selected' : ''}>중복 병합</option>
                <option value="copy" ${state.pullDupPolicy === 'copy' ? 'selected' : ''}>사본으로 추가</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm" id="axSbPullSelectedBtn">내 서재로 가져오기</button>
            ` : ''}
            ${canRemoteDelete ? `
              <span class="ax-sb-fabar-sep" aria-hidden="true"></span>
              <button type="button" class="btn btn-secondary btn-sm ax-sb-btn-danger" id="axSbRemoteDeleteBtn">
                ${api.icon('trash-2', 13)}<span>발행소에서 삭제</span>
              </button>
            ` : ''}
            <button type="button" class="btn btn-secondary btn-sm" id="axSbClearSelBtn">해제</button>
          </div>
        </div>
      `;
    }

    return `
      <header class="ax-sb-masthead">
        <div class="ax-sb-masthead-top">
          <div class="ax-sb-masthead-title-block">
            <h2 class="ax-sb-title">${esc(feed.title || src.name || '정적 발행소')}</h2>
            ${feed.description ? `<p class="ax-sb-desc">${esc(feed.description)}</p>` : ''}
          </div>
          <div class="ax-sb-header-actions">
            ${canWrite() && scopedMissing > 0 ? `
              <button type="button" class="btn btn-primary btn-sm" id="axSbPullAllMissingBtn">
                ${api.icon('download', 13)}<span>미보유 ${scopedMissing}편 가져오기</span>
              </button>
            ` : ''}
            ${d.encrypted && state.canManage ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbLockSourceBtn">${api.icon('lock', 13)}잠그기</button>` : ''}
            ${state.canManage ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbManageSourcesBtn">연결 관리</button>` : ''}
          </div>
        </div>
        <dl class="ax-sb-colophon">
          <div class="ax-sb-colophon-group">
            <div class="ax-sb-spec">
              <dt>연결</dt>
              <dd>${esc(kindLabel(src.kind))}</dd>
            </div>
            ${d.encrypted ? `
              <div class="ax-sb-spec is-enc">
                <dt>보호</dt>
                <dd>${api.icon('lock', 11)}<span>암호화</span></dd>
              </div>
            ` : ''}
            ${d.published_at ? `
              <div class="ax-sb-spec">
                <dt>최근 발행</dt>
                <dd>${esc(formatIsoDate(d.published_at))}</dd>
              </div>
            ` : ''}
          </div>
          <div class="ax-sb-colophon-group ax-sb-colophon-counts">
            <div class="ax-sb-spec">
              <dt>전체</dt>
              <dd>${d.total_count || 0}편</dd>
            </div>
            <div class="ax-sb-spec">
              <dt>보유</dt>
              <dd>${d.owned_count || 0}편</dd>
            </div>
            <div class="ax-sb-spec ${Number(d.missing_count || 0) > 0 ? 'is-emphasis' : ''}">
              <dt>미보유</dt>
              <dd>${d.missing_count || 0}편</dd>
            </div>
          </div>
        </dl>
      </header>

      ${renderJobCardHtml()}
      ${previewHtml}

      <div class="ax-sb-filter-bar">
        <div class="ax-sb-bar-left">
          <div class="ax-sb-status-tabs" role="tablist" aria-label="보유 여부 필터">
            <button type="button" class="ax-sb-tab-btn ${state.ownershipFilter === 'all' ? 'is-active' : ''}" data-sb-own="all">
              <span>전체</span><span class="ax-sb-tab-num">${scopedTotal}</span>
            </button>
            <button type="button" class="ax-sb-tab-btn ${state.ownershipFilter === 'missing' ? 'is-active' : ''}" data-sb-own="missing">
              <span>미보유</span><span class="ax-sb-tab-num">${scopedMissing}</span>
            </button>
            <button type="button" class="ax-sb-tab-btn ${state.ownershipFilter === 'owned' ? 'is-active' : ''}" data-sb-own="owned">
              <span>보유 중</span><span class="ax-sb-tab-num">${scopedOwned}</span>
            </button>
          </div>
          ${flatCols.length ? `
            <span class="ax-sb-bar-sep" aria-hidden="true"></span>
            <select class="settings-select ax-sb-col-select" id="axSbColFilter" aria-label="컬렉션 필터">${colOptions}</select>
          ` : ''}
        </div>
        <div class="ax-sb-bar-right">
          <div class="ax-sb-search-wrap">
            <span class="ax-sb-search-icon">${api.icon('search', 13)}</span>
            <input type="text" class="form-input ax-sb-search-input" id="axSbSearchInput" value="${esc(state.searchQuery)}" placeholder="제목 · 저자 · 학술지 · 권호 · 연도">
            ${state.searchQuery ? `<button type="button" class="ax-sb-search-clear" id="axSbSearchClearBtn" aria-label="검색어 지우기">${api.icon('x', 12)}</button>` : ''}
          </div>
          <select class="settings-select ax-sb-sort-select" id="axSbSortSelect" aria-label="정렬">
            <option value="uploaded_desc" ${state.sortBy === 'uploaded_desc' ? 'selected' : ''}>업로드 최신순</option>
            <option value="uploaded_asc" ${state.sortBy === 'uploaded_asc' ? 'selected' : ''}>업로드 오래된순</option>
            <option value="year_desc" ${state.sortBy === 'year_desc' ? 'selected' : ''}>출판연도 최신순</option>
            <option value="year_asc" ${state.sortBy === 'year_asc' ? 'selected' : ''}>출판연도 오래된순</option>
            <option value="title_asc" ${state.sortBy === 'title_asc' ? 'selected' : ''}>제목순</option>
            <option value="author_asc" ${state.sortBy === 'author_asc' ? 'selected' : ''}>저자순</option>
          </select>
          <div class="ax-sb-layout-seg" role="group" aria-label="보기 방식">
            <button type="button" class="ax-sb-layout-btn ${state.viewLayout === 'sheet' ? 'is-active' : ''}" data-sb-layout="sheet" aria-label="시트형">${api.icon('sheet', 13)}</button>
            <button type="button" class="ax-sb-layout-btn ${state.viewLayout === 'list' ? 'is-active' : ''}" data-sb-layout="list" aria-label="리스트형">${api.icon('list', 13)}</button>
            <button type="button" class="ax-sb-layout-btn ${state.viewLayout === 'grid' ? 'is-active' : ''}" data-sb-layout="grid" aria-label="카드형">${api.icon('layout-grid', 13)}</button>
          </div>
          ${papers.length > 0 ? `
            <button type="button" class="ax-sb-sel-toggle" id="axSbToggleSelectAllBtn">
              ${allVisibleSelected ? '선택 해제' : '전체 선택'}
            </button>
          ` : ''}
        </div>
      </div>

      ${itemsHtml}
      ${fabarHtml}
    `;
  }

  function publishButtonLabel() {
    const enc = !!state.publishPassword.trim();
    if (state.publishMode === 'replace') {
      return enc ? '암호화 전체 교체 발행' : '전체 교체 발행';
    }
    return enc ? '암호화 추가 발행' : '기존 발행소에 추가 발행';
  }

  // ── 발행하기 화면 ─────────────────────────────────────────────────────────
  function renderPublishViewHtml() {
    const selIds = (api.selection && typeof api.selection.paperIds === 'function') ? api.selection.paperIds() : [];
    if (state.publishScopeKey === 'selected' && !selIds.length) {
      state.publishScopeKey = 'all';
    }
    const targetOpts = state.targets.map((t) =>
      `<option value="${esc(t.id)}" ${t.id === state.publishTargetId ? 'selected' : ''}>${esc(t.name)} (${esc(kindLabel(t.kind))})</option>`
    ).join('');
    const activeTarget = state.targets.find((t) => t.id === state.publishTargetId) || null;

    let remoteStateLine = '';
    const ins = state.targetInspect && state.targetInspect.targetId === state.publishTargetId ? state.targetInspect : null;
    if (ins && ins.loading) {
      remoteStateLine = `<div class="ax-sb-remote-status is-muted">원격 상태 확인 중…</div>`;
    } else if (ins && ins.error) {
      remoteStateLine = `<div class="ax-sb-remote-status is-warn">원격 상태 조회 실패: ${esc(ins.error)}</div>`;
    } else if (ins && ins.data) {
      const info = ins.data;
      if (!info.exists) {
        remoteStateLine = `<div class="ax-sb-remote-status">비어 있는 대상 — 새 발행소를 만듭니다</div>`;
      } else if (info.locked) {
        const dtStr = info.published_at ? ` · 최근 ${formatIsoDate(info.published_at)}` : '';
        const hintStr = info.hint ? ` · 힌트: ${info.hint}` : '';
        remoteStateLine = `<div class="ax-sb-remote-status is-enc">${api.icon('lock', 12)}<span>현재 원격 발행소 있음 · 암호화됨${esc(dtStr)}${esc(hintStr)}</span></div>`;
      } else {
        const dtStr = info.published_at ? ` · 최근 ${formatIsoDate(info.published_at)}` : '';
        const encStr = info.encrypted ? ' · 암호화됨' : '';
        const otherLib = !info.same_library && info.source_library_name ? ` · 원본 서재: ${info.source_library_name}` : '';
        remoteStateLine = `<div class="ax-sb-remote-status"><span>현재 원격: <strong>${esc(info.title || '발행소')}</strong> (${info.papers_count || 0}편${esc(encStr)}${esc(dtStr)}${esc(otherLib)})</span></div>`;
      }
    }

    let targetPreviewHtml = '';
    if (activeTarget) {
      let addrLine = '';
      if (activeTarget.kind === 'r2') {
        const destPath = activeTarget.prefix ? `${activeTarget.bucket}/${activeTarget.prefix}` : activeTarget.bucket;
        const pubUrl = activeTarget.public_url
          ? (activeTarget.prefix ? `${activeTarget.public_url}/${activeTarget.prefix}` : activeTarget.public_url)
          : '';
        addrLine = `<div><strong>버킷</strong> ${esc(destPath)}</div>${pubUrl ? `<div><strong>읽기 주소</strong> ${esc(pubUrl)}</div>` : ''}`;
      } else if (activeTarget.kind === 'webdav') {
        addrLine = `<div><strong>WebDAV 주소</strong> ${esc(activeTarget.url || '')}</div>`;
      } else if (activeTarget.kind === 'ftp') {
        addrLine = `<div><strong>FTP 주소</strong> ${esc(activeTarget.host)}:${activeTarget.port || 21}${activeTarget.base_path ? '/' + esc(activeTarget.base_path) : ''}</div>`;
      } else {
        addrLine = `<div><strong>폴더 경로</strong> ${esc(activeTarget.path || '')}</div>`;
      }
      targetPreviewHtml = `<div class="ax-sb-target-preview">${addrLine}${remoteStateLine}</div>`;
    }

    return `
      <header class="ax-sb-masthead">
        <div class="ax-sb-masthead-top">
          <div class="ax-sb-masthead-title-block">
            <h2 class="ax-sb-title">정적 발행소로 내보내기</h2>
            <p class="ax-sb-desc">기존 발행소 목록에 새 논문을 합쳐 올리거나(기본), 현재 선택 범위로 원격 목록을 교체할 수 있습니다.</p>
          </div>
          <div class="ax-sb-header-actions">
            <button type="button" class="btn btn-secondary btn-sm" id="axSbManageTargetsBtn">발행 대상 관리</button>
          </div>
        </div>
      </header>

      ${renderJobCardHtml()}

      <div class="ax-sb-publish-grid">
        <section class="ax-sb-card">
          <div class="ax-sb-card-head">
            <h3 class="ax-sb-card-title">1. 발행 범위 및 옵션</h3>
          </div>
          <div class="ax-sb-field">
            <label for="axSbPublishScopeSelect">발행 범위</label>
            <select class="settings-select" id="axSbPublishScopeSelect">
              <option value="all" ${state.publishScopeKey === 'all' ? 'selected' : ''}>서재 전체</option>
              <option value="uncat" ${state.publishScopeKey === 'uncat' ? 'selected' : ''}>미분류 논문</option>
              ${selIds.length ? `<option value="selected" ${state.publishScopeKey === 'selected' ? 'selected' : ''}>서가에서 선택한 ${selIds.length}편</option>` : ''}
            </select>
          </div>
          <div class="ax-sb-field">
            <label for="axSbPublishTitle">발행소 제목 (선택)</label>
            <input type="text" class="form-input" id="axSbPublishTitle" value="${esc(state.publishTitle)}" placeholder="비우면 기존 제목 또는 현재 서재 이름 유지">
          </div>
          <div class="ax-sb-field">
            <label for="axSbPublishDesc">간단 설명 (선택)</label>
            <input type="text" class="form-input" id="axSbPublishDesc" value="${esc(state.publishDesc)}" placeholder="예: 2026-2학기 세미나 필독 문헌">
          </div>
          <div class="ax-sb-check-list">
            <div class="ax-sb-switch-row">
              <span class="ax-sb-switch-label">썸네일 포함</span>
              <button type="button" class="pd-switch ${state.publishIncludeThumbs ? 'is-on' : ''}" id="axSbOptThumbs" role="switch" aria-checked="${state.publishIncludeThumbs ? 'true' : 'false'}" aria-label="썸네일 포함"><span class="pd-switch-knob"></span></button>
            </div>
            <div class="ax-sb-switch-row">
              <span class="ax-sb-switch-label">논문 첨부파일 포함</span>
              <button type="button" class="pd-switch ${state.publishIncludeAtts ? 'is-on' : ''}" id="axSbOptAtts" role="switch" aria-checked="${state.publishIncludeAtts ? 'true' : 'false'}" aria-label="논문 첨부파일 포함"><span class="pd-switch-knob"></span></button>
            </div>
            <div class="ax-sb-switch-row">
              <div>
                <span class="ax-sb-switch-label">간단 메모 포함</span>
                <span class="ax-sb-switch-sub">기본 꺼짐 · 개인 메모 보호</span>
              </div>
              <button type="button" class="pd-switch ${state.publishIncludeNotes ? 'is-on' : ''}" id="axSbOptNotes" role="switch" aria-checked="${state.publishIncludeNotes ? 'true' : 'false'}" aria-label="간단 메모 포함"><span class="pd-switch-knob"></span></button>
            </div>
          </div>
        </section>

        <section class="ax-sb-card">
          <div class="ax-sb-card-head">
            <h3 class="ax-sb-card-title">2. 발행 대상 · 방식 및 암호화</h3>
          </div>
          ${state.targets.length ? `
            <div class="ax-sb-field">
              <label for="axSbPublishTargetSelect">대상 (R2 · 공유 폴더 · WebDAV · FTP)</label>
              <select class="settings-select" id="axSbPublishTargetSelect">${targetOpts}</select>
            </div>
            ${targetPreviewHtml}
            <div class="ax-sb-field">
              <label>발행 방식</label>
              <div class="settings-segment-group ax-sb-seg-full" role="tablist" aria-label="발행 방식">
                <button type="button" class="btn-segment ${state.publishMode === 'merge' ? 'active' : ''}" data-sb-pub-mode="merge">기존 발행소에 추가·병합</button>
                <button type="button" class="btn-segment ${state.publishMode === 'replace' ? 'active' : ''}" data-sb-pub-mode="replace">현재 선택으로 전체 교체</button>
              </div>
              <div class="ax-sb-publish-notice">
                ${state.publishMode === 'merge'
                  ? '서로 다른 서재에서 올려도 기존 원격 목록을 유지한 채 새 논문과 컬렉션을 합칩니다.'
                  : '원격 발행소 목록을 이번 선택 범위로 완전히 덮어씁니다.'}
              </div>
            </div>
            <div class="ax-sb-field">
              <label for="axSbPublishPassword">서재 열람 키 — 자체 암호화 (선택)</label>
              <input type="password" class="form-input" id="axSbPublishPassword" placeholder="암호화 발행소 추가 시 기존과 동일한 키 입력" autocomplete="new-password">
            </div>
            <div class="ax-sb-field">
              <label for="axSbPublishPwHint">열람 키 힌트 (선택)</label>
              <input type="text" class="form-input" id="axSbPublishPwHint" value="${esc(state.publishPasswordHint)}" placeholder="예: 2026 연구실 공용 비밀번호">
            </div>
            <div class="ax-sb-publish-footer">
              <div>
                <button type="button" class="btn btn-primary" id="axSbStartPublishBtn" ${state.job && state.job.status === 'running' ? 'disabled' : ''}>
                  ${publishButtonLabel()}
                </button>
              </div>
            </div>
          ` : `
            <div class="ax-sb-empty-desc">등록된 발행 대상이 없습니다. 설정에서 Cloudflare R2, 공유 폴더, WebDAV, 또는 FTP 대상을 먼저 추가해 주세요.</div>
            <div>
              <button type="button" class="btn btn-primary btn-sm" id="axSbOpenSettingsPublishBtn">발행 대상 추가</button>
            </div>
          `}
        </section>
      </div>
    `;
  }

  // ── 메인 탭 렌더 및 이벤트 바인딩 ────────────────────────────────────────
  function renderPage(preserveSearchFocus) {
    if (!pageHost) return;
    let selStart = null;
    let selEnd = null;
    if (preserveSearchFocus) {
      const prevInp = pageHost.querySelector('#axSbSearchInput');
      if (prevInp && document.activeElement === prevInp) {
        selStart = prevInp.selectionStart;
        selEnd = prevInp.selectionEnd;
      }
    }

    // Preserve active PDF preview <iframe> across list/filter/selection re-renders
    let preservedIframe = null;
    const existingIframe = pageHost.querySelector('iframe.ax-sb-preview-frame');
    const desiredToken = (state.mode === 'browse' && state.previewPaper && state.previewPaper.sourceId === state.activeSourceId)
      ? `${state.previewPaper.sourceId}::${state.previewPaper.key}`
      : '';
    if (existingIframe && desiredToken && existingIframe.getAttribute('data-sb-preview-token') === desiredToken) {
      preservedIframe = existingIframe;
      preservedIframe.remove();
    }

    pageHost.innerHTML = `
      <div class="addon-shelfbridge">
        <div class="ax-sb-page">
          ${state.mode === 'publish' && state.canManage ? renderPublishViewHtml() : renderBrowseViewHtml()}
        </div>
      </div>
    `;

    const slot = pageHost.querySelector('.ax-sb-preview-frame-slot');
    if (slot) {
      if (preservedIframe) {
        slot.replaceWith(preservedIframe);
      } else {
        const iframe = document.createElement('iframe');
        iframe.className = 'ax-sb-preview-frame';
        iframe.setAttribute('data-sb-preview-token', slot.getAttribute('data-sb-preview-token') || '');
        iframe.src = slot.getAttribute('data-sb-preview-url') || '';
        iframe.title = slot.getAttribute('data-sb-preview-title') || '';
        slot.replaceWith(iframe);
      }
    }

    bindPageEvents();

    if (preserveSearchFocus && selStart !== null) {
      const nextInp = pageHost.querySelector('#axSbSearchInput');
      if (nextInp) {
        nextInp.focus();
        try { nextInp.setSelectionRange(selStart, selEnd); } catch (_) {}
      }
    }
  }

  function bindJobCardEvents() {
    const cancelBtn = pageHost.querySelector('#axSbCancelJobBtn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', async () => {
        try {
          await apiJson('/jobs/cancel', { method: 'POST' });
          api.toast('작업 중지를 요청했습니다.', 'info');
        } catch (err) {
          api.toast(err.message || '중지 요청 실패', 'error');
        }
      });
    }
    const dismissBtn = pageHost.querySelector('#axSbDismissJobBtn');
    if (dismissBtn) {
      dismissBtn.addEventListener('click', () => {
        state.job = null;
        renderPage();
      });
    }
    const quickAdd = pageHost.querySelector('#axSbQuickAddSourceBtn');
    if (quickAdd) {
      quickAdd.addEventListener('click', async () => {
        const kind = quickAdd.getAttribute('data-kind') || 'http';
        const url = quickAdd.getAttribute('data-url') || '';
        const name = quickAdd.getAttribute('data-name') || '정적 발행소';
        try {
          const res = await apiJson('/sources', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              kind,
              name,
              url,
              feed_password: state.publishPassword.trim(),
            }),
          });
          await loadBridgeState();
          if (res.source && res.source.id) state.activeSourceId = res.source.id;
          state.mode = 'browse';
          updateTabTitle();
          renderToolbar();
          api.toast('열람 목록에 발행소를 등록했습니다.', 'success');
          await loadBrowse(true);
        } catch (err) {
          api.toast(err.message || '발행소 등록 실패', 'error');
        }
      });
    }
  }

  async function submitUnlock() {
    if (!pageHost || !state.activeSourceId || state.unlockSubmitting) return;
    const inp = pageHost.querySelector('#axSbUnlockInput');
    const pw = inp ? String(inp.value || '').trim() : '';
    if (!pw) {
      state.unlockError = '서재 열람 키를 입력해 주세요.';
      renderPage();
      return;
    }
    state.unlockSubmitting = true;
    state.unlockError = '';
    renderPage();
    try {
      await apiJson(`/sources/${encodeURIComponent(state.activeSourceId)}/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ feed_password: pw, remember: state.canManage ? !!state.unlockRemember : false }),
      });
      state.unlockSubmitting = false;
      api.toast('서재 발행소 잠금을 해제했습니다.', 'success');
      await loadBrowse(true);
    } catch (err) {
      state.unlockSubmitting = false;
      state.unlockError = err.message || '서재 열람 키가 올바르지 않습니다.';
      renderPage();
    }
  }

  function bindPageEvents() {
    if (!pageHost) return;
    bindJobCardEvents();

    pageHost.querySelectorAll('#axSbOpenSettingsEmptyBtn, #axSbOpenSettingsErrBtn, #axSbManageSourcesBtn, #axSbManageTargetsBtn, #axSbOpenSettingsPublishBtn')
      .forEach((b) => b.addEventListener('click', () => {
        if (pageCtx && typeof pageCtx.openSettings === 'function') pageCtx.openSettings();
      }));

    const retryBtn = pageHost.querySelector('#axSbRetryBrowseBtn');
    if (retryBtn) retryBtn.addEventListener('click', () => loadBrowse(true));

    // Unlock events
    const unlockBtn = pageHost.querySelector('#axSbUnlockSubmitBtn');
    if (unlockBtn) unlockBtn.addEventListener('click', submitUnlock);
    const unlockRemBtn = pageHost.querySelector('#axSbUnlockRemember');
    if (unlockRemBtn) {
      unlockRemBtn.addEventListener('click', () => {
        state.unlockRemember = !state.unlockRemember;
        unlockRemBtn.classList.toggle('is-on', state.unlockRemember);
        unlockRemBtn.setAttribute('aria-checked', String(state.unlockRemember));
      });
    }
    const unlockInp = pageHost.querySelector('#axSbUnlockInput');
    if (unlockInp) {
      unlockInp.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          submitUnlock();
        }
      });
    }
    const lockBtn = pageHost.querySelector('#axSbLockSourceBtn');
    if (lockBtn) {
      lockBtn.addEventListener('click', async () => {
        try {
          await apiJson(`/sources/${encodeURIComponent(state.activeSourceId)}/lock`, { method: 'POST' });
          state.previewPaper = null;
          api.toast('서재 열람 키를 지우고 다시 잠갔습니다.', 'info');
          await loadBrowse(true);
        } catch (err) {
          api.toast(err.message || '잠금 처리 실패', 'error');
        }
      });
    }

    // Browse filters, sorting, and 3-layout switching
    pageHost.querySelectorAll('[data-sb-own]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.getAttribute('data-sb-own') || 'all';
        if (next !== state.ownershipFilter) {
          state.ownershipFilter = next;
          state.selectedKeys.clear();
          renderPage();
        }
      });
    });

    pageHost.querySelectorAll('[data-sb-layout]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.getAttribute('data-sb-layout') || 'list';
        if (next !== state.viewLayout) {
          state.viewLayout = next;
          try { localStorage.setItem(LAYOUT_KEY, next); } catch (_) {}
          renderPage();
        }
      });
    });

    const sortSel = pageHost.querySelector('#axSbSortSelect');
    if (sortSel) {
      if (api.collections && typeof api.collections.enhanceSelect === 'function') {
        const sortEntries = [
          { value: 'uploaded_desc', label: '업로드 최신순', depth: 0 },
          { value: 'uploaded_asc', label: '업로드 오래된순', depth: 0 },
          { type: 'divider' },
          { value: 'year_desc', label: '출판연도 최신순', depth: 0 },
          { value: 'year_asc', label: '출판연도 오래된순', depth: 0 },
          { type: 'divider' },
          { value: 'title_asc', label: '제목순', depth: 0 },
          { value: 'author_asc', label: '저자순', depth: 0 },
        ];
        api.collections.enhanceSelect(sortSel, sortEntries, {
          value: state.sortBy,
          variant: 'dock',
          hideTriggerIcon: true,
          extraClass: 'ax-sb-sort-trigger',
          ariaLabel: '정렬 기준',
        });
      }
      sortSel.addEventListener('change', () => {
        state.sortBy = sortSel.value || 'uploaded_desc';
        renderPage();
      });
    }

    const searchInput = pageHost.querySelector('#axSbSearchInput');
    if (searchInput) {
      let composing = false;
      searchInput.addEventListener('compositionstart', () => { composing = true; });
      searchInput.addEventListener('compositionend', () => {
        composing = false;
        state.searchQuery = searchInput.value;
        renderPage(true);
      });
      searchInput.addEventListener('input', () => {
        state.searchQuery = searchInput.value;
        if (!composing) renderPage(true);
      });
    }
    const searchClear = pageHost.querySelector('#axSbSearchClearBtn');
    if (searchClear) {
      searchClear.addEventListener('click', () => {
        state.searchQuery = '';
        renderPage();
        const inp = pageHost && pageHost.querySelector('#axSbSearchInput');
        if (inp) inp.focus();
      });
    }

    const colFilter = pageHost.querySelector('#axSbColFilter');
    if (colFilter) {
      if (api.collections && typeof api.collections.enhanceSelect === 'function' && state.browseData) {
        const d = state.browseData;
        const flatCols = flattenFeedCollections(d.collections || []);
        const colEntries = [
          {
            value: '0',
            label: '전체 컬렉션',
            note: String(d.total_count || 0),
            icon: 'library',
            depth: 0,
          },
        ];
        if (flatCols.length) {
          colEntries.push({ type: 'divider' });
          flatCols.forEach(({ col, depth }) => {
            colEntries.push({
              value: String(col.orig_id),
              label: String(col.name || ''),
              note: String(col.paper_count || 0),
              icon: col.icon || 'folder-open',
              isCollection: true,
              depth,
            });
          });
        }
        api.collections.enhanceSelect(colFilter, colEntries, {
          value: String(state.selectedCollectionOrigId || 0),
          variant: 'dock',
          extraClass: 'ax-sb-col-trigger',
          ariaLabel: '컬렉션 필터',
        });
      }
      colFilter.addEventListener('change', () => {
        state.selectedCollectionOrigId = Number(colFilter.value || 0);
        state.selectedKeys.clear();
        loadBrowse(false);
      });
    }

    const selAllBtn = pageHost.querySelector('#axSbToggleSelectAllBtn');
    if (selAllBtn) {
      selAllBtn.addEventListener('click', () => {
        const visible = filteredBrowsePapers();
        const allSelected = visible.length > 0 && visible.every((p) => state.selectedKeys.has(p.key));
        if (allSelected) visible.forEach((p) => state.selectedKeys.delete(p.key));
        else visible.forEach((p) => state.selectedKeys.add(p.key));
        renderPage();
      });
    }

    pageHost.querySelectorAll('[data-sb-check]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const k = cb.getAttribute('data-sb-check');
        if (!k) return;
        if (cb.checked) state.selectedKeys.add(k);
        else state.selectedKeys.delete(k);
        renderPage();
      });
    });

    pageHost.querySelectorAll('[data-sb-key]').forEach((row) => {
      row.addEventListener('click', (e) => {
        if (e.target.closest('button, a, input, select, label')) return;
        const sel = (typeof window !== 'undefined' && window.getSelection) ? window.getSelection() : null;
        if (sel && String(sel).trim().length > 0) return;
        const k = row.getAttribute('data-sb-key');
        if (!k) return;
        if (state.selectedKeys.has(k)) state.selectedKeys.delete(k);
        else state.selectedKeys.add(k);
        renderPage();
      });
    });

    pageHost.querySelectorAll('[data-sb-preview]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.getAttribute('data-sb-preview');
        const list = (state.browseData && state.browseData.papers) || [];
        const found = list.find((p) => p.key === k);
        if (!found) return;
        if (state.previewPaper && state.previewPaper.sourceId === state.activeSourceId && state.previewPaper.key === found.key) {
          state.previewPaper = null;
          renderPage();
          return;
        }
        state.previewPaper = {
          sourceId: state.activeSourceId,
          key: found.key,
          title: found.title,
          subHtml: formatBiblioMetaHtml(found, false),
          owned: !!found.owned,
          localPaperId: found.local_paper_id || null,
          viewerUrl: buildPreviewViewerUrl(state.activeSourceId, found.key),
        };
        renderPage();
        const previewCard = pageHost.querySelector('.ax-sb-preview-card');
        if (previewCard && typeof previewCard.scrollIntoView === 'function') {
          previewCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    });

    pageHost.querySelectorAll('[data-sb-pull-one]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.getAttribute('data-sb-pull-one');
        if (k) triggerPull({ paper_keys: [k], pull_all_missing: false });
      });
    });

    pageHost.querySelectorAll('[data-sb-open-local]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const pid = Number(btn.getAttribute('data-sb-open-local') || 0);
        if (pid > 0 && api.paper && typeof api.paper.openDetail === 'function') {
          api.paper.openDetail(pid, { newTab: true });
        }
      });
    });

    const prevClose = pageHost.querySelector('#axSbPreviewCloseBtn');
    if (prevClose) {
      prevClose.addEventListener('click', () => {
        state.previewPaper = null;
        renderPage();
      });
    }
    const prevOpenLocal = pageHost.querySelector('#axSbPreviewOpenLocalBtn');
    if (prevOpenLocal && state.previewPaper && state.previewPaper.localPaperId) {
      prevOpenLocal.addEventListener('click', () => {
        if (api.paper && typeof api.paper.openDetail === 'function') {
          api.paper.openDetail(state.previewPaper.localPaperId, { newTab: true });
        }
      });
    }
    const prevPull = pageHost.querySelector('#axSbPreviewPullBtn');
    if (prevPull && state.previewPaper) {
      prevPull.addEventListener('click', () => triggerPull({ paper_keys: [state.previewPaper.key], pull_all_missing: false }));
    }

    const pullMissingBtn = pageHost.querySelector('#axSbPullAllMissingBtn');
    if (pullMissingBtn) {
      pullMissingBtn.addEventListener('click', () => triggerPull({
        paper_keys: [],
        pull_all_missing: true,
        collection_orig_id: state.selectedCollectionOrigId > 0 ? state.selectedCollectionOrigId : null,
      }));
    }

    const colModeSel = pageHost.querySelector('#axSbPullColMode');
    if (colModeSel) {
      colModeSel.addEventListener('change', () => {
        state.pullColMode = colModeSel.value;
        renderPage();
      });
    }
    const targetColSel = pageHost.querySelector('#axSbPullTargetCol');
    if (targetColSel) {
      if (api.collections && typeof api.collections.buildEntries === 'function' && typeof api.collections.enhanceSelect === 'function') {
        const entries = api.collections.buildEntries(null);
        if (entries.length) {
          api.collections.enhanceSelect(targetColSel, entries, {
            value: state.pullTargetColId || String(entries[0].value),
            variant: 'dock',
            extraClass: 'ax-sb-col-trigger',
            ariaLabel: '대상 컬렉션',
          });
        }
      }
      state.pullTargetColId = targetColSel.value;
      targetColSel.addEventListener('change', () => { state.pullTargetColId = targetColSel.value; });
    }
    const dupSel = pageHost.querySelector('#axSbPullDupPolicy');
    if (dupSel) {
      dupSel.addEventListener('change', () => { state.pullDupPolicy = dupSel.value; });
    }
    const pullSelBtn = pageHost.querySelector('#axSbPullSelectedBtn');
    if (pullSelBtn) {
      pullSelBtn.addEventListener('click', () => triggerPull({
        paper_keys: Array.from(state.selectedKeys),
        pull_all_missing: false,
      }));
    }
    const remoteDelBtn = pageHost.querySelector('#axSbRemoteDeleteBtn');
    if (remoteDelBtn && state.browseData && state.browseData.writable_target_id) {
      remoteDelBtn.addEventListener('click', async () => {
        const keys = Array.from(state.selectedKeys);
        if (!keys.length) return;
        const tgtName = state.browseData.writable_target_name || '발행 대상';
        const ok = await api.confirm({
          title: '발행소에서 삭제',
          message: `선택한 ${keys.length}편을 원격 발행소(${tgtName})에서 삭제할까요? 내 로컬 서재의 파일은 그대로 유지됩니다.`,
        });
        if (!ok) return;
        remoteDelBtn.disabled = true;
        try {
          const res = await apiJson(`/sources/${encodeURIComponent(state.activeSourceId)}/remote-delete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              paper_keys: keys,
              target_id: state.browseData.writable_target_id,
            }),
          });
          keys.forEach((k) => state.selectedKeys.delete(k));
          if (state.previewPaper && keys.includes(state.previewPaper.key)) {
            state.previewPaper = null;
          }
          api.toast(`발행소에서 ${res.removed_papers || 0}편을 삭제했습니다 (원격 파일 ${res.deleted_files || 0}건 정리).`, 'success');
          await loadBrowse(true);
        } catch (err) {
          remoteDelBtn.disabled = false;
          api.toast(err.message || '발행소 삭제에 실패했습니다.', 'error');
        }
      });
    }
    const clearSelBtn = pageHost.querySelector('#axSbClearSelBtn');
    if (clearSelBtn) {
      clearSelBtn.addEventListener('click', () => {
        state.selectedKeys.clear();
        renderPage();
      });
    }

    // Publish view controls
    const pubScopeSel = pageHost.querySelector('#axSbPublishScopeSelect');
    if (pubScopeSel) {
      if (api.collections && typeof api.collections.buildEntries === 'function' && typeof api.collections.enhanceSelect === 'function') {
        const selIds = (api.selection && typeof api.selection.paperIds === 'function') ? api.selection.paperIds() : [];
        const baseEntries = [
          { value: 'all', label: '서재 전체', icon: 'library', depth: 0 },
          { value: 'uncat', label: '미분류 논문', icon: 'bookmark-off', depth: 0 },
        ];
        if (selIds.length) {
          baseEntries.push({ value: 'selected', label: `서가에서 선택한 ${selIds.length}편`, icon: 'circle-check', depth: 0 });
        }
        const colEntries = api.collections.buildEntries(null, { valuePrefix: 'col:' });
        const entries = colEntries.length ? [...baseEntries, { type: 'divider' }, ...colEntries] : baseEntries;
        api.collections.enhanceSelect(pubScopeSel, entries, { value: state.publishScopeKey, fullWidth: true });
      }
      pubScopeSel.addEventListener('change', () => { state.publishScopeKey = pubScopeSel.value; });
    }
    const pubTitle = pageHost.querySelector('#axSbPublishTitle');
    if (pubTitle) pubTitle.addEventListener('input', () => { state.publishTitle = pubTitle.value; });
    const pubDesc = pageHost.querySelector('#axSbPublishDesc');
    if (pubDesc) pubDesc.addEventListener('input', () => { state.publishDesc = pubDesc.value; });
    const pubPw = pageHost.querySelector('#axSbPublishPassword');
    if (pubPw) {
      pubPw.value = state.publishPassword;
      pubPw.addEventListener('input', () => {
        state.publishPassword = pubPw.value;
        const btn = pageHost.querySelector('#axSbStartPublishBtn');
        if (btn) btn.textContent = publishButtonLabel();
      });
    }
    pageHost.querySelectorAll('[data-sb-pub-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.getAttribute('data-sb-pub-mode') || 'merge';
        if (next !== state.publishMode) {
          state.publishMode = next;
          renderPage();
        }
      });
    });
    const pubHint = pageHost.querySelector('#axSbPublishPwHint');
    if (pubHint) pubHint.addEventListener('input', () => { state.publishPasswordHint = pubHint.value; });
    const optThumbs = pageHost.querySelector('#axSbOptThumbs');
    if (optThumbs) {
      optThumbs.addEventListener('click', () => {
        state.publishIncludeThumbs = !state.publishIncludeThumbs;
        optThumbs.classList.toggle('is-on', state.publishIncludeThumbs);
        optThumbs.setAttribute('aria-checked', String(state.publishIncludeThumbs));
      });
    }
    const optAtts = pageHost.querySelector('#axSbOptAtts');
    if (optAtts) {
      optAtts.addEventListener('click', () => {
        state.publishIncludeAtts = !state.publishIncludeAtts;
        optAtts.classList.toggle('is-on', state.publishIncludeAtts);
        optAtts.setAttribute('aria-checked', String(state.publishIncludeAtts));
      });
    }
    const optNotes = pageHost.querySelector('#axSbOptNotes');
    if (optNotes) {
      optNotes.addEventListener('click', () => {
        state.publishIncludeNotes = !state.publishIncludeNotes;
        optNotes.classList.toggle('is-on', state.publishIncludeNotes);
        optNotes.setAttribute('aria-checked', String(state.publishIncludeNotes));
      });
    }
    const pubTargetSel = pageHost.querySelector('#axSbPublishTargetSelect');
    if (pubTargetSel) {
      pubTargetSel.addEventListener('change', () => {
        state.publishTargetId = pubTargetSel.value;
        state.targetInspect = null;
        renderPage();
        inspectPublishTarget(true);
      });
    }

    const startPubBtn = pageHost.querySelector('#axSbStartPublishBtn');
    if (startPubBtn) {
      startPubBtn.addEventListener('click', async () => {
        if (!state.publishTargetId) {
          api.toast('발행 대상을 선택해 주세요.', 'warning');
          return;
        }
        if (state.publishMode === 'replace') {
          const ins = state.targetInspect && state.targetInspect.targetId === state.publishTargetId ? state.targetInspect.data : null;
          if (ins && ins.exists) {
            const countInfo = ins.locked ? '기존 암호화 발행소' : `기존 "${ins.title || '발행소'}" (${ins.papers_count || 0}편)`;
            const ok = await api.confirm({
              title: '원격 발행소 전체 교체',
              message: `${countInfo} 목록을 이번 선택 범위로 덮어쓸까요? 이번 범위에 없는 기존 논문은 원격 목록에서 빠집니다.`,
            });
            if (!ok) return;
          }
        }
        let scope = 'all';
        let collectionId = null;
        let paperIds = [];
        if (state.publishScopeKey === 'uncat') {
          scope = 'uncategorized';
        } else if (state.publishScopeKey === 'selected') {
          scope = 'selected';
          paperIds = (api.selection && typeof api.selection.paperIds === 'function') ? api.selection.paperIds() : [];
          if (!paperIds.length) {
            api.toast('서가에서 발행할 논문을 먼저 선택해 주세요.', 'warning');
            return;
          }
        } else if (state.publishScopeKey.startsWith('col:')) {
          scope = 'collection';
          collectionId = Number(state.publishScopeKey.slice(4)) || null;
        }
        try {
          const data = await apiJson('/publish', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              target_id: state.publishTargetId,
              scope,
              collection_id: collectionId,
              include_subcollections: true,
              paper_ids: paperIds,
              include_notes: state.publishIncludeNotes,
              include_attachments: state.publishIncludeAtts,
              include_thumbnails: state.publishIncludeThumbs,
              title: state.publishTitle.trim(),
              description: state.publishDesc.trim(),
              feed_password: state.publishPassword.trim(),
              password_hint: state.publishPasswordHint.trim(),
              publish_mode: state.publishMode,
            }),
          });
          state.job = data.job;
          renderPage();
          startJobPolling(data.job.id);
        } catch (err) {
          api.toast(err.message || '발행을 시작하지 못했습니다.', 'error');
        }
      });
    }
  }

  async function triggerPull(opts) {
    if (!state.activeSourceId) return;
    try {
      const targetColId = (state.pullColMode === 'target_collection' && state.pullTargetColId)
        ? Number(state.pullTargetColId)
        : null;
      const data = await apiJson(`/sources/${encodeURIComponent(state.activeSourceId)}/pull`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          paper_keys: opts.paper_keys || [],
          pull_all_missing: !!opts.pull_all_missing,
          collection_orig_id: opts.collection_orig_id || null,
          duplicate_policy: state.pullDupPolicy,
          collection_mode: state.pullColMode,
          target_collection_id: targetColId,
        }),
      });
      state.job = data.job;
      renderPage();
      startJobPolling(data.job.id);
    } catch (err) {
      api.toast(err.message || '가져오기를 시작하지 못했습니다.', 'error');
    }
  }

  // ── 설정 인스펙터 (코어 .settings-segment-group · .pd-switch · 접이식 추가 폼) ──
  const settingsUi = {
    srcKind: 'http',   // 'http' | 'local_folder' | 'ftp'
    tgtKind: 'r2',     // 'r2' | 'local_folder' | 'webdav' | 'ftp'
    showSrcForm: null, // null -> auto (open if empty)
    showTgtForm: null, // null -> auto (open if empty)
    srcTls: false,
    tgtTls: false,
  };

  function sourceSubtitle(s) {
    if (s.kind === 'local_folder') return s.path || '공유 폴더';
    if (s.kind === 'ftp') return `${s.host}:${s.port || 21}${s.base_path ? '/' + s.base_path : ''}`;
    return s.url || '';
  }

  function targetSubtitle(t) {
    if (t.kind === 'local_folder') return t.path || '공유 폴더';
    if (t.kind === 'webdav') return t.url || '';
    if (t.kind === 'ftp') return `${t.host}:${t.port || 21}${t.base_path ? '/' + t.base_path : ''}`;
    return `${t.bucket}${t.prefix ? '/' + t.prefix : ''}`;
  }

  function renderSettingsPanel() {
    if (!settingsHost) return;
    if (!state.canManage) {
      settingsHost.innerHTML = `<div class="settings-side-panel ssp-detail addon-panel addon-shelfbridge"><div class="ax-sb-empty"><div class="ax-sb-empty-desc">연결 설정은 본체 PC 또는 관리자만 변경할 수 있습니다.</div></div></div>`;
      return;
    }

    const srcOpen = settingsUi.showSrcForm === null ? (state.sources.length === 0) : !!settingsUi.showSrcForm;
    const tgtOpen = settingsUi.showTgtForm === null ? (state.targets.length === 0) : !!settingsUi.showTgtForm;

    const srcRows = state.sources.length
      ? `<div class="ax-sb-item-list">${state.sources.map((s) => `
          <div class="ax-sb-item-row">
            <div class="ax-sb-item-info">
              <div class="ax-sb-item-name-line">
                <span class="ax-sb-item-name">${esc(s.name)}</span>
                <span class="ax-sb-kind-tag">${esc(kindLabel(s.kind))}</span>
                ${s.has_feed_password ? `<span class="ax-sb-kind-tag is-enc">${api.icon('lock', 10)}</span>` : ''}
              </div>
              <div class="ax-sb-item-sub">${esc(sourceSubtitle(s))}</div>
            </div>
            <div class="ax-sb-item-btns">
              <button type="button" class="ax-sb-mini-icon-btn" data-sb-test-src="${esc(s.id)}" aria-label="연결 확인">${api.icon('check', 14)}</button>
              <button type="button" class="ax-sb-mini-icon-btn is-danger" data-sb-del-src="${esc(s.id)}" aria-label="삭제">${api.icon('trash-2', 14)}</button>
            </div>
          </div>
        `).join('')}</div>`
      : `<div class="ax-sb-meta-line">등록된 발행소가 없습니다.</div>`;

    const tgtRows = state.targets.length
      ? `<div class="ax-sb-item-list">${state.targets.map((t) => `
          <div class="ax-sb-item-row">
            <div class="ax-sb-item-info">
              <div class="ax-sb-item-name-line">
                <span class="ax-sb-item-name">${esc(t.name)}</span>
                <span class="ax-sb-kind-tag">${esc(kindLabel(t.kind))}</span>
              </div>
              <div class="ax-sb-item-sub">${esc(targetSubtitle(t))}</div>
            </div>
            <div class="ax-sb-item-btns">
              <button type="button" class="ax-sb-mini-icon-btn" data-sb-test-tgt="${esc(t.id)}" aria-label="연결 확인">${api.icon('check', 14)}</button>
              <button type="button" class="ax-sb-mini-icon-btn is-danger" data-sb-del-tgt="${esc(t.id)}" aria-label="삭제">${api.icon('trash-2', 14)}</button>
            </div>
          </div>
        `).join('')}</div>`
      : `<div class="ax-sb-meta-line">등록된 발행 대상이 없습니다.</div>`;

    let srcFieldsHtml = '';
    if (settingsUi.srcKind === 'http') {
      srcFieldsHtml = `
        <input type="url" class="form-input" id="axSbSrcUrl" placeholder="https://... 또는 http://192.168.x.x:8080/feed">
        <input type="password" class="form-input" id="axSbSrcFeedPw" placeholder="서재 열람 키 — 암호화 발행소용 (선택)">
        <details class="ax-sb-details">
          <summary>
            <span>서버 인증 (Basic Auth · Bearer · CF Access)</span>
            <span class="ax-sb-chev-down">${api.icon('chevron-down', 14)}</span>
            <span class="ax-sb-chev-up">${api.icon('chevron-up', 14)}</span>
          </summary>
          <div class="ax-sb-details-body">
            <div class="ax-sb-input-row">
              <input type="text" class="form-input" id="axSbSrcUser" placeholder="WebDAV/HTTP 아이디">
              <input type="password" class="form-input" id="axSbSrcPass" placeholder="비밀번호">
            </div>
            <input type="password" class="form-input" id="axSbSrcBearer" placeholder="Bearer 토큰 (선택)">
            <input type="text" class="form-input" id="axSbSrcCfId" placeholder="CF-Access-Client-Id (선택)">
            <input type="password" class="form-input" id="axSbSrcCfSecret" placeholder="CF-Access-Client-Secret (선택)">
          </div>
        </details>
      `;
    } else if (settingsUi.srcKind === 'local_folder') {
      srcFieldsHtml = `
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbSrcPath" placeholder="Google Drive · OneDrive 공유 폴더 경로">
          ${state.isLocal ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbPickSrcDirBtn">선택</button>` : ''}
        </div>
        <input type="password" class="form-input" id="axSbSrcFeedPw" placeholder="서재 열람 키 — 암호화 발행소용 (선택)">
      `;
    } else {
      srcFieldsHtml = `
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbSrcHost" placeholder="FTP 호스트 (예: 192.168.0.50)">
          <input type="number" class="form-input" id="axSbSrcPort" value="21" style="max-width: 5rem;" aria-label="포트">
        </div>
        <input type="text" class="form-input" id="axSbSrcBasePath" placeholder="하위 폴더 경로 (선택, 예: paperdana/lab)">
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbSrcUser" placeholder="FTP 아이디 (기본 anonymous)">
          <input type="password" class="form-input" id="axSbSrcPass" placeholder="FTP 비밀번호">
        </div>
        <div class="ax-sb-switch-row">
          <span class="ax-sb-switch-label">FTPS (TLS 암호화 연결)</span>
          <button type="button" class="pd-switch ${settingsUi.srcTls ? 'is-on' : ''}" id="axSbSrcTls" role="switch" aria-checked="${settingsUi.srcTls ? 'true' : 'false'}" aria-label="FTPS 사용"><span class="pd-switch-knob"></span></button>
        </div>
        <input type="password" class="form-input" id="axSbSrcFeedPw" placeholder="서재 열람 키 — 암호화 발행소용 (선택)">
      `;
    }

    let tgtFieldsHtml = '';
    if (settingsUi.tgtKind === 'r2') {
      tgtFieldsHtml = `
        <input type="url" class="form-input" id="axSbTgtEndpoint" placeholder="S3 엔드포인트 (https://<account_id>.r2.cloudflarestorage.com)">
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbTgtBucket" placeholder="버킷 이름">
          <input type="text" class="form-input" id="axSbTgtPrefix" placeholder="하위 경로 (선택)">
        </div>
        <input type="url" class="form-input" id="axSbTgtPublicUrl" placeholder="공개 읽기 URL (선택, 예: https://shelfbridge.example.com)">
        <input type="text" class="form-input" id="axSbTgtAccessKey" placeholder="Access Key ID">
        <input type="password" class="form-input" id="axSbTgtSecretKey" placeholder="Secret Access Key">
      `;
    } else if (settingsUi.tgtKind === 'local_folder') {
      tgtFieldsHtml = `
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbTgtPath" placeholder="발행할 공유 폴더 경로">
          ${state.isLocal ? `<button type="button" class="btn btn-secondary btn-sm" id="axSbPickTgtDirBtn">선택</button>` : ''}
        </div>
      `;
    } else if (settingsUi.tgtKind === 'webdav') {
      tgtFieldsHtml = `
        <input type="url" class="form-input" id="axSbTgtUrl" placeholder="http://192.168.0.50:5005/paperdana">
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbTgtUser" placeholder="WebDAV 아이디 (선택)">
          <input type="password" class="form-input" id="axSbTgtPass" placeholder="비밀번호 (선택)">
        </div>
      `;
    } else {
      tgtFieldsHtml = `
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbTgtHost" placeholder="FTP 호스트 (예: 192.168.0.50)">
          <input type="number" class="form-input" id="axSbTgtPort" value="21" style="max-width: 5rem;" aria-label="포트">
        </div>
        <input type="text" class="form-input" id="axSbTgtBasePath" placeholder="하위 폴더 경로 (선택, 예: paperdana/lab)">
        <div class="ax-sb-input-row">
          <input type="text" class="form-input" id="axSbTgtUser" placeholder="FTP 아이디">
          <input type="password" class="form-input" id="axSbTgtPass" placeholder="FTP 비밀번호">
        </div>
        <div class="ax-sb-switch-row">
          <span class="ax-sb-switch-label">FTPS (TLS 암호화 연결)</span>
          <button type="button" class="pd-switch ${settingsUi.tgtTls ? 'is-on' : ''}" id="axSbTgtTls" role="switch" aria-checked="${settingsUi.tgtTls ? 'true' : 'false'}" aria-label="FTPS 사용"><span class="pd-switch-knob"></span></button>
        </div>
      `;
    }

    settingsHost.innerHTML = `
      <div class="settings-side-panel ssp-detail addon-panel addon-shelfbridge">
        <div class="ax-sb-settings">
          <section class="ax-sb-set-sec">
            <div class="ax-sb-set-head">
              <h4 class="ax-sb-set-title">발행소<span class="ax-sb-set-count">${state.sources.length}</span></h4>
              <button type="button" class="ax-sb-set-add-btn ${srcOpen ? 'is-open' : ''}" id="axSbToggleSrcFormBtn">
                ${api.icon(srcOpen ? 'minus' : 'plus', 12)}<span>${srcOpen ? '접기' : '추가'}</span>
              </button>
            </div>
            ${srcRows}
            ${srcOpen ? `
              <div class="ax-sb-form-box">
                <div class="settings-segment-group ax-sb-seg-full" role="tablist" aria-label="발행소 유형">
                  <button type="button" class="btn-segment ${settingsUi.srcKind === 'http' ? 'active' : ''}" data-sb-src-kind="http">R2 · HTTP</button>
                  <button type="button" class="btn-segment ${settingsUi.srcKind === 'local_folder' ? 'active' : ''}" data-sb-src-kind="local_folder">공유 폴더</button>
                  <button type="button" class="btn-segment ${settingsUi.srcKind === 'ftp' ? 'active' : ''}" data-sb-src-kind="ftp">FTP</button>
                </div>
                <input type="text" class="form-input" id="axSbSrcName" placeholder="표시 이름 (예: 연구실 공용 서고)">
                ${srcFieldsHtml}
                <div class="ax-sb-form-actions">
                  <button type="button" class="btn btn-secondary btn-sm" id="axSbTestNewSrcBtn">연결 확인</button>
                  <button type="button" class="btn btn-primary btn-sm" id="axSbSaveSrcBtn">저장</button>
                </div>
              </div>
            ` : ''}
          </section>

          <section class="ax-sb-set-sec">
            <div class="ax-sb-set-head">
              <h4 class="ax-sb-set-title">발행 대상<span class="ax-sb-set-count">${state.targets.length}</span></h4>
              <button type="button" class="ax-sb-set-add-btn ${tgtOpen ? 'is-open' : ''}" id="axSbToggleTgtFormBtn">
                ${api.icon(tgtOpen ? 'minus' : 'plus', 12)}<span>${tgtOpen ? '접기' : '추가'}</span>
              </button>
            </div>
            ${tgtRows}
            ${tgtOpen ? `
              <div class="ax-sb-form-box">
                <div class="settings-segment-group ax-sb-seg-full" role="tablist" aria-label="발행 대상 유형">
                  <button type="button" class="btn-segment ${settingsUi.tgtKind === 'r2' ? 'active' : ''}" data-sb-tgt-kind="r2">R2</button>
                  <button type="button" class="btn-segment ${settingsUi.tgtKind === 'local_folder' ? 'active' : ''}" data-sb-tgt-kind="local_folder">폴더</button>
                  <button type="button" class="btn-segment ${settingsUi.tgtKind === 'webdav' ? 'active' : ''}" data-sb-tgt-kind="webdav">WebDAV</button>
                  <button type="button" class="btn-segment ${settingsUi.tgtKind === 'ftp' ? 'active' : ''}" data-sb-tgt-kind="ftp">FTP</button>
                </div>
                <input type="text" class="form-input" id="axSbTgtName" placeholder="표시 이름 (예: R2 테스트)">
                ${tgtFieldsHtml}
                <div class="ax-sb-form-actions">
                  <button type="button" class="btn btn-secondary btn-sm" id="axSbTestNewTgtBtn">연결 확인</button>
                  <button type="button" class="btn btn-primary btn-sm" id="axSbSaveTgtBtn">저장</button>
                </div>
              </div>
            ` : ''}
          </section>
        </div>
      </div>
    `;

    bindSettingsEvents();
  }

  function readSourceForm() {
    const val = (id) => {
      const el = settingsHost && settingsHost.querySelector('#' + id);
      return el ? String(el.value || '').trim() : '';
    };
    return {
      kind: settingsUi.srcKind,
      name: val('axSbSrcName'),
      url: val('axSbSrcUrl'),
      path: val('axSbSrcPath'),
      host: val('axSbSrcHost'),
      port: Number(val('axSbSrcPort') || 21),
      base_path: val('axSbSrcBasePath'),
      use_tls: !!settingsUi.srcTls,
      username: val('axSbSrcUser'),
      password: val('axSbSrcPass'),
      bearer_token: val('axSbSrcBearer'),
      feed_password: val('axSbSrcFeedPw'),
      cf_access_client_id: val('axSbSrcCfId'),
      cf_access_client_secret: val('axSbSrcCfSecret'),
    };
  }

  function readTargetForm() {
    const val = (id) => {
      const el = settingsHost && settingsHost.querySelector('#' + id);
      return el ? String(el.value || '').trim() : '';
    };
    return {
      kind: settingsUi.tgtKind,
      name: val('axSbTgtName'),
      path: val('axSbTgtPath'),
      url: val('axSbTgtUrl'),
      host: val('axSbTgtHost'),
      port: Number(val('axSbTgtPort') || 21),
      base_path: val('axSbTgtBasePath'),
      use_tls: !!settingsUi.tgtTls,
      username: val('axSbTgtUser'),
      password: val('axSbTgtPass'),
      endpoint: val('axSbTgtEndpoint'),
      bucket: val('axSbTgtBucket'),
      prefix: val('axSbTgtPrefix'),
      public_url: val('axSbTgtPublicUrl'),
      access_key_id: val('axSbTgtAccessKey'),
      secret_access_key: val('axSbTgtSecretKey'),
      region: 'auto',
    };
  }

  function bindSettingsEvents() {
    if (!settingsHost) return;
    const toggleSrcBtn = settingsHost.querySelector('#axSbToggleSrcFormBtn');
    if (toggleSrcBtn) {
      toggleSrcBtn.addEventListener('click', () => {
        const cur = settingsUi.showSrcForm === null ? (state.sources.length === 0) : !!settingsUi.showSrcForm;
        settingsUi.showSrcForm = !cur;
        renderSettingsPanel();
      });
    }
    const toggleTgtBtn = settingsHost.querySelector('#axSbToggleTgtFormBtn');
    if (toggleTgtBtn) {
      toggleTgtBtn.addEventListener('click', () => {
        const cur = settingsUi.showTgtForm === null ? (state.targets.length === 0) : !!settingsUi.showTgtForm;
        settingsUi.showTgtForm = !cur;
        renderSettingsPanel();
      });
    }
    const srcTlsBtn = settingsHost.querySelector('#axSbSrcTls');
    if (srcTlsBtn) {
      srcTlsBtn.addEventListener('click', () => {
        settingsUi.srcTls = !settingsUi.srcTls;
        srcTlsBtn.classList.toggle('is-on', settingsUi.srcTls);
        srcTlsBtn.setAttribute('aria-checked', String(settingsUi.srcTls));
      });
    }
    const tgtTlsBtn = settingsHost.querySelector('#axSbTgtTls');
    if (tgtTlsBtn) {
      tgtTlsBtn.addEventListener('click', () => {
        settingsUi.tgtTls = !settingsUi.tgtTls;
        tgtTlsBtn.classList.toggle('is-on', settingsUi.tgtTls);
        tgtTlsBtn.setAttribute('aria-checked', String(settingsUi.tgtTls));
      });
    }
    settingsHost.querySelectorAll('[data-sb-src-kind]').forEach((b) => {
      b.addEventListener('click', () => {
        settingsUi.srcKind = b.getAttribute('data-sb-src-kind') || 'http';
        renderSettingsPanel();
      });
    });
    settingsHost.querySelectorAll('[data-sb-tgt-kind]').forEach((b) => {
      b.addEventListener('click', () => {
        settingsUi.tgtKind = b.getAttribute('data-sb-tgt-kind') || 'r2';
        renderSettingsPanel();
      });
    });

    const pickSrcBtn = settingsHost.querySelector('#axSbPickSrcDirBtn');
    if (pickSrcBtn) {
      pickSrcBtn.addEventListener('click', async () => {
        try {
          const r = await apiJson('/pick-folder', { method: 'POST' });
          const inp = settingsHost.querySelector('#axSbSrcPath');
          if (r.path && inp) inp.value = r.path;
        } catch (err) {
          api.toast(err.message || '폴더를 선택하지 못했습니다.', 'error');
        }
      });
    }
    const pickTgtBtn = settingsHost.querySelector('#axSbPickTgtDirBtn');
    if (pickTgtBtn) {
      pickTgtBtn.addEventListener('click', async () => {
        try {
          const r = await apiJson('/pick-folder', { method: 'POST' });
          const inp = settingsHost.querySelector('#axSbTgtPath');
          if (r.path && inp) inp.value = r.path;
        } catch (err) {
          api.toast(err.message || '폴더를 선택하지 못했습니다.', 'error');
        }
      });
    }

    const testNewSrc = settingsHost.querySelector('#axSbTestNewSrcBtn');
    if (testNewSrc) {
      testNewSrc.addEventListener('click', async () => {
        try {
          const r = await apiJson('/sources/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(readSourceForm()),
          });
          api.toast(r.locked ? '연결 확인: 암호화된 발행소 (열람 키 필요)' : `연결 확인: ${r.title || '발행소'} (${r.papers_count}편)`, 'success');
        } catch (err) {
          api.toast(err.message || '연결 확인 실패', 'error');
        }
      });
    }

    const saveSrc = settingsHost.querySelector('#axSbSaveSrcBtn');
    if (saveSrc) {
      saveSrc.addEventListener('click', async () => {
        try {
          const res = await apiJson('/sources', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(readSourceForm()),
          });
          await loadBridgeState();
          if (res.source && res.source.id) state.activeSourceId = res.source.id;
          settingsUi.showSrcForm = false;
          renderSettingsPanel();
          updateTabTitle();
          renderToolbar();
          await loadBrowse(true);
          api.toast('발행소를 추가했습니다.', 'success');
        } catch (err) {
          api.toast(err.message || '발행소 추가 실패', 'error');
        }
      });
    }

    settingsHost.querySelectorAll('[data-sb-test-src]').forEach((b) => {
      b.addEventListener('click', async () => {
        const id = b.getAttribute('data-sb-test-src');
        try {
          const r = await apiJson('/sources/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id }),
          });
          api.toast(r.locked ? '연결 확인: 암호화된 발행소 (열람 키 필요)' : `연결 확인: ${r.title || '발행소'} (${r.papers_count}편)`, 'success');
        } catch (err) {
          api.toast(err.message || '연결 확인 실패', 'error');
        }
      });
    });

    settingsHost.querySelectorAll('[data-sb-del-src]').forEach((b) => {
      b.addEventListener('click', async () => {
        const id = b.getAttribute('data-sb-del-src');
        const ok = await api.confirm({ title: '발행소 삭제', message: '이 발행소 연결을 목록에서 제거할까요?' });
        if (!ok) return;
        try {
          await apiJson(`/sources/${encodeURIComponent(id)}`, { method: 'DELETE' });
          await loadBridgeState();
          renderSettingsPanel();
          updateTabTitle();
          renderToolbar();
          await loadBrowse(false);
        } catch (err) {
          api.toast(err.message || '삭제 실패', 'error');
        }
      });
    });

    const testNewTgt = settingsHost.querySelector('#axSbTestNewTgtBtn');
    if (testNewTgt) {
      testNewTgt.addEventListener('click', async () => {
        try {
          await apiJson('/targets/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(readTargetForm()),
          });
          api.toast('발행 대상 연결을 확인했습니다.', 'success');
        } catch (err) {
          api.toast(err.message || '발행 대상 확인 실패', 'error');
        }
      });
    }

    const saveTgt = settingsHost.querySelector('#axSbSaveTgtBtn');
    if (saveTgt) {
      saveTgt.addEventListener('click', async () => {
        try {
          const res = await apiJson('/targets', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(readTargetForm()),
          });
          await loadBridgeState();
          if (res.target && res.target.id) state.publishTargetId = res.target.id;
          settingsUi.showTgtForm = false;
          renderSettingsPanel();
          renderPage();
          api.toast('발행 대상을 추가했습니다.', 'success');
        } catch (err) {
          api.toast(err.message || '발행 대상 추가 실패', 'error');
        }
      });
    }

    settingsHost.querySelectorAll('[data-sb-test-tgt]').forEach((b) => {
      b.addEventListener('click', async () => {
        const id = b.getAttribute('data-sb-test-tgt');
        try {
          await apiJson('/targets/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id }),
          });
          api.toast('발행 대상 연결을 확인했습니다.', 'success');
        } catch (err) {
          api.toast(err.message || '발행 대상 확인 실패', 'error');
        }
      });
    });

    settingsHost.querySelectorAll('[data-sb-del-tgt]').forEach((b) => {
      b.addEventListener('click', async () => {
        const id = b.getAttribute('data-sb-del-tgt');
        const ok = await api.confirm({ title: '발행 대상 삭제', message: '이 발행 대상을 목록에서 제거할까요?' });
        if (!ok) return;
        try {
          await apiJson(`/targets/${encodeURIComponent(id)}`, { method: 'DELETE' });
          await loadBridgeState();
          renderSettingsPanel();
          renderPage();
        } catch (err) {
          api.toast(err.message || '삭제 실패', 'error');
        }
      });
    });
  }

  return {
    async onLaunch() {
      if (api.page && typeof api.page.open === 'function') {
        await api.page.open({});
      }
    },

    pageView: {
      layout: 'document',
      async render(container, ctx) {
        pageHost = container;
        pageCtx = ctx;
        await loadBridgeState();
        updateTabTitle();
        renderToolbar();
        if (state.mode === 'browse' && state.activeSourceId) {
          await loadBrowse(false);
        } else {
          renderPage();
          if (state.mode === 'publish') inspectPublishTarget(false);
        }
      },
      async onRefresh() {
        await loadBridgeState();
        updateTabTitle();
        renderToolbar();
        if (state.mode === 'browse' && state.activeSourceId) {
          await loadBrowse(false);
        } else {
          renderPage();
          if (state.mode === 'publish') inspectPublishTarget(false);
        }
      },
      onClose() {
        stopJobPolling();
        browseSeq++;
        inspectSeq++;
        state.publishPassword = '';
        pageHost = null;
        pageCtx = null;
      },
    },

    settingsPanel: {
      async render(container, handle) {
        settingsHost = container;
        await loadBridgeState();
        renderSettingsPanel();
        if (handle && typeof handle.setFooter === 'function') {
          handle.setFooter([
            { label: '닫기', kind: 'secondary', onClick: () => handle.close() },
          ]);
        }
      },
      onClose() {
        settingsHost = null;
      },
    },
  };
});
