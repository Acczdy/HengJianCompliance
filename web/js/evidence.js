/* Evidence library: upload, preview, delete, retrieval test */
(function () {
  const ES = App.state.evSearch;
  const SEL = new Set();

  function els() {
    return {
      grid: document.getElementById('doc-grid'),
      pager: document.getElementById('ev-pager'),
      input: document.getElementById('ev-search-input'),
      topk: document.getElementById('ev-search-topk'),
      results: document.getElementById('ev-search-results'),
      projectFilter: document.getElementById('ev-project-filter'),
      uploadTarget: document.getElementById('ev-upload-project'),
    };
  }

  async function loadEvidence() {
    const [data, projData] = await Promise.all([
      api('/api/evidence'),
      api('/api/projects').catch(() => ({ projects: [] })),
    ]);
    App.state.evidence = data.documents || [];
    App.state.projects = projData.projects || [];
    ES.page = 1;
    populateProjectSelects();
    renderDocs();
  }

  function populateProjectSelects() {
    const projects = App.state.projects || [];
    const filter = els().projectFilter;
    if (filter) {
      if (ES.projectFilter && ES.projectFilter !== '__unbound__' && !projects.some(p => p.id === ES.projectFilter)) ES.projectFilter = '';
      filter.innerHTML = `<option value="">全部项目</option><option value="__unbound__">未绑定</option>` +
        projects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
      filter.value = ES.projectFilter || '';
    }
    const target = els().uploadTarget;
    if (target) {
      if (!projects.length) {
        ES.uploadProjectId = '';
        target.innerHTML = `<option value="">暂无项目</option>`;
        target.disabled = true;
      } else {
        target.disabled = false;
        const keep = projects.some(p => p.id === ES.uploadProjectId) ? ES.uploadProjectId : '';
        target.innerHTML = `<option value="">请选择项目…</option>` +
          projects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
        target.value = keep || projects[0].id;
        ES.uploadProjectId = target.value;
      }
    }
    const hint = document.getElementById('ev-project-hint');
    if (hint) hint.innerHTML = projects.length ? '' : `<span class="hint">暂无项目，<a href="#/projects">前往创建项目</a></span>`;
    const uploadBtn = document.getElementById('ev-upload');
    if (uploadBtn) {
      uploadBtn.disabled = !projects.length;
      uploadBtn.title = projects.length ? '' : '请先创建项目';
    }
  }

  function projectNameOf(id) {
    if (!id) return '';
    const p = (App.state.projects || []).find(x => x.id === id);
    return p ? p.name : id;
  }

  function filteredDocs() {
    const allDocs = App.state.evidence || [];
    let docs = allDocs;
    if (ES.sourceFilter) docs = docs.filter(d => (d.source || 'material_library') === ES.sourceFilter);
    if (ES.projectFilter === '__unbound__') docs = docs.filter(d => !d.project_id);
    else if (ES.projectFilter) docs = docs.filter(d => d.project_id === ES.projectFilter);
    return docs;
  }

  function pruneSelection(visibleDocs) {
    const vis = new Set((visibleDocs || []).map(d => d.id));
    const all = new Set((App.state.evidence || []).map(d => d.id));
    for (const id of Array.from(SEL)) {
      if (!all.has(id) || !vis.has(id)) SEL.delete(id);
    }
  }

  function updateSelectionUI(pageDocs) {
    const docs = pageDocs || [];
    const selOnPage = docs.filter(d => SEL.has(d.id)).length;
    const checkAll = document.getElementById('ev-check-all');
    if (checkAll) {
      checkAll.checked = docs.length > 0 && selOnPage === docs.length;
      checkAll.indeterminate = selOnPage > 0 && selOnPage < docs.length;
      checkAll.disabled = !docs.length;
    }
    const selCount = document.getElementById('ev-sel-count');
    if (selCount) selCount.textContent = `已选 ${SEL.size} 项`;
    const delBtn = document.getElementById('ev-del-selected');
    if (delBtn) {
      delBtn.disabled = SEL.size === 0;
      delBtn.title = SEL.size ? `删除所选的 ${SEL.size} 份材料` : '请先勾选要删除的材料';
    }
  }

  function clearEmptyDocs() {
    const pagerEl = els().pager;
    if (pagerEl) pagerEl.innerHTML = '';
    updateSelectionUI([]);
  }

  function renderDocs() {
    const el = els().grid;
    if (!el) return;
    const allDocs = App.state.evidence || [];
    const docs = filteredDocs();
    pruneSelection(docs);
    if (!allDocs.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg></div><h3>材料库为空</h3><p>在材料库或 AI 对话中上传制度文档、技术材料，系统会自动入库、切块并建立检索索引，作为测评记录和整体报告的依据。</p></div></div>`;
      clearEmptyDocs();
      return;
    }
    if (!docs.length) {
      const title = ES.projectFilter === '__unbound__'
        ? '暂无未绑定项目的材料'
        : ES.projectFilter
          ? `项目“${esc(projectNameOf(ES.projectFilter))}”下暂无材料`
          : '该来源下暂无材料';
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><h3>${title}</h3><p>可切换项目或来源筛选；上传材料后会自动归入所选项目。</p></div></div>`;
      clearEmptyDocs();
      return;
    }
    const info = pageMeta(docs.length, ES.page, ES.pageSize);
    ES.page = info.page;
    const pageDocs = pageSlice(docs, info.page, info.size);
    el.innerHTML = pageDocs.map(d => {
      const typeLabel = String(d.type || '').trim().toUpperCase() || '文件';
      const metaLine = [
        d.project_id ? projectNameOf(d.project_id) : '未绑定项目',
        evidenceSourceLabel(d.source || 'material_library'),
        `${fmtNum(d.chars)} 字 / ${d.chunk_count || 0} 片段`,
        fmtDate(d.created_at),
      ].join(' · ');
      return `<div class="doc-card">
        <div class="doc-card-top">
          <div class="flex gap-8" style="min-width:0;align-items:flex-start">
            <input type="checkbox" class="doc-select" data-id="${esc(d.id)}" ${SEL.has(d.id) ? 'checked' : ''} title="选择该材料" />
            <div class="doc-name">${esc(d.name || d.filename)}</div>
          </div>
          <span class="chip doc-type">${esc(typeLabel)}</span>
        </div>
        <div class="doc-preview">${esc(d.preview || '（无预览）')}</div>
        <div class="doc-meta"><span>${esc(metaLine)}</span></div>
        <div class="doc-actions" style="justify-content:flex-end">
          <button class="btn btn-ghost btn-sm" data-view="${esc(d.id)}">查看正文</button>
          <button class="btn btn-ghost btn-sm danger-text" data-del="${esc(d.id)}">删除</button>
        </div>
      </div>`;
    }).join('');
    el.querySelectorAll('[data-view]').forEach(b => { b.onclick = () => openDocModal(b.dataset.view); });
    el.querySelectorAll('[data-del]').forEach(b => {
      b.onclick = async () => {
        const doc = App.state.evidence.find(x => x.id === b.dataset.del);
        const ok = await confirmDialog('删除材料', `确定删除“${doc ? doc.name : b.dataset.del}”吗？删除后相关检索结果将不再包含该材料。`, '删除');
        if (!ok) return;
        try {
          await api('/api/evidence/' + encodeURIComponent(b.dataset.del), { method: 'DELETE' });
          SEL.delete(b.dataset.del);
          toast('材料已删除', 'success');
          ES.page = 1;
          await loadEvidence();
          App.refreshStatus();
        } catch (err) { toast(err.message, 'error'); }
      };
    });
    el.querySelectorAll('.doc-select').forEach(cb => {
      cb.onchange = () => {
        if (cb.checked) SEL.add(cb.dataset.id); else SEL.delete(cb.dataset.id);
        updateSelectionUI(pageDocs);
      };
    });
    updateSelectionUI(pageDocs);
    const pagerEl = els().pager;
    if (pagerEl) {
      pagerEl.innerHTML = pagerHtml(info.page, info.pages, info.total, info.size);
      bindPager(pagerEl, {
        page: info.page,
        pages: info.pages,
        total: info.total,
        size: info.size,
        onChange: p => { ES.page = p; renderDocs(); },
        onSize: sz => { ES.pageSize = sz; ES.page = 1; renderDocs(); },
      });
    }
  }

  async function deleteSelected() {
    const ids = Array.from(SEL);
    if (!ids.length) return;
    const ok = await confirmDialog('删除所选材料', `确定删除所选 ${ids.length} 份材料吗？删除后相关检索结果将不再包含这些材料。`, '删除');
    if (!ok) return;
    const btn = document.getElementById('ev-del-selected');
    if (btn) { btn.disabled = true; btn.textContent = '删除中…'; }
    try {
      await api('/api/evidence/batch-delete', { method: 'POST', body: { ids } });
      ids.forEach(id => SEL.delete(id));
      toast(`已删除 ${ids.length} 份材料`, 'success');
      ES.page = 1;
      await loadEvidence();
      App.refreshStatus();
    } catch (err) {
      toast(err.message || String(err), 'error', 6500);
      updateSelectionUI(Array.from(document.querySelectorAll('#doc-grid .doc-select')).map(cb => ({ id: cb.dataset.id })));
    } finally {
      const b = document.getElementById('ev-del-selected');
      if (b) { b.textContent = '删除所选'; b.disabled = SEL.size === 0; }
    }
  }

  async function openDocModal(id) {
    try {
      const data = await api('/api/evidence/' + encodeURIComponent(id));
      const d = data.document;
      const r = d.text || '';
      const shown = r.length > 60000 ? r.slice(0, 60000) + '\n\n……（已截断，仅展示前 60000 字符）' : r;
      openModal({
        title: d.name || d.filename || '材料正文',
        xl: true,
        html: `
          <div class="doc-meta" style="margin-bottom:10px">
            <span>${evidenceSourceBadge(d)}</span>
            ${d.project_id ? `<span>项目：${esc(projectNameOf(d.project_id))}</span>` : ''}
            ${d.session_id ? `<span>会话：${esc(d.session_id)}</span>` : ''}
            <span>文件：${esc(d.filename || '')}</span><span>${fmtNum(d.chars)} 字</span><span>${d.chunk_count || 0} 个片段</span><span>上传于 ${fmtDate(d.created_at)}</span>
          </div>
          <div class="doc-text">${esc(shown)}</div>`,
        footer: `<button class="btn btn-primary" id="doc-close">关闭</button>`,
        onMount(root) { $('#doc-close', root).onclick = () => closeModal(); },
      });
    } catch (err) { toast(err.message, 'error'); }
  }

  async function uploadFiles(files) {
    if (!files || !files.length) return;
    const target = els().uploadTarget;
    const projectId = target ? target.value : ES.uploadProjectId;
    if (!projectId) { toast('请先选择材料所属项目', 'error'); return; }
    const fd = new FormData();
    fd.append('project_id', projectId);
    for (const f of files) fd.append('files', f);
    toast(`正在上传并解析 ${files.length} 个文件…`, 'info');
    try {
      const data = await api('/api/evidence/upload', { method: 'POST', body: fd });
      if (data.uploaded && data.uploaded.length) toast(`成功上传 ${data.uploaded.length} 个材料`, 'success');
      if (data.errors && data.errors.length) {
        const msg = data.errors.map(e => `${e.filename}: ${e.error}`).join('\n');
        toast(`部分文件失败：${msg}`, 'error', 7000);
      }
      await loadEvidence();
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error', 7000); }
  }

  function renderSearchResults() {
    const el = els().results;
    if (!el) return;
    if (!ES.hits) { el.innerHTML = ''; return; }
    if (!ES.hits.length) {
      el.innerHTML = `<div class="notice">没有检索到匹配片段。可以尝试缩短关键词或更换同义表述。</div>`;
      return;
    }
    el.innerHTML = `<div class="hint" style="margin-bottom:4px">共返回 ${ES.hits.length} 个片段（BM25 排序）</div>` + ES.hits.map(h => `
      <div class="hit">
        <div class="hit-head"><span class="badge badge-blue">${esc(h.doc_name || h.doc_id)}</span><span class="muted">片段#${(h.chunk_index || 0) + 1}</span><span class="hit-score">score ${Number(h.score || 0).toFixed(2)}</span></div>
        <div class="hit-text">${esc(h.text || '')}</div>
        <div style="margin-top:6px"><button class="btn btn-ghost btn-sm" data-hit-view="${esc(h.doc_id)}">查看材料</button></div>
      </div>`).join('');
    el.querySelectorAll('[data-hit-view]').forEach(b => { b.onclick = () => openDocModal(b.dataset.hitView); });
  }

  async function runSearch() {
    const { input, topk } = els();
    if (!input) return;
    const q = input.value.trim();
    if (!q) { toast('请输入检索关键词', 'info'); return; }
    ES.query = q;
    ES.loading = true;
    renderSearchResults();
    try {
      const data = await api('/api/evidence/search', { method: 'POST', body: { query: q, top_k: Number(topk.value || 8) } });
      ES.hits = data.hits || [];
      renderSearchResults();
    } catch (err) { toast(err.message, 'error'); ES.hits = null; }
    finally { ES.loading = false; }
  }

  App.pages.evidence = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>材料库</h2></div>
        <div class="page-actions">
          <select id="ev-project-filter" title="按所属项目筛选" style="width:auto">
            <option value="">全部项目</option>
            <option value="__unbound__">未绑定</option>
          </select>
          <select id="ev-source-filter" title="按材料来源筛选" style="width:auto">
            <option value="">全部来源</option>
            <option value="material_library">材料库上传</option>
            <option value="chat">对话上传</option>
            <option value="project">项目上传</option>
            <option value="remote_check">远程核查</option>
          </select>
          <button class="btn" id="ev-refresh">刷新</button>
          <button class="btn btn-primary" id="ev-upload">上传材料</button>
          <input id="ev-file" type="file" multiple accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.json,.html" class="hidden" />
        </div>
      </div>
      <div class="card evidence-upload">
        <div class="card-body">
          <div class="flex gap-8 wrap" style="align-items:center;margin-bottom:10px">
            <label for="ev-upload-project" class="muted">材料所属项目</label>
            <select id="ev-upload-project" style="width:auto;min-width:200px"></select>
            <span id="ev-project-hint"></span>
          </div>
          <div class="dropzone" id="ev-drop">
            <div class="dz-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></div>
            <div><strong>点击或拖拽上传材料</strong></div>
            <div class="dz-sub">PDF / DOCX / XLSX / PPTX / TXT / MD / CSV / JSON / HTML</div>
          </div>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><div><div class="card-title">检索测试</div></div></div>
        <div class="card-body">
          <div class="flex gap-8 wrap">
            <input id="ev-search-input" type="text" style="flex:1;min-width:220px" placeholder="例如：数据分类分级 审批 访问控制 日志审计 应急预案" value="${esc(ES.query || '')}" />
            <select id="ev-search-topk" style="width:110px"><option value="5">Top 5</option><option value="8" selected>Top 8</option><option value="12">Top 12</option><option value="20">Top 20</option></select>
            <button class="btn btn-primary" id="ev-search-btn">检索</button>
          </div>
          <div class="search-results" id="ev-search-results"></div>
        </div>
      </div>

      <div class="flex gap-8 wrap" id="ev-doc-toolbar" style="margin-bottom:10px">
        <label class="checkbox"><input type="checkbox" id="ev-check-all" disabled /> 全选本页</label>
        <span class="hint" id="ev-sel-count">已选 0 项</span>
        <button class="btn btn-danger btn-sm" id="ev-del-selected" disabled>删除所选</button>
      </div>
      <div class="doc-grid" id="doc-grid"></div>
      <div id="ev-pager"></div>`;

    const refreshBtn = $('#ev-refresh', view);
    const uploadBtn = $('#ev-upload', view);
    const fileInput = $('#ev-file', view);
    refreshBtn.onclick = async () => { await loadEvidence(); toast('已刷新', 'info', 1600); };
    const sourceFilter = $('#ev-source-filter', view);
    if (sourceFilter) {
      sourceFilter.value = ES.sourceFilter || '';
      sourceFilter.onchange = () => { ES.sourceFilter = sourceFilter.value; ES.page = 1; renderDocs(); };
    }
    const projectFilter = $('#ev-project-filter', view);
    if (projectFilter) projectFilter.onchange = () => { ES.projectFilter = projectFilter.value; ES.page = 1; renderDocs(); };
    const checkAll = $('#ev-check-all', view);
    if (checkAll) {
      checkAll.onchange = () => {
        const grid = document.getElementById('doc-grid');
        if (!grid) return;
        const boxes = Array.from(grid.querySelectorAll('.doc-select'));
        boxes.forEach(cb => {
          cb.checked = checkAll.checked;
          if (checkAll.checked) SEL.add(cb.dataset.id); else SEL.delete(cb.dataset.id);
        });
        updateSelectionUI(boxes.map(cb => ({ id: cb.dataset.id })));
      };
    }
    const delSelectedBtn = $('#ev-del-selected', view);
    if (delSelectedBtn) delSelectedBtn.onclick = deleteSelected;
    const uploadTarget = $('#ev-upload-project', view);
    if (uploadTarget) uploadTarget.onchange = () => { ES.uploadProjectId = uploadTarget.value; };
    uploadBtn.onclick = () => {
      if (!uploadTarget || !uploadTarget.value) { toast('请先选择材料所属项目', 'error'); return; }
      fileInput.click();
    };
    fileInput.onchange = () => { uploadFiles(Array.from(fileInput.files)); fileInput.value = ''; };
    bindDropzone($('#ev-drop', view), uploadFiles);
    $('#ev-search-btn', view).onclick = runSearch;
    $('#ev-search-input', view).addEventListener('keydown', e => { if (e.key === 'Enter') runSearch(); });
    await loadEvidence();
    renderSearchResults();
  };

  App.openEvidencePreview = openDocModal;
})();
