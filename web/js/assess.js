/* Assessment records page: batch generation with SSE, summary, export */
(function () {
  const AS = App.state.assess;
  let singleBusy = null;

  function byConclusion(records, c) {
    return (records || []).filter(r => r.conclusion === c).length;
  }

  async function ensureBase() {
    const tasks = [];
    if (!App.state.standards.length) tasks.push(api('/api/standards').then(d => { App.state.standards = d.standards || []; }));
    if (!App.state.evidence.length) tasks.push(api('/api/evidence').then(d => { App.state.evidence = d.documents || []; }));
    if (!App.state.config) tasks.push(api('/api/runtime-config').then(d => { App.state.config = d; }));
    tasks.push(api('/api/projects').then(d => { App.state.projects = d.projects || []; }).catch(() => {}));
    await Promise.all(tasks);
  }

  function setRecords(list) {
    AS.records = list || [];
    AS.recordMap = {};
    for (const r of AS.records) AS.recordMap[r.indicator_id] = r;
  }

  function recordsQuery() {
    const params = [];
    if (AS.standardId) params.push('standard_id=' + encodeURIComponent(AS.standardId));
    if (AS.projectId) params.push('project_id=' + encodeURIComponent(AS.projectId));
    return params.join('&');
  }

  async function loadStandard(id) {
    AS.standardId = id || '';
    AS.listPage = 1;
    if (!id) { AS.standard = null; setRecords([]); renderDynamic(); return; }
    try {
      const [stData, recData] = await Promise.all([
        api('/api/standards/' + encodeURIComponent(id)),
        api('/api/records?' + recordsQuery()),
      ]);
      AS.standard = stData.standard;
      setRecords(recData.records || []);
      const validDocs = new Set((App.state.evidence || []).map(d => d.id));
      AS.docIds = (AS.docIds || []).filter(x => validDocs.has(x));
      renderDynamic();
    } catch (err) {
      toast(err.message, 'error');
      AS.standard = null; setRecords([]); renderDynamic();
    }
  }

  async function reloadRecords() {
    if (!AS.standardId && !AS.projectId) return;
    const data = await api('/api/records?' + recordsQuery());
    setRecords(data.records || []);
  }

  function currentProject() {
    return AS.project || (App.state.projects || []).find(p => p.id === AS.projectId) || null;
  }

  async function applyProject(pid) {
    const sel = document.getElementById('as-standard');
    AS.projectId = pid || '';
    if (!AS.projectId) {
      AS.project = null;
      AS.docIds = [];
      if (sel) sel.disabled = false;
      await loadStandard(AS.standardId);
      return;
    }
    try {
      const data = await api('/api/projects/' + encodeURIComponent(AS.projectId));
      const p = data.project;
      AS.project = p;
      AS.standardId = p.standard_id || '';
      AS.docIds = (p.doc_ids || []).slice();
      if (sel) { sel.value = AS.standardId; sel.disabled = true; }
      await loadStandard(AS.standardId);
      const sum = document.getElementById('as-doc-summary');
      if (sum) sum.textContent = docSummary();
    } catch (err) {
      toast(err.message, 'error');
      AS.projectId = '';
      AS.project = null;
      if (sel) sel.disabled = false;
    }
  }

  function docSummary() {
    const total = (App.state.evidence || []).length;
    if (AS.projectId) {
      return AS.docIds && AS.docIds.length ? `项目材料：已选 ${AS.docIds.length} / ${total} 份` : '项目材料（0 份）';
    }
    if (!AS.docIds || !AS.docIds.length) return `全部材料（${total} 份）`;
    return `已选 ${AS.docIds.length} / ${total} 份材料`;
  }

  function renderProgress() {
    const el = document.getElementById('as-progress');
    if (!el) return;
    const p = AS.progress;
    if (!AS.generating && !p.total) { el.innerHTML = ''; return; }
    const pct = p.total ? Math.min(100, Math.round((p.done / p.total) * 100)) : 0;
    const logs = (AS.logs || []).slice(-80).map(l => `<div class="${l.cls || ''}">${esc(l.text)}</div>`).join('');
    el.innerHTML = `<div class="progress-card">
      <div class="progress-head">
        <div><strong>${AS.generating ? '正在批量生成测评记录' : '批量生成已结束'}</strong> <span class="muted">· ${p.done}/${p.total} 项 · 成功 ${p.ok} · 失败 ${p.fail}</span></div>
        <div class="muted">${AS.generating && p.current ? '当前：' + esc(p.current) : pct + '%'}</div>
      </div>
      <div class="progress-bar"><div class="progress-fill" style="width:${pct}%"></div></div>
      <div class="progress-log" id="as-progress-log">${logs}</div>
    </div>`;
    const logEl = document.getElementById('as-progress-log');
    if (logEl) logEl.scrollTop = logEl.scrollHeight;
  }

  function summaryHtml(indicators, records) {
    const total = indicators.length;
    const evaluated = records.length;
    const counts = {
      '符合': byConclusion(records, '符合'),
      '部分符合': byConclusion(records, '部分符合'),
      '不符合': byConclusion(records, '不符合'),
      '不适用': byConclusion(records, '不适用'),
    };
    return `<div class="stats-grid" style="margin-bottom:14px">
      <div class="stat-card blue"><div class="stat-label">测评指标</div><div class="stat-value">${total}</div><div class="stat-foot">当前标准全部指标</div></div>
      <div class="stat-card"><div class="stat-label">已评估</div><div class="stat-value">${evaluated}</div><div class="stat-foot">覆盖率 ${total ? Math.round(evaluated / total * 100) : 0}%</div></div>
      <div class="stat-card green"><div class="stat-label">符合</div><div class="stat-value">${counts['符合']}</div><div class="stat-foot">证据充分且覆盖完整</div></div>
      <div class="stat-card amber"><div class="stat-label">部分符合</div><div class="stat-value">${counts['部分符合']}</div><div class="stat-foot">证据不完整或执行不充分</div></div>
      <div class="stat-card red"><div class="stat-label">不符合</div><div class="stat-value">${counts['不符合']}</div><div class="stat-foot">无证据或明显缺失</div></div>
      <div class="stat-card gray"><div class="stat-label">不适用</div><div class="stat-value">${counts['不适用']}</div><div class="stat-foot">需说明理由</div></div>
    </div>`;
  }

  function renderDynamic() {
    const body = document.getElementById('as-body');
    if (!body) return;
    const st = AS.standard;
    if (!st) {
      body.innerHTML = `<div class="card"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4.5V3h6v1.5M8.5 11l2 2 4-4"/></svg></div><h3>请选择标准</h3><p>选择标准后，可以批量或逐项生成测评记录；生成结果会自动保存并支持导出。</p></div></div>`;
      return;
    }
    const indicators = st.indicators || [];
    const records = AS.records || [];
    const recMap = AS.recordMap || {};
    const active = AS.generating;
    const pageInfo = pageMeta(indicators.length, AS.listPage, AS.listSize);
    AS.listPage = pageInfo.page;
    const pageIndicators = pageSlice(indicators, pageInfo.page, pageInfo.size);
    const pager = pagerHtml(pageInfo.page, pageInfo.pages, pageInfo.total, pageInfo.size);
    const rowHtml = pageIndicators.map(ind => {
      const rec = recMap[ind.id];
      const isCurrent = AS.generating && AS.progress.currentId === ind.id;
      const busy = singleBusy === ind.id;
      const actions = rec
        ? `<button class="btn btn-ghost btn-sm" data-act="view" data-id="${esc(ind.id)}">查看</button><button class="btn btn-ghost btn-sm" data-act="gen" data-id="${esc(ind.id)}" ${busy || active ? 'disabled' : ''}>${busy ? '<span class="spinner"></span>' : '重新生成'}</button>`
        : `<button class="btn btn-primary btn-sm" data-act="gen" data-id="${esc(ind.id)}" ${busy || active ? 'disabled' : ''}>${busy ? '<span class="spinner"></span>生成中' : '生成记录'}</button>`;
      return `<tr style="${isCurrent ? 'background:#f8fafc' : ''}">
        <td class="ind-clause">${esc(ind.clause || '—')}</td>
        <td><div class="cell-title">${esc(ind.title || '未命名指标')}</div><div class="cell-sub">${esc(ind.title && ind.clause ? '' : '')}${esc(ind.category || '')}</div></td>
        <td class="conclusion-cell">${rec ? conclusionBadge(rec.conclusion) : '<span class="badge badge-gray">未评估</span>'}</td>
        <td>${rec ? riskBadge(rec.risk_level) : '—'}</td>
        <td>${rec ? `<span class="badge badge-gray">${rec.evidence ? rec.evidence.length : (rec.evidence_count || 0)} 条</span>` : '—'}</td>
        <td><div class="record-summary clamp-2">${rec ? esc(rec.analysis || '') : '—'}</div></td>
        <td class="muted" style="white-space:nowrap">${rec ? fmtDate(rec.updated_at) : '—'}</td>
        <td><div class="table-actions">${actions}</div></td>
      </tr>`;
    }).join('');

    body.innerHTML = `
      ${(AS.generating || AS.progress.total) ? '<div id="as-progress"></div>' : '<div id="as-progress"></div>'}
      ${summaryHtml(indicators, records)}
      <div class="records-layout card">
        <div class="card-head">
          <div><div class="card-title">测评记录（${records.length}/${indicators.length}）</div><div class="card-sub">${AS.projectId && currentProject() ? esc(currentProject().name + ' · ') : ''}${esc(st.name)}</div></div>
          <div class="flex gap-8">
            <button class="btn btn-sm" id="as-go-standard">查看标准指标</button>
            <button class="btn btn-sm" id="as-refresh">刷新记录</button>
          </div>
        </div>
        <div class="card-body tight">
          ${indicators.length ? `<div class="table-wrap"><table>
            <thead><tr><th>条款</th><th>指标</th><th>结论</th><th>风险</th><th>证据</th><th>分析摘要</th><th>更新时间</th><th style="width:150px">操作</th></tr></thead>
            <tbody>${rowHtml}</tbody>
          </table></div>${pager ? `<div id="as-pager">${pager}</div>` : ''}` : `<div class="empty"><h3>该标准还没有指标</h3><p>${st.builtin ? '该内置标准为只读内容，暂无可生成的测评指标。' : '请先到“标准库”解析或添加指标。'}</p><button class="btn btn-primary" id="as-go-std-empty">前往标准库</button></div>`}
        </div>
      </div>`;
    renderProgress();
    const goStd = document.getElementById('as-go-standard') || document.getElementById('as-go-std-empty');
    if (goStd) goStd.onclick = () => { App.state.std.selectedId = st.id; location.hash = '#/standards'; };
    const refresh = document.getElementById('as-refresh');
    if (refresh) refresh.onclick = async () => { AS.listPage = 1; await reloadRecords(); renderDynamic(); toast('记录已刷新', 'info', 1600); };
    const pagerEl = body.querySelector('#as-pager');
    if (pagerEl) {
      bindPager(pagerEl, {
        page: pageInfo.page,
        pages: pageInfo.pages,
        total: pageInfo.total,
        size: pageInfo.size,
        onChange: p => { AS.listPage = p; renderDynamic(); },
        onSize: sz => { AS.listSize = sz; AS.listPage = 1; renderDynamic(); },
      });
    }
    body.querySelectorAll('[data-act]').forEach(btn => {
      btn.onclick = () => {
        const indID = btn.dataset.id;
        if (btn.dataset.act === 'view') {
          const rec = (AS.recordMap || {})[indID];
          if (rec) App.openRecordModal(rec, async () => { await reloadRecords(); renderDynamic(); App.refreshStatus(); });
        } else if (btn.dataset.act === 'gen') {
          generateSingle(indID);
        }
      };
    });
  }

  function renderHeaderActions() {
    const el = document.getElementById('as-export-actions');
    if (!el) return;
    const hasRecords = (AS.records || []).length > 0;
    el.innerHTML = `
      <button class="btn btn-sm" id="as-export-md" ${hasRecords ? '' : 'disabled'}>导出 Markdown</button>
      <button class="btn btn-sm" id="as-export-csv" ${hasRecords ? '' : 'disabled'}>导出 CSV</button>
      <button class="btn btn-sm" id="as-export-xlsx" ${hasRecords ? '' : 'disabled'}>导出 Excel</button>
      <button class="btn btn-sm" id="as-export-json" ${hasRecords ? '' : 'disabled'}>导出 JSON</button>`;
    ['md', 'csv', 'xlsx', 'json'].forEach(fmt => {
      const b = document.getElementById('as-export-' + fmt);
      if (b) b.onclick = () => exportRecords(fmt);
    });
  }

  function exportRecords(format) {
    if (!(AS.records || []).length) { toast('当前标准还没有测评记录', 'info'); return; }
    const url = `/api/assess/export?standard_id=${encodeURIComponent(AS.standardId)}${AS.projectId ? '&project_id=' + encodeURIComponent(AS.projectId) : ''}&format=${encodeURIComponent(format)}`;
    const a = document.createElement('a');
    a.href = url; a.download = '';
    document.body.appendChild(a); a.click(); a.remove();
  }

  async function generateSingle(indID) {
    if (AS.generating || singleBusy) return;
    const ind = (AS.standard?.indicators || []).find(i => i.id === indID);
    if (!ind) return;
    singleBusy = indID;
    renderDynamic();
    try {
      const data = await api('/api/assess/generate', { method: 'POST', body: {
        project_id: AS.projectId || undefined,
        standard_id: AS.standardId, indicator_id: indID,
        doc_ids: AS.docIds || [], top_k: Number(AS.topK || 8),
      }});
      AS.recordMap[indID] = data.record;
      const idx = AS.records.findIndex(r => r.indicator_id === indID);
      if (idx >= 0) AS.records[idx] = data.record; else AS.records.push(data.record);
      singleBusy = null;
      renderDynamic(); renderHeaderActions();
      App.refreshStatus();
      App.openRecordModal(data.record, async () => { await reloadRecords(); renderDynamic(); renderHeaderActions(); App.refreshStatus(); });
    } catch (err) {
      singleBusy = null;
      renderDynamic();
      toast(err.message, 'error', 6500);
    }
  }

  async function startGenerateAll() {
    if (AS.generating) return;
    const st = AS.standard;
    if (!st) { toast('请先选择标准', 'info'); return; }
    const indicators = st.indicators || [];
    if (!indicators.length) { toast('该标准还没有指标，请先解析或添加指标', 'info'); return; }
    const recMap = AS.recordMap || {};
    const targetCount = AS.onlyMissing ? indicators.filter(i => !recMap[i.id]).length : indicators.length;
    if (AS.onlyMissing && targetCount === 0) { toast('所有指标都已有测评记录', 'info'); return; }
    if (!AS.onlyMissing && Object.keys(recMap).length) {
      const ok = await confirmDialog('重新生成全部记录', `将重新生成全部 ${targetCount} 项指标的测评记录，已有记录会被覆盖。确定继续吗？`, '开始生成', false);
      if (!ok) return;
    }
    AS.generating = true;
    AS.controller = new AbortController();
    AS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '', currentId: '' };
    AS.logs = [];
    renderDynamic(); renderHeaderActions();
    const btn = document.getElementById('as-generate');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>生成中…'; }
    try {
      await streamSSE('/api/assess/generate-all', {
        project_id: AS.projectId || undefined,
        standard_id: AS.standardId,
        doc_ids: AS.docIds || [],
        top_k: Number(AS.topK || 8),
        only_missing: !!AS.onlyMissing,
      }, ev => {
        const p = AS.progress;
        if (ev.type === 'start') {
          p.total = ev.total || 0;
          AS.logs.push({ text: `开始生成：共 ${p.total} 项指标（模型 ${ev.model || '—'}）` });
          renderProgress();
        } else if (ev.type === 'indicator_start') {
          p.current = `${ev.clause || ''} ${ev.title || ''}`.trim();
          p.currentId = ev.indicator_id;
          renderProgress();
        } else if (ev.type === 'indicator_done') {
          p.done++; p.ok++; p.currentId = '';
          const rec = ev.record || {};
          AS.recordMap[ev.indicator_id] = Object.assign({}, AS.recordMap[ev.indicator_id] || {}, rec, { indicator_id: ev.indicator_id });
          const idx = AS.records.findIndex(r => r.indicator_id === ev.indicator_id);
          if (idx >= 0) AS.records[idx] = AS.recordMap[ev.indicator_id]; else AS.records.push(AS.recordMap[ev.indicator_id]);
          AS.logs.push({ text: `[${ev.index}/${ev.total}] ${ev.clause || ''} ${ev.title || ''} — ${rec.conclusion || '完成'}`, cls: 'ok' });
          renderProgress(); renderDynamic();
        } else if (ev.type === 'indicator_error') {
          p.done++; p.fail++; p.currentId = '';
          AS.logs.push({ text: `[${ev.index}/${ev.total}] ${ev.clause || ''} ${ev.title || ''} — 失败：${ev.error || '未知错误'}`, cls: 'err' });
          renderProgress(); renderDynamic();
        } else if (ev.type === 'done') {
          p.current = '';
          AS.logs.push({ text: `生成结束：成功 ${ev.succeeded || p.ok} 项，失败 ${ev.failed || p.fail} 项`, cls: (ev.failed || p.fail) ? 'err' : 'ok' });
          renderProgress();
        }
      }, AS.controller.signal);
      toast(`批量生成完成：成功 ${AS.progress.ok} 项，失败 ${AS.progress.fail} 项`, AS.progress.fail ? 'info' : 'success', 5000);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        AS.logs.push({ text: '已停止生成', cls: 'err' });
        toast('已停止生成', 'info');
      } else {
        AS.logs.push({ text: '生成失败：' + (err.message || err), cls: 'err' });
        toast(err.message || String(err), 'error', 6500);
      }
    } finally {
      AS.generating = false;
      AS.controller = null;
      try { await reloadRecords(); } catch (e) { /* ignore */ }
      renderDynamic(); renderHeaderActions(); App.refreshStatus();
    }
  }

  function stopGenerateAll() {
    if (AS.controller) AS.controller.abort();
  }

  function openDocPicker() {
    const docs = App.state.evidence || [];
    const selected = new Set(AS.docIds || []);
    const html = docs.length ? `<div class="checkbox-grid">${docs.map(d => `<label class="checkbox"><input type="checkbox" name="as-doc" value="${esc(d.id)}" ${selected.has(d.id) ? 'checked' : ''}/> ${esc(d.name)} <span class="muted">(${d.chunk_count || 0} 片段)</span></label>`).join('')}</div>`
      : `<div class="notice warn">材料库为空，将无法检索证据，所有指标会被判定为“不符合 / 未见相关材料”。</div>`;
    openModal({
      title: '选择参考材料',
      wide: true,
      html: `<div class="hint" style="margin-bottom:10px">不选择则默认检索全部材料。可按本次评估范围限定材料。</div>${html}`,
      footer: `<button class="btn btn-ghost left" id="dp-all">全选</button><button class="btn btn-ghost left" id="dp-none">清空</button><button class="btn" id="dp-cancel">取消</button><button class="btn btn-primary" id="dp-save">确定</button>`,
      onMount(root) {
        $('#dp-all', root).onclick = () => root.querySelectorAll('input[name=as-doc]').forEach(x => { x.checked = true; });
        $('#dp-none', root).onclick = () => root.querySelectorAll('input[name=as-doc]').forEach(x => { x.checked = false; });
        $('#dp-cancel', root).onclick = () => closeModal();
        $('#dp-save', root).onclick = () => {
          AS.docIds = Array.from(root.querySelectorAll('input[name=as-doc]:checked')).map(x => x.value);
          closeModal();
          const sum = document.getElementById('as-doc-summary');
          if (sum) sum.textContent = docSummary();
        };
      },
    });
  }

  App.pages.assess = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>测评记录</h2></div>
        <div class="page-actions">
          <button class="btn btn-sm btn-primary" id="as-report">生成整体报告</button>
          <button class="btn btn-sm" id="as-template">记录模板</button>
          <div class="flex gap-8" id="as-export-actions"></div>
        </div>
      </div>
      <div class="card" style="margin-bottom:14px">
        <div class="card-body" style="padding:12px 16px;border-bottom:1px solid var(--line)">
          <div class="flex gap-12 wrap" style="align-items:flex-end">
            <div class="field" style="margin:0;min-width:280px"><label>测评项目</label><select id="as-project"></select></div>
            <div class="hint" id="as-project-hint" style="padding-bottom:8px">不使用项目时为临时测评；选择项目后记录会自动归入该项目。</div>
            <span class="spacer"></span>
            <button class="btn btn-sm" id="as-manage-projects" style="margin-bottom:6px">管理项目</button>
          </div>
        </div>
        <div class="assess-toolbar">
          <div class="field"><label>标准文件</label><select id="as-standard"></select></div>
          <div class="field"><label>参考材料</label>
            <div class="doc-picker-wrap" id="as-doc-picker"><span class="doc-picker-summary" id="as-doc-summary">全部材料</span><span class="muted">选择 ▾</span></div>
          </div>
          <div class="field"><label>证据片段数 Top K</label><input id="as-topk" type="number" min="1" max="12" value="${AS.topK || 8}" /></div>
          <div class="field"><label>&nbsp;</label><button class="btn btn-primary" id="as-generate">生成全部记录</button></div>
        </div>
        <div class="card-body" style="padding:0 16px 14px">
          <div class="assess-actions">
            <label class="checkbox"><input type="checkbox" id="as-only-missing" ${AS.onlyMissing ? 'checked' : ''}/> 跳过已有记录，仅生成未评估指标</label>
            <button class="btn btn-danger btn-sm hidden" id="as-stop">停止生成</button>
            <span class="spacer"></span>
            <span class="hint" id="as-model-hint"></span>
          </div>
        </div>
      </div>
      <div id="as-body"></div>`;

    await ensureBase();
    const stdSel = $('#as-standard', view);
    const standards = App.state.standards || [];
    stdSel.innerHTML = `<option value="">请选择标准…</option>` + standards.map(s => `<option value="${esc(s.id)}">${esc(standardOptionLabel(s))}（${s.indicator_count || 0} 项）</option>`).join('');
    if (!AS.standardId || !standards.some(s => s.id === AS.standardId)) {
      AS.standardId = standards.length ? standards[0].id : '';
    }
    stdSel.value = AS.standardId || '';
    const projSel = $('#as-project', view);
    const projects = App.state.projects || [];
    projSel.innerHTML = `<option value="">不使用项目（临时测评）</option>` + projects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}${p.standard_name ? '（' + esc(p.standard_name) + '）' : ''}</option>`).join('');
    if (AS.projectId && !projects.some(p => p.id === AS.projectId)) AS.projectId = '';
    projSel.value = AS.projectId || '';
    const cfg = App.state.config || {};
    const active = (cfg.providers || []).find(p => p.id === cfg.active_provider_id);
    const hint = $('#as-model-hint', view);
    if (hint) hint.textContent = active ? `当前模型：${active.name || active.model}（${protocolLabel(active.protocol)}）` : '尚未配置模型，请先到“模型配置”添加';

    const updateGenerateBtn = () => {
      const btn = $('#as-generate', view);
      if (!btn) return;
      const total = (AS.standard?.indicators || []).length;
      const missing = AS.onlyMissing ? total - (AS.records || []).length : total;
      btn.disabled = AS.generating || !AS.standardId || missing <= 0;
      btn.innerHTML = AS.generating ? '<span class="spinner"></span>生成中…' : (AS.onlyMissing ? `生成未评估指标（${Math.max(0, missing)}）` : `生成全部记录（${total}）`);
      const stop = $('#as-stop', view);
      if (stop) stop.classList.toggle('hidden', !AS.generating);
    };
    App.state.assess._updateBtn = updateGenerateBtn;

    stdSel.onchange = async () => {
      if (AS.generating) { stdSel.value = AS.standardId; toast('正在生成中，请先停止', 'info'); return; }
      if (AS.projectId) { stdSel.value = AS.standardId; toast('项目已绑定标准，可在项目管理中修改', 'info'); return; }
      AS.standardId = stdSel.value;
      AS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '', currentId: '' };
      AS.logs = [];
      await loadStandard(AS.standardId);
      renderHeaderActions(); updateGenerateBtn();
    };
    projSel.onchange = async () => {
      if (AS.generating) { projSel.value = AS.projectId; toast('正在生成中，请先停止', 'info'); return; }
      AS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '', currentId: '' };
      AS.logs = [];
      await applyProject(projSel.value);
      renderHeaderActions(); updateGenerateBtn();
      const hintEl = $('#as-project-hint', view);
      if (hintEl) hintEl.textContent = AS.projectId && currentProject() ? `当前项目：${currentProject().name}；生成的测评记录将归入该项目。` : '不使用项目时为临时测评；选择项目后记录会自动归入该项目。';
    };
    const manageBtn = $('#as-manage-projects', view);
    if (manageBtn) manageBtn.onclick = () => { location.hash = '#/projects'; };
    const dp = $('#as-doc-picker', view);
    dp.onclick = openDocPicker;
    const templateBtn = $('#as-template', view);
    if (templateBtn) templateBtn.onclick = () => { if (App.openAssessmentTemplateModal) App.openAssessmentTemplateModal(); };
    const reportBtn = $('#as-report', view);
    if (reportBtn) reportBtn.onclick = () => {
      if (App.openReportsForProject) {
        App.openReportsForProject(AS.projectId || '', AS.standardId || '');
      } else {
        if (App.state.reports) {
          App.state.reports.projectId = AS.projectId || '';
          App.state.reports.standardId = AS.standardId || '';
        }
        location.hash = '#/reports';
      }
    };
    $('#as-doc-summary', view).textContent = docSummary();
    $('#as-topk', view).onchange = e => { AS.topK = Math.max(1, Math.min(12, Number(e.target.value || 8))); };
    $('#as-only-missing', view).onchange = e => { AS.onlyMissing = e.target.checked; updateGenerateBtn(); };
    $('#as-generate', view).onclick = startGenerateAll;
    $('#as-stop', view).onclick = stopGenerateAll;
    // Keep the generate button in sync after dynamic renders.
    const observer = new MutationObserver(() => updateGenerateBtn());
    const bodyEl = $('#as-body', view);
    if (bodyEl) observer.observe(bodyEl, { childList: true, subtree: true });

    if (AS.projectId) {
      await applyProject(AS.projectId);
    } else {
      await loadStandard(AS.standardId);
    }
    const hintEl = $('#as-project-hint', view);
    if (hintEl) hintEl.textContent = AS.projectId && currentProject() ? `当前项目：${currentProject().name}；生成的测评记录将归入该项目。` : '不使用项目时为临时测评；选择项目后记录会自动归入该项目。';
    renderHeaderActions();
    updateGenerateBtn();
  };

  // Expose for the in-page refresh button / other modules.
  App.refreshAssess = async () => { await reloadRecords(); renderDynamic(); renderHeaderActions(); };
})();
