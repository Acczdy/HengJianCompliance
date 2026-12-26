/* GM-Bench model capability evaluation page */
(function () {
  let pollTimer = null;
  let benchInfo = null;
  let hasProviders = false;
  let selectedRunId = null;
  let currentRun = null;
  let filterCat = '';
  let resultPage = 1;
  let starting = false;
  const RESULT_PAGE_SIZE = 20;

  function isActive(run) {
    return !!run && (run.status === 'queued' || run.status === 'running');
  }

  function statusText(status) {
    return ({ queued: '排队中', running: '运行中', done: '已完成', failed: '失败', canceled: '已停止' })[status] || status || '未知';
  }

  function statusBadge(status) {
    const map = {
      queued: ['badge-gray', '排队中'],
      running: ['badge-blue', '运行中'],
      done: ['badge-green', '已完成'],
      failed: ['badge-red', '失败'],
      canceled: ['badge-gray', '已停止'],
    };
    const [cls, label] = map[status] || ['badge-gray', status || '未知'];
    const spin = isActive({ status }) ? '<span class="mini-spin"></span>' : '';
    return `<span class="badge ${cls}">${spin}${label}</span>`;
  }

  function fmtScore(v) {
    const n = Number(v);
    return Number.isFinite(n) ? n.toFixed(1) : '—';
  }

  function categoryName(key) {
    const list = (benchInfo && benchInfo.meta && benchInfo.meta.categories) || [];
    const hit = list.find(c => c.key === key);
    return hit ? hit.name : key;
  }

  function stopPolling() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function updateActions() {
    const startBtn = document.getElementById('bench-start');
    const stopBtn = document.getElementById('bench-stop');
    if (!startBtn || !stopBtn) return;
    const active = isActive(currentRun);
    startBtn.style.display = active ? 'none' : '';
    stopBtn.style.display = active ? '' : 'none';
    startBtn.disabled = !hasProviders || starting;
    startBtn.innerHTML = starting ? '<span class="spinner"></span>提交中' : '开始评测';
    stopBtn.disabled = !active;
  }

  function selectedCategoryInfo() {
    const boxes = Array.from(document.querySelectorAll('.bench-cat input[type=checkbox]'));
    const picked = boxes.filter(b => b.checked);
    const cats = (benchInfo && benchInfo.meta && benchInfo.meta.categories) || [];
    const byKey = {};
    cats.forEach(c => { byKey[c.key] = c; });
    const limitInput = document.getElementById('bench-limit');
    const rawLimit = limitInput ? parseInt(limitInput.value, 10) : NaN;
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : 0;
    let total = 0;
    picked.forEach(b => {
      const c = byKey[b.value];
      if (!c) return;
      total += limit > 0 ? Math.min(c.count, limit) : c.count;
    });
    return { keys: picked.map(b => b.value), total };
  }

  function updatePickedHint() {
    const el = document.getElementById('bench-picked');
    if (!el) return;
    const info = selectedCategoryInfo();
    el.textContent = info.keys.length ? `已选 ${info.keys.length} 类 · ${info.total} 题` : '未选择类别';
  }

  function renderConfig() {
    const el = document.getElementById('bench-config-body');
    if (!el) return;
    const meta = (benchInfo && benchInfo.meta) || {};
    const providers = (benchInfo && benchInfo.providers) || [];
    const cats = meta.categories || [];
    hasProviders = providers.length > 0;
    const activeId = (benchInfo && benchInfo.active_provider_id) || '';
    const providerOptions = providers.length
      ? providers.map(p => `<option value="${esc(p.id)}" ${p.id === activeId ? 'selected' : ''}>${esc(p.name || p.model || p.id)} · ${esc(p.model || '')}</option>`).join('')
      : '<option value="">未配置模型</option>';
    const catHtml = cats.map(c => `
      <label class="bench-cat" title="${esc(c.description || '')}">
        <input type="checkbox" value="${esc(c.key)}" checked />
        <span class="bench-cat-main">
          <span class="bench-cat-name">${esc(c.key)} ${esc(c.name)}</span>
          <span class="bench-cat-desc">${esc(c.description || '')}</span>
        </span>
        <span class="bench-cat-count">${esc(c.count)}</span>
      </label>`).join('');
    el.innerHTML = `
      <div class="bench-field">
        <label for="bench-provider">模型服务</label>
        <select id="bench-provider" ${providers.length ? '' : 'disabled'}>${providerOptions}</select>
      </div>
      <div class="bench-field">
        <div class="bench-label-row"><label>评测类别</label><span class="bench-picked" id="bench-picked"></span></div>
        <div class="bench-cats">${catHtml}</div>
      </div>
      <div class="bench-two-col">
        <div class="bench-field">
          <label for="bench-limit">每类题数上限</label>
          <input id="bench-limit" type="number" min="1" placeholder="全部" />
        </div>
        <div class="bench-field">
          <label for="bench-concurrency">并发数</label>
          <select id="bench-concurrency">
            <option value="1">1</option>
            <option value="2" selected>2</option>
            <option value="4">4</option>
          </select>
        </div>
      </div>
      <div class="bench-actions">
        <button class="btn btn-primary" id="bench-start" type="button" ${hasProviders ? '' : 'disabled'}>开始评测</button>
        <button class="btn btn-danger" id="bench-stop" type="button" style="display:none">停止评测</button>
      </div>
      ${hasProviders ? '' : '<div class="bench-note">请先在系统设置中配置模型服务。</div>'}`;
    el.querySelectorAll('.bench-cat input[type=checkbox]').forEach(cb => { cb.onchange = updatePickedHint; });
    const limitInput = document.getElementById('bench-limit');
    if (limitInput) limitInput.oninput = updatePickedHint;
    const startBtn = document.getElementById('bench-start');
    if (startBtn) startBtn.onclick = startRun;
    const stopBtn = document.getElementById('bench-stop');
    if (stopBtn) stopBtn.onclick = stopRun;
    updatePickedHint();
    updateActions();
  }

  function renderHistory(runs) {
    const sel = document.getElementById('bench-history');
    if (!sel) return;
    const list = runs || [];
    if (!list.length) {
      sel.innerHTML = '<option value="">暂无评测记录</option>';
      sel.disabled = true;
      return;
    }
    sel.disabled = false;
    sel.innerHTML = list.map(r => {
      const label = `${fmtDate(r.created_at)} · ${r.provider_name || r.model || r.provider_id || '模型'} · ${statusText(r.status)}${r.status === 'done' ? ` · ${fmtScore(r.avg_score)} 分` : ''}`;
      return `<option value="${esc(r.id)}" ${r.id === selectedRunId ? 'selected' : ''}>${esc(label)}</option>`;
    }).join('');
    sel.onchange = () => {
      const id = sel.value;
      if (!id || id === selectedRunId) return;
      selectRun(id);
    };
  }

  async function refreshRuns() {
    try {
      const data = await api('/api/gm-bench/runs');
      const runs = data.runs || [];
      if (App.state.bench) App.state.bench.runs = runs;
      renderHistory(runs);
    } catch (e) { /* keep current history */ }
  }

  async function selectRun(id) {
    stopPolling();
    selectedRunId = id;
    filterCat = '';
    resultPage = 1;
    const sel = document.getElementById('bench-history');
    if (sel) sel.value = id;
    const body = document.getElementById('bench-result-body');
    if (body) body.innerHTML = '<div class="bench-empty"><span class="spinner"></span>加载中…</div>';
    try {
      const run = await api('/api/gm-bench/runs/' + encodeURIComponent(id));
      if (selectedRunId !== id) return;
      currentRun = run;
      renderRun(run);
      if (isActive(run)) startPolling(id);
    } catch (err) {
      if (selectedRunId !== id) return;
      currentRun = null;
      if (body) body.innerHTML = `<div class="bench-empty">${esc(err.message || String(err))}</div>`;
      updateActions();
      toast(err.message || String(err), 'error');
    }
  }

  function progressHtml(run) {
    const total = Number(run.total || 0);
    const completed = Number(run.completed || 0);
    const pct = total > 0 ? Math.min(100, Math.round(completed / total * 100)) : 0;
    const active = isActive(run);
    const right = active ? `${pct}%` : (run.status === 'done' ? `${pct}%` : statusText(run.status));
    return `<div class="bench-progress">
      <div class="bench-progress-head">
        <span>${active ? `${statusText(run.status)} · 已完成 ${completed}/${total}` : `完成 ${completed}/${total}${run.errors ? ` · 异常 ${run.errors}` : ''}`}</span>
        <span>${right}</span>
      </div>
      <div class="progress-bar"><div class="progress-fill" style="width:${pct}%"></div></div>
    </div>`;
  }

  function summaryHtml(run) {
    const summaries = (run.category_summaries && run.category_summaries.length)
      ? run.category_summaries
      : (run.categories || []).map(cat => ({
        category: cat, name: categoryName(cat), total: (run.category_totals || {})[cat] || 0,
        completed: 0, errors: 0, avg_score: 0, max_score: 10,
      }));
    const completed = Number(run.completed || 0);
    const overall = completed > 0 ? fmtScore(run.avg_score) : '—';
    const tiles = summaries.map(c => `
      <div class="bench-metric">
        <div class="bench-metric-label">${esc(c.category)} ${esc(c.name || categoryName(c.category))}</div>
        <div class="bench-metric-value">${c.completed > 0 ? fmtScore(c.avg_score) : '—'}<span>/10</span></div>
        <div class="bench-metric-foot">完成 ${esc(c.completed)}/${esc(c.total)}${c.errors ? ` · 异常 ${esc(c.errors)}` : ''}</div>
      </div>`).join('');
    return `<div class="bench-summary">
      <div class="bench-metric bench-metric-overall">
        <div class="bench-metric-label">综合均分</div>
        <div class="bench-metric-value">${overall}<span>/10</span></div>
        <div class="bench-metric-foot">完成 ${completed}/${Number(run.total || 0)}${run.errors ? ` · 异常 ${run.errors}` : ''}</div>
      </div>
      ${tiles}
    </div>`;
  }

  function filteredResults(run) {
    let list = (run && run.results) || [];
    if (filterCat) list = list.filter(r => r.category === filterCat);
    return list;
  }

  function resultsBlockHtml(run) {
    const all = (run && run.results) || [];
    const cats = (run.categories || []).filter(cat => all.some(r => r.category === cat));
    if (filterCat && !cats.includes(filterCat)) filterCat = '';
    const filter = cats.length > 1
      ? `<select id="bench-filter" class="bench-filter" aria-label="按类别筛选">
          <option value="">全部类别</option>
          ${cats.map(c => `<option value="${esc(c)}" ${c === filterCat ? 'selected' : ''}>${esc(c)} ${esc(categoryName(c))}</option>`).join('')}
        </select>`
      : '';
    const list = filteredResults(run);
    const meta = pageMeta(list.length, resultPage, RESULT_PAGE_SIZE);
    resultPage = meta.page;
    const pageRows = pageSlice(list, meta.page, meta.size);
    let body = '';
    if (!all.length) {
      body = `<div class="bench-empty">${isActive(run) ? '评测进行中，尚无题目结果' : '暂无题目结果'}</div>`;
    } else if (!list.length) {
      body = '<div class="bench-empty">该类别暂无题目结果</div>';
    } else {
      body = `<div class="table-wrap bench-table-wrap"><table class="bench-table">
        <thead><tr><th>编号</th><th>类别</th><th>题目</th><th>得分</th><th>耗时</th><th>状态</th><th></th></tr></thead>
        <tbody>${pageRows.map(r => {
          const score = r.error ? '—' : fmtScore(r.score);
          const dur = r.duration_ms ? (r.duration_ms / 1000).toFixed(1) + 's' : '—';
          return `<tr>
            <td class="mono bench-id">${esc(r.question_id)}</td>
            <td><span class="badge badge-gray">${esc(r.category)}</span></td>
            <td class="bench-q-cell" title="${esc(r.question || '')}">${esc(r.question || '—')}</td>
            <td class="bench-score">${score}</td>
            <td class="bench-dur">${dur}</td>
            <td>${r.error ? '<span class="badge badge-red">异常</span>' : '<span class="badge badge-gray">完成</span>'}</td>
            <td class="bench-row-action"><button class="btn btn-ghost btn-sm" type="button" data-view-result="${esc(r.question_id)}">详情</button></td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>
      <div id="bench-pager">${pagerHtml(meta.page, meta.pages, meta.total, meta.size)}</div>`;
    }
    return `<div class="bench-results">
      <div class="bench-results-head">
        <div class="bench-section-title">题目明细 <span class="bench-count">${list.length}</span></div>
        ${filter}
      </div>
      ${body}
    </div>`;
  }

  function bindRunBody(run) {
    const filterSel = document.getElementById('bench-filter');
    if (filterSel) {
      filterSel.onchange = () => {
        filterCat = filterSel.value;
        resultPage = 1;
        renderRun(currentRun || run);
      };
    }
    const pager = document.getElementById('bench-pager');
    if (pager) {
      const list = filteredResults(run);
      const meta = pageMeta(list.length, resultPage, RESULT_PAGE_SIZE);
      bindPager(pager, {
        page: meta.page, pages: meta.pages, total: meta.total, size: meta.size,
        onChange(next) { resultPage = next; renderRun(currentRun || run); },
      });
    }
    document.querySelectorAll('[data-view-result]').forEach(btn => {
      btn.onclick = () => {
        const id = btn.dataset.viewResult;
        const hit = ((run && run.results) || []).find(r => r.question_id === id);
        if (hit) openResultModal(hit, run);
      };
    });
  }

  function renderRun(run) {
    const title = document.getElementById('bench-run-title');
    const sub = document.getElementById('bench-run-sub');
    const body = document.getElementById('bench-result-body');
    if (title && sub) {
      if (run) {
        title.innerHTML = `${esc(run.provider_name || run.model || run.provider_id || '评测结果')} ${statusBadge(run.status)}`;
        sub.textContent = `${run.model || run.provider_id || ''} · ${fmtDate(run.started_at || run.created_at)}`;
      } else {
        title.textContent = '评测结果';
        sub.textContent = '—';
      }
    }
    if (!body) return;
    if (!run) {
      body.innerHTML = `<div class="empty"><h3>暂无评测记录</h3><p>选择模型与类别后开始评测，结果会显示在这里并自动保留。</p></div>`;
      updateActions();
      return;
    }
    const errHtml = run.error ? `<div class="notice ${run.status === 'failed' ? 'err' : ''}">${esc(run.error)}</div>` : '';
    body.innerHTML = `${progressHtml(run)}${run.total > 0 ? summaryHtml(run) : ''}${errHtml}${resultsBlockHtml(run)}`;
    bindRunBody(run);
    updateActions();
  }

  function renderResultError(message) {
    const body = document.getElementById('bench-result-body');
    if (!body) return;
    body.innerHTML = `<div class="empty"><h3>加载失败</h3><p>${esc(message)}</p></div>`;
  }

  async function startRun() {
    if (starting) return;
    const providerSel = document.getElementById('bench-provider');
    const providerId = providerSel ? providerSel.value : '';
    if (!providerId) { toast('请先选择模型服务', 'error'); return; }
    const picked = selectedCategoryInfo();
    if (!picked.keys.length) { toast('请至少选择一个评测类别', 'error'); return; }
    const limitInput = document.getElementById('bench-limit');
    const rawLimit = limitInput ? parseInt(limitInput.value, 10) : NaN;
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : 0;
    const concSel = document.getElementById('bench-concurrency');
    const concurrency = concSel ? parseInt(concSel.value, 10) || 2 : 2;
    starting = true;
    updateActions();
    try {
      const run = await api('/api/gm-bench/runs', {
        method: 'POST',
        body: { provider_id: providerId, categories: picked.keys, limit_per_category: limit, concurrency },
      });
      starting = false;
      selectedRunId = run.id;
      currentRun = run;
      filterCat = '';
      resultPage = 1;
      renderRun(run);
      await refreshRuns();
      startPolling(run.id);
      toast('评测已开始', 'success');
    } catch (err) {
      starting = false;
      updateActions();
      toast(err.message || String(err), 'error');
    }
  }

  async function stopRun() {
    if (!currentRun || !isActive(currentRun)) return;
    const btn = document.getElementById('bench-stop');
    if (btn) btn.disabled = true;
    try {
      await api('/api/gm-bench/runs/' + encodeURIComponent(currentRun.id) + '/stop', { method: 'POST' });
      toast('已停止评测', 'info');
    } catch (err) {
      toast(err.message || String(err), 'error');
      updateActions();
    }
  }

  function startPolling(id) {
    stopPolling();
    const tick = async () => {
      pollTimer = null;
      if (App.state.route !== 'bench') return;
      if (selectedRunId !== id) return;
      try {
        const run = await api('/api/gm-bench/runs/' + encodeURIComponent(id));
        if (selectedRunId !== id || App.state.route !== 'bench') return;
        currentRun = run;
        renderRun(run);
        if (isActive(run)) {
          pollTimer = setTimeout(tick, 1000);
        } else {
          await refreshRuns();
        }
      } catch (err) {
        if (selectedRunId === id && App.state.route === 'bench') {
          pollTimer = setTimeout(tick, 3000);
        }
      }
    };
    pollTimer = setTimeout(tick, 700);
  }

  function openResultModal(result, run) {
    const score = result.error ? '未评分' : `${fmtScore(result.score)} / ${fmtScore(result.max_score || 10)}`;
    const duration = result.duration_ms ? (result.duration_ms / 1000).toFixed(1) + 's' : '—';
    const detailJson = result.details && Object.keys(result.details).length ? JSON.stringify(result.details, null, 2) : '';
    const provider = run ? (run.provider_name || run.provider_id || '') : '';
    const model = run ? (run.model || '') : '';
    const html = `
      <div class="bench-modal-meta">
        <span class="badge badge-gray">${esc(result.category)}</span>
        <span class="badge ${result.error ? 'badge-red' : 'badge-green'}">${score}</span>
        <span class="bench-meta-item">耗时 ${duration}</span>
        ${provider ? `<span class="bench-meta-item">${esc(provider)}${model ? ' · ' + esc(model) : ''}</span>` : ''}
      </div>
      ${result.error ? `<div class="notice err">${esc(result.error)}</div>` : ''}
      <div class="bench-detail-block"><div class="bench-detail-label">题目</div><div class="bench-detail-text">${esc(result.question || '—')}</div></div>
      <div class="bench-detail-block"><div class="bench-detail-label">评测 Prompt</div><pre class="bench-pre">${esc(result.prompt || '—')}</pre></div>
      <div class="bench-detail-block"><div class="bench-detail-label">模型回答</div><pre class="bench-pre">${esc(result.response || '（空）')}</pre></div>
      <div class="bench-detail-block"><div class="bench-detail-label">参考与评分要点</div><pre class="bench-pre">${esc(result.reference || '—')}</pre></div>
      ${detailJson ? `<div class="bench-detail-block"><div class="bench-detail-label">评分明细</div><pre class="bench-pre">${esc(detailJson)}</pre></div>` : ''}`;
    openModal({
      title: `${result.category} · ${result.question_id}`,
      wide: true,
      html,
      footer: '<button class="btn btn-primary" id="bench-res-close" type="button">关闭</button>',
      onMount(root) {
        const btn = root.querySelector('#bench-res-close');
        if (btn) btn.onclick = () => closeModal();
      },
    });
  }

  App.pages.bench = async function (view) {
    stopPolling();
    selectedRunId = null;
    currentRun = null;
    benchInfo = null;
    hasProviders = false;
    filterCat = '';
    resultPage = 1;
    starting = false;
    view.innerHTML = `
      <div class="page-head">
        <div><h2>模型评测</h2><p class="page-desc">GM-Bench 国密 LLM 能力基准 · C1–C6</p></div>
        <div class="page-actions"><span class="bench-version" id="bench-total">—</span></div>
      </div>
      <div class="bench-layout">
        <section class="card bench-config">
          <div class="card-head"><h3>评测配置</h3></div>
          <div class="card-body" id="bench-config-body"><div class="bench-empty"><span class="spinner"></span>加载中…</div></div>
        </section>
        <section class="card bench-result-card">
          <div class="card-head bench-result-head">
            <div class="bench-run-title-wrap">
              <div class="bench-run-title" id="bench-run-title">评测结果</div>
              <div class="bench-run-sub" id="bench-run-sub">—</div>
            </div>
            <div class="bench-history-wrap">
              <label for="bench-history">历史记录</label>
              <select id="bench-history" aria-label="历史评测记录" disabled><option value="">加载中…</option></select>
            </div>
          </div>
          <div class="card-body" id="bench-result-body"><div class="bench-empty"><span class="spinner"></span>加载中…</div></div>
        </section>
      </div>
      <div class="bench-source">题库来源：<a href="https://github.com/kintaiW/gm-llm-bench" target="_blank" rel="noopener">GM-Bench</a>（Apache-2.0）· C5 在无 Mock 执行环境时采用静态语法与国密关键词评分。</div>`;
    try {
      const [info, runsData] = await Promise.all([api('/api/gm-bench/info'), api('/api/gm-bench/runs')]);
      if (App.state.route !== 'bench') return;
      benchInfo = info;
      App.state.bench = { info, runs: runsData.runs || [] };
      const totalEl = document.getElementById('bench-total');
      if (totalEl && info.meta) totalEl.textContent = `${info.meta.total} 题 · 6 类`;
      renderConfig();
      const runs = runsData.runs || [];
      const target = runs.find(isActive) || runs[0] || null;
      if (target) {
        selectedRunId = target.id;
        renderHistory(runs);
        await selectRun(target.id);
      } else {
        renderHistory(runs);
        renderRun(null);
      }
    } catch (err) {
      renderResultError(err.message || String(err));
      const cfg = document.getElementById('bench-config-body');
      if (cfg) cfg.innerHTML = `<div class="bench-empty">${esc(err.message || String(err))}</div>`;
      const sub = document.getElementById('bench-run-sub');
      if (sub) sub.textContent = '加载失败';
      toast(err.message || String(err), 'error');
    }
  };
})();
