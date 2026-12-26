/* Asset ledger page: asset registry, remote check assessment, run viewer */
(function () {
  const OS_MAP = [['linux', 'Linux'], ['windows', 'Windows']];
  const TYPE_MAP = [['server', '服务器'], ['database', '数据库'], ['network', '网络设备'], ['application', '应用系统'], ['terminal', '终端'], ['other', '其他']];
  const DB_TYPE_MAP = [['mysql', 'MySQL / MariaDB'], ['postgresql', 'PostgreSQL'], ['redis', 'Redis'], ['mongodb', 'MongoDB']];
  const DB_PORTS = { mysql: 3306, postgresql: 5432, redis: 6379, mongodb: 27017 };
  const ENV_MAP = [['production', '生产环境'], ['staging', '预发环境'], ['test', '测试环境'], ['office', '办公环境'], ['other', '其他']];
  const CRIT_MAP = [['high', '高'], ['medium', '中'], ['low', '低']];
  const STATUS_OPTIONS = ASSESSMENT_STATUSES.slice();

  const S = {
    projects: [],
    items: [],
    filters: { projectId: null, status: '', os: '', type: '', env: '', q: '' },
    selected: new Set(),
    page: 1,
    pageSize: 20,
    loaded: false,
    loading: false,
    loadSeq: 0,
    launching: false,
  };

  function pageAlive() {
    return !!document.getElementById('assets-page');
  }

  function optLabel(map, value, fallback) {
    const hit = map.find(x => x[0] === value);
    if (hit) return hit[1];
    return value || fallback || '—';
  }

  function optionsHtml(map, selected) {
    return map.map(([v, l]) => `<option value="${esc(v)}" ${v === selected ? 'selected' : ''}>${esc(l)}</option>`).join('');
  }

  function safeTags(tags) {
    if (Array.isArray(tags)) return tags.filter(x => x != null && String(x).trim() !== '').map(x => String(x).trim());
    if (typeof tags === 'string') return tags.split(/[,，\n]/).map(x => x.trim()).filter(Boolean);
    return [];
  }

  function critBadge(c) {
    const map = { high: ['badge-red', '高'], medium: ['badge-yellow', '中'], low: ['badge-green', '低'] };
    const [cls, label] = map[c] || ['badge-gray', c || '—'];
    return `<span class="badge ${cls}">${esc(label)}</span>`;
  }

  function authLabel(t) {
    return t === 'key' ? '私钥认证' : (t === 'password' ? '密码认证' : (t || '—'));
  }

  function triggerLabel(t) {
    return ({ manual: '手动', schedule: '定时', system: '系统', api: '接口', local_collector: '本地采集', ai: 'AI 对话' })[t] || (t || '手动');
  }

  function projectNameOf(a) {
    if (a.project_name) return a.project_name;
    const p = S.projects.find(x => x.id === a.project_id);
    return p ? p.name : '';
  }

  function connString(a) {
    const user = a.username ? a.username + '@' : '';
    const host = a.host || '—';
    const port = a.port ? ':' + a.port : '';
    return user + host + port;
  }

  function assetProgress(a) {
    let p = Number(a.progress);
    if (!isFinite(p)) {
      const total = Number(a.total || 0);
      const done = Number(a.completed || 0);
      p = total > 0 ? (done / total) * 100 : 0;
    }
    return Math.max(0, Math.min(100, Math.round(p)));
  }

  function currentProjectId() {
    return S.filters.projectId || '';
  }

  async function loadProjectsList() {
    const data = await api('/api/projects');
    S.projects = data.projects || [];
    App.state.projects = S.projects;
  }

  function initProjectDefault() {
    const ids = S.projects.map(p => p.id);
    if (S.filters.projectId === null) {
      S.filters.projectId = ids.length ? ids[0] : null;
    } else if (S.filters.projectId && !ids.includes(S.filters.projectId)) {
      S.filters.projectId = ids.length ? ids[0] : null;
    }
  }

  function resetPageState() {
    S.loadSeq++;
    S.launching = false;
    S.selected.clear();
    S.page = 1;
    S.items = [];
    S.loaded = false;
    S.loading = false;
  }

  function filteredAssets() {
    const f = S.filters;
    const q = (f.q || '').trim().toLowerCase();
    return S.items.filter(a => {
      if (f.projectId && a.project_id !== f.projectId) return false;
      if (f.status && (a.assessment_status || '未测评') !== f.status) return false;
      if (f.os && a.os !== f.os) return false;
      if (f.type && a.asset_type !== f.type) return false;
      if (f.env && a.environment !== f.env) return false;
      if (q) {
        const hay = [a.name, a.host, a.username, a.owner, a.department, a.os, a.asset_type, a.environment, a.project_name, safeTags(a.tags).join(' ')].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function pruneSelection() {
    const visible = new Set(filteredAssets().map(a => a.id));
    for (const id of Array.from(S.selected)) {
      if (!visible.has(id)) S.selected.delete(id);
    }
  }

  async function loadAssets(silent) {
    S.loading = true;
    const seq = ++S.loadSeq;
    if (!silent) renderTableLoading();
    try {
      const data = await api('/api/assets');
      if (seq !== S.loadSeq || !pageAlive()) return;
      S.items = data.assets || [];
      S.loaded = true;
      S.page = 1;
      const valid = new Set(S.items.map(a => a.id));
      S.selected = new Set(Array.from(S.selected).filter(id => valid.has(id)));
      renderAll();
    } catch (err) {
      if (seq !== S.loadSeq || !pageAlive()) return;
      if (!silent) renderTableError(err.message || String(err));
      throw err;
    } finally {
      if (seq === S.loadSeq) S.loading = false;
    }
  }

  function renderFilterOptions() {
    const projSel = document.getElementById('af-project');
    if (!projSel) return;
    if (S.filters.status && !STATUS_OPTIONS.includes(S.filters.status)) S.filters.status = '';
    if (S.filters.os && !OS_MAP.some(x => x[0] === S.filters.os)) S.filters.os = '';
    if (S.filters.type && !TYPE_MAP.some(x => x[0] === S.filters.type)) S.filters.type = '';
    if (S.filters.env && !ENV_MAP.some(x => x[0] === S.filters.env)) S.filters.env = '';
    projSel.innerHTML = `<option value="">全部项目</option>` + S.projects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
    const statusSel = document.getElementById('af-status');
    if (statusSel) statusSel.innerHTML = `<option value="">全部状态</option>` + STATUS_OPTIONS.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join('');
    const osSel = document.getElementById('af-os');
    if (osSel) osSel.innerHTML = `<option value="">全部系统</option>` + OS_MAP.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
    const typeSel = document.getElementById('af-type');
    if (typeSel) typeSel.innerHTML = `<option value="">全部类型</option>` + TYPE_MAP.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
    const envSel = document.getElementById('af-env');
    if (envSel) envSel.innerHTML = `<option value="">全部环境</option>` + ENV_MAP.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
  }

  function syncFilterControls() {
    const f = S.filters;
    const setVal = (id, val) => { const el = document.getElementById(id); if (el) el.value = val == null ? '' : val; };
    setVal('af-project', f.projectId || '');
    setVal('af-status', f.status || '');
    setVal('af-os', f.os || '');
    setVal('af-type', f.type || '');
    setVal('af-env', f.env || '');
    setVal('af-q', f.q || '');
  }

  function updateAddButton() {
    const btn = document.getElementById('assets-add');
    if (!btn) return;
    const none = !S.projects.length;
    btn.disabled = none;
    btn.title = none ? '请先创建测评项目' : '';
  }

  function renderSummary() {
    const el = document.getElementById('assets-summary');
    if (!el) return;
    const scope = S.filters.projectId ? S.items.filter(a => a.project_id === S.filters.projectId) : S.items;
    const c = { total: scope.length, assessed: 0, '符合': 0, '部分符合': 0, '不符合': 0, '未测评': 0, running: 0, abnormal: 0 };
    for (const a of scope) {
      const s = a.assessment_status || '未测评';
      if (s === '未测评') c['未测评']++;
      else if (s === '测评中') c.running++;
      else {
        c.assessed++;
        if (c[s] != null) c[s]++;
        if (s === '测评异常') c.abnormal++;
      }
    }
    el.innerHTML = `
      <div class="stat-card"><div class="stat-label">总资产</div><div class="stat-value">${c.total}</div></div>
      <div class="stat-card"><div class="stat-label">已测评</div><div class="stat-value">${c.assessed}</div><div class="stat-foot">${c.total ? Math.round(c.assessed / c.total * 100) : 0}%${c.running ? ` · 测评中 ${c.running}` : ''}${c.abnormal ? ` · 异常 ${c.abnormal}` : ''}</div></div>
      <div class="stat-card"><div class="stat-label">符合</div><div class="stat-value">${c['符合']}</div></div>
      <div class="stat-card"><div class="stat-label">部分符合</div><div class="stat-value">${c['部分符合']}</div></div>
      <div class="stat-card"><div class="stat-label">不符合</div><div class="stat-value">${c['不符合']}</div></div>
      <div class="stat-card"><div class="stat-label">未测评</div><div class="stat-value">${c['未测评']}</div></div>`;
  }

  function isAssetRunning(a) {
    return !!(a && (a.running || a.assessment_status === '测评中'));
  }

  function isWindowsAsset(a) {
    return String((a && a.os) || '').toLowerCase() === 'windows';
  }

  function isDatabaseAsset(a) {
    return String((a && a.asset_type) || '').toLowerCase() === 'database';
  }

  function dbTypeLabel(a) {
    if (!isDatabaseAsset(a)) return '';
    return ' · ' + optLabel(DB_TYPE_MAP, a.db_type || 'mysql');
  }

  function defaultPortFor(osName, assetType, dbType) {
    if (assetType === 'database') return DB_PORTS[dbType] || 3306;
    return String(osName || '').toLowerCase() === 'windows' ? 3389 : 22;
  }

  function isProjectBusy(pid) {
    if (!pid) return false;
    return S.items.some(a => (a.project_id || '') === pid && isAssetRunning(a));
  }

  function buildAssessPrompt(assets) {
    if (assets.length === 1) {
      const a = assets[0];
      const name = a.name || a.host || a.id;
      return `请对资产「${name}」（asset_id=${a.id}）执行只读核查：必须实际调用 run_asset_assessment（asset_id=${a.id}）完成逐项检查，不要仅查询历史记录；完成后汇总测评结论、风险项与整改建议。`;
    }
    const list = assets.map(a => `- ${a.name || a.host || a.id}（asset_id=${a.id}）`).join('\n');
    const idList = assets.map(a => a.id).join(', ');
    return `请对以下 ${assets.length} 台资产逐一执行只读核查（asset_ids: ${idList}）：\n${list}\n必须实际调用 run_asset_assessment 对每台资产分别发起核查，不要仅查询历史记录；全部完成后统一汇总测评结论、风险项与整改建议。`;
  }

  async function launchChatAssess(ids, pid) {
    if (!App.hasPerm('chat')) { toast('当前账号无 AI 对话权限', 'error'); return; }
    const projectId = pid || currentProjectId();
    if (!projectId) { toast('请先选择测评项目', 'info'); return; }
    if (S.launching) return;
    if (typeof App.startChatAssessment !== 'function') { toast('对话测评入口不可用', 'error'); return; }
    const valid = (ids || []).map(id => S.items.find(x => x.id === id)).filter(a => a && (a.project_id || '') === projectId);
    if (!valid.length) { toast('请选择属于当前项目的资产', 'info'); return; }
    const winHosts = valid.filter(a => isWindowsAsset(a) && !isDatabaseAsset(a));
    if (winHosts.length) {
      if (valid.length === 1 && winHosts.length === 1) {
        openWindowsCollectorModal(valid[0], async () => {
          try { await loadAssets(true); } catch (e) { toast(e.message || String(e), 'error'); }
          App.refreshStatus();
        });
      } else {
        toast('Windows 服务器请逐台点击行内“开始核查”完成本地采集；批量核查仅支持 Linux 服务器和数据库资产', 'info', 5500);
      }
      return;
    }
    const projectName = projectNameOf(valid[0]) || (S.projects.find(p => p.id === projectId) || {}).name || '';
    const single = valid.length === 1;
    const title = single
      ? `资产测评 · ${valid[0].name || valid[0].host || valid[0].id}`
      : `批量资产测评 · ${projectName || '当前项目'}（${valid.length} 台）`;
    S.launching = true;
    try {
      await App.startChatAssessment({
        projectId,
        assetIds: valid.map(a => a.id),
        title,
        prompt: buildAssessPrompt(valid),
      });
    } catch (err) {
      toast(err.message || String(err), 'error', 6000);
    } finally {
      S.launching = false;
    }
  }

  function renderTableLoading() {
    const el = document.getElementById('assets-table');
    if (!el) return;
    el.innerHTML = `<div class="empty"><span class="spinner lg"></span><p style="margin-top:10px">正在加载资产清单…</p></div>`;
  }

  function renderTableError(msg) {
    const el = document.getElementById('assets-table');
    if (!el) return;
    el.innerHTML = `<div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L2.4 18a1.6 1.6 0 0 0 1.4 2.4h16.4a1.6 1.6 0 0 0 1.4-2.4L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg></div><h3>资产加载失败</h3><p>${esc(msg || '请稍后重试')}</p><button class="btn btn-primary btn-sm" id="assets-retry">重试</button></div>`;
    const retry = document.getElementById('assets-retry');
    if (retry) retry.onclick = () => { loadAssets(false).catch(() => {}); };
  }

  function renderTable() {
    const el = document.getElementById('assets-table');
    if (!el) return;
    if (!S.projects.length) {
      el.innerHTML = `<div class="empty">
        <div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M8 12h8M8 16h5"/></svg></div>
        <h3>还没有测评项目</h3>
        <p>资产需要归属到测评项目后再登记与测评。请先创建项目并绑定测评标准，再回到资产核查添加主机资产。</p>
        <a class="btn btn-primary" href="#/projects">前往项目管理</a>
      </div>`;
      const sub = document.getElementById('assets-sub');
      if (sub) sub.textContent = '尚未创建测评项目';
      return;
    }
    if (!S.loaded) {
      if (S.loading) renderTableLoading();
      return;
    }
    const visible = filteredAssets();
    const scope = S.filters.projectId ? S.items.filter(a => a.project_id === S.filters.projectId) : S.items;
    const sub = document.getElementById('assets-sub');
    if (sub) {
      const scopeName = S.filters.projectId ? (projectNameOf({ project_id: S.filters.projectId }) || '当前项目') : '全部项目';
      sub.textContent = `范围：${scopeName}`;
    }
    if (!scope.length) {
      el.innerHTML = `<div class="empty">
        <div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/></svg></div>
        <h3>${S.filters.projectId ? '当前项目还没有登记资产' : '资产清单为空'}</h3>
        <p>添加服务器、终端或数据库资产后，可按项目发起只读核查；每项检查结果会自动归档为“核查”证据材料。</p>
        <button class="btn btn-primary" id="assets-empty-add">+ 新建资产</button>
      </div>`;
      const add = document.getElementById('assets-empty-add');
      if (add) add.onclick = () => { if (S.projects.length) openAssetModal(null); };
      return;
    }
    if (!visible.length) {
      el.innerHTML = `<div class="empty">
        <h3>没有符合筛选条件的资产</h3>
        <p>可以调整或清空当前筛选条件后重试。</p>
        <button class="btn btn-primary" id="assets-empty-clear">清空筛选条件</button>
      </div>`;
      const clear = document.getElementById('assets-empty-clear');
      if (clear) clear.onclick = () => {
        S.filters.status = ''; S.filters.os = ''; S.filters.type = ''; S.filters.env = ''; S.filters.q = '';
        S.selected.clear();
        S.page = 1;
        syncFilterControls();
        renderAll();
      };
      return;
    }
    const pageInfo = pageMeta(visible.length, S.page, S.pageSize);
    S.page = pageInfo.page;
    const pageAssets = pageSlice(visible, pageInfo.page, pageInfo.size);
    const canBatch = !!S.filters.projectId;
    const projectBusy = canBatch && isProjectBusy(S.filters.projectId);
    const rows = pageAssets.map(a => {
      const running = isAssetRunning(a);
      const pct = assetProgress(a);
      const rowBusy = running || projectBusy || S.launching;
      const tags = safeTags(a.tags);
      const stats = Number(a.total || 0) + Number(a.completed || 0) + Number(a.passed || 0) + Number(a.warnings || 0) + Number(a.failed || 0) + Number(a.errors || 0);
      const hasStats = stats > 0 || a.last_run_id || a.last_checked_at;
      const countsHtml = hasStats
        ? `<div class="asset-counts">
            <span class="ac ok">通过 ${Number(a.passed || 0)}</span>
            <span class="ac warn">警告 ${Number(a.warnings || 0)}</span>
            <span class="ac fail">失败 ${Number(a.failed || 0)}</span>
            <span class="ac error">异常 ${Number(a.errors || 0)}</span>
          </div>`
        : `<span class="muted">—</span>`;
      const statusHtml = `<div class="asset-status-cell">
          <div class="flex gap-8 wrap">${assessmentStatusBadge(a.assessment_status || '未测评')}${running ? `<span class="hint">${pct}%</span>` : ''}</div>
          ${running ? `<div class="asset-mini-progress"><div class="progress-bar"><div class="progress-fill" style="width:${pct}%"></div></div></div>${a.current_check ? `<div class="cell-sub clamp">当前：${esc(a.current_check)}</div>` : ''}` : `<div class="cell-sub asset-last-sub">最近：${a.last_checked_at ? fmtDate(a.last_checked_at) : '未测评'}</div>${a.last_error && a.assessment_status === '测评异常' ? `<div class="cell-sub asset-error clamp" title="${esc(a.last_error)}">原因：${esc(a.last_error)}</div>` : ''}`}
        </div>`;
      return `<tr data-id="${esc(a.id)}" class="${running ? 'row-running' : ''}">
        <td class="col-check"><input type="checkbox" class="asset-check" data-id="${esc(a.id)}" ${S.selected.has(a.id) ? 'checked' : ''} ${canBatch ? '' : 'disabled'} title="${canBatch ? '选择该资产' : '请先选择测评项目'}" /></td>
        <td>
          <div class="asset-name-line"><span class="cell-title">${esc(a.name || '未命名资产')}</span>${a.enabled === false ? '<span class="badge badge-gray">已停用</span>' : ''}</div>
          <div class="asset-conn mono">${esc(connString(a))}</div>
          ${tags.length ? `<div class="asset-tags">${tags.slice(0, 3).map(t => `<span class="chip asset-tag">${esc(t)}</span>`).join('')}${tags.length > 3 ? `<span class="hint">+${tags.length - 3}</span>` : ''}</div>` : ''}
        </td>
        <td><span class="chip chip-project">${esc(projectNameOf(a) || '未关联项目')}</span></td>
        <td>
          <div class="flex gap-6 wrap">${isDatabaseAsset(a) ? '' : `<span class="badge badge-gray">${esc(optLabel(OS_MAP, a.os))}</span>`}<span class="badge badge-gray">${esc(optLabel(TYPE_MAP, a.asset_type) + dbTypeLabel(a))}</span></div>
          <div class="cell-sub">${esc(optLabel(ENV_MAP, a.environment))}</div>
        </td>
        <td>
          <div>${esc(a.owner || '—')}</div>
          <div class="cell-sub">${esc(a.department || '')}</div>
          <div style="margin-top:4px">${critBadge(a.criticality)}</div>
        </td>
        <td>${statusHtml}</td>
        <td>${countsHtml}</td>
        <td>
          <div class="table-actions asset-actions">
            <button class="btn btn-primary btn-sm" data-act="assess" ${rowBusy ? 'disabled' : ''} title="${running ? '该资产核查进行中' : (rowBusy ? '核查正在进行中' : (isDatabaseAsset(a) ? '直接连接数据库执行只读核查' : (isWindowsAsset(a) ? 'Windows 资产：通过 RDP 登录目标机运行只读采集脚本并导入结果' : '在 AI 助手中发起远程只读核查')))}">${running ? '<span class="spinner"></span>核查中' : '开始核查'}</button>
            <button class="btn btn-ghost btn-sm" data-act="view">查看</button>
            <button class="btn btn-ghost btn-sm" data-act="edit">编辑</button>
            <button class="btn btn-ghost btn-sm" data-act="test" title="测试资产端口连通性，不执行核查">连通性测试</button>
            <button class="btn btn-ghost btn-sm danger-text" data-act="del" data-perm="assets">删除</button>
          </div>
        </td>
      </tr>`;
    }).join('');
    el.innerHTML = `<div class="table-wrap assets-table-wrap">
      <table class="assets-table">
        <thead><tr>
          <th class="col-check"><input type="checkbox" id="assets-check-all" title="${canBatch ? '全选当前页' : '请先选择测评项目'}" ${canBatch ? '' : 'disabled'} /></th>
          <th>资产</th><th>项目</th><th>系统 / 类型 / 环境</th><th>负责人 / 重要级别</th><th>测评状态 / 最近测评</th><th>检查统计</th><th class="col-actions">操作</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <div id="assets-pager">${pagerHtml(pageInfo.page, pageInfo.pages, pageInfo.total, pageInfo.size)}</div>`;
    const pagerEl = el.querySelector('#assets-pager');
    if (pagerEl) {
      bindPager(pagerEl, {
        page: pageInfo.page,
        pages: pageInfo.pages,
        total: pageInfo.total,
        size: pageInfo.size,
        onChange: p => { S.page = p; renderTable(); updateSelectionUI(); },
        onSize: sz => { S.pageSize = sz; S.page = 1; renderTable(); updateSelectionUI(); },
      });
    }
    el.querySelectorAll('.asset-check').forEach(cb => {
      cb.onchange = () => {
        if (cb.checked) S.selected.add(cb.dataset.id); else S.selected.delete(cb.dataset.id);
        updateSelectionUI();
      };
    });
    const allCb = el.querySelector('#assets-check-all');
    if (allCb) {
      allCb.onchange = () => {
        const checks = Array.from(el.querySelectorAll('.asset-check'));
        checks.forEach(cb => {
          cb.checked = allCb.checked;
          if (allCb.checked) S.selected.add(cb.dataset.id); else S.selected.delete(cb.dataset.id);
        });
        updateSelectionUI();
      };
    }
    el.querySelectorAll('[data-act]').forEach(btn => {
      const tr = btn.closest('tr');
      const asset = tr ? S.items.find(x => x.id === tr.dataset.id) : null;
      if (!asset) return;
      btn.onclick = () => handleRowAction(btn.dataset.act, asset, btn);
    });
  }

  function updateSelectionUI() {
    const canBatch = !!S.filters.projectId;
    const visible = filteredAssets();
    const visIds = new Set(visible.map(a => a.id));
    for (const id of Array.from(S.selected)) {
      if (!canBatch || !visIds.has(id)) S.selected.delete(id);
    }
    const selVisible = visible.filter(a => S.selected.has(a.id)).length;
    const pageVisible = pageSlice(visible, S.page, S.pageSize);
    const selOnPage = pageVisible.filter(a => S.selected.has(a.id)).length;
    const allCb = document.getElementById('assets-check-all');
    if (allCb) {
      allCb.checked = pageVisible.length > 0 && selOnPage === pageVisible.length;
      allCb.indeterminate = selOnPage > 0 && selOnPage < pageVisible.length;
    }
    const busy = canBatch && (isProjectBusy(S.filters.projectId) || S.launching);
    const hint = document.getElementById('assets-sel-hint');
    if (hint) hint.textContent = busy ? '核查任务进行中…' : (!canBatch ? '选择项目后可批量核查' : (selVisible ? `已选 ${selVisible} 项` : ''));
    const btn = document.getElementById('assets-batch-assess');
    if (btn) {
      btn.disabled = !canBatch || !selVisible || busy;
      btn.title = !canBatch ? '请先选择测评项目' : (busy ? '核查任务进行中' : (!selVisible ? '请勾选要核查的资产' : '在 AI 助手中对所选资产发起远程只读核查'));
      btn.innerHTML = selVisible ? `核查所选（${selVisible}）` : '核查所选';
    }
  }

  function handleRowAction(act, asset, btn) {
    if (act === 'assess') {
      const pid = asset.project_id || currentProjectId();
      if (!pid) { toast('该资产未关联测评项目，无法发起测评', 'error'); return; }
      if (isAssetRunning(asset) || isProjectBusy(pid)) { toast('测评任务正在进行，请稍候', 'info'); return; }
      if (isWindowsAsset(asset) && !isDatabaseAsset(asset)) {
        openWindowsCollectorModal(asset, async () => {
          try { await loadAssets(true); } catch (e) { toast(e.message || String(e), 'error'); }
          App.refreshStatus();
        });
        return;
      }
      launchChatAssess([asset.id], pid);
    } else if (act === 'view') {
      openAssetView(asset);
    } else if (act === 'edit') {
      openAssetModal(asset);
    } else if (act === 'test') {
      testConnection(asset.id, btn, null);
    } else if (act === 'del') {
      deleteAsset(asset);
    }
  }

  function renderAll() {
    updateAddButton();
    renderSummary();
    renderTable();
    updateSelectionUI();
  }

  function collectAssetForm(root) {
    const tags = Array.from(new Set($('#am-tags', root).value.split(/[,，\n]/).map(x => x.trim()).filter(Boolean)));
    const portRaw = $('#am-port', root).value.trim();
    const body = {
      project_id: $('#am-project', root).value,
      name: $('#am-name', root).value.trim(),
      host: $('#am-host', root).value.trim(),
      port: portRaw === '' ? defaultPortFor($('#am-os', root).value, $('#am-type', root).value, $('#am-dbtype', root).value) : Number(portRaw),
      os: $('#am-os', root).value,
      asset_type: $('#am-type', root).value,
      db_type: $('#am-type', root).value === 'database' ? $('#am-dbtype', root).value : '',
      environment: $('#am-env', root).value,
      owner: $('#am-owner', root).value.trim(),
      department: $('#am-department', root).value.trim(),
      criticality: $('#am-criticality', root).value,
      tags,
      username: $('#am-username', root).value.trim(),
      auth_type: $('#am-auth', root).value,
      enabled: $('#am-enabled', root).checked,
      description: $('#am-desc', root).value.trim(),
    };
    const pwd = $('#am-password', root).value;
    const pk = $('#am-private-key', root).value.trim();
    const pp = $('#am-passphrase', root).value;
    if (pwd !== '') body.password = pwd;
    if (pk !== '') body.private_key = pk;
    if (pp !== '') body.passphrase = pp;
    return body;
  }

  function openImportModal() {
    if (!S.projects.length) { toast('请先创建测评项目', 'info'); return; }
    const defaultPid = S.filters.projectId || S.projects[0].id;
    const projectOptions = S.projects.map(p => `<option value="${esc(p.id)}" ${p.id === defaultPid ? 'selected' : ''}>${esc(p.name)}</option>`).join('');
    openModal({
      title: '导入资产',
      wide: true,
      html: `
        <div class="form-grid">
          <div class="field"><label>所属项目 <span class="req">*</span></label><select id="imp-project">${projectOptions}</select></div>
          <div class="field"><label>导入文件 <span class="req">*</span></label>
            <div class="import-file-row">
              <input id="imp-file" type="file" accept=".csv,.xlsx,.xlsm" class="hidden" />
              <label class="btn btn-sm" for="imp-file">选择文件</label>
              <span id="imp-filename" class="hint">未选择文件</span>
            </div>
          </div>
          <div class="field full">
            <div class="flex gap-8 wrap" style="align-items:center">
              <a class="btn btn-sm" href="/api/assets/import-template" download="asset-import-template.csv">下载 CSV 模板</a>
              <span class="hint">支持 CSV / Excel；按“主机地址 + 端口”更新已有资产，其余新增。</span>
            </div>
          </div>
          <div class="field full">
            <div class="hint" style="line-height:1.8">列：资产名称、主机地址、端口、操作系统、资产类型、运行环境、负责人、所属部门、重要级别、标签、登录用户名、认证方式、密码、私钥、私钥口令、启用、描述、数据库类型（mysql/postgresql/redis/mongodb）。操作系统支持 linux/windows；认证方式支持 password/key 或 密码/私钥。</div>
          </div>
        </div>
        <div id="imp-result" style="margin-top:10px"></div>`,
      footer: `<button class="btn" id="imp-cancel" type="button">取消</button><button class="btn btn-primary" id="imp-submit" type="button">开始导入</button>`,
      onMount(root) {
        const btn = $('#imp-submit', root);
        const result = $('#imp-result', root);
        const fileInput = $('#imp-file', root);
        const fileName = $('#imp-filename', root);
        if (fileInput) fileInput.onchange = () => {
          const f = fileInput.files && fileInput.files[0];
          if (fileName) fileName.textContent = f ? f.name : '未选择文件';
        };
        $('#imp-cancel', root).onclick = () => closeModal();
        btn.onclick = async () => {
          const projectId = $('#imp-project', root).value;
          const input = $('#imp-file', root);
          const file = input.files && input.files[0];
          if (!projectId) { toast('请选择所属项目', 'error'); return; }
          if (!file) { toast('请选择要导入的文件', 'error'); return; }
          const fd = new FormData();
          fd.append('project_id', projectId);
          fd.append('file', file);
          btn.disabled = true;
          btn.innerHTML = '<span class="spinner"></span>导入中…';
          result.innerHTML = '';
          try {
            const data = await api('/api/assets/import', { method: 'POST', body: fd });
            const errs = data.errors || [];
            const summary = `新增 ${Number(data.created || 0)} 条，更新 ${Number(data.updated || 0)} 条${errs.length ? `，失败 ${errs.length} 条` : ''}`;
            result.innerHTML = `<div class="notice${errs.length ? ' warn' : ''}">${esc(summary)}</div>` +
              (errs.length ? `<div class="hint" style="margin-top:6px;line-height:1.8">${errs.slice(0, 12).map(e => `第 ${esc(String(e.row))} 行：${esc(e.error || '')}`).join('<br/>')}${errs.length > 12 ? `<br/>… 另有 ${errs.length - 12} 条错误` : ''}</div>` : '');
            toast(summary, errs.length ? 'info' : 'success');
            if (data.created || data.updated) {
              if (S.filters.projectId && S.filters.projectId !== projectId) {
                S.filters.projectId = projectId;
                S.page = 1;
                syncFilterControls();
              }
              await loadAssets(true);
              S.page = 1;
              renderTable();
              updateSelectionUI();
              App.refreshStatus();
            }
            if (!errs.length) {
              btn.disabled = false;
              btn.textContent = '完成';
              btn.onclick = () => closeModal();
            } else {
              btn.disabled = false;
              btn.textContent = '继续导入';
            }
          } catch (err) {
            result.innerHTML = `<div class="notice err">${esc(err.message || String(err))}</div>`;
            btn.disabled = false;
            btn.textContent = '开始导入';
          }
        };
      },
    });
  }

  function openAssetModal(existing, onSaved) {
    if (!S.projects.length) { toast('请先创建测评项目', 'info'); return; }
    const editing = !!existing;
    const a = existing || {
      project_id: S.filters.projectId || (S.projects[0] && S.projects[0].id) || '',
      name: '', host: '', port: 22, os: 'linux', asset_type: 'server', db_type: 'mysql', environment: 'production',
      owner: '', department: '', criticality: 'medium', tags: [], username: '', auth_type: 'password', enabled: true, description: '',
    };
    const selPid = S.projects.some(p => p.id === a.project_id) ? a.project_id : (S.filters.projectId || S.projects[0].id);
    const projectOptions = S.projects.map(p => `<option value="${esc(p.id)}" ${p.id === selPid ? 'selected' : ''}>${esc(p.name)}</option>`).join('');
    const authType = a.auth_type === 'key' ? 'key' : 'password';
    const pwdPlaceholder = editing && a.has_password ? '已保存，留空不修改' : '输入登录密码（可留空）';
    const keyPlaceholder = editing && a.has_private_key ? '已保存，留空不修改' : '-----BEGIN OPENSSH PRIVATE KEY-----';
    const passPlaceholder = editing && a.has_private_key ? '已保存，留空不修改' : '私钥口令（可选）';
    const tagsValue = safeTags(a.tags).join(', ');
    const html = `
      ${editing ? `<div class="notice" style="margin-bottom:12px">正在编辑资产 <strong>${esc(a.name || a.host || '')}</strong>。已保存的密码 / 私钥 / 口令不会回显，留空表示保持原值不变。</div>` : ''}
      <div class="form-grid">
        <div class="field"><label>所属项目 <span class="req">*</span></label><select id="am-project"><option value="">请选择项目…</option>${projectOptions}</select></div>
        <div class="field"><label>资产名称 <span class="req">*</span></label><input id="am-name" type="text" value="${esc(a.name || '')}" placeholder="例如：核心业务服务器-01" /></div>
        <div class="field"><label>主机地址 / IP <span class="req">*</span></label><input id="am-host" type="text" value="${esc(a.host || '')}" placeholder="例如：192.168.1.10 或 host.example.com" /></div>
        <div class="field"><label>资产类型</label><select id="am-type">${optionsHtml(TYPE_MAP, a.asset_type || 'server')}</select></div>
        <div class="field" id="am-os-wrap"><label>操作系统</label><select id="am-os">${optionsHtml(OS_MAP, a.os || 'linux')}</select></div>
        <div class="field" id="am-dbtype-wrap"><label>数据库类型</label><select id="am-dbtype">${optionsHtml(DB_TYPE_MAP, a.db_type || 'mysql')}</select></div>
        <div class="field"><label>端口</label><input id="am-port" type="number" min="1" max="65535" value="${Number(a.port) || defaultPortFor(a.os || 'linux', a.asset_type || 'server', a.db_type || 'mysql')}" style="max-width:140px" /><div class="hint">Linux 22 · Windows 3389 · 数据库按类型匹配</div></div>
        <div class="field"><label>运行环境</label><select id="am-env">${optionsHtml(ENV_MAP, a.environment || 'production')}</select></div>
        <div class="field"><label>重要级别</label><select id="am-criticality">${optionsHtml(CRIT_MAP, a.criticality || 'medium')}</select></div>
        <div class="field"><label>负责人</label><input id="am-owner" type="text" value="${esc(a.owner || '')}" placeholder="资产责任人" /></div>
        <div class="field"><label>所属部门</label><input id="am-department" type="text" value="${esc(a.department || '')}" placeholder="例如：信息中心 / 运维部" /></div>
        <div class="field full"><label>标签（逗号分隔）</label><input id="am-tags" type="text" value="${esc(tagsValue)}" placeholder="例如：核心业务, 互联网暴露, 数据库" /></div>
        <div class="field"><label>登录用户名</label><input id="am-username" type="text" value="${esc(a.username || '')}" placeholder="例如：root / auditor" /></div>
        <div class="field" id="am-auth-wrap"><label>认证方式</label><select id="am-auth">${optionsHtml([['password', '密码认证'], ['key', '私钥认证']], authType)}</select></div>
        <div class="field full" id="am-password-wrap">
          <label>登录密码 ${editing && a.has_password ? '<span class="badge badge-green">已保存</span>' : ''}</label>
          <input id="am-password" type="password" autocomplete="new-password" placeholder="${esc(pwdPlaceholder)}" />
          <div class="hint" id="am-pwd-hint">${editing && a.has_password ? '已保存凭据不会回显，留空表示保持原密码不变。' : '密码仅用于核查连接，保存后不会回显。'}</div>
        </div>
        <div class="field full" id="am-key-wrap">
          <label>私钥 ${editing && a.has_private_key ? '<span class="badge badge-green">已保存</span>' : ''}</label>
          <textarea id="am-private-key" class="mono" rows="4" placeholder="${esc(keyPlaceholder)}" spellcheck="false"></textarea>
        </div>
        <div class="field full" id="am-pass-wrap">
          <label>私钥口令（Passphrase）</label>
          <input id="am-passphrase" type="password" autocomplete="new-password" placeholder="${esc(passPlaceholder)}" />
          <div class="hint">${editing && a.has_private_key ? '已保存凭据不会回显，留空保持不变。' : '私钥未加密时可留空。'}</div>
        </div>
        <div class="field full"><label class="checkbox"><input type="checkbox" id="am-enabled" ${a.enabled !== false ? 'checked' : ''}/> 启用该资产（停用后不参与批量测评）</label></div>
        <div class="field full"><label>资产描述</label><textarea id="am-desc" rows="2" placeholder="可选，说明资产用途、承载业务或核查注意事项">${esc(a.description || '')}</textarea></div>
      </div>
      <div id="am-test-result" class="notice hidden" style="margin-top:10px"></div>`;
    const footer = `<div class="left"><button class="btn" id="am-test" type="button" ${editing ? '' : 'disabled title="请先保存资产"'}>连通性测试</button></div><button class="btn" id="am-cancel" type="button">取消</button><button class="btn btn-primary" id="am-save" type="button">${editing ? '保存修改' : '创建资产'}</button>`;
    openModal({
      title: editing ? '编辑资产' : '新建资产',
      wide: true,
      html,
      footer,
      onMount(root) {
        const portInput = $('#am-port', root);
        const osSel = $('#am-os', root);
        const typeSel = $('#am-type', root);
        const dbSel = $('#am-dbtype', root);
        const authSel = $('#am-auth', root);
        const osWrap = $('#am-os-wrap', root);
        const dbWrap = $('#am-dbtype-wrap', root);
        const authWrap = $('#am-auth-wrap', root);
        const pWrap = $('#am-password-wrap', root);
        const kWrap = $('#am-key-wrap', root);
        const passWrap = $('#am-pass-wrap', root);
        const initType = typeSel ? typeSel.value : 'server';
        const initDb = dbSel ? dbSel.value : 'mysql';
        let lastDefault = defaultPortFor(osSel ? osSel.value : 'linux', initType, initDb);
        const pwdHint = $('#am-pwd-hint', root);
        const toggleAuth = () => {
          const isDb = typeSel && typeSel.value === 'database';
          const isWin = osSel && osSel.value === 'windows';
          const forcePwd = isDb || isWin;
          if (authSel && forcePwd) authSel.value = 'password';
          if (authWrap) authWrap.classList.toggle('hidden', !!forcePwd);
          const isPwd = !authSel || authSel.value !== 'key';
          if (pWrap) pWrap.classList.toggle('hidden', !isPwd);
          if (kWrap) kWrap.classList.toggle('hidden', isPwd);
          if (passWrap) passWrap.classList.toggle('hidden', isPwd);
          if (pwdHint && !editing) {
            pwdHint.textContent = isDb ? '用于直连数据库认证，保存后不会回显。' : (isWin ? 'Windows 本地采集不依赖此处凭据，可留空；保存后不会回显。' : '密码仅用于核查连接，保存后不会回显。');
          }
        };
        const syncAssetFields = (forcePort) => {
          const isDb = !!typeSel && typeSel.value === 'database';
          if (osWrap) osWrap.classList.toggle('hidden', isDb);
          if (dbWrap) dbWrap.classList.toggle('hidden', !isDb);
          toggleAuth();
          if (!portInput) return;
          const nextDefault = defaultPortFor(osSel ? osSel.value : 'linux', typeSel ? typeSel.value : 'server', dbSel ? dbSel.value : 'mysql');
          const cur = Number(portInput.value || 0);
          if (forcePort || !cur || cur === lastDefault) portInput.value = nextDefault;
          lastDefault = nextDefault;
        };
        if (osSel) osSel.onchange = () => syncAssetFields(false);
        if (typeSel) typeSel.onchange = () => syncAssetFields(true);
        if (dbSel) dbSel.onchange = () => syncAssetFields(true);
        if (authSel) authSel.onchange = toggleAuth;
        syncAssetFields(false);
        const cancelBtn = $('#am-cancel', root);
        if (cancelBtn) cancelBtn.onclick = () => closeModal();
        const testBtn = $('#am-test', root);
        if (editing && testBtn) {
          testBtn.onclick = () => testConnection(existing.id, testBtn, $('#am-test-result', root));
        }
        const saveBtn = $('#am-save', root);
        if (saveBtn) {
          saveBtn.onclick = async () => {
            const body = collectAssetForm(root);
            if (!body.project_id) { toast('请选择所属项目', 'error'); return; }
            if (!body.name) { toast('请填写资产名称', 'error'); return; }
            if (!body.host) { toast('请填写主机地址 / IP', 'error'); return; }
            if (!Number.isInteger(body.port) || body.port < 1 || body.port > 65535) { toast('端口需为 1-65535 的整数', 'error'); return; }
            const oldHtml = saveBtn.innerHTML;
            saveBtn.disabled = true;
            saveBtn.innerHTML = '<span class="spinner"></span>保存中…';
            try {
              await api(editing ? '/api/assets/' + encodeURIComponent(existing.id) : '/api/assets', {
                method: editing ? 'PUT' : 'POST',
                body,
              });
              closeModal();
              toast(editing ? '资产已更新' : '资产已创建', 'success');
              if (S.filters.projectId && body.project_id && S.filters.projectId !== body.project_id) {
                S.filters.projectId = body.project_id;
                S.selected.clear();
                syncFilterControls();
              }
              try { await loadAssets(true); } catch (e) { toast(e.message || String(e), 'error'); }
              App.refreshStatus();
              if (typeof onSaved === 'function') onSaved();
            } catch (err) {
              saveBtn.disabled = false;
              saveBtn.innerHTML = oldHtml;
              toast(err.message || String(err), 'error', 6000);
            }
          };
        }
      },
    });
  }

  async function testConnection(assetId, btn, resultEl) {
    if (!assetId) return;
    if (btn && btn.dataset.busy === '1') return;
    const oldHtml = btn ? btn.innerHTML : '';
    if (btn) { btn.dataset.busy = '1'; btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>测试中…'; }
    if (resultEl) {
      resultEl.className = 'notice';
      resultEl.textContent = '正在测试连接，请稍候…';
      resultEl.classList.remove('hidden');
    }
    let ok = false;
    let msg = '';
    try {
      const r = await api('/api/assets/' + encodeURIComponent(assetId) + '/test', { method: 'POST' });
      ok = !!r.ok;
      if (ok) {
        msg = '连接成功' + (r.latency_ms != null ? ` · ${r.latency_ms} ms` : '') + (r.message ? ` · ${r.message}` : '');
      } else {
        msg = '连通性测试失败：' + (r.error || r.message || '未知错误');
      }
    } catch (err) {
      ok = false;
      msg = '连通性测试失败：' + (err.message || String(err));
    }
    toast(msg, ok ? 'success' : 'error', ok ? 3600 : 6000);
    if (resultEl) {
      resultEl.className = 'notice ' + (ok ? '' : 'err');
      resultEl.textContent = msg;
      resultEl.classList.remove('hidden');
    }
    if (btn) {
      btn.dataset.busy = '';
      btn.disabled = false;
      if (btn.isConnected) btn.innerHTML = oldHtml;
    }
  }

  function openWindowsCollectorModal(asset, onDone) {
    if (!asset) return;
    openModal({
      title: 'Windows 资产核查 · ' + (asset.name || asset.host || ''),
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">Windows 资产通过 RDP（默认 3389）登录目标服务器完成只读采集：下载脚本，在目标机以管理员 PowerShell 运行，再上传生成的 <span class="code-inline">windows-check-result.json</span>，系统会生成核查记录并作为证据入库。</div>
        <div class="ws-flow-guide" style="margin-bottom:12px">
          <span><b>1</b> 下载脚本</span><i>→</i><span><b>2</b> 管理员 PowerShell 运行</span><i>→</i><span><b>3</b> 上传结果文件</span>
        </div>
        <div class="flex gap-8 wrap" style="align-items:center;margin-bottom:12px">
          <a class="btn btn-sm" href="/api/assets/windows-collector.ps1" download="windows-check-collector.ps1">下载采集脚本</a>
          <span class="hint">执行：<span class="mono">powershell -ExecutionPolicy Bypass -File .\\windows-check-collector.ps1</span></span>
        </div>
        <div class="field"><label>采集结果文件 <span class="req">*</span></label>
          <div class="import-file-row">
            <input id="wc-file" type="file" accept=".json" class="hidden" />
            <label class="btn btn-sm" for="wc-file">选择结果文件</label>
            <span id="wc-filename" class="hint">未选择文件</span>
          </div>
        </div>
        <div id="wc-result" class="notice hidden" style="margin-top:10px"></div>`,
      footer: `<button class="btn" id="wc-cancel" type="button">取消</button><button class="btn btn-primary" id="wc-import" type="button">导入并生成核查结果</button>`,
      onMount(root) {
        const cancel = $('#wc-cancel', root);
        if (cancel) cancel.onclick = () => closeModal();
        const fileInput = $('#wc-file', root);
        const fileName = $('#wc-filename', root);
        if (fileInput) fileInput.onchange = () => {
          const f = fileInput.files && fileInput.files[0];
          if (fileName) fileName.textContent = f ? f.name : '未选择文件';
        };
        const btn = $('#wc-import', root);
        if (!btn) return;
        btn.onclick = async () => {
          const input = $('#wc-file', root);
          const result = $('#wc-result', root);
          const file = input && input.files && input.files[0];
          if (!file) { toast('请选择采集结果 JSON 文件', 'error'); return; }
          let payload;
          try { payload = JSON.parse((await file.text()).replace(/^\uFEFF/, '')); }
          catch (e) {
            if (result) { result.className = 'notice err'; result.textContent = '采集结果文件不是有效的 JSON'; result.classList.remove('hidden'); }
            toast('采集结果文件不是有效的 JSON', 'error');
            return;
          }
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>导入中…';
          try {
            const data = await api('/api/assets/' + encodeURIComponent(asset.id) + '/collector-result', { method: 'POST', body: payload });
            closeModal();
            toast('本地采集结果已导入并生成证据', 'success');
            if (typeof onDone === 'function') await onDone(data);
          } catch (err) {
            btn.disabled = false; btn.textContent = '导入并生成核查结果';
            if (result) { result.className = 'notice err'; result.textContent = err.message || String(err); result.classList.remove('hidden'); }
            toast(err.message || String(err), 'error', 6000);
          }
        };
      },
    });
  }

  async function deleteAsset(asset) {
    const ok = await confirmDialog('删除资产', `确定删除资产“${asset.name || asset.host}”（${connString(asset)}）吗？该资产的测评记录可能会一并删除，且不可恢复。`, '删除');
    if (!ok) return;
    try {
      await api('/api/assets/' + encodeURIComponent(asset.id), { method: 'DELETE' });
      S.selected.delete(asset.id);
      toast('资产已删除', 'success');
      try { await loadAssets(true); } catch (e) { toast(e.message || String(e), 'error'); }
      App.refreshStatus();
    } catch (err) {
      toast(err.message || String(err), 'error', 6000);
    }
  }

  function runStatusBadge(status) {
    const map = {
      running: ['badge-blue', '执行中'],
      done: ['badge-green', '已完成'],
      failed: ['badge-red', '失败'],
      canceled: ['badge-gray', '已取消'],
    };
    const [cls, label] = map[status] || ['badge-gray', status || '未知'];
    const spin = status === 'running' ? '<span class="mini-spin"></span>' : '';
    return `<span class="badge ${cls}">${spin}${esc(label)}</span>`;
  }

  function renderAssetMeta(a) {
    const tags = safeTags(a.tags);
    const isDB = isDatabaseAsset(a);
    const simplePwd = isDB || isWindowsAsset(a);
    const items = [
      ['所属项目', esc(projectNameOf(a) || '—')],
      ['主机地址', `<span class="mono">${esc((a.host || '—') + (a.port ? ':' + a.port : ''))}</span>`],
      ...(isDB ? [['数据库类型', esc(optLabel(DB_TYPE_MAP, a.db_type || 'mysql'))]] : [['操作系统', esc(optLabel(OS_MAP, a.os))]]),
      ['资产类型', esc(optLabel(TYPE_MAP, a.asset_type))],
      ['运行环境', esc(optLabel(ENV_MAP, a.environment))],
      ['重要级别', critBadge(a.criticality)],
      ['负责人', esc(a.owner || '—')],
      ['所属部门', esc(a.department || '—')],
      ['启用状态', a.enabled === false ? '<span class="badge badge-gray">已停用</span>' : '<span class="badge badge-green">启用中</span>'],
      ['登录用户名', `<span class="mono">${esc(a.username || '—')}</span>`],
      ...(simplePwd ? [] : [['认证方式', esc(authLabel(a.auth_type))]]),
      ['凭据状态', simplePwd
        ? (a.has_password ? '<span class="badge badge-green">已保存密码</span>' : '<span class="badge badge-gray">未保存密码</span>')
        : `${a.has_password ? '<span class="badge badge-green">已保存密码</span>' : '<span class="badge badge-gray">未保存密码</span>'} ${a.has_private_key ? '<span class="badge badge-green">已保存私钥</span>' : '<span class="badge badge-gray">未保存私钥</span>'}`],
      ['最近测评', a.last_checked_at ? esc(fmtDate(a.last_checked_at)) : '<span class="muted">未测评</span>'],
      ['创建时间', esc(fmtDate(a.created_at))],
      ['更新时间', esc(fmtDate(a.updated_at))],
    ];
    return `<div class="asset-meta-grid">
        ${items.map(([k, v]) => `<div class="asset-meta-item"><span class="k">${esc(k)}</span><span class="v">${v}</span></div>`).join('')}
      </div>
      <div class="asset-meta-tags"><span class="k">标签</span>${tags.length ? tags.map(t => `<span class="chip asset-tag">${esc(t)}</span>`).join('') : '<span class="muted">无</span>'}</div>
      ${a.description ? `<div class="asset-meta-desc"><span class="k">资产描述</span><div>${esc(a.description)}</div></div>` : ''}`;
  }

  function renderRunResult(r) {
    const out = r.output != null ? String(r.output) : '';
    const subParts = [];
    if (r.category) subParts.push(r.category);
    if (r.standard_hint) subParts.push(r.standard_hint);
    return `<div class="run-result status-${esc(r.status || 'info')}">
      <div class="run-result-head">
        ${checkStatusBadge(r.status)}
        <span class="run-result-title">${esc(r.title || r.check_id || '检查项')}</span>
        ${r.severity ? `<span class="badge badge-gray">严重级别：${esc(r.severity)}</span>` : ''}
        ${r.duration_ms != null ? `<span class="hint" style="margin-left:auto">${esc(r.duration_ms)} ms</span>` : ''}
      </div>
      ${subParts.length ? `<div class="hint" style="margin-top:4px">${esc(subParts.join(' · '))}</div>` : ''}
      ${r.summary ? `<div class="run-result-summary">${esc(r.summary)}</div>` : ''}
      ${out ? `<details class="run-result-output"><summary>查看输出</summary><pre>${esc(out)}</pre></details>` : ''}
    </div>`;
  }

  function renderRunBlock(run) {
    if (!run) {
      return `<div class="empty sm">
        <h3>暂无核查记录</h3>
        <p>该资产还没有执行过核查。点击“开始核查”，结果会自动归档为证据材料。</p>
        <button class="btn btn-primary btn-sm" id="asset-view-assess">开始核查</button>
      </div>`;
    }
    const results = Array.isArray(run.results) ? run.results : [];
    const hasCounts = ['passed', 'warnings', 'failed', 'errors'].some(k => run[k] != null);
    const countsHtml = hasCounts
      ? `<div class="run-counts">
          <span class="ac ok">通过 ${Number(run.passed || 0)}</span>
          <span class="ac warn">警告 ${Number(run.warnings || 0)}</span>
          <span class="ac fail">失败 ${Number(run.failed || 0)}</span>
          <span class="ac error">异常 ${Number(run.errors || 0)}</span>
          ${run.total != null ? `<span class="hint">共 ${Number(run.total)} 项${run.completed != null ? ` / 已完成 ${Number(run.completed)}` : ''}</span>` : ''}
        </div>`
      : '';
    return `<div class="run-summary-card">
        <div class="run-summary-line">
          ${runStatusBadge(run.status)}
          ${run.conclusion ? conclusionBadge(run.conclusion) : ''}
          ${run.risk_level ? riskBadge(run.risk_level) : ''}
          ${run.sanitized ? '<span class="badge badge-teal">已脱敏</span>' : '<span class="badge badge-gray">未脱敏</span>'}
          <span class="badge badge-gray">触发：${esc(triggerLabel(run.trigger))}</span>
          <span class="spacer"></span>
          <span class="hint">开始 ${esc(fmtDate(run.started_at))}${run.finished_at ? ' · 结束 ' + esc(fmtDate(run.finished_at)) : ''}</span>
        </div>
        ${countsHtml}
        ${run.error ? `<div class="notice err">${esc(run.error)}</div>` : ''}
        <div class="hint mono">运行 ID：${esc(run.id || '—')}${run.asset_name ? ` · 资产：${esc(run.asset_name)}` : ''}</div>
      </div>
      ${results.length
        ? `<div class="run-results">${results.map(renderRunResult).join('')}</div>`
        : `<div class="notice" style="margin-top:8px">该次运行没有返回逐项检查结果${run.status === 'running' ? '（仍在执行中，请稍后刷新查看）' : ''}。</div>`}`;
  }

  function openAssetView(asset) {
    const root = openModal({
      title: '资产详情 · ' + (asset.name || asset.host || ''),
      xl: true,
      html: `<div class="empty"><span class="spinner lg"></span><p style="margin-top:10px">正在加载资产详情与测评结果…</p></div>`,
      footer: `<button class="btn" id="asset-view-close" type="button">关闭</button>`,
      onMount(r) {
        const b = $('#asset-view-close', r);
        if (b) b.onclick = () => closeModal();
      },
    });
    if (!root) return;
    const modalEl = root.querySelector('.modal');
    (async () => {
      try {
        const detail = await api('/api/assets/' + encodeURIComponent(asset.id));
        if (!modalEl || !modalEl.isConnected) return;
        const a = detail.asset || asset;
        let run = detail.latest_run || null;
        if (!run) {
          try {
            const rd = await api('/api/assets/runs?project_id=' + encodeURIComponent(a.project_id || '') + '&asset_id=' + encodeURIComponent(a.id) + '&limit=1');
            run = (rd.runs || [])[0] || null;
          } catch (e) { /* ignore */ }
        }
        if (run && !Array.isArray(run.results) && run.id) {
          try {
            const rd = await api('/api/assets/runs/' + encodeURIComponent(run.id));
            run = rd.run || run;
          } catch (e) { /* ignore */ }
        }
        if (!modalEl.isConnected) return;
        const body = modalEl.querySelector('.modal-body');
        const foot = modalEl.querySelector('.modal-foot');
        if (body) {
          body.innerHTML = `
            ${renderAssetMeta(a)}
            <div class="asset-section-title">最近一次测评 ${run ? runStatusBadge(run.status) : ''}</div>
            ${renderRunBlock(run)}
            ${run ? `<div class="notice asset-evidence-note">核查结果已保存为证据材料${run.evidence_doc_id ? `（材料 ID：<span class="mono">${esc(run.evidence_doc_id)}</span>）` : ''}，可在材料库或所属项目的材料中查看。</div>` : ''}`;
        }
        if (foot) {
          foot.innerHTML = `<div class="left"><button class="btn btn-ghost btn-sm" id="asset-view-evidence" type="button">查看材料库</button></div><button class="btn" id="asset-view-edit" type="button">编辑</button><button class="btn btn-primary" id="asset-view-close" type="button">关闭</button>`;
          const closeBtn = $('#asset-view-close', foot);
          if (closeBtn) closeBtn.onclick = () => closeModal();
          const evBtn = $('#asset-view-evidence', foot);
          if (evBtn) evBtn.onclick = () => { closeModal(); location.hash = '#/evidence'; };
          const editBtn = $('#asset-view-edit', foot);
          if (editBtn) editBtn.onclick = () => { closeModal(); openAssetModal(a); };
        }
        const assessBtn = modalEl.querySelector('#asset-view-assess');
        if (assessBtn) {
          assessBtn.onclick = () => {
            closeModal();
            launchChatAssess([a.id], a.project_id || currentProjectId());
          };
        }
      } catch (err) {
        if (!modalEl || !modalEl.isConnected) return;
        const body = modalEl.querySelector('.modal-body');
        if (body) body.innerHTML = `<div class="notice err">加载资产详情失败：${esc(err.message || String(err))}</div>`;
        toast(err.message || String(err), 'error');
      }
    })();
  }

  function onProjectFilterChange(pid) {
    S.filters.projectId = pid || '';
    S.selected.clear();
    S.page = 1;
    renderFilterOptions();
    syncFilterControls();
    renderAll();
    loadAssets(true).catch(() => {});
  }

  async function doRefresh(showToast) {
    try { await loadProjectsList(); } catch (err) { toast(err.message || String(err), 'error'); }
    if (!pageAlive()) return;
    initProjectDefault();
    renderFilterOptions();
    syncFilterControls();
    updateAddButton();
    renderSummary();
    try { await loadAssets(true); } catch (err) { toast(err.message || String(err), 'error'); }
    if (showToast) toast('资产清单已刷新', 'info', 1600);
  }

  function bindPageEvents(view) {
    const refreshBtn = $('#assets-refresh', view);
    if (refreshBtn) refreshBtn.onclick = () => doRefresh(true);
    const wsBtn = $('#assets-open-workspace', view);
    if (wsBtn) wsBtn.onclick = () => {
      if (S.filters.projectId) location.hash = '#/project?id=' + encodeURIComponent(S.filters.projectId);
      else { toast('请先选择或创建一个测评项目', 'info'); location.hash = '#/projects'; }
    };
    const addBtn = $('#assets-add', view);
    if (addBtn) addBtn.onclick = () => { if (!S.projects.length) { toast('请先创建测评项目', 'info'); return; } openAssetModal(null); };
    const importBtn = $('#assets-import', view);
    if (importBtn) importBtn.onclick = openImportModal;
    const projSel = $('#af-project', view);
    if (projSel) projSel.onchange = () => onProjectFilterChange(projSel.value);
    const statusSel = $('#af-status', view);
    if (statusSel) statusSel.onchange = () => { S.filters.status = statusSel.value; S.page = 1; pruneSelection(); renderAll(); };
    const osSel = $('#af-os', view);
    if (osSel) osSel.onchange = () => { S.filters.os = osSel.value; S.page = 1; pruneSelection(); renderAll(); };
    const typeSel = $('#af-type', view);
    if (typeSel) typeSel.onchange = () => { S.filters.type = typeSel.value; S.page = 1; pruneSelection(); renderAll(); };
    const envSel = $('#af-env', view);
    if (envSel) envSel.onchange = () => { S.filters.env = envSel.value; S.page = 1; pruneSelection(); renderAll(); };
    const qInput = $('#af-q', view);
    if (qInput) {
      let qTimer = null;
      qInput.oninput = () => {
        S.filters.q = qInput.value;
        if (qTimer) clearTimeout(qTimer);
        qTimer = setTimeout(() => { if (!pageAlive()) return; S.page = 1; pruneSelection(); renderAll(); }, 120);
      };
    }
    const clearBtn = $('#af-clear', view);
    if (clearBtn) {
      clearBtn.onclick = () => {
        S.filters.status = ''; S.filters.os = ''; S.filters.type = ''; S.filters.env = ''; S.filters.q = '';
        S.selected.clear();
        S.page = 1;
        syncFilterControls();
        renderAll();
      };
    }
    const batchBtn = $('#assets-batch-assess', view);
    if (batchBtn) {
      batchBtn.onclick = () => {
        if (!S.filters.projectId) { toast('请先选择测评项目', 'info'); return; }
        if (!S.selected.size) { toast('请先勾选要核查的资产', 'info'); return; }
        launchChatAssess(Array.from(S.selected), S.filters.projectId);
      };
    }
  }

  App.openAssetEditor = openAssetModal;
  App.openWindowsCollectorModal = openWindowsCollectorModal;

  App.pages.assets = async function (view) {
    resetPageState();
    view.innerHTML = `
      <div class="assets-page" id="assets-page">
        <div class="page-head">
          <div>
            <h2>资产核查</h2>
            <p class="page-desc">添加服务器、终端或数据库后，可测试连接并发起只读核查；核查结果会自动作为项目证据入库。</p>
          </div>
          <div class="page-actions">
            <button class="btn" id="assets-open-workspace">打开项目工作台</button>
            <button class="btn" id="assets-refresh">刷新</button>
            <button class="btn" id="assets-import">导入资产</button>
            <button class="btn btn-primary" id="assets-add">+ 添加资产</button>
          </div>
        </div>

        <div class="ws-flow-guide asset-guide">
          <span><b>1</b> 选择所属项目</span><i>→</i>
          <span><b>2</b> 添加服务器/数据库</span><i>→</i>
          <span><b>3</b> 连通性测试</span><i>→</i>
          <span><b>4</b> 开始核查并生成证据</span>
        </div>

        <div class="card assets-filter-card">
          <div class="asset-filters">
            <div class="field"><label>测评项目</label><select id="af-project"></select></div>
            <div class="field"><label>测评状态</label><select id="af-status"></select></div>
            <div class="field"><label>操作系统</label><select id="af-os"></select></div>
            <div class="field"><label>资产类型</label><select id="af-type"></select></div>
            <div class="field"><label>运行环境</label><select id="af-env"></select></div>
            <div class="field af-keyword"><label>关键词</label><input id="af-q" type="text" placeholder="名称 / IP / 用户名 / 负责人 / 标签" /></div>
            <div class="field af-reset"><label>&nbsp;</label><button class="btn" id="af-clear" type="button">重置筛选</button></div>
          </div>
        </div>

        <div class="stats-grid assets-summary" id="assets-summary"></div>

        <div class="card assets-card">
          <div class="card-head">
            <div><div class="card-title">资产清单</div><div class="card-sub" id="assets-sub">加载中…</div></div>
            <div class="flex gap-8 wrap">
              <span class="hint assets-sel-hint" id="assets-sel-hint" aria-live="polite"></span>
              <button class="btn btn-sm btn-primary" id="assets-batch-assess" disabled title="请先选择测评项目">核查所选</button>
            </div>
          </div>
          <div class="card-body tight" id="assets-table"></div>
        </div>
      </div>`;

    bindPageEvents(view);
    renderFilterOptions();
    syncFilterControls();
    updateAddButton();
    renderSummary();
    renderTableLoading();

    try {
      await loadProjectsList();
    } catch (err) {
      if (!pageAlive()) return;
      renderTableError('项目加载失败：' + (err.message || String(err)));
      toast(err.message || String(err), 'error');
      return;
    }
    if (!pageAlive()) return;

    initProjectDefault();
    renderFilterOptions();
    syncFilterControls();
    updateAddButton();
    renderSummary();

    if (!S.projects.length) {
      S.loaded = true;
      renderAll();
      return;
    }

    try {
      await loadAssets(false);
    } catch (err) {
      toast(err.message || String(err), 'error');
      return;
    }
    if (!pageAlive()) return;
  };
})();
