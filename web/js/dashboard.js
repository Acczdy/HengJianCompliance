/* 工作台：场景入口、最近项目和核心指标 */
(function () {
  const S = { data: null, loading: false, seq: 0, updatedAt: null };

  const STATS = [
    ['projects', '项目', '#/projects', 'projects'],
    ['assets', '资产', '#/assets', 'assets'],
    ['evidence_docs', '材料', '#/evidence', 'evidence'],
    ['records', '记录', '#/assess', 'records'],
    ['reports', '报告', '#/reports', 'reports'],
    ['standards', '标准', '#/standards', 'standards'],
  ];
  const STAT_ICONS = {
    projects: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    assets: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    evidence: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M3 11h18"/>',
    records: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4.5V3h6v1.5M8.5 11l2 2 4-4M8.5 16h7"/>',
    reports: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/>',
    standards: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
  };
  const SCENARIOS = [
    { kind: 'djbh', mark: '盾', title: '等保测评', standard: 'GB/T 22239-2019 · 一/二/三级', flow: ['标准', '资产', '核查', '报告'], cta: '开始等保测评' },
    { kind: 'data-security', mark: '数', title: '数据安全评估', standard: 'GB/T 45577-2025', flow: ['标准', '材料', '记录', '报告'], cta: '开始数据安全评估' },
    { kind: 'other', mark: '规', title: '其他合规评估', standard: '法律法规 / 自定义', flow: ['标准', '材料', '记录', '报告'], cta: '新建合规测评' },
  ];

  function num(v) { return Number(v || 0) || 0; }
  function pageAlive() { return !!document.getElementById('dashboard-page'); }

  function scenarioHtml() {
    return `<div class="scenario-grid">${SCENARIOS.map(c => `<div class="scenario-card compact">
      <div class="scenario-card-top">
        <span class="scenario-icon">${esc(c.mark)}</span>
        <div><div class="scenario-title">${esc(c.title)}</div><div class="scenario-standard">${esc(c.standard)}</div></div>
      </div>
      <div class="scenario-flow">${c.flow.map((x, i) => `${i ? '<i>→</i>' : ''}<span>${esc(x)}</span>`).join('')}</div>
      <button class="btn btn-primary btn-sm scenario-btn" type="button" data-scenario="${c.kind}">${esc(c.cta)} →</button>
    </div>`).join('')}</div>`;
  }

  function statsHtml(d) {
    const ov = (d && d.overview) || {};
    return `<div class="dash-metrics">${STATS.map(([key, label, href, icon]) => `<a class="dash-metric" href="${href}">
      <span class="dash-metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${STAT_ICONS[icon]}</svg></span>
      <span class="dash-metric-body"><b>${fmtNum(num(ov[key]))}</b><span>${esc(label)}</span></span>
    </a>`).join('')}</div>`;
  }

  function nextLabel(p) {
    const asset = num(p.asset_count), doc = num(p.evidence_count), rec = num(p.record_count);
    const isDjbh = /等保|22239|djbh/i.test(String((p.standard_name || '') + ' ' + (p.name || '')));
    if (isDjbh && !asset) return '导入资产';
    if (isDjbh && !rec) return '核查并生成记录';
    if (!isDjbh && !doc) return '上传材料';
    if (!rec) return '生成测评记录';
    return '查看或生成报告';
  }

  function projectsHtml(d) {
    const list = Array.isArray(d && d.projects) ? d.projects : [];
    if (!list.length) {
      return `<div class="dash-simple-empty"><p>暂无项目</p><button class="btn btn-primary btn-sm" type="button" data-scenario="other">新建项目</button></div>`;
    }
    return `<div class="dash-project-list">${list.map(p => {
      const href = '#/project?id=' + encodeURIComponent(p.id || '');
      return `<div class="dash-project-row">
        <div class="dash-project-main">
          <a class="dash-project-name" href="${href}">${esc(p.name || '未命名项目')}</a>
          <div class="dash-project-meta">${esc(p.standard_name || '未绑定标准')}<span>资产 ${fmtNum(num(p.asset_count))}</span><span>材料 ${fmtNum(num(p.evidence_count))}</span><span>记录 ${fmtNum(num(p.record_count))}</span></div>
        </div>
        <a class="btn btn-sm btn-primary" href="${href}">${esc(nextLabel(p))} →</a>
      </div>`;
    }).join('')}</div>`;
  }

  function render() {
    const root = document.getElementById('dashboard-page');
    if (!root) return;
    const d = S.data || {};
    root.innerHTML = `
      <div class="page-head dash-head">
        <h2>开始测评</h2>
        <div class="page-actions">
          <button class="btn btn-sm" id="dash-refresh" type="button" ${S.loading ? 'disabled' : ''}>${S.loading ? '<span class="spinner"></span>' : '刷新'}</button>
          <button class="btn btn-sm btn-primary" type="button" data-scenario="other">+ 新建项目</button>
          <a class="btn btn-sm" href="#/chat">AI 助手</a>
        </div>
      </div>
      ${scenarioHtml()}
      ${statsHtml(d)}
      <section class="card dash-recent">
        <div class="card-head">
          <div class="card-title">最近项目</div>
          <a class="btn btn-ghost btn-sm" href="#/projects">全部项目</a>
        </div>
        <div class="card-body">${projectsHtml(d)}</div>
      </section>`;
    bind(root);
  }

  function bind(root) {
    const refresh = root.querySelector('#dash-refresh');
    if (refresh) refresh.onclick = () => loadDashboard(true);
    root.querySelectorAll('[data-scenario]').forEach(btn => {
      btn.onclick = async () => {
        if (btn.disabled) return;
        if (typeof App.openScenarioProject !== 'function') { location.hash = '#/projects'; return; }
        btn.disabled = true;
        try {
          await App.openScenarioProject(btn.dataset.scenario || 'other', project => {
            if (project && project.id) location.hash = '#/project?id=' + encodeURIComponent(project.id);
          });
        } catch (err) {
          toast((err && err.message) || String(err), 'error');
        } finally {
          if (btn.isConnected) btn.disabled = false;
        }
      };
    });
  }

  async function loadDashboard(showToast) {
    const seq = ++S.seq;
    S.loading = true;
    render();
    try {
      const data = await api('/api/dashboard');
      if (seq !== S.seq || !pageAlive()) return;
      S.data = data || {};
      S.updatedAt = new Date();
      S.loading = false;
      render();
      if (showToast) toast('已刷新', 'info', 1500);
    } catch (err) {
      if (seq !== S.seq || !pageAlive()) return;
      S.loading = false;
      render();
      toast((err && err.message) || String(err), 'error');
    }
  }

  App.pages.dashboard = async function (view) {
    S.seq++;
    S.data = null;
    S.loading = true;
    view.innerHTML = `<div id="dashboard-page"><div class="card"><div class="empty"><span class="spinner lg"></span></div></div></div>`;
    await loadDashboard(false);
  };
})();
