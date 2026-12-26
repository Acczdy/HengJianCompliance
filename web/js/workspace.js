/* Project workspace: scenario-guided workflow for assessment projects */
(function () {
  const WS_DB_TYPES = [['mysql', 'MySQL / MariaDB'], ['postgresql', 'PostgreSQL'], ['redis', 'Redis'], ['mongodb', 'MongoDB']];
  const WS_DB_PORTS = { mysql: 3306, postgresql: 5432, redis: 6379, mongodb: 27017 };
  const WS_TYPES = [['server', '服务器'], ['database', '数据库'], ['network', '网络设备'], ['application', '应用系统'], ['terminal', '终端'], ['other', '其他']];

  function isWindowsAsset(a) {
    return String((a && a.os) || '').toLowerCase() === 'windows';
  }

  function isDatabaseAsset(a) {
    return String((a && a.asset_type) || '').toLowerCase() === 'database';
  }

  function defaultAssetPort(osName, assetType, dbType) {
    if (assetType === 'database') return WS_DB_PORTS[dbType] || 3306;
    return String(osName || '').toLowerCase() === 'windows' ? 3389 : 22;
  }

  const WS = {
    projectId: '',
    project: null,
    assets: [],
    docs: [],
    records: [],
    reports: [],
    standard: null,
    templates: [],
    step: 0,
    selectedAssets: new Set(),
    generating: false,
    controller: null,
    progress: null,
    logs: [],
    loading: false,
    seq: 0,
  };

  const ASSESSED_STATUSES = ['符合', '部分符合', '不符合', '测评异常'];

  function pageAlive() {
    return !!document.getElementById('project-workspace');
  }

  function projectIdFromHash() {
    try {
      const q = (location.hash.split('?')[1] || '');
      return new URLSearchParams(q).get('id') || '';
    } catch (e) { return ''; }
  }

  function safeList(v) { return Array.isArray(v) ? v : []; }

  function stdNameOf() {
    return (WS.project && (WS.project.standard_name || (WS.standard && WS.standard.name))) || '';
  }

  function detectScenario() {
    const p = WS.project || {};
    const text = [p.standard_id, p.standard_name, p.name, WS.standard && WS.standard.name].filter(Boolean).join(' ');
    if (/djbh|22239|等保/i.test(text)) {
      return {
        key: 'djbh', label: '等保测评', standardHint: 'GB/T 22239-2019',
        summary: '等保测评：添加服务器/数据库 → 连通性测试 → 只读核查 → 生成测评记录 → 输出等保报告',
        primary: 'assets',
      };
    }
    if (/45577|数据安全风险/i.test(text)) {
      return {
        key: 'data-security', label: '数据安全评估', standardHint: 'GB/T 45577-2025',
        summary: '数据安全评估：上传制度与技术材料 → 生成证据与测评记录 → 输出风险评估报告',
        primary: 'materials',
      };
    }
    if (/pipl|35273|个人信息/i.test(text)) {
      return {
        key: 'pipl', label: '个人信息保护评估', standardHint: 'PIPL / GB/T 35273-2020',
        summary: '个人信息保护评估：上传制度与处理记录 → 生成合规测评记录 → 输出评估报告',
        primary: 'materials',
      };
    }
    if (/data-security-law|cybersecurity-law|crossborder|pipl-audit|法规/i.test(text)) {
      return {
        key: 'legal', label: '法律法规合规评估', standardHint: '法律法规指标包',
        summary: '法律法规合规评估：上传制度、执行记录与证明文件 → 核查法定义务 → 输出合规报告',
        primary: 'materials',
      };
    }
    return {
      key: 'general', label: '合规测评', standardHint: '',
      summary: '合规测评：确认标准 → 准备材料与资产 → 生成测评记录 → 输出整体报告',
      primary: 'materials',
    };
  }

  function assetStatusClass(status) {
    switch (status) {
      case '符合': return 'badge-green';
      case '部分符合': return 'badge-yellow';
      case '不符合': return 'badge-red';
      case '测评中': return 'badge-blue';
      case '测评异常': return 'badge-purple';
      default: return 'badge-gray';
    }
  }

  function assetStatusBadge(a) {
    const status = (a && a.assessment_status) || '未测评';
    const spin = status === '测评中' ? '<span class="mini-spin"></span>' : '';
    return `<span class="badge ${assetStatusClass(status)}">${spin}${esc(status)}</span>`;
  }

  function sourceLabel(source) {
    return ({ project: '项目上传', chat: '对话上传', remote_check: '核查证据', material_library: '材料库' })[source] || source || '项目材料';
  }

  function stepData() {
    const sc = detectScenario();
    const totalIndicators = (WS.standard && WS.standard.indicators) ? WS.standard.indicators.length : 0;
    const hasAssets = WS.assets.length > 0;
    const assessedAssets = WS.assets.filter(a => ASSESSED_STATUSES.indexOf(a.assessment_status) >= 0).length;
    const hasDocs = WS.docs.length > 0;
    const recordCount = WS.records.length;
    const done1 = !!(WS.project && WS.project.standard_id);
    const done2 = sc.key === 'djbh' ? (hasAssets && assessedAssets > 0) : hasDocs;
    const done3 = recordCount > 0 && (totalIndicators === 0 || recordCount >= totalIndicators);
    const done4 = WS.reports.length > 0;
    return { sc, totalIndicators, hasAssets, assessedAssets, hasDocs, recordCount, done1, done2, done3, done4 };
  }

  function defaultStep() {
    const d = stepData();
    if (!d.done1) return 1;
    if (!d.done2) return 2;
    if (!d.done3) return 3;
    return 4;
  }

  function nextAction() {
    const d = stepData();
    if (!d.done1) return { step: 1, text: '下一步：完善项目范围与标准', label: '编辑项目', act: 'edit' };
    if (d.sc.key === 'djbh') {
      if (!d.hasAssets) return { step: 2, text: '下一步：添加服务器/数据库资产', label: '导入资产', act: 'step', stepNo: 2 };
      if (d.assessedAssets === 0) return { step: 2, text: '下一步：连通性测试并开始核查', label: '资产核查', act: 'step', stepNo: 2 };
    } else if (!d.hasDocs) {
      return { step: 2, text: '下一步：上传项目材料', label: '上传材料', act: 'step', stepNo: 2 };
    }
    if (!d.done3) {
      const partial = d.recordCount > 0;
      return {
        step: 3,
        text: partial ? `下一步：补齐测评记录（${d.recordCount}/${d.totalIndicators}）` : '下一步：生成测评记录',
        label: partial ? '补齐记录' : '生成记录',
        act: 'generate', onlyMissing: partial,
      };
    }
    if (!d.done4) return { step: 4, text: '下一步：生成整体报告', label: '生成报告', act: 'step', stepNo: 4 };
    return { step: 4, text: '已完成，可查看或导出报告', label: '查看报告', act: 'step', stepNo: 4 };
  }

  function stepTitle(step, d) {
    if (step === 1) return { title: '范围与标准', sub: d.done1 ? '已确认' : '待确认' };
    if (step === 2) return { title: '材料与资产', sub: d.done2 ? '已就绪' : '待准备' };
    if (step === 3) return { title: '证据与测评记录', sub: d.done3 ? '已完成' : '待生成' };
    return { title: '报告与视图', sub: d.done4 ? '已生成' : '待生成' };
  }

  function renderStepper(d) {
    const steps = [1, 2, 3, 4];
    return `<div class="ws-stepper" role="tablist" aria-label="测评流程">${steps.map(n => {
      const info = stepTitle(n, d);
      const done = n === 1 ? d.done1 : n === 2 ? d.done2 : n === 3 ? d.done3 : d.done4;
      const active = WS.step === n;
      return `<button type="button" class="ws-step ${active ? 'active' : ''} ${done ? 'done' : ''}" data-ws-step="${n}" role="tab" aria-selected="${active ? 'true' : 'false'}">
        <span class="ws-step-no">${done ? '✓' : n}</span>
        <span class="ws-step-text"><strong>${esc(info.title)}</strong><small>${esc(info.sub)}</small></span>
      </button>`;
    }).join('')}</div>`;
  }

  function renderHeader(d) {
    const p = WS.project || {};
    const sc = d.sc;
    const next = nextAction();
    const standard = stdNameOf();
    return `<div class="ws-head card">
      <div class="ws-head-main">
        <button class="btn btn-ghost btn-sm ws-back" id="ws-back" type="button">← 返回项目</button>
        <div class="ws-title-row">
          <h2>${esc(p.name || '未命名项目')}</h2>
          <span class="badge ${sc.key === 'djbh' ? 'badge-blue' : sc.key === 'data-security' ? 'badge-green' : 'badge-purple'}">${esc(sc.label)}</span>
          ${standard ? `<span class="badge badge-gray" title="测评标准">${esc(standard)}</span>` : '<span class="badge badge-red">未绑定标准</span>'}
          ${p.shared_with && p.shared_with.length ? `<span class="badge badge-amber">共享项目</span>` : ''}
        </div>
      </div>
      <div class="ws-head-actions">
        <button class="btn btn-sm" id="ws-refresh" type="button">刷新</button>
        <button class="btn btn-sm" id="ws-edit" type="button" data-perm="projects">编辑范围与标准</button>
        <button class="btn btn-sm" id="ws-ai" type="button" data-perm="chat">AI 助手</button>
      </div>
      <div class="ws-next-callout">
        <div class="ws-next-text"><span class="ws-next-kicker">当前进度</span><strong>${esc(next.text)}</strong></div>
        <button class="btn btn-primary btn-sm" id="ws-next-btn" type="button" data-next-act="${esc(next.act)}" data-next-step="${esc(next.stepNo || '')}" data-next-missing="${next.onlyMissing ? '1' : ''}">${esc(next.label)} →</button>
      </div>
    </div>`;
  }

  function materialHtml(d) {
    const sc = d.sc;
    const docs = WS.docs || [];
    const rows = docs.length ? docs.map(doc => `<div class="ws-doc-row">
      <span class="chip doc-type">${esc(String(doc.type || 'FILE').toUpperCase())}</span>
      <div class="ws-doc-main">
        <strong>${esc(doc.name || doc.filename || '未命名材料')}</strong>
        <div class="hint">${esc(sourceLabel(doc.source))} · ${fmtNum(doc.chars || 0)} 字 / ${fmtNum(doc.chunk_count || 0)} 片段 · ${esc(fmtDate(doc.created_at))}</div>
      </div>
      <button class="btn btn-ghost btn-sm" type="button" data-ws-doc-view="${esc(doc.id)}">查看</button>
    </div>`).join('') : `<div class="ws-empty">
      <strong>${sc.primary === 'materials' ? '还没有上传项目材料' : '还没有项目材料（可选）'}</strong>
      <p>${sc.primary === 'materials' ? '上传制度、技术材料或执行记录。' : '上传制度、配置说明等管理类证据。'}</p>
    </div>`;
    return `<section class="ws-section">
      <div class="ws-section-head">
        <div><h3>项目材料</h3></div>
        <div class="ws-section-actions">
          <button class="btn btn-sm btn-primary" id="ws-doc-upload-btn" type="button" data-perm="evidence">上传材料</button>
          <input id="ws-doc-file" type="file" multiple accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.json,.html" class="hidden" />
        </div>
      </div>
      <div class="ws-dropzone" id="ws-doc-drop" tabindex="0" role="button" aria-label="上传项目材料">
        <span class="ws-drop-icon">↑</span>
        <div><strong>点击或拖拽文件到此处上传</strong><div class="hint">支持 PDF、DOCX、XLSX、PPTX、TXT、MD、CSV、JSON、HTML；上传后自动关联到当前项目</div></div>
      </div>
      <div class="ws-doc-list">${rows}</div>
    </section>`;
  }

  function assetHtml(d) {
    const assets = WS.assets || [];
    const rows = assets.length ? assets.map(a => {
      const running = a.running || a.assessment_status === '测评中';
      const checked = WS.selectedAssets.has(a.id);
      const status = a.assessment_status || '未测评';
      return `<tr data-ws-asset-row="${esc(a.id)}">
        <td><input type="checkbox" class="ws-asset-check" data-id="${esc(a.id)}" ${checked ? 'checked' : ''} aria-label="选择 ${esc(a.name || a.host)}" /></td>
        <td><div class="cell-title">${esc(a.name || '未命名资产')}</div><div class="cell-sub">${isDatabaseAsset(a) ? '数据库 · ' + esc((WS_DB_TYPES.find(x => x[0] === (a.db_type || 'mysql')) || ['', a.db_type || 'mysql'])[1]) : esc((a.os || 'linux') + ' · ' + (a.asset_type || '服务器'))}</div></td>
        <td><div class="mono">${esc((a.username ? a.username + '@' : '') + (a.host || '—') + (a.port ? ':' + a.port : ''))}</div>${a.description ? `<div class="cell-sub clamp">${esc(a.description)}</div>` : ''}</td>
        <td>${assetStatusBadge(a)}${running && a.progress ? `<div class="hint">${esc(a.progress)}% · ${esc(a.current_check || '核查中')}</div>` : ''}${a.last_error && a.assessment_status === '测评异常' ? `<div class="cell-sub clamp" title="${esc(a.last_error)}">${esc(a.last_error)}</div>` : ''}</td>
        <td><div class="table-actions">
          <button class="btn btn-primary btn-sm" type="button" data-ws-asset="assess" data-id="${esc(a.id)}" ${running ? 'disabled' : ''}>${running ? '<span class="spinner"></span>核查中' : '开始核查'}</button>
          <button class="btn btn-ghost btn-sm" type="button" data-ws-asset="test" data-id="${esc(a.id)}" data-perm="assets">连通性测试</button>
          <button class="btn btn-ghost btn-sm" type="button" data-ws-asset="edit" data-id="${esc(a.id)}" data-perm="assets">编辑</button>
        </div></td>
      </tr>`;
    }).join('') : '';
    const hasAssets = assets.length > 0;
    return `<section class="ws-section">
      <div class="ws-section-head">
        <div><h3>服务器与数据库资产${d.sc.key === 'djbh' ? '' : '（可选）'}</h3></div>
        <div class="ws-section-actions" data-perm="assets">
          <a class="btn btn-sm btn-ghost" href="/api/assets/import-template" download="asset-import-template.csv">下载模板</a>
          <button class="btn btn-sm" id="ws-import-assets" type="button">导入资产</button>
          <button class="btn btn-sm btn-primary" id="ws-add-asset" type="button">+ 新增资产</button>
        </div>
      </div>
      <div class="ws-flow-guide">
        <span><b>1</b> 添加服务器/数据库</span><i>→</i>
        <span><b>2</b> 连通性测试</span><i>→</i>
        <span><b>3</b> 开始核查</span><i>→</i>
        <span><b>4</b> 结果自动入库</span>
      </div>
      ${hasAssets ? `<div class="ws-asset-toolbar">
        <div class="flex gap-8 wrap" style="align-items:center">
          <label class="checkbox"><input type="checkbox" id="ws-asset-check-all" ${assets.length && assets.every(a => WS.selectedAssets.has(a.id)) ? 'checked' : ''} /> 全选</label>
          <span class="hint" id="ws-asset-sel-hint">${WS.selectedAssets.size ? `已选 ${WS.selectedAssets.size} 台` : '可勾选多台批量核查'}</span>
        </div>
        <div class="flex gap-8 wrap">
          <a class="btn btn-ghost btn-sm" href="#/assets" data-perm="assets">资产管理</a>
          <button class="btn btn-sm btn-primary" id="ws-asset-assess-selected" type="button" ${WS.selectedAssets.size ? '' : 'disabled'}>核查所选${WS.selectedAssets.size ? `（${WS.selectedAssets.size}）` : ''}</button>
        </div>
      </div>
      <div class="table-wrap ws-asset-table-wrap"><table class="ws-asset-table">
        <thead><tr><th style="width:32px"></th><th>资产</th><th>连接信息</th><th>核查状态</th><th style="width:230px">操作</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>` : `<div class="ws-empty">
        <strong>还没有资产</strong>
        <p>添加服务器、终端或数据库资产。凭据仅保存在服务端。</p>
        <div class="flex gap-8 wrap" style="justify-content:center" data-perm="assets">
          <button class="btn btn-primary btn-sm" id="ws-empty-import-asset" type="button">导入资产</button>
          <button class="btn btn-sm" id="ws-empty-add-asset" type="button">+ 新增资产</button>
        </div>
      </div>`}
    </section>`;
  }

  function step1Html(d) {
    const p = WS.project || {};
    const sc = d.sc;
    const standard = stdNameOf() || '未绑定标准';
    const rows = [
      ['项目名称', p.name || '—'],
      ['测评场景', sc.label],
      ['测评标准', standard],
      ['项目说明', p.description || '—'],
      ['创建时间', fmtDate(p.created_at)],
      ['最近更新', fmtDate(p.updated_at)],
    ];
    return `<div class="ws-section">
      <div class="ws-section-head">
        <h3>范围与标准</h3>
        <div class="ws-section-actions"><button class="btn btn-sm" id="ws-edit-inline" type="button" data-perm="projects">编辑项目</button></div>
      </div>
      ${!p.standard_id ? '<div class="notice warn">尚未绑定测评标准，请点击“编辑项目”选择标准。</div>' : ''}
      <div class="ws-info-grid">${rows.map(([k, v]) => `<div class="ws-info-item"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join('')}</div>
      <div class="ws-flow-guide">
        ${sc.key === 'djbh' ? `
          <span><b>1</b> 标准</span><i>→</i><span><b>2</b> 资产</span><i>→</i><span><b>3</b> 核查</span><i>→</i><span><b>4</b> 记录</span><i>→</i><span><b>5</b> 报告</span>
        ` : `
          <span><b>1</b> 标准</span><i>→</i><span><b>2</b> 材料</span><i>→</i><span><b>3</b> 记录</span><i>→</i><span><b>4</b> 报告</span>
        `}
      </div>
      <div class="ws-actions"><button class="btn btn-primary" id="ws-step1-next" type="button">下一步：材料与资产 →</button></div>
    </div>`;
  }

  function step2Html(d) {
    const primaryMaterials = d.sc.primary !== 'assets';
    const nextLabel = d.done1 ? '下一步：证据与测评记录 →' : '下一步：完善范围与标准 →';
    return `<div>
      ${primaryMaterials ? materialHtml(d) + assetHtml(d) : assetHtml(d) + materialHtml(d)}
      <div class="ws-actions">
        <button class="btn btn-sm" id="ws-step2-prev" type="button">← 返回范围与标准</button>
        <span class="spacer"></span>
        <button class="btn btn-primary" id="ws-step2-next" type="button" ${d.done1 ? '' : 'disabled'}>${nextLabel}</button>
      </div>`;
  }

  function renderProgressHtml() {
    if (!WS.generating && !(WS.progress && WS.progress.total)) return '';
    const p = WS.progress || { total: 0, done: 0, ok: 0, fail: 0, current: '' };
    const pct = p.total ? Math.min(100, Math.round((p.done / p.total) * 100)) : (WS.generating ? 8 : 0);
    const logs = (WS.logs || []).slice(-6).map(l => `<div class="${l.cls || ''}">${esc(l.text)}</div>`).join('');
    return `<div class="ws-gen-progress" id="ws-gen-progress">
      <div class="flex gap-8 wrap" style="align-items:center">
        <strong>${WS.generating ? '正在生成测评记录…' : '测评记录生成完成'}</strong>
        <span class="hint">${fmtNum(p.done || 0)} / ${fmtNum(p.total || 0)} · 成功 ${fmtNum(p.ok || 0)} · 失败 ${fmtNum(p.fail || 0)}</span>
        <span class="spacer"></span>
        ${WS.generating ? '<button class="btn btn-danger btn-sm" id="ws-gen-stop" type="button">停止生成</button>' : ''}
      </div>
      <div class="progress-bar" style="margin-top:8px"><div class="progress-fill" style="width:${pct}%"></div></div>
      ${p.current ? `<div class="hint" style="margin-top:6px">当前：${esc(p.current)}</div>` : ''}
      ${logs ? `<div class="progress-log">${logs}</div>` : ''}
    </div>`;
  }

  function step3Html(d) {
    const total = d.totalIndicators;
    const records = WS.records || [];
    const by = { '符合': 0, '部分符合': 0, '不符合': 0, '不适用': 0 };
    records.forEach(r => { if (by[r.conclusion] != null) by[r.conclusion]++; });
    const pct = total ? Math.min(100, Math.round((records.length / total) * 100)) : (records.length ? 100 : 0);
    const recordRows = records.length ? records.map(r => `<tr>
      <td class="ind-clause">${esc(r.clause || '—')}</td>
      <td><div class="cell-title">${esc(r.indicator_title || '未命名指标')}</div></td>
      <td>${conclusionBadge(r.conclusion)}</td>
      <td>${riskBadge(r.risk_level)}</td>
      <td class="muted" style="white-space:nowrap">${esc(fmtDate(r.updated_at))}</td>
      <td><button class="btn btn-ghost btn-sm" type="button" data-ws-record="${esc(r.id)}">查看</button></td>
    </tr>`).join('') : '';
    const canGenerate = App.hasPerm('assess');
    return `<div class="ws-section">
      <div class="ws-section-head">
        <h3>证据与测评记录</h3>
        <div class="ws-section-actions">
          <button class="btn btn-sm" id="ws-open-assess" type="button">打开完整记录页</button>
        </div>
      </div>
      ${!WS.project.standard_id ? `<div class="notice warn">当前项目未绑定标准，无法生成测评记录。请先到“范围与标准”步骤完成设置。</div>` : ''}
      ${total === 0 ? `<div class="notice warn">绑定标准暂无指标或尚未解析，请先到<a href="#/standards">标准库</a>解析/添加指标。</div>` : ''}
      <div class="ws-record-stats">
        <div class="ws-stat"><span>指标总数</span><b>${fmtNum(total)}</b></div>
        <div class="ws-stat"><span>已生成记录</span><b>${fmtNum(records.length)}</b></div>
        <div class="ws-stat"><span>覆盖率</span><b>${pct}%</b></div>
        <div class="ws-stat success"><span>符合</span><b>${fmtNum(by['符合'])}</b></div>
        <div class="ws-stat warn"><span>部分符合</span><b>${fmtNum(by['部分符合'])}</b></div>
        <div class="ws-stat danger"><span>不符合</span><b>${fmtNum(by['不符合'])}</b></div>
      </div>
      <div class="ws-record-actions">
        <button class="btn btn-primary" id="ws-gen-all" type="button" ${!canGenerate || WS.generating || !WS.project.standard_id || total === 0 ? 'disabled' : ''}>${WS.generating ? '<span class="spinner"></span>生成中…' : (records.length ? '重新生成全部记录' : '一键生成测评记录')}</button>
        <button class="btn" id="ws-gen-missing" type="button" ${!canGenerate || WS.generating || !WS.project.standard_id || total === 0 || records.length === 0 || records.length >= total ? 'disabled' : ''}>补齐未生成指标</button>
        <span class="hint">${records.length ? '重新生成会覆盖同一指标已有记录' : '将按标准全部指标生成记录并保存到当前项目'}</span>
      </div>
      ${renderProgressHtml()}
      ${records.length ? `<div class="table-wrap ws-record-table"><table>
        <thead><tr><th>条款</th><th>指标</th><th>结论</th><th>风险</th><th>更新时间</th><th style="width:80px">操作</th></tr></thead>
        <tbody>${recordRows}</tbody>
      </table></div>` : `<div class="ws-empty"><strong>还没有测评记录</strong><p>点击“生成测评记录”。</p></div>`}
      <div class="ws-actions">
        <button class="btn btn-sm" id="ws-step3-prev" type="button">← 返回材料与资产</button>
        <span class="spacer"></span>
        <button class="btn btn-primary" id="ws-step3-next" type="button" ${records.length ? '' : 'disabled'}>下一步：报告与视图 →</button>
      </div>
    </div>`;
  }

  function reportTemplateDefault() {
    const sc = detectScenario();
    const ids = (WS.templates || []).map(t => t.id);
    const sid = (WS.project && WS.project.standard_id) || '';
    const byStd = {
      'builtin-djbh-level1': 'builtin-report-djbh-level1',
      'builtin-djbh-level2': 'builtin-report-djbh-level2',
      'builtin-djbh-level3': 'builtin-report-djbh-level3',
      'builtin-gbt45577': 'builtin-report-gbt45577',
      'builtin-gbt43697': 'builtin-report-gbt43697',
      'builtin-gbt39786': 'builtin-report-gbt39786',
      'builtin-pipl': 'builtin-report-pipl',
      'builtin-pipl-audit': 'builtin-report-pipl-audit',
      'builtin-data-security-law': 'builtin-report-data-security-law',
      'builtin-cybersecurity-law': 'builtin-report-cybersecurity-law',
      'builtin-crossborder': 'builtin-report-crossborder',
    };
    if (byStd[sid] && ids.includes(byStd[sid])) return byStd[sid];
    if (sc.key === 'djbh' && ids.includes('builtin-report-djbh-level3')) return 'builtin-report-djbh-level3';
    if (sc.key === 'djbh' && ids.includes('builtin-report-djbh')) return 'builtin-report-djbh';
    if (sc.key === 'data-security' && ids.includes('builtin-report-gbt45577')) return 'builtin-report-gbt45577';
    if (ids.includes('builtin-report-standard')) return 'builtin-report-standard';
    return ids[0] || '';
  }

  function step4Html(d) {
    const templates = WS.templates || [];
    const reports = WS.reports || [];
    const defaultTpl = reportTemplateDefault();
    const options = templates.length ? templates.map(t => `<option value="${esc(t.id)}" ${t.id === defaultTpl ? 'selected' : ''}>${esc(t.name || t.id)}${t.builtin ? '（内置）' : ''}</option>`).join('') : '<option value="builtin-report-standard">标准完整版</option><option value="builtin-report-djbh">等保专用版</option><option value="builtin-report-brief">精简摘要版</option>';
    const canReports = App.hasPerm('reports');
    const reportRows = reports.length ? reports.map(r => `<div class="ws-report-row">
      <div class="ws-report-main">
        <strong>${esc(r.title || '未命名报告')}</strong>
        <div class="hint">模板：${esc(r.template_name || r.template_id || '—')} · 记录 ${fmtNum(r.record_count || 0)} 条 · 更新 ${esc(fmtDate(r.updated_at || r.created_at))}</div>
      </div>
      <div class="table-actions">
        <button class="btn btn-ghost btn-sm" type="button" data-ws-report-view="${esc(r.id)}">预览</button>
        <a class="btn btn-ghost btn-sm" href="/api/reports/${encodeURIComponent(r.id)}/export?format=md">Markdown</a>
        <a class="btn btn-ghost btn-sm" href="/api/reports/${encodeURIComponent(r.id)}/export?format=docx">Word</a>
      </div>
    </div>`).join('') : `<div class="ws-empty"><strong>还没有整体报告</strong><p>${d.done3 ? '选择模板并生成整体报告。' : '建议先生成测评记录。'}</p></div>`;
    return `<div class="ws-section">
      <div class="ws-section-head">
        <h3>整体测评报告</h3>
        <div class="ws-section-actions"><a class="btn btn-sm" href="#/reports">打开报告页</a></div>
      </div>
      ${!d.done3 ? '<div class="notice warn">当前测评记录尚未完整，报告可能只覆盖已生成的指标。建议先回上一步补齐记录。</div>' : ''}
      <div class="ws-report-form">
        <div class="field"><label>报告模板</label><select id="ws-report-template">${options}</select></div>
        <div class="field"><label>报告标题（可选）</label><input id="ws-report-title" type="text" placeholder="留空自动生成，例如：${esc((WS.project && WS.project.name) || '')} 测评报告" /></div>
        <div class="field ws-report-submit"><label>&nbsp;</label><button class="btn btn-primary" id="ws-generate-report" type="button" ${!canReports || WS.generating ? 'disabled' : ''}>${WS.generating ? '<span class="spinner"></span>生成中…' : '生成整体报告'}</button></div>
      </div>
      <div class="ws-report-list">${reportRows}</div>
      <section class="ws-section ws-ai-section">
        <div class="ws-section-head">
          <h3>合规视图与 AI 助手</h3>
          <div class="ws-section-actions"><button class="btn btn-sm" id="ws-open-ai" type="button" data-perm="chat">打开 AI 助手</button></div>
        </div>
      </section>
      <div class="ws-actions">
        <button class="btn btn-sm" id="ws-step4-prev" type="button">← 返回测评记录</button>
        <span class="spacer"></span>
        <button class="btn btn-primary" id="ws-step4-refresh" type="button">刷新项目状态</button>
      </div>
    </div>`;
  }

  function renderMain() {
    const root = document.getElementById('ws-main');
    if (!root) return;
    const d = stepData();
    if (WS.step === 1) root.innerHTML = step1Html(d);
    else if (WS.step === 2) root.innerHTML = step2Html(d);
    else if (WS.step === 3) root.innerHTML = step3Html(d);
    else root.innerHTML = step4Html(d);
    bindMainEvents();
  }

  function renderWorkspace() {
    const root = document.getElementById('project-workspace');
    if (!root || !WS.project) return;
    const d = stepData();
    if (!WS.step) WS.step = defaultStep();
    root.innerHTML = `
      ${renderHeader(d)}
      ${renderStepper(d)}
      <div class="card ws-main" id="ws-main"></div>`;
    bindChromeEvents();
    renderMain();
    App.applyPermissions();
  }

  function bindChromeEvents() {
    const root = document.getElementById('project-workspace');
    if (!root) return;
    const back = $('#ws-back', root);
    if (back) back.onclick = () => { location.hash = '#/projects'; };
    const refresh = $('#ws-refresh', root);
    if (refresh) refresh.onclick = () => loadWorkspace(true);
    const edit = $('#ws-edit', root);
    if (edit) edit.onclick = () => openProjectEditor();
    const ai = $('#ws-ai', root);
    if (ai) ai.onclick = openProjectAI;
    const next = $('#ws-next-btn', root);
    if (next) {
      next.onclick = () => {
        const act = next.dataset.nextAct;
        if (act === 'edit') openProjectEditor();
        else if (act === 'step') goStep(Number(next.dataset.nextStep || 2));
        else if (act === 'generate') runGeneration(next.dataset.nextMissing === '1');
      };
    }
    root.querySelectorAll('[data-ws-step]').forEach(btn => {
      btn.onclick = () => goStep(Number(btn.dataset.wsStep || 1));
    });
  }

  function goStep(n) {
    WS.step = Math.max(1, Math.min(4, Number(n) || 1));
    renderWorkspace();
    const el = document.getElementById('project-workspace');
    if (el) el.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  function bindMainEvents() {
    const root = document.getElementById('ws-main');
    if (!root) return;
    const editButtons = root.querySelectorAll('#ws-edit-inline, #ws-edit-project');
    editButtons.forEach(b => { b.onclick = () => openProjectEditor(); });
    const back = $('#ws-step2-prev', root) || $('#ws-step3-prev', root) || $('#ws-step4-prev', root);
    if (back) back.onclick = () => goStep(WS.step - 1);
    const s1Next = $('#ws-step1-next', root);
    if (s1Next) s1Next.onclick = () => goStep(WS.step === 1 && !WS.project.standard_id ? 1 : 2);
    const s2Next = $('#ws-step2-next', root);
    if (s2Next) s2Next.onclick = () => goStep(3);
    const s3Next = $('#ws-step3-next', root);
    if (s3Next) s3Next.onclick = () => goStep(4);
    const s4Refresh = $('#ws-step4-refresh', root);
    if (s4Refresh) s4Refresh.onclick = () => loadWorkspace(true);

    // Material upload
    const docBtn = $('#ws-doc-upload-btn', root);
    const docFile = $('#ws-doc-file', root);
    const docDrop = $('#ws-doc-drop', root);
    const openDocPicker = () => { if (docFile) { docFile.value = ''; docFile.click(); } };
    if (docBtn) docBtn.onclick = openDocPicker;
    if (docFile) docFile.onchange = () => { uploadDocs(Array.from(docFile.files || [])); docFile.value = ''; };
    if (docDrop) {
      docDrop.onclick = openDocPicker;
      docDrop.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDocPicker(); } };
      docDrop.ondragover = e => { e.preventDefault(); docDrop.classList.add('drag'); };
      docDrop.ondragleave = () => docDrop.classList.remove('drag');
      docDrop.ondrop = e => { e.preventDefault(); docDrop.classList.remove('drag'); uploadDocs(Array.from((e.dataTransfer && e.dataTransfer.files) || [])); };
    }
    root.querySelectorAll('[data-ws-doc-view]').forEach(btn => {
      btn.onclick = () => { if (App.openEvidencePreview) App.openEvidencePreview(btn.dataset.wsDocView); else location.hash = '#/evidence'; };
    });

    // Asset actions
    const importBtn = $('#ws-import-assets', root) || $('#ws-empty-import-asset', root);
    if (importBtn) importBtn.onclick = openImportModal;
    const addBtn = $('#ws-add-asset', root) || $('#ws-empty-add-asset', root);
    if (addBtn) addBtn.onclick = openAddAssetModal;
    root.querySelectorAll('.ws-asset-check').forEach(cb => {
      cb.onchange = () => {
        if (cb.checked) WS.selectedAssets.add(cb.dataset.id); else WS.selectedAssets.delete(cb.dataset.id);
        // Re-render selection-dependent controls only.
        const hint = document.getElementById('ws-asset-sel-hint');
        const batch = document.getElementById('ws-asset-assess-selected');
        const all = document.getElementById('ws-asset-check-all');
        if (hint) hint.textContent = WS.selectedAssets.size ? `已选 ${WS.selectedAssets.size} 台` : '可勾选多台批量核查';
        if (batch) {
          batch.disabled = !WS.selectedAssets.size;
          batch.textContent = WS.selectedAssets.size ? `核查所选（${WS.selectedAssets.size}）` : '核查所选';
        }
        if (all) {
          const boxes = Array.from(root.querySelectorAll('.ws-asset-check'));
          all.checked = boxes.length > 0 && boxes.every(x => x.checked);
          all.indeterminate = boxes.some(x => x.checked) && !all.checked;
        }
      };
    });
    const checkAll = $('#ws-asset-check-all', root);
    if (checkAll) {
      checkAll.onchange = () => {
        const boxes = Array.from(root.querySelectorAll('.ws-asset-check'));
        boxes.forEach(cb => {
          cb.checked = checkAll.checked;
          if (checkAll.checked) WS.selectedAssets.add(cb.dataset.id); else WS.selectedAssets.delete(cb.dataset.id);
        });
        const hint = document.getElementById('ws-asset-sel-hint');
        const batch = document.getElementById('ws-asset-assess-selected');
        if (hint) hint.textContent = WS.selectedAssets.size ? `已选 ${WS.selectedAssets.size} 台` : '可勾选多台批量核查';
        if (batch) {
          batch.disabled = !WS.selectedAssets.size;
          batch.textContent = WS.selectedAssets.size ? `核查所选（${WS.selectedAssets.size}）` : '核查所选';
        }
      };
    }
    const batch = $('#ws-asset-assess-selected', root);
    if (batch) batch.onclick = () => startAssetAssessment(Array.from(WS.selectedAssets));
    root.querySelectorAll('[data-ws-asset]').forEach(btn => {
      const id = btn.dataset.id;
      const asset = WS.assets.find(a => a.id === id);
      if (!asset) return;
      btn.onclick = () => {
        if (btn.dataset.wsAsset === 'test') testAssetConnection(id, btn);
        else if (btn.dataset.wsAsset === 'assess') startAssetAssessment([id]);
        else if (btn.dataset.wsAsset === 'edit' && typeof App.openAssetEditor === 'function') App.openAssetEditor(asset, () => loadWorkspace(false));
      };
    });

    // Records generation and viewing
    const genAll = $('#ws-gen-all', root);
    if (genAll) genAll.onclick = () => runGeneration(false);
    const genMissing = $('#ws-gen-missing', root);
    if (genMissing) genMissing.onclick = () => runGeneration(true);
    const genStop = $('#ws-gen-stop', root);
    if (genStop) genStop.onclick = () => { if (WS.controller) WS.controller.abort(); };
    const openAssess = $('#ws-open-assess', root);
    if (openAssess) openAssess.onclick = openAssessPage;
    root.querySelectorAll('[data-ws-record]').forEach(btn => {
      btn.onclick = () => {
        const rec = WS.records.find(r => r.id === btn.dataset.wsRecord);
        if (!rec) return;
        if (typeof App.openRecordModal === 'function') App.openRecordModal(rec, () => loadWorkspace(false));
        else openAssessPage();
      };
    });

    // Reports
    const genReport = $('#ws-generate-report', root);
    if (genReport) genReport.onclick = generateReport;
    root.querySelectorAll('[data-ws-report-view]').forEach(btn => {
      btn.onclick = async () => {
        try {
          const data = await api('/api/reports/' + encodeURIComponent(btn.dataset.wsReportView));
          if (data.report && typeof App.openReportModal === 'function') App.openReportModal(data.report);
          else location.hash = '#/reports';
        } catch (err) { toast(err.message || String(err), 'error'); }
      };
    });
    const aiBtn = $('#ws-open-ai', root);
    if (aiBtn) aiBtn.onclick = openProjectAI;
  }

  async function uploadDocs(files) {
    if (!files || !files.length) return;
    if (!App.hasPerm('evidence')) { toast('当前账号无材料上传权限', 'error'); return; }
    const fd = new FormData();
    for (const f of files) fd.append('files', f);
    toast(`正在上传并解析 ${files.length} 份材料…`, 'info');
    try {
      const data = await api('/api/projects/' + encodeURIComponent(WS.projectId) + '/upload', { method: 'POST', body: fd });
      if (data.uploaded && data.uploaded.length) toast(`已上传 ${data.uploaded.length} 份材料并归入项目`, 'success');
      if (data.errors && data.errors.length) {
        toast('部分文件失败：' + data.errors.map(e => `${e.filename}: ${e.error}`).join('；'), 'error', 8000);
      }
      await loadWorkspace(false);
      App.refreshStatus();
    } catch (err) { toast(err.message || String(err), 'error', 7000); }
  }

  function openImportModal() {
    if (!App.hasPerm('assets')) { toast('当前账号无资产管理权限', 'error'); return; }
    openModal({
      title: '导入资产',
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">资产将导入当前项目：<strong>${esc((WS.project && WS.project.name) || '')}</strong>。支持 CSV / Excel 模板；登录凭据仅加密保存在服务端。</div>
        <div class="form-grid">
          <div class="field full"><label>导入文件 <span class="req">*</span></label>
            <div class="import-file-row">
              <input id="ws-imp-file" type="file" accept=".csv,.xlsx,.xlsm" class="hidden" />
              <label class="btn btn-sm" for="ws-imp-file">选择文件</label>
              <span id="ws-imp-filename" class="hint">未选择文件</span>
            </div>
          </div>
          <div class="field full"><div class="flex gap-8 wrap" style="align-items:center">
            <a class="btn btn-sm" href="/api/assets/import-template" download="asset-import-template.csv">下载 CSV 模板</a>
            <span class="hint">必需列：资产名称、主机地址；其余列可按模板补充端口、资产类型、数据库类型、操作系统、登录凭据等。</span>
          </div></div>
        </div>
        <div id="ws-imp-result" style="margin-top:10px"></div>`,
      footer: `<button class="btn" id="ws-imp-cancel" type="button">取消</button><button class="btn btn-primary" id="ws-imp-submit" type="button">开始导入</button>`,
      onMount(root) {
        const fileInput = $('#ws-imp-file', root);
        const fileName = $('#ws-imp-filename', root);
        const result = $('#ws-imp-result', root);
        const btn = $('#ws-imp-submit', root);
        if (fileInput) fileInput.onchange = () => {
          const f = fileInput.files && fileInput.files[0];
          if (fileName) fileName.textContent = f ? f.name : '未选择文件';
        };
        $('#ws-imp-cancel', root).onclick = () => closeModal();
        btn.onclick = async () => {
          const file = fileInput.files && fileInput.files[0];
          if (!file) { toast('请选择要导入的文件', 'error'); return; }
          const fd = new FormData();
          fd.append('project_id', WS.projectId);
          fd.append('file', file);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>导入中…';
          result.innerHTML = '';
          try {
            const data = await api('/api/assets/import', { method: 'POST', body: fd });
            const errs = data.errors || [];
            const summary = `新增 ${Number(data.created || 0)} 条，更新 ${Number(data.updated || 0)} 条${errs.length ? `，失败 ${errs.length} 条` : ''}`;
            result.innerHTML = `<div class="notice${errs.length ? ' warn' : ''}">${esc(summary)}</div>` +
              (errs.length ? `<div class="hint" style="margin-top:6px;line-height:1.8">${errs.slice(0, 10).map(e => `第 ${esc(String(e.row))} 行：${esc(e.error || '')}`).join('<br/>')}${errs.length > 10 ? `<br/>… 另有 ${errs.length - 10} 条错误` : ''}</div>` : '');
            toast(summary, errs.length ? 'info' : 'success');
            if (data.created || data.updated) {
              await loadWorkspace(false);
              App.refreshStatus();
            }
            if (!errs.length) {
              btn.disabled = false; btn.textContent = '完成';
              btn.onclick = () => { closeModal(); };
            } else { btn.disabled = false; btn.textContent = '继续导入'; }
          } catch (err) {
            result.innerHTML = `<div class="notice err">${esc(err.message || String(err))}</div>`;
            btn.disabled = false; btn.textContent = '开始导入';
          }
        };
      },
    });
  }

  function openAddAssetModal() {
    if (!App.hasPerm('assets')) { toast('当前账号无资产管理权限', 'error'); return; }
    openModal({
      title: '新增资产',
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">资产归属项目：<strong>${esc((WS.project && WS.project.name) || '')}</strong>。凭据仅用于服务端只读核查，保存后不回显。</div>
        <div class="form-grid">
          <div class="field"><label>资产名称 <span class="req">*</span></label><input id="ws-a-name" type="text" placeholder="例如：核心业务服务器-01" /></div>
          <div class="field"><label>主机地址 / IP <span class="req">*</span></label><input id="ws-a-host" type="text" placeholder="例如：192.168.1.10" /></div>
          <div class="field"><label>资产类型</label><select id="ws-a-type">${WS_TYPES.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></div>
          <div class="field" id="ws-a-os-wrap"><label>操作系统</label><select id="ws-a-os"><option value="linux">Linux</option><option value="windows">Windows</option></select></div>
          <div class="field hidden" id="ws-a-dbtype-wrap"><label>数据库类型</label><select id="ws-a-dbtype">${WS_DB_TYPES.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></div>
          <div class="field"><label>端口</label><input id="ws-a-port" type="number" min="1" max="65535" value="22" /><div class="hint">Linux 22 · Windows 3389 · 数据库按类型匹配</div></div>
          <div class="field"><label>登录用户名</label><input id="ws-a-user" type="text" placeholder="例如：root / auditor" /></div>
          <div class="field" id="ws-a-auth-wrap"><label>认证方式</label><select id="ws-a-auth"><option value="password">密码认证</option><option value="key">私钥认证</option></select></div>
          <div class="field full" id="ws-a-pwd-wrap"><label>登录密码</label><input id="ws-a-pwd" type="password" autocomplete="new-password" placeholder="用于核查连接" /></div>
          <div class="field full hidden" id="ws-a-key-wrap"><label>私钥</label><textarea id="ws-a-key" class="mono" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></div>
          <div class="field full hidden" id="ws-a-pass-wrap"><label>私钥口令（可选）</label><input id="ws-a-pass" type="password" autocomplete="new-password" /></div>
          <div class="field full"><label>说明</label><input id="ws-a-desc" type="text" placeholder="可选，说明资产用途或所在区域" /></div>
        </div>`,
      footer: `<button class="btn" id="ws-a-cancel" type="button">取消</button><button class="btn btn-primary" id="ws-a-save" type="button">保存资产</button>`,
      onMount(root) {
        const portInput = $('#ws-a-port', root);
        const osSel = $('#ws-a-os', root);
        const typeSel = $('#ws-a-type', root);
        const dbSel = $('#ws-a-dbtype', root);
        const authSel = $('#ws-a-auth', root);
        const osWrap = $('#ws-a-os-wrap', root);
        const dbWrap = $('#ws-a-dbtype-wrap', root);
        const authWrap = $('#ws-a-auth-wrap', root);
        const pWrap = $('#ws-a-pwd-wrap', root);
        const kWrap = $('#ws-a-key-wrap', root);
        const passWrap = $('#ws-a-pass-wrap', root);
        let lastDefault = 22;
        const toggleAuth = () => {
          const forcePwd = (typeSel && typeSel.value === 'database') || (osSel && osSel.value === 'windows');
          if (authSel && forcePwd) authSel.value = 'password';
          if (authWrap) authWrap.classList.toggle('hidden', !!forcePwd);
          const isPwd = !authSel || authSel.value !== 'key';
          if (pWrap) pWrap.classList.toggle('hidden', !isPwd);
          if (kWrap) kWrap.classList.toggle('hidden', isPwd);
          if (passWrap) passWrap.classList.toggle('hidden', isPwd);
        };
        const syncAssetFields = (forcePort) => {
          const isDb = !!typeSel && typeSel.value === 'database';
          if (osWrap) osWrap.classList.toggle('hidden', isDb);
          if (dbWrap) dbWrap.classList.toggle('hidden', !isDb);
          toggleAuth();
          if (!portInput) return;
          const nextDefault = defaultAssetPort(osSel ? osSel.value : 'linux', typeSel ? typeSel.value : 'server', dbSel ? dbSel.value : 'mysql');
          const cur = Number(portInput.value || 0);
          if (forcePort || !cur || cur === lastDefault) portInput.value = nextDefault;
          lastDefault = nextDefault;
        };
        if (osSel) osSel.onchange = () => syncAssetFields(false);
        if (typeSel) typeSel.onchange = () => syncAssetFields(true);
        if (dbSel) dbSel.onchange = () => syncAssetFields(true);
        if (authSel) authSel.onchange = toggleAuth;
        syncAssetFields(false);
        $('#ws-a-cancel', root).onclick = () => closeModal();
        $('#ws-a-save', root).onclick = async () => {
          const body = {
            project_id: WS.projectId,
            name: $('#ws-a-name', root).value.trim(),
            host: $('#ws-a-host', root).value.trim(),
            port: Number($('#ws-a-port', root).value || defaultAssetPort($('#ws-a-os', root).value, $('#ws-a-type', root).value, $('#ws-a-dbtype', root).value)),
            os: $('#ws-a-os', root).value,
            asset_type: $('#ws-a-type', root).value,
            db_type: $('#ws-a-type', root).value === 'database' ? $('#ws-a-dbtype', root).value : '',
            username: $('#ws-a-user', root).value.trim(),
            auth_type: authSel.value,
            description: $('#ws-a-desc', root).value.trim(),
          };
          if (authSel.value === 'key') body.private_key = $('#ws-a-key', root).value.trim();
          else body.password = $('#ws-a-pwd', root).value;
          if (authSel.value === 'key' && $('#ws-a-pass', root).value) body.passphrase = $('#ws-a-pass', root).value;
          if (!body.name) { toast('请填写资产名称', 'error'); return; }
          if (!body.host) { toast('请填写主机地址 / IP', 'error'); return; }
          const btn = $('#ws-a-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中…';
          try {
            await api('/api/assets', { method: 'POST', body });
            closeModal();
            toast('资产已添加到当前项目', 'success');
            await loadWorkspace(false);
            App.refreshStatus();
          } catch (err) {
            btn.disabled = false; btn.textContent = '保存资产';
            toast(err.message || String(err), 'error', 6000);
          }
        };
      },
    });
  }

  async function testAssetConnection(id, btn) {
    if (!btn || btn.dataset.busy === '1') return;
    btn.dataset.busy = '1';
    const old = btn.innerHTML;
    btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>测试中…';
    try {
      const r = await api('/api/assets/' + encodeURIComponent(id) + '/test', { method: 'POST' });
      if (r.ok) toast('连通性测试通过' + (r.latency_ms != null ? ` · ${r.latency_ms} ms` : ''), 'success', 3600);
      else toast('连通性测试失败：' + (r.error || r.message || '未知错误'), 'error', 6000);
    } catch (err) {
      toast('连通性测试失败：' + (err.message || String(err)), 'error', 6000);
    } finally {
      btn.dataset.busy = '';
      btn.disabled = false;
      if (btn.isConnected) btn.innerHTML = old;
    }
  }

  async function startAssetAssessment(ids) {
    const chosen = (ids || []).map(id => WS.assets.find(a => a.id === id)).filter(Boolean);
    if (!chosen.length) { toast('请先选择要核查的资产', 'info'); return; }
    const winHosts = chosen.filter(a => isWindowsAsset(a) && !isDatabaseAsset(a));
    if (winHosts.length) {
      if (chosen.length === 1 && winHosts.length === 1 && typeof App.openWindowsCollectorModal === 'function') {
        App.openWindowsCollectorModal(chosen[0], () => loadWorkspace(false));
      } else {
        toast('Windows 资产请逐台点击行内“开始核查”完成本地采集；批量核查仅支持 Linux 资产', 'info', 5500);
      }
      return;
    }
    if (!App.hasPerm('chat')) { toast('当前账号无 AI 对话权限，无法发起资产核查', 'error'); return; }
    if (typeof App.startChatAssessment !== 'function') { toast('AI 助手入口不可用', 'error'); return; }
    const single = chosen.length === 1;
    const a = chosen[0];
    const title = single ? `资产核查 · ${a.name || a.host || a.id}` : `批量资产核查 · ${(WS.project && WS.project.name) || ''}（${chosen.length} 台）`;
    const prompt = single
      ? `请对资产「${a.name || a.host || a.id}」（asset_id=${a.id}）执行只读核查：必须实际调用 run_asset_assessment（asset_id=${a.id}）完成逐项检查，不要仅查询历史记录；完成后汇总测评结论、风险项与整改建议。`
      : `请对以下 ${chosen.length} 台资产逐一执行只读核查（asset_ids: ${chosen.map(x => x.id).join(', ')}）：\n${chosen.map(x => `- ${x.name || x.host || x.id}（asset_id=${x.id}）`).join('\n')}\n必须实际调用 run_asset_assessment 对每台资产分别发起核查，不要仅查询历史记录；全部完成后统一汇总测评结论、风险项与整改建议。`;
    try {
      toast('正在打开 AI 助手发起资产核查，完成后返回项目工作台继续生成记录。', 'info', 5000);
      await App.startChatAssessment({ projectId: WS.projectId, assetIds: chosen.map(x => x.id), title, prompt });
    } catch (err) { toast(err.message || String(err), 'error', 6000); }
  }

  function openProjectEditor() {
    if (!WS.project) return;
    if (typeof App.openProjectEditor === 'function') {
      App.openProjectEditor(WS.project, () => loadWorkspace(false));
    } else {
      location.hash = '#/projects';
    }
  }

  async function openProjectAI() {
    if (!App.hasPerm('chat')) { toast('当前账号无 AI 对话权限', 'error'); return; }
    try {
      const data = await api('/api/sessions', { method: 'POST', body: { project_id: WS.projectId, title: ((WS.project && WS.project.name) || '项目') + ' 测评' } });
      const session = data && data.session;
      if (!session || !session.id) throw new Error('创建会话失败');
      const C = App.state.chat;
      C.sessionId = session.id;
      C.session = null;
      C.messages = [];
      C.current = null;
      C.streaming = false;
      C.busy = false;
      C.graphOpen = false;
      location.hash = '#/chat';
    } catch (err) { toast(err.message || String(err), 'error'); }
  }

  function openAssessPage() {
    const AS = App.state.assess;
    AS.projectId = WS.projectId;
    AS.project = WS.project;
    AS.standardId = (WS.project && WS.project.standard_id) || '';
    AS.docIds = ((WS.project && WS.project.doc_ids) || []).slice();
    AS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '', currentId: '' };
    AS.logs = [];
    location.hash = '#/assess';
  }

  async function runGeneration(onlyMissing) {
    if (WS.generating) return;
    if (!App.hasPerm('assess')) { toast('当前账号无测评记录生成权限', 'error'); return; }
    const project = WS.project || {};
    if (!project.standard_id) { toast('请先为项目绑定测评标准', 'info'); return; }
    const total = (WS.standard && WS.standard.indicators) ? WS.standard.indicators.length : 0;
    if (!total) { toast('该标准暂无指标，请先到标准库解析或添加指标', 'info'); return; }
    if (!onlyMissing && WS.records.length > 0) {
      const ok = await confirmDialog('重新生成全部记录', `将重新生成全部 ${total} 项指标记录，已有记录会被覆盖。确定继续吗？`, '开始生成', false);
      if (!ok) return;
    }
    if (onlyMissing && WS.records.length >= total) { toast('所有指标均已有测评记录', 'info'); return; }
    WS.generating = true;
    WS.controller = new AbortController();
    WS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '' };
    WS.logs = [];
    WS.step = 3;
    renderWorkspace();
    try {
      await streamSSE('/api/assess/generate-all', {
        project_id: WS.projectId,
        standard_id: project.standard_id,
        doc_ids: [],
        top_k: 8,
        only_missing: !!onlyMissing,
      }, ev => {
        const p = WS.progress;
        if (ev.type === 'start') {
          p.total = ev.total || 0;
          WS.logs.push({ text: `开始生成：共 ${p.total} 项指标（模型 ${ev.model || '—'}）` });
          refreshProgressLive();
        } else if (ev.type === 'indicator_start') {
          p.current = `${ev.clause || ''} ${ev.title || ''}`.trim();
          refreshProgressLive();
        } else if (ev.type === 'indicator_done') {
          p.done++; p.ok++; p.current = '';
          WS.logs.push({ text: `[${ev.index}/${ev.total}] ${ev.clause || ''} ${ev.title || ''} — ${(ev.record && ev.record.conclusion) || '完成'}`, cls: 'ok' });
          refreshProgressLive();
        } else if (ev.type === 'indicator_error') {
          p.done++; p.fail++; p.current = '';
          WS.logs.push({ text: `[${ev.index}/${ev.total}] ${ev.clause || ''} ${ev.title || ''} — 失败：${ev.error || '未知错误'}`, cls: 'err' });
          refreshProgressLive();
        } else if (ev.type === 'done') {
          p.current = '';
          WS.logs.push({ text: `生成结束：成功 ${ev.succeeded || p.ok} 项，失败 ${ev.failed || p.fail} 项`, cls: (ev.failed || p.fail) ? 'err' : 'ok' });
          refreshProgressLive();
        }
      }, WS.controller.signal);
      toast(`测评记录生成完成：成功 ${WS.progress.ok} 项，失败 ${WS.progress.fail} 项`, WS.progress.fail ? 'info' : 'success', 5000);
    } catch (err) {
      if (err && err.name === 'AbortError') toast('已停止生成，已完成记录已保留', 'info');
      else toast('生成测评记录失败：' + (err.message || String(err)), 'error', 6500);
    } finally {
      WS.generating = false;
      WS.controller = null;
      await loadWorkspace(false);
      App.refreshStatus();
    }
  }

  function refreshProgressLive() {
    const el = document.getElementById('ws-gen-progress');
    if (!el) return;
    const wrapper = document.createElement('div');
    wrapper.innerHTML = renderProgressHtml();
    const next = wrapper.firstElementChild;
    if (next) el.replaceWith(next);
    const stop = document.getElementById('ws-gen-stop');
    if (stop) stop.onclick = () => { if (WS.controller) WS.controller.abort(); };
  }

  async function generateReport() {
    if (WS.generating) return;
    if (!App.hasPerm('reports')) { toast('当前账号无报告生成权限', 'error'); return; }
    if (!WS.records.length) {
      toast('当前项目还没有测评记录，请先生成测评记录', 'info');
      return;
    }
    const tpl = $('#ws-report-template');
    const titleEl = $('#ws-report-title');
    const btn = $('#ws-generate-report');
    const body = {
      project_id: WS.projectId,
      standard_id: (WS.project && WS.project.standard_id) || undefined,
      template_id: tpl ? tpl.value : undefined,
      title: (titleEl && titleEl.value.trim()) || undefined,
    };
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>生成中…'; }
    try {
      const data = await api('/api/reports/generate', { method: 'POST', body });
      toast('整体报告已生成', 'success');
      await loadWorkspace(false);
      App.refreshStatus();
      if (data.report && typeof App.openReportModal === 'function') App.openReportModal(data.report);
    } catch (err) {
      toast(err.message || String(err), 'error', 6500);
      if (btn) { btn.disabled = false; btn.textContent = '生成整体报告'; }
    }
  }

  async function loadWorkspace(showToast) {
    if (!WS.projectId) return;
    const seq = ++WS.seq;
    showLoading();
    try {
      const [projRes, assetRes, docRes, recRes, repRes, tplRes] = await Promise.all([
        api('/api/projects/' + encodeURIComponent(WS.projectId)),
        api('/api/assets?project_id=' + encodeURIComponent(WS.projectId)).catch(() => ({ assets: [] })),
        api('/api/evidence?project_id=' + encodeURIComponent(WS.projectId)).catch(() => ({ documents: [] })),
        api('/api/records?project_id=' + encodeURIComponent(WS.projectId)).catch(() => ({ records: [] })),
        api('/api/reports?project_id=' + encodeURIComponent(WS.projectId)).catch(() => ({ reports: [] })),
        api('/api/report-templates').catch(() => ({ templates: [] })),
      ]);
      if (seq !== WS.seq || !pageAlive()) return;
      WS.project = projRes.project || null;
      if (!WS.project) throw new Error('项目不存在或无权访问');
      WS.assets = assetRes.assets || [];
      WS.docs = docRes.documents || [];
      WS.records = recRes.records || [];
      WS.reports = repRes.reports || [];
      WS.templates = tplRes.templates || [];
      WS.selectedAssets = new Set(Array.from(WS.selectedAssets).filter(id => WS.assets.some(a => a.id === id)));
      WS.standard = null;
      if (WS.project.standard_id) {
        try {
          const stData = await api('/api/standards/' + encodeURIComponent(WS.project.standard_id));
          if (seq === WS.seq) WS.standard = stData.standard || null;
        } catch (e) { /* standard may have been removed */ }
      }
      if (seq !== WS.seq || !pageAlive()) return;
      if (!WS.step) WS.step = defaultStep();
      renderWorkspace();
      if (showToast) toast('项目状态已刷新', 'info', 1600);
    } catch (err) {
      if (seq !== WS.seq || !pageAlive()) return;
      const root = document.getElementById('project-workspace');
      if (root) {
        root.innerHTML = `<div class="card"><div class="empty"><h3>无法打开项目工作台</h3><p>${esc(err.message || String(err))}</p><button class="btn btn-primary" onclick="location.hash='#/projects'">返回项目列表</button></div></div>`;
      }
      toast(err.message || String(err), 'error');
    }
  }

  function showLoading() {
    const root = document.getElementById('project-workspace');
    if (!root) return;
    root.innerHTML = `<div class="card ws-loading"><div class="empty"><span class="spinner lg"></span><p style="margin-top:10px">正在加载项目工作台…</p></div></div>`;
  }

  App.pages.project = async function (view) {
    WS.projectId = projectIdFromHash();
    WS.project = null; WS.assets = []; WS.docs = []; WS.records = []; WS.reports = [];
    WS.standard = null; WS.templates = []; WS.step = 0; WS.selectedAssets = new Set();
    WS.generating = false; WS.controller = null; WS.progress = null; WS.logs = [];
    view.innerHTML = `<div class="workspace-page" id="project-workspace"></div>`;
    if (!WS.projectId) {
      const root = document.getElementById('project-workspace');
      if (root) root.innerHTML = `<div class="card"><div class="empty"><h3>缺少项目参数</h3><p>请从项目列表或首页选择一个项目进入工作台。</p><a class="btn btn-primary" href="#/projects">返回项目列表</a></div></div>`;
      return;
    }
    await loadWorkspace(false);
  };
})();
